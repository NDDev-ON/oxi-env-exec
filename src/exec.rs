#![forbid(unsafe_code)]

//! Process hardening, secret preparation, and PID-preserving `execvp` orchestration.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use nix::sys::prctl;
use nix::sys::resource::{Resource, setrlimit};

#[cfg(feature = "age")]
use crate::age_decrypt::AgeKeyring;
#[cfg(feature = "age")]
use crate::cli::AgeIdentitySource;
use crate::cli::{
    CliAction, DeliveryMode, ExecConfig, SecretSource, parse_args, usage_text, version_text,
};
use crate::error::ExecError;
use crate::fs_guard::read_plaintext_secret_file;
#[cfg(feature = "age")]
use crate::fs_guard::{read_age_identity_fd, read_ciphertext_file};
use crate::memfd::{SealedSecretFd, create_sealed_secret_fd};
#[cfg(feature = "age")]
use crate::policy::{MAX_AGE_CIPHERTEXT_BYTES, MAX_AGE_IDENTITY_BYTES};
use crate::policy::{
    MAX_ENV_SECRET_BYTES, MAX_FD_SECRET_BYTES, SecretStringValue, validate_env_secret_bytes,
    validate_fd_secret_bytes,
};

/// Hardens the current process against core dumps and same-UID `ptrace` attachment.
///
/// Must be called before reading any secret material. Fails closed if either kernel
/// hardening syscall returns an error.
pub fn harden_process() -> Result<(), ExecError> {
    prctl::set_dumpable(false)
        .map_err(|errno| ExecError::policy(format!("failed to set PR_SET_DUMPABLE=0: {errno}")))?;
    setrlimit(Resource::RLIMIT_CORE, 0, 0)
        .map_err(|errno| ExecError::policy(format!("failed to set RLIMIT_CORE=0: {errno}")))?;
    Ok(())
}

/// Prepared execution plan with redacted `Debug` output and owned sealed `memfd` descriptors.
pub struct PreparedExec {
    target_bin: OsString,
    target_args: Vec<OsString>,
    clear_env: bool,
    kept_env: Vec<(String, OsString)>,
    secret_envs: Vec<(String, SecretStringValue)>,
    secret_fds: Vec<SealedSecretFd>,
}

impl PreparedExec {
    /// Returns the target executable path or name.
    pub fn target_bin(&self) -> &OsStr {
        self.target_bin.as_os_str()
    }

    /// Returns the target arguments.
    pub fn target_args(&self) -> &[OsString] {
        &self.target_args
    }

    /// Returns whether inherited environment variables will be cleared.
    pub fn clear_env(&self) -> bool {
        self.clear_env
    }

    /// Returns the preserved inherited environment variable names.
    pub fn kept_env_names(&self) -> Vec<&str> {
        self.kept_env.iter().map(|(k, _)| k.as_str()).collect()
    }

    /// Returns the injected secret environment variable names (values stay redacted).
    pub fn secret_env_names(&self) -> Vec<&str> {
        self.secret_envs.iter().map(|(k, _)| k.as_str()).collect()
    }

    /// Borrows the prepared sealed `memfd` descriptors.
    pub fn secret_fds(&self) -> &[SealedSecretFd] {
        &self.secret_fds
    }

    /// Replaces the current process image via `execvp`, preserving PID 1 and keeping sealed FDs open.
    ///
    /// Returns only on failure. Secret environment buffers are zeroized before `execvp`, and all
    /// sealed `memfd` descriptors are closed automatically if `execvp` fails.
    pub fn exec(mut self) -> ExecError {
        let mut cmd = Command::new(&self.target_bin);
        cmd.args(&self.target_args);

        if self.clear_env {
            cmd.env_clear();
            for (var, val) in &self.kept_env {
                cmd.env(var, val);
            }
        }

        for (var, secret) in std::mem::take(&mut self.secret_envs) {
            cmd.env(&var, secret.as_str());
        }

        for sfd in &self.secret_fds {
            if let Err(err) = sfd.clear_cloexec() {
                return err;
            }
            cmd.env(sfd.var_name(), sfd.proc_fd_path());
        }

        let err = cmd.exec();
        drop(self.secret_fds);
        ExecError::exec(format!(
            "failed to exec '{}': {}",
            self.target_bin.to_string_lossy(),
            err.kind()
        ))
    }
}

impl fmt::Debug for PreparedExec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedExec")
            .field("target_bin", &self.target_bin)
            .field("target_args_count", &self.target_args.len())
            .field("clear_env", &self.clear_env)
            .field("kept_env_count", &self.kept_env.len())
            .field("secret_env_count", &self.secret_envs.len())
            .field("secret_fds", &self.secret_fds)
            .finish()
    }
}

#[cfg(feature = "age")]
fn load_age_keyring(source: &AgeIdentitySource) -> Result<AgeKeyring, ExecError> {
    let bytes = match source {
        AgeIdentitySource::File(path) => {
            read_plaintext_secret_file(path, MAX_AGE_IDENTITY_BYTES, "age identity file")?
        }
        AgeIdentitySource::Fd(fd_num) => read_age_identity_fd(*fd_num, MAX_AGE_IDENTITY_BYTES)?,
    };
    AgeKeyring::from_identity_bytes(bytes)
}

/// Loads, validates, and prepares all configured secrets without executing the target binary.
pub fn prepare_exec(config: &ExecConfig) -> Result<PreparedExec, ExecError> {
    #[cfg(feature = "age")]
    let age_keyring = match &config.age_identity {
        Some(source) => Some(load_age_keyring(source)?),
        None => None,
    };

    let mut kept_env = Vec::new();
    if config.clear_env {
        for var in &config.keep_env {
            if let Some(val) = std::env::var_os(var) {
                kept_env.push((var.clone(), val));
            }
        }
    }

    let mut secret_envs = Vec::new();
    let mut secret_fds = Vec::new();

    for mapping in &config.mappings {
        let label = format!("secret '{}'", mapping.var_name);
        match (&mapping.source, mapping.delivery) {
            (SecretSource::PlaintextFile(path), DeliveryMode::Env) => {
                let raw = read_plaintext_secret_file(path, MAX_ENV_SECRET_BYTES, &label)?;
                let secret = validate_env_secret_bytes(&mapping.var_name, raw)?;
                secret_envs.push((mapping.var_name.clone(), secret));
            }
            (SecretSource::PlaintextFile(path), DeliveryMode::SealedFd) => {
                let raw = read_plaintext_secret_file(path, MAX_FD_SECRET_BYTES, &label)?;
                let secret = validate_fd_secret_bytes(&mapping.var_name, raw)?;
                let sealed = create_sealed_secret_fd(&mapping.var_name, &secret)?;
                secret_fds.push(sealed);
            }
            #[cfg(feature = "age")]
            (SecretSource::AgeFile(path), DeliveryMode::Env) => {
                let keyring = age_keyring.as_ref().ok_or_else(|| {
                    ExecError::usage(
                        "--env-from-age requires --age-identity-file or --age-identity-fd",
                    )
                })?;
                let ciphertext = read_ciphertext_file(path, MAX_AGE_CIPHERTEXT_BYTES, &label)?;
                let plaintext = keyring.decrypt_bounded(
                    &ciphertext,
                    MAX_ENV_SECRET_BYTES,
                    &mapping.var_name,
                )?;
                let secret = validate_env_secret_bytes(&mapping.var_name, plaintext)?;
                secret_envs.push((mapping.var_name.clone(), secret));
            }
            #[cfg(feature = "age")]
            (SecretSource::AgeFile(path), DeliveryMode::SealedFd) => {
                let keyring = age_keyring.as_ref().ok_or_else(|| {
                    ExecError::usage(
                        "--fd-from-age requires --age-identity-file or --age-identity-fd",
                    )
                })?;
                let ciphertext = read_ciphertext_file(path, MAX_AGE_CIPHERTEXT_BYTES, &label)?;
                let plaintext =
                    keyring.decrypt_bounded(&ciphertext, MAX_FD_SECRET_BYTES, &mapping.var_name)?;
                let secret = validate_fd_secret_bytes(&mapping.var_name, plaintext)?;
                let sealed = create_sealed_secret_fd(&mapping.var_name, &secret)?;
                secret_fds.push(sealed);
            }
        }
    }

    #[cfg(feature = "age")]
    drop(age_keyring);

    Ok(PreparedExec {
        target_bin: config.target_bin.clone(),
        target_args: config.target_args.clone(),
        clear_env: config.clear_env,
        kept_env,
        secret_envs,
        secret_fds,
    })
}

/// Runs the CLI entrypoint using an explicit argument slice (excluding `argv[0]`).
pub fn run_args(args: &[OsString]) -> ExitCode {
    let config = match parse_args(args) {
        Ok(CliAction::Help) => {
            print!("{}", usage_text());
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Version) => {
            println!("{}", version_text());
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Exec(config)) => config,
        Err(err) => {
            eprintln!("oxi-env-exec: {err}");
            return err.exit_code();
        }
    };

    if let Err(err) = harden_process() {
        eprintln!("oxi-env-exec: {err}");
        return err.exit_code();
    }

    let prepared = match prepare_exec(&config) {
        Ok(prepared) => prepared,
        Err(err) => {
            eprintln!("oxi-env-exec: {err}");
            return err.exit_code();
        }
    };

    let err = prepared.exec();
    eprintln!("oxi-env-exec: {err}");
    err.exit_code()
}

/// Runs the CLI entrypoint reading arguments from `std::env::args_os()`.
pub fn run_from_env() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    run_args(&args)
}
