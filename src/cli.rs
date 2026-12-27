#![forbid(unsafe_code)]

//! Strict, dependency-free CLI argument parser.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::PathBuf;

use crate::error::ExecError;
use crate::policy::{validate_env_var_name, validate_secret_target_var_name};

/// How a loaded secret is exposed to the target executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    /// Inject single-line secret value directly as environment variable `VAR`.
    Env,
    /// Write secret into a sealed anonymous `memfd` and expose `VAR=/proc/self/fd/<N>`.
    SealedFd,
}

/// Where a secret is loaded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    /// Plaintext secret file on owner-only `tmpfs` / `ramfs`.
    PlaintextFile(PathBuf),
    /// Standard `age` ciphertext file decrypted strictly in memory.
    #[cfg(feature = "age")]
    AgeFile(PathBuf),
}

/// One validated secret-to-variable injection mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMapping {
    /// Destination environment variable name.
    pub var_name: String,
    /// Delivery mechanism (`Env` or `SealedFd`).
    pub delivery: DeliveryMode,
    /// Source of the secret bytes.
    pub source: SecretSource,
}

/// Source for the `age` identity used to decrypt `--env-from-age` / `--fd-from-age` files.
#[cfg(feature = "age")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgeIdentitySource {
    /// Owner-only `tmpfs` / `ramfs` file containing one or more `age` identities.
    File(PathBuf),
    /// Pre-opened readable file descriptor (`>= 3`), consumed and closed before `execvp`.
    Fd(i32),
}

/// Validated execution configuration parsed from command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecConfig {
    /// Secret mappings in CLI order.
    pub mappings: Vec<SecretMapping>,
    /// Whether to clear all inherited environment variables before injection.
    pub clear_env: bool,
    /// Inherited variable names preserved when `clear_env` is enabled.
    pub keep_env: Vec<String>,
    /// Optional `age` identity source (required iff any `AgeFile` mapping is present).
    #[cfg(feature = "age")]
    pub age_identity: Option<AgeIdentitySource>,
    /// Target executable to invoke via `execvp`.
    pub target_bin: OsString,
    /// Arguments passed verbatim to `target_bin`.
    pub target_args: Vec<OsString>,
}

/// Top-level CLI action resolved from command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Print CLI usage text and exit `0`.
    Help,
    /// Print version string and exit `0`.
    Version,
    /// Harden process, load secrets, and replace process via `execvp`.
    Exec(ExecConfig),
}

/// Returns the formatted version string (`oxi-env-exec <semver>`).
pub fn version_text() -> String {
    format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

/// Returns concise CLI usage text.
pub fn usage_text() -> &'static str {
    #[cfg(feature = "age")]
    {
        "Usage:\n  \
oxi-env-exec [OPTIONS] -- <program> [args...]\n\n\
Options:\n  \
  --env-from-file VAR=/abs/path    Inject single-line tmpfs/ramfs secret into env VAR\n  \
  --fd-from-file VAR_FD=/abs/path  Load tmpfs/ramfs secret into sealed memfd, set VAR_FD=/proc/self/fd/<N>\n  \
  --age-identity-file /abs/path    Owner-only tmpfs/ramfs age identity file\n  \
  --age-identity-fd N              Pre-opened readable FD (>= 3) with age identity (closed before exec)\n  \
  --env-from-age VAR=/abs/path     Decrypt age file in memory into env VAR\n  \
  --fd-from-age VAR_FD=/abs/path   Decrypt age file in memory into sealed memfd, set VAR_FD=/proc/self/fd/<N>\n  \
  --clear-env                      Strip inherited environment variables before injection\n  \
  --keep-env VAR                   Preserve inherited VAR when --clear-env is set (repeatable)\n  \
  -h, --help                       Show this help message\n  \
  -V, --version                    Show version\n"
    }
    #[cfg(not(feature = "age"))]
    {
        "Usage:\n  \
oxi-env-exec [OPTIONS] -- <program> [args...]\n\n\
Options:\n  \
  --env-from-file VAR=/abs/path    Inject single-line tmpfs/ramfs secret into env VAR\n  \
  --fd-from-file VAR_FD=/abs/path  Load tmpfs/ramfs secret into sealed memfd, set VAR_FD=/proc/self/fd/<N>\n  \
  --clear-env                      Strip inherited environment variables before injection\n  \
  --keep-env VAR                   Preserve inherited VAR when --clear-env is set (repeatable)\n  \
  -h, --help                       Show this help message\n  \
  -V, --version                    Show version\n"
    }
}

fn parse_var_path_spec(
    flag: &str,
    spec_os: &OsString,
    seen_secret_vars: &mut BTreeSet<String>,
) -> Result<(String, PathBuf), ExecError> {
    let spec = spec_os
        .to_str()
        .ok_or_else(|| ExecError::usage(format!("{flag} argument must be valid UTF-8")))?;
    let (var_name, path_str) = spec
        .split_once('=')
        .ok_or_else(|| ExecError::usage(format!("{flag} value must be formatted as VAR=/path")))?;
    validate_secret_target_var_name(var_name)?;
    if path_str.is_empty() {
        return Err(ExecError::usage(format!(
            "{flag} path for '{var_name}' must not be empty"
        )));
    }
    if !seen_secret_vars.insert(var_name.to_owned()) {
        return Err(ExecError::usage(format!(
            "duplicate secret target variable '{var_name}'"
        )));
    }
    Ok((var_name.to_owned(), PathBuf::from(path_str)))
}

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args(args: &[OsString]) -> Result<CliAction, ExecError> {
    let mut mappings = Vec::new();
    let mut seen_secret_vars = BTreeSet::new();
    let mut clear_env = false;
    let mut keep_env = Vec::new();
    let mut seen_keep_vars = BTreeSet::new();
    #[cfg(feature = "age")]
    let mut age_identity: Option<AgeIdentitySource> = None;

    let mut i = 0usize;
    let mut dash_dash_idx = None;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            dash_dash_idx = Some(i);
            break;
        }
        if arg == "-h" || arg == "--help" {
            return Ok(CliAction::Help);
        }
        if arg == "-V" || arg == "--version" {
            return Ok(CliAction::Version);
        }
        if arg == "--env-from-file" {
            let spec = args
                .get(i + 1)
                .ok_or_else(|| ExecError::usage("--env-from-file requires VAR=/path value"))?;
            let (var_name, path) =
                parse_var_path_spec("--env-from-file", spec, &mut seen_secret_vars)?;
            mappings.push(SecretMapping {
                var_name,
                delivery: DeliveryMode::Env,
                source: SecretSource::PlaintextFile(path),
            });
            i += 2;
            continue;
        }
        if arg == "--fd-from-file" {
            let spec = args
                .get(i + 1)
                .ok_or_else(|| ExecError::usage("--fd-from-file requires VAR_FD=/path value"))?;
            let (var_name, path) =
                parse_var_path_spec("--fd-from-file", spec, &mut seen_secret_vars)?;
            mappings.push(SecretMapping {
                var_name,
                delivery: DeliveryMode::SealedFd,
                source: SecretSource::PlaintextFile(path),
            });
            i += 2;
            continue;
        }
        if arg == "--clear-env" {
            clear_env = true;
            i += 1;
            continue;
        }
        if arg == "--keep-env" {
            let val_os = args
                .get(i + 1)
                .ok_or_else(|| ExecError::usage("--keep-env requires VAR value"))?;
            let val = val_os
                .to_str()
                .ok_or_else(|| ExecError::usage("--keep-env value must be valid UTF-8"))?;
            validate_env_var_name(val)?;
            if !seen_keep_vars.insert(val.to_owned()) {
                return Err(ExecError::usage(format!(
                    "duplicate --keep-env variable '{val}'"
                )));
            }
            keep_env.push(val.to_owned());
            i += 2;
            continue;
        }

        #[cfg(feature = "age")]
        {
            if arg == "--age-identity-file" {
                if age_identity.is_some() {
                    return Err(ExecError::usage(
                        "only one --age-identity-file or --age-identity-fd may be specified",
                    ));
                }
                let path_os = args
                    .get(i + 1)
                    .ok_or_else(|| ExecError::usage("--age-identity-file requires /path value"))?;
                if path_os.is_empty() {
                    return Err(ExecError::usage(
                        "--age-identity-file path must not be empty",
                    ));
                }
                age_identity = Some(AgeIdentitySource::File(PathBuf::from(path_os)));
                i += 2;
                continue;
            }
            if arg == "--age-identity-fd" {
                if age_identity.is_some() {
                    return Err(ExecError::usage(
                        "only one --age-identity-file or --age-identity-fd may be specified",
                    ));
                }
                let fd_os = args
                    .get(i + 1)
                    .ok_or_else(|| ExecError::usage("--age-identity-fd requires FD integer"))?;
                let fd_str = fd_os
                    .to_str()
                    .ok_or_else(|| ExecError::usage("--age-identity-fd must be a valid integer"))?;
                let fd_num: i32 = fd_str
                    .parse()
                    .map_err(|_| ExecError::usage("--age-identity-fd must be a valid integer"))?;
                if fd_num < 3 {
                    return Err(ExecError::usage(
                        "--age-identity-fd must be >= 3 (stdin/stdout/stderr are reserved)",
                    ));
                }
                age_identity = Some(AgeIdentitySource::Fd(fd_num));
                i += 2;
                continue;
            }
            if arg == "--env-from-age" {
                let spec = args
                    .get(i + 1)
                    .ok_or_else(|| ExecError::usage("--env-from-age requires VAR=/path value"))?;
                let (var_name, path) =
                    parse_var_path_spec("--env-from-age", spec, &mut seen_secret_vars)?;
                mappings.push(SecretMapping {
                    var_name,
                    delivery: DeliveryMode::Env,
                    source: SecretSource::AgeFile(path),
                });
                i += 2;
                continue;
            }
            if arg == "--fd-from-age" {
                let spec = args
                    .get(i + 1)
                    .ok_or_else(|| ExecError::usage("--fd-from-age requires VAR_FD=/path value"))?;
                let (var_name, path) =
                    parse_var_path_spec("--fd-from-age", spec, &mut seen_secret_vars)?;
                mappings.push(SecretMapping {
                    var_name,
                    delivery: DeliveryMode::SealedFd,
                    source: SecretSource::AgeFile(path),
                });
                i += 2;
                continue;
            }
        }

        #[cfg(not(feature = "age"))]
        if arg == "--age-identity-file"
            || arg == "--age-identity-fd"
            || arg == "--env-from-age"
            || arg == "--fd-from-age"
        {
            return Err(ExecError::usage(format!(
                "'{}' requires compiling oxi-env-exec with the optional 'age' feature",
                arg.to_string_lossy()
            )));
        }

        return Err(ExecError::usage(format!(
            "unknown argument '{}' (run with --help for usage)",
            arg.to_string_lossy()
        )));
    }

    let sep = dash_dash_idx
        .ok_or_else(|| ExecError::usage("missing '-- <program> [args...]' separator"))?;
    let target_bin = args
        .get(sep + 1)
        .ok_or_else(|| ExecError::usage("missing target executable after '--'"))?
        .clone();
    if target_bin.is_empty() {
        return Err(ExecError::usage("target executable must not be empty"));
    }
    let target_args = args[sep + 2..].to_vec();

    if mappings.is_empty() {
        return Err(ExecError::usage(
            "at least one secret mapping is required before '--'",
        ));
    }
    if !keep_env.is_empty() && !clear_env {
        return Err(ExecError::usage("--keep-env requires --clear-env"));
    }
    for kept in &keep_env {
        if seen_secret_vars.contains(kept) {
            return Err(ExecError::usage(format!(
                "variable '{kept}' cannot be specified in both --keep-env and a secret mapping"
            )));
        }
    }

    #[cfg(feature = "age")]
    {
        let has_age_mapping = mappings
            .iter()
            .any(|m| matches!(m.source, SecretSource::AgeFile(_)));
        if has_age_mapping && age_identity.is_none() {
            return Err(ExecError::usage(
                "--env-from-age and --fd-from-age require --age-identity-file or --age-identity-fd",
            ));
        }
        if !has_age_mapping && age_identity.is_some() {
            return Err(ExecError::usage(
                "--age-identity-file / --age-identity-fd requires at least one --env-from-age or --fd-from-age mapping",
            ));
        }
    }

    Ok(CliAction::Exec(ExecConfig {
        mappings,
        clear_env,
        keep_env,
        #[cfg(feature = "age")]
        age_identity,
        target_bin,
        target_args,
    }))
}
