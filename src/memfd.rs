#![forbid(unsafe_code)]

//! Sealed anonymous `memfd` secret delivery.
//!
//! Each `--fd-from-file` / `--fd-from-age` secret is written to an anonymous in-memory file
//! created with `MFD_CLOEXEC | MFD_ALLOW_SEALING`, rewound to offset 0, and permanently sealed
//! with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`. `FD_CLOEXEC` is cleared
//! strictly immediately before `execvp` so the secret bytes never enter `/proc/<pid>/environ`.

use std::fmt;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use nix::fcntl::{FcntlArg, FdFlag, SealFlag, fcntl};
use nix::sys::memfd::{MFdFlags, memfd_create};

use crate::error::ExecError;
use crate::policy::SecretBytesValue;

/// Sealed anonymous `memfd` bound to a destination environment variable name.
pub struct SealedSecretFd {
    var_name: String,
    fd: OwnedFd,
}

impl SealedSecretFd {
    /// Returns the environment variable name that will receive `/proc/self/fd/<N>`.
    pub fn var_name(&self) -> &str {
        &self.var_name
    }

    /// Returns the raw numeric file descriptor.
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Returns the `/proc/self/fd/<N>` path exposed to the child process.
    pub fn proc_fd_path(&self) -> String {
        format!("/proc/self/fd/{}", self.fd.as_raw_fd())
    }

    /// Returns `true` if `FD_CLOEXEC` is currently set on this descriptor.
    pub fn is_cloexec(&self) -> Result<bool, ExecError> {
        let flags = fcntl(&self.fd, FcntlArg::F_GETFD).map_err(|errno| {
            ExecError::io(format!(
                "failed to inspect FD flags on sealed secret fd for '{}': {errno}",
                self.var_name
            ))
        })?;
        Ok(FdFlag::from_bits_truncate(flags).contains(FdFlag::FD_CLOEXEC))
    }

    /// Clears `FD_CLOEXEC` on the sealed descriptor strictly immediately prior to `execvp`.
    pub fn clear_cloexec(&self) -> Result<(), ExecError> {
        fcntl(&self.fd, FcntlArg::F_SETFD(FdFlag::empty())).map_err(|errno| {
            ExecError::io(format!(
                "failed to clear FD_CLOEXEC on sealed secret fd for '{}': {errno}",
                self.var_name
            ))
        })?;
        Ok(())
    }
}

impl fmt::Debug for SealedSecretFd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecretFd")
            .field("var_name", &self.var_name)
            .field("fd", &self.fd.as_raw_fd())
            .finish()
    }
}

/// Creates, populates, rewinds, and seals an anonymous `memfd` for `var_name`.
pub fn create_sealed_secret_fd(
    var_name: impl Into<String>,
    secret: &SecretBytesValue,
) -> Result<SealedSecretFd, ExecError> {
    let var_name = var_name.into();
    let fd = memfd_create(
        c"oxi-env-exec-secret",
        MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
    )
    .map_err(|errno| {
        ExecError::io(format!(
            "failed to create sealed memfd for '{var_name}': {errno}"
        ))
    })?;

    let mut file = File::from(fd);
    file.write_all(secret.as_slice()).map_err(|err| {
        ExecError::io(format!(
            "failed writing sealed memfd for '{var_name}': {}",
            err.kind()
        ))
    })?;
    file.seek(SeekFrom::Start(0)).map_err(|err| {
        ExecError::io(format!(
            "failed rewinding sealed memfd for '{var_name}': {}",
            err.kind()
        ))
    })?;

    let fd = OwnedFd::from(file);
    let required_seals = SealFlag::F_SEAL_WRITE
        | SealFlag::F_SEAL_SHRINK
        | SealFlag::F_SEAL_GROW
        | SealFlag::F_SEAL_SEAL;
    fcntl(&fd, FcntlArg::F_ADD_SEALS(required_seals)).map_err(|errno| {
        ExecError::io(format!("failed sealing memfd for '{var_name}': {errno}"))
    })?;

    let applied = fcntl(&fd, FcntlArg::F_GET_SEALS).map_err(|errno| {
        ExecError::io(format!(
            "failed verifying memfd seals for '{var_name}': {errno}"
        ))
    })?;
    let applied_flags = SealFlag::from_bits_truncate(applied);
    if !applied_flags.contains(required_seals) {
        return Err(ExecError::policy(format!(
            "memfd for '{var_name}' did not retain required kernel seals"
        )));
    }

    Ok(SealedSecretFd { var_name, fd })
}
