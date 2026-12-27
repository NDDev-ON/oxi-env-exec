#![forbid(unsafe_code)]

//! Secret-free error types and exit-code mapping.

use std::fmt;
use std::process::ExitCode;

/// Classification of failures returned by `oxi-env-exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Invalid CLI arguments or conflicting flags (exit code `2`).
    Usage,
    /// Security invariant or value policy violation (exit code `1`).
    Policy,
    /// Filesystem or OS syscall failure (exit code `1`).
    Io,
    /// Optional `age` identity parsing or authenticated decryption failure (exit code `1`).
    Crypto,
    /// Failure while executing the target binary (exit code `126`).
    Exec,
}

/// Secret-free error returned across all `oxi-env-exec` modules.
///
/// Error messages never contain secret file contents, plaintext values, decrypted bytes,
/// or raw cryptographic key material.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecError {
    kind: ErrorKind,
    message: String,
}

impl ExecError {
    /// Creates a CLI usage error.
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Usage,
            message: message.into(),
        }
    }

    /// Creates a security policy or validation error.
    pub fn policy(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Policy,
            message: message.into(),
        }
    }

    /// Creates an operating-system or I/O error.
    pub fn io(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Io,
            message: message.into(),
        }
    }

    /// Creates a cryptography or decryption error.
    pub fn crypto(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Crypto,
            message: message.into(),
        }
    }

    /// Creates a target-process `exec` error.
    pub fn exec(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Exec,
            message: message.into(),
        }
    }

    /// Returns the error classification.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the human-readable, secret-free error message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Maps the error kind to the process exit code.
    pub fn exit_code(&self) -> ExitCode {
        match self.kind {
            ErrorKind::Usage => ExitCode::from(2),
            ErrorKind::Policy | ErrorKind::Io | ErrorKind::Crypto => ExitCode::from(1),
            ErrorKind::Exec => ExitCode::from(126),
        }
    }
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl fmt::Debug for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()
    }
}

impl std::error::Error for ExecError {}
