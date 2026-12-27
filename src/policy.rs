#![forbid(unsafe_code)]

//! Secret naming, blocklist, size bounds, and zeroizing value wrappers.

use std::fmt;

use zeroize::Zeroizing;

use crate::error::ExecError;

/// Maximum allowed length of an environment variable name.
pub const MAX_ENV_VAR_NAME_LEN: usize = 128;

/// Maximum allowed byte length of a single-line environment variable secret.
pub const MAX_ENV_SECRET_BYTES: usize = 4096;

/// Maximum allowed byte length of a sealed `memfd` secret payload (e.g., PEM keys or JSON).
pub const MAX_FD_SECRET_BYTES: usize = 65_536;

/// Maximum allowed byte length of an `age` identity file or identity FD payload.
pub const MAX_AGE_IDENTITY_BYTES: usize = 16_384;

/// Maximum allowed byte length of an `age` ciphertext file.
pub const MAX_AGE_CIPHERTEXT_BYTES: usize = 131_072;

/// Environment variable names permanently forbidden as secret injection targets.
///
/// In addition to every name listed here, any variable starting with `LD_` is rejected
/// by [`is_blocked_target_env_var`] to prevent dynamic-linker hijacking.
pub const BLOCKED_TARGET_ENV_VARS: &[&str] = &[
    "BASH_ENV",
    "CDPATH",
    "ENV",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "HOME",
    "HOSTALIASES",
    "IFS",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_DYNAMIC_WEAK",
    "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH",
    "LD_PRELOAD",
    "LD_PROFILE",
    "LOCPATH",
    "NLSPATH",
    "NODE_OPTIONS",
    "PATH",
    "PERL5LIB",
    "PERL5OPT",
    "PERLLIB",
    "PROMPT_COMMAND",
    "PYTHONINSPECT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYLIB",
    "RUBYOPT",
    "SHELL",
    "SSLKEYLOGFILE",
    "TMPDIR",
    "ZDOTDIR",
    "_JAVA_OPTIONS",
];

/// Zeroizing wrapper for a validated single-line UTF-8 secret intended for environment injection.
///
/// Its [`fmt::Debug`] implementation always redacts the underlying value.
pub struct SecretStringValue(Zeroizing<String>);

impl SecretStringValue {
    /// Borrows the validated secret string.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns the length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the secret is empty (never true for validated instances).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretStringValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretStringValue([REDACTED])")
    }
}

/// Zeroizing wrapper for a validated bounded secret byte payload intended for sealed `memfd` delivery.
///
/// Its [`fmt::Debug`] implementation always redacts the underlying bytes.
pub struct SecretBytesValue(Zeroizing<Vec<u8>>);

impl SecretBytesValue {
    /// Borrows the validated secret bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Returns the payload length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the payload is empty (never true for validated instances).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytesValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytesValue([REDACTED])")
    }
}

/// Returns `true` if `name` is blocked as a secret injection target.
pub fn is_blocked_target_env_var(name: &str) -> bool {
    name.starts_with("LD_") || BLOCKED_TARGET_ENV_VARS.contains(&name)
}

/// Validates POSIX-style ASCII environment variable name syntax (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn validate_env_var_name(name: &str) -> Result<(), ExecError> {
    if name.is_empty() || name.len() > MAX_ENV_VAR_NAME_LEN {
        return Err(ExecError::usage(format!(
            "invalid environment variable name length ({}, must be 1..={MAX_ENV_VAR_NAME_LEN})",
            name.len()
        )));
    }
    let bytes = name.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(ExecError::usage(format!(
            "environment variable '{name}' must start with [A-Za-z_]"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(ExecError::usage(format!(
            "environment variable '{name}' must match [A-Za-z_][A-Za-z0-9_]*"
        )));
    }
    Ok(())
}

/// Validates a secret target variable name against both syntax rules and the dangerous-variable blocklist.
pub fn validate_secret_target_var_name(name: &str) -> Result<(), ExecError> {
    validate_env_var_name(name)?;
    if is_blocked_target_env_var(name) {
        return Err(ExecError::policy(format!(
            "environment variable '{name}' is blocked as a secret target"
        )));
    }
    Ok(())
}

/// Validates raw bytes for environment-variable delivery without cloning or leaking secret bytes.
///
/// Enforces:
/// - non-empty and at most [`MAX_ENV_SECRET_BYTES`] bytes
/// - zero `NUL`, `\r`, or `\n` bytes (exact single-line strictness)
/// - valid UTF-8
/// - not whitespace-only
pub fn validate_env_secret_bytes(
    var_name: &str,
    mut bytes: Zeroizing<Vec<u8>>,
) -> Result<SecretStringValue, ExecError> {
    if bytes.is_empty() {
        return Err(ExecError::policy(format!(
            "secret for '{var_name}' must not be empty"
        )));
    }
    if bytes.len() > MAX_ENV_SECRET_BYTES {
        return Err(ExecError::policy(format!(
            "secret for '{var_name}' exceeds maximum size ({MAX_ENV_SECRET_BYTES} bytes)"
        )));
    }
    if bytes.iter().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
        return Err(ExecError::policy(format!(
            "secret for '{var_name}' contains forbidden NUL or newline byte"
        )));
    }
    let text = std::str::from_utf8(bytes.as_slice())
        .map_err(|_| ExecError::policy(format!("secret for '{var_name}' is not valid UTF-8")))?;
    if text.trim().is_empty() {
        return Err(ExecError::policy(format!(
            "secret for '{var_name}' must not be whitespace-only"
        )));
    }

    let mut owned = Vec::new();
    std::mem::swap(&mut *bytes, &mut owned);
    match String::from_utf8(owned) {
        Ok(secret) => Ok(SecretStringValue(Zeroizing::new(secret))),
        Err(err) => {
            let _wiped = Zeroizing::new(err.into_bytes());
            Err(ExecError::policy(format!(
                "secret for '{var_name}' is not valid UTF-8"
            )))
        }
    }
}

/// Validates raw bytes for sealed `memfd` delivery without cloning secret bytes.
///
/// Enforces:
/// - non-empty and at most [`MAX_FD_SECRET_BYTES`] bytes
/// - multi-line and binary payloads (including PEM private keys, JSON credentials, and raw bytes)
///   are allowed because they never enter process environment strings.
pub fn validate_fd_secret_bytes(
    var_name: &str,
    bytes: Zeroizing<Vec<u8>>,
) -> Result<SecretBytesValue, ExecError> {
    if bytes.is_empty() {
        return Err(ExecError::policy(format!(
            "secret for '{var_name}' must not be empty"
        )));
    }
    if bytes.len() > MAX_FD_SECRET_BYTES {
        return Err(ExecError::policy(format!(
            "secret for '{var_name}' exceeds maximum size ({MAX_FD_SECRET_BYTES} bytes)"
        )));
    }
    Ok(SecretBytesValue(bytes))
}
