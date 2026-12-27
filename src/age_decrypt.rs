#![forbid(unsafe_code)]

//! Optional standard `age` in-memory decryption support (`--features age`).
//!
//! Uses only the audited `age` crate (`x25519` classic and `MLKEM768-X25519` post-quantum
//! identities, binary and ASCII-armored ciphertexts). No bespoke cryptography and no on-disk
//! plaintext staging are ever performed.

use std::fmt;
use std::io::{Cursor, Read};

use zeroize::Zeroizing;

use crate::error::ExecError;

/// In-memory collection of parsed `age` identities with redacted `Debug` output.
pub struct AgeKeyring {
    identities: Vec<Box<dyn age::Identity + Send + Sync>>,
}

impl AgeKeyring {
    /// Parses one or more standard `age` identities from zeroizing UTF-8 bytes.
    ///
    /// Comment lines (`# ...`) and blank lines are ignored per the `age` identity file format.
    pub fn from_identity_bytes(bytes: Zeroizing<Vec<u8>>) -> Result<Self, ExecError> {
        let identity_file = age::IdentityFile::from_buffer(Cursor::new(bytes.as_slice()))
            .map_err(|_| ExecError::crypto("failed to parse age identity payload"))?;
        let identities = identity_file
            .into_identities()
            .map_err(|_| ExecError::crypto("failed to load age identities"))?;
        if identities.is_empty() {
            return Err(ExecError::crypto(
                "age identity payload contains no valid identities",
            ));
        }
        Ok(Self { identities })
    }

    /// Returns the number of loaded identities.
    pub fn len(&self) -> usize {
        self.identities.len()
    }

    /// Returns `true` if no identities are loaded.
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
    }

    /// Decrypts a binary or ASCII-armored `age` ciphertext strictly in memory up to `max_plaintext_bytes`.
    pub fn decrypt_bounded(
        &self,
        ciphertext: &[u8],
        max_plaintext_bytes: usize,
        var_name: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ExecError> {
        let armored = age::armor::ArmoredReader::new(Cursor::new(ciphertext));
        let decryptor = age::Decryptor::new_buffered(armored).map_err(|err| {
            ExecError::crypto(format!(
                "failed to parse age ciphertext header for '{var_name}': {}",
                safe_decrypt_error_reason(&err)
            ))
        })?;
        if decryptor.is_scrypt() {
            return Err(ExecError::policy(format!(
                "passphrase-encrypted (scrypt) age ciphertext is not supported for '{var_name}'"
            )));
        }

        let mut reader = decryptor
            .decrypt(
                self.identities
                    .iter()
                    .map(|id| id.as_ref() as &dyn age::Identity),
            )
            .map_err(|err| {
                ExecError::crypto(format!(
                    "failed to decrypt age ciphertext for '{var_name}': {}",
                    safe_decrypt_error_reason(&err)
                ))
            })?;

        let cap = max_plaintext_bytes.checked_add(1).ok_or_else(|| {
            ExecError::policy(format!("invalid plaintext byte limit for '{var_name}'"))
        })?;
        let mut plaintext = Zeroizing::new(vec![0u8; cap]);
        let mut total = 0usize;

        while total < cap {
            match reader.read(&mut plaintext[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return Err(ExecError::crypto(format!(
                        "failed authenticating or reading decrypted age payload for '{var_name}'"
                    )));
                }
            }
        }

        if total == 0 {
            return Err(ExecError::policy(format!(
                "decrypted secret for '{var_name}' must not be empty"
            )));
        }
        if total > max_plaintext_bytes {
            return Err(ExecError::policy(format!(
                "decrypted secret for '{var_name}' exceeds maximum size ({max_plaintext_bytes} bytes)"
            )));
        }

        plaintext.truncate(total);
        Ok(plaintext)
    }
}

impl fmt::Debug for AgeKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgeKeyring")
            .field("count", &self.identities.len())
            .field("identities", &"[REDACTED]")
            .finish()
    }
}

fn safe_decrypt_error_reason(err: &age::DecryptError) -> &'static str {
    match err {
        age::DecryptError::DecryptionFailed => "decryption authentication failed",
        age::DecryptError::ExcessiveWork { .. } => "excessive work factor",
        age::DecryptError::InvalidHeader => "invalid age header",
        age::DecryptError::InvalidMac => "invalid age header MAC",
        age::DecryptError::Io(_) => "malformed ciphertext or I/O error",
        age::DecryptError::KeyDecryptionFailed => "identity key decryption failed",
        age::DecryptError::NoMatchingKeys => "no matching age identity",
        age::DecryptError::UnknownFormat => "unknown age format version",
        _ => "age decryption error",
    }
}
