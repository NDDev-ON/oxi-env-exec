#![forbid(unsafe_code)]

//! Hardened Linux secret-injection `exec` wrapper.
//!
//! `oxi-env-exec` loads bounded secrets from owner-only, memory-backed (`tmpfs` / `ramfs`) files
//! or (when compiled with the optional `age` feature) decrypts standard `age` ciphertexts strictly
//! in memory, then replaces the current process image via `execvp` while preserving PID 1 and
//! avoiding any shell invocation.
//!
//! Secrets can be delivered either:
//! - as single-line environment variables (`--env-from-file`, `--env-from-age`), or
//! - as sealed anonymous `memfd` file descriptors (`--fd-from-file`, `--fd-from-age`) exposed via
//!   `/proc/self/fd/<N>` so secret bytes never appear in `/proc/<pid>/environ`.

#[cfg(feature = "age")]
pub mod age_decrypt;
pub mod cli;
pub mod error;
#[cfg(target_os = "linux")]
pub mod exec;
#[cfg(target_os = "linux")]
pub mod fs_guard;
#[cfg(target_os = "linux")]
pub mod memfd;
pub mod policy;
