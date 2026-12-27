#![forbid(unsafe_code)]

//! Hardened Linux path traversal and file-descriptor security guards.
//!
//! Every secret file path is traversed strictly component-by-component from `/` using
//! `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so neither intermediate
//! directories nor the final path component can traverse a symlink or suffer a path-swap race.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[cfg(feature = "age")]
use nix::fcntl::{FcntlArg, fcntl};
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::{Mode, SFlag, fstat};
use nix::sys::statfs::{FsType, TMPFS_MAGIC, fstatfs};
use nix::unistd::{Uid, geteuid};
use zeroize::Zeroizing;

use crate::error::ExecError;

/// Linux `<linux/magic.h>` `RAMFS_MAGIC` (`0x858458f6`), accepted alongside `TMPFS_MAGIC`
/// for memory-backed secret filesystems.
const RAMFS_MAGIC: FsType = FsType(0x8584_58f6);

/// Linux `<linux/magic.h>` `PIPEFS_MAGIC` (`0x50495045`), identifying anonymous kernel pipes.
#[cfg(feature = "age")]
const PIPEFS_MAGIC: FsType = FsType(0x5049_5045);

/// Lexically validated absolute Unix path split into parent directory segments and leaf name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPath {
    parent_segments: Vec<OsString>,
    leaf: OsString,
}

impl VerifiedPath {
    /// Returns the intermediate directory components beneath `/`.
    pub fn parent_segments(&self) -> &[OsString] {
        &self.parent_segments
    }

    /// Returns the final filename component.
    pub fn leaf(&self) -> &OsStr {
        self.leaf.as_os_str()
    }
}

/// Validates that `path` is a canonical absolute path containing no `.`, `..`, empty, or NUL segments.
pub fn parse_strict_absolute_path(path: &Path, label: &str) -> Result<VerifiedPath, ExecError> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw[0] != b'/' {
        return Err(ExecError::policy(format!(
            "path for {label} must be an absolute path"
        )));
    }
    if raw.len() == 1 || raw.ends_with(b"/") {
        return Err(ExecError::policy(format!(
            "path for {label} must refer to a file, not a directory"
        )));
    }

    let mut segments = Vec::new();
    for seg in raw[1..].split(|b| *b == b'/') {
        if seg.is_empty() {
            return Err(ExecError::policy(format!(
                "path for {label} must not contain empty path components ('//')"
            )));
        }
        if seg == b"." || seg == b".." {
            return Err(ExecError::policy(format!(
                "path for {label} must not contain '.' or '..' components"
            )));
        }
        if seg.contains(&0) {
            return Err(ExecError::policy(format!(
                "path for {label} must not contain NUL bytes"
            )));
        }
        segments.push(OsStr::from_bytes(seg).to_os_string());
    }

    let Some(leaf) = segments.pop() else {
        return Err(ExecError::policy(format!(
            "path for {label} must contain a filename"
        )));
    };

    Ok(VerifiedPath {
        parent_segments: segments,
        leaf,
    })
}

fn walk_to_parent_dir(
    parsed: &VerifiedPath,
    verify_ancestor_dirs: bool,
    label: &str,
) -> Result<OwnedFd, ExecError> {
    let dir_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut dir_fd = open("/", dir_flags, Mode::empty()).map_err(|errno| {
        ExecError::io(format!(
            "failed to open root directory for {label}: {errno}"
        ))
    })?;

    if verify_ancestor_dirs {
        verify_directory_safety(&dir_fd, label)?;
    }

    for seg in parsed.parent_segments() {
        dir_fd = openat(&dir_fd, seg.as_os_str(), dir_flags, Mode::empty()).map_err(|errno| {
            ExecError::policy(format!(
                "failed to traverse parent directory for {label} (symlinks rejected): {errno}"
            ))
        })?;
        if verify_ancestor_dirs {
            verify_directory_safety(&dir_fd, label)?;
        }
    }

    Ok(dir_fd)
}

fn verify_directory_safety(dir_fd: &OwnedFd, label: &str) -> Result<(), ExecError> {
    let st = fstat(dir_fd).map_err(|errno| {
        ExecError::io(format!(
            "failed to fstat ancestor directory for {label}: {errno}"
        ))
    })?;

    let euid = geteuid();
    let dir_uid = Uid::from_raw(st.st_uid);
    if dir_uid != euid && !dir_uid.is_root() {
        return Err(ExecError::policy(format!(
            "ancestor directory for {label} must be owned by root or effective uid ({euid})"
        )));
    }

    let mode = st.st_mode & 0o7777;
    let group_or_other_writable = (mode & 0o022) != 0;
    let has_sticky = (mode & 0o1000) != 0;
    if group_or_other_writable && !has_sticky {
        return Err(ExecError::policy(format!(
            "ancestor directory for {label} has insecure writable mode {mode:04o} without sticky bit"
        )));
    }

    Ok(())
}

fn verify_memory_backed_fs(fd: &OwnedFd, label: &str) -> Result<(), ExecError> {
    let fs_stat = fstatfs(fd).map_err(|errno| {
        ExecError::io(format!("failed to inspect filesystem for {label}: {errno}"))
    })?;
    let fs_type = fs_stat.filesystem_type();
    if fs_type != TMPFS_MAGIC && fs_type != RAMFS_MAGIC {
        return Err(ExecError::policy(format!(
            "secret file for {label} must reside on tmpfs or ramfs (found {fs_type:?})"
        )));
    }
    Ok(())
}

fn is_regular_file(mode: u32) -> bool {
    (mode & SFlag::S_IFMT.bits()) == SFlag::S_IFREG.bits()
}

#[cfg(feature = "age")]
fn is_fifo(mode: u32) -> bool {
    (mode & SFlag::S_IFMT.bits()) == SFlag::S_IFIFO.bits()
}

fn read_bounded_zeroizing(
    fd: OwnedFd,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, ExecError> {
    let mut file = File::from(fd);
    let cap = max_bytes
        .checked_add(1)
        .ok_or_else(|| ExecError::policy(format!("invalid byte limit for {label}")))?;
    let mut buf = Zeroizing::new(vec![0u8; cap]);
    let mut total = 0usize;

    while total < cap {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ExecError::io(format!(
                    "failed reading {label}: {}",
                    err.kind()
                )));
            }
        }
    }

    if total == 0 {
        return Err(ExecError::policy(format!("{label} must not be empty")));
    }
    if total > max_bytes {
        return Err(ExecError::policy(format!(
            "{label} exceeds maximum size ({max_bytes} bytes)"
        )));
    }
    buf.truncate(total);
    Ok(buf)
}

/// Opens and reads an owner-only, single-link, memory-backed (`tmpfs` / `ramfs`) plaintext secret file.
///
/// Enforces:
/// - canonical absolute path with zero symlinks in any directory component or the leaf
/// - every ancestor directory from `/` through the immediate parent is owned by root or
///   `geteuid()` and is not group/other writable unless the sticky bit (`0o1000`) is set
/// - leaf is a regular file (`S_IFREG`), `st_nlink == 1`, `st_mode & 0o077 == 0`, no SUID/SGID,
///   `st_uid == geteuid()`
/// - filesystem backing is strictly `TMPFS_MAGIC` or `RAMFS_MAGIC`
/// - bounded single-allocation read (`1..=max_bytes`) directly into `Zeroizing<Vec<u8>>`
pub fn read_plaintext_secret_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, ExecError> {
    let parsed = parse_strict_absolute_path(path, label)?;
    let parent_fd = walk_to_parent_dir(&parsed, true, label)?;

    let leaf_fd = openat(
        &parent_fd,
        parsed.leaf(),
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    )
    .map_err(|errno| {
        ExecError::policy(format!(
            "failed to open {label} (symlinks rejected): {errno}"
        ))
    })?;

    let st = fstat(&leaf_fd)
        .map_err(|errno| ExecError::io(format!("failed to fstat {label}: {errno}")))?;
    if !is_regular_file(st.st_mode) {
        return Err(ExecError::policy(format!(
            "path for {label} must be a regular file"
        )));
    }
    if st.st_nlink != 1 {
        return Err(ExecError::policy(format!(
            "secret file for {label} must have exactly one hard link (found {})",
            st.st_nlink
        )));
    }

    let perm_bits = st.st_mode & 0o7777;
    if (perm_bits & 0o077) != 0 || (perm_bits & 0o6000) != 0 {
        return Err(ExecError::policy(format!(
            "secret file for {label} has insecure mode {perm_bits:04o} (must be owner-only without setuid/setgid)"
        )));
    }

    let euid = geteuid();
    if Uid::from_raw(st.st_uid) != euid {
        return Err(ExecError::policy(format!(
            "secret file for {label} must be owned by effective uid ({euid})"
        )));
    }

    verify_memory_backed_fs(&leaf_fd, label)?;

    if st.st_size <= 0 {
        return Err(ExecError::policy(format!("{label} must not be empty")));
    }
    let max_i64 = i64::try_from(max_bytes)
        .map_err(|_| ExecError::policy(format!("invalid byte limit for {label}")))?;
    if st.st_size > max_i64 {
        return Err(ExecError::policy(format!(
            "{label} exceeds maximum size ({max_bytes} bytes)"
        )));
    }

    read_bounded_zeroizing(leaf_fd, max_bytes, label)
}

/// Opens and reads a bounded `age` ciphertext file using step-wise `O_NOFOLLOW` traversal.
///
/// Ciphertext files are authenticated AEAD blobs and may reside on regular read-only disk.
#[cfg(feature = "age")]
pub fn read_ciphertext_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, ExecError> {
    let parsed = parse_strict_absolute_path(path, label)?;
    let parent_fd = walk_to_parent_dir(&parsed, false, label)?;

    let leaf_fd = openat(
        &parent_fd,
        parsed.leaf(),
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    )
    .map_err(|errno| {
        ExecError::policy(format!(
            "failed to open ciphertext for {label} (symlinks rejected): {errno}"
        ))
    })?;

    let st = fstat(&leaf_fd).map_err(|errno| {
        ExecError::io(format!("failed to fstat ciphertext for {label}: {errno}"))
    })?;
    if !is_regular_file(st.st_mode) {
        return Err(ExecError::policy(format!(
            "ciphertext path for {label} must be a regular file"
        )));
    }
    if st.st_size <= 0 {
        return Err(ExecError::policy(format!(
            "ciphertext for {label} must not be empty"
        )));
    }
    let max_i64 = i64::try_from(max_bytes)
        .map_err(|_| ExecError::policy(format!("invalid byte limit for {label}")))?;
    if st.st_size > max_i64 {
        return Err(ExecError::policy(format!(
            "ciphertext for {label} exceeds maximum size ({max_bytes} bytes)"
        )));
    }

    let file = File::from(leaf_fd);
    let mut buf = Vec::with_capacity(
        usize::try_from(st.st_size)
            .unwrap_or(max_bytes)
            .min(max_bytes)
            + 1,
    );
    let limit = u64::try_from(max_bytes + 1)
        .map_err(|_| ExecError::policy(format!("invalid byte limit for {label}")))?;
    file.take(limit).read_to_end(&mut buf).map_err(|err| {
        ExecError::io(format!(
            "failed reading ciphertext for {label}: {}",
            err.kind()
        ))
    })?;

    if buf.is_empty() {
        return Err(ExecError::policy(format!(
            "ciphertext for {label} must not be empty"
        )));
    }
    if buf.len() > max_bytes {
        return Err(ExecError::policy(format!(
            "ciphertext for {label} exceeds maximum size ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

#[cfg(feature = "age")]
struct CloseRawFdGuard(i32);

#[cfg(feature = "age")]
impl Drop for CloseRawFdGuard {
    fn drop(&mut self) {
        let _ = nix::unistd::close(self.0);
    }
}

/// Reads an `age` identity payload from a pre-opened file descriptor (`>= 3`) and closes it.
///
/// Accepts:
/// - anonymous kernel pipes (`S_IFIFO` on `PIPEFS_MAGIC`) owned by `geteuid()`,
/// - owner-only named FIFOs (`S_IFIFO`, `mode & 0o6077 == 0`, owned by `geteuid()`, non-blocking),
/// - unlinked memory-backed files / `memfd` (`S_IFREG`, `st_nlink == 0`, `tmpfs`/`ramfs`, owned by `geteuid()`), or
/// - regular owner-only memory-backed files (`S_IFREG`, `st_nlink == 1`, `mode & 0o6077 == 0`, `tmpfs`/`ramfs`, owned by `geteuid()`).
///
/// The inherited descriptor `fd_num` is always closed before this function returns so the private
/// key descriptor can never leak to the executed child process.
#[cfg(feature = "age")]
pub fn read_age_identity_fd(
    fd_num: i32,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, ExecError> {
    if fd_num < 3 {
        return Err(ExecError::usage(
            "--age-identity-fd must be >= 3 (stdin/stdout/stderr are reserved)",
        ));
    }

    let _close_guard = CloseRawFdGuard(fd_num);
    let proc_path = format!("/proc/self/fd/{fd_num}");
    let fd = open(
        proc_path.as_str(),
        OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    )
    .map_err(|errno| {
        ExecError::io(format!(
            "failed to open --age-identity-fd {fd_num}: {errno}"
        ))
    })?;

    let st = fstat(&fd).map_err(|errno| {
        ExecError::io(format!(
            "failed to fstat --age-identity-fd {fd_num}: {errno}"
        ))
    })?;
    let euid = geteuid();
    if Uid::from_raw(st.st_uid) != euid {
        return Err(ExecError::policy(format!(
            "--age-identity-fd {fd_num} must be owned by effective uid ({euid})"
        )));
    }

    if is_fifo(st.st_mode) {
        let fs_stat = fstatfs(&fd).map_err(|errno| {
            ExecError::io(format!(
                "failed to inspect filesystem for --age-identity-fd {fd_num}: {errno}"
            ))
        })?;
        if fs_stat.filesystem_type() == PIPEFS_MAGIC {
            // Anonymous kernel pipe: clear O_NONBLOCK after verification so concurrent parent
            // writers complete cleanly without spurious EAGAIN races.
            fcntl(&fd, FcntlArg::F_SETFL(OFlag::empty())).map_err(|errno| {
                ExecError::io(format!(
                    "failed to configure blocking read on --age-identity-fd {fd_num}: {errno}"
                ))
            })?;
        } else {
            // Named FIFO: must be strictly owner-only without setuid/setgid, and keep O_NONBLOCK
            // so a writer-less named FIFO fails fast instead of hanging.
            let perm_bits = st.st_mode & 0o7777;
            if (perm_bits & 0o077) != 0 || (perm_bits & 0o6000) != 0 {
                return Err(ExecError::policy(format!(
                    "--age-identity-fd {fd_num} points to a named FIFO with insecure mode {perm_bits:04o}"
                )));
            }
        }
    } else if is_regular_file(st.st_mode) {
        verify_memory_backed_fs(&fd, "age identity fd")?;
        if st.st_nlink == 0 {
            // Unlinked tmpfs file or anonymous memfd (no filesystem path).
        } else if st.st_nlink == 1 {
            let perm_bits = st.st_mode & 0o7777;
            if (perm_bits & 0o077) != 0 || (perm_bits & 0o6000) != 0 {
                return Err(ExecError::policy(format!(
                    "--age-identity-fd {fd_num} points to a file with insecure mode {perm_bits:04o}"
                )));
            }
        } else {
            return Err(ExecError::policy(format!(
                "--age-identity-fd {fd_num} must not have multiple hard links (found {})",
                st.st_nlink
            )));
        }
    } else {
        return Err(ExecError::policy(format!(
            "--age-identity-fd {fd_num} must refer to a pipe, memfd, or owner-only tmpfs file"
        )));
    }

    read_bounded_zeroizing(fd, max_bytes, "age identity fd")
}
