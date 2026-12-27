#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

//! Core adversarial security and functional integration test suite for `oxi-env-exec`.

use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nix::fcntl::{FcntlArg, SealFlag, fcntl};
use nix::sys::stat::Mode;
use nix::sys::statfs::{TMPFS_MAGIC, fstatfs};
use nix::unistd::mkfifo;
use oxi_env_exec::cli::{CliAction, parse_args};
use oxi_env_exec::error::ErrorKind;
use oxi_env_exec::fs_guard::{parse_strict_absolute_path, read_plaintext_secret_file};
use oxi_env_exec::memfd::create_sealed_secret_fd;
use oxi_env_exec::policy::{
    BLOCKED_TARGET_ENV_VARS, MAX_ENV_SECRET_BYTES, MAX_FD_SECRET_BYTES, validate_env_secret_bytes,
    validate_fd_secret_bytes, validate_secret_target_var_name,
};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(base: &Path, label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "oxi-env-exec-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_secret(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).expect("write secret file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod secret file");
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_oxi-env-exec")
}

#[test]
fn cli_help_and_version_succeed() {
    let version = Command::new(bin_path())
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(version.status.success());
    let stdout = String::from_utf8(version.stdout).expect("utf8 version");
    assert_eq!(stdout.trim(), "oxi-env-exec 0.1.0");

    let help = Command::new(bin_path())
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success());
    let help_out = String::from_utf8(help.stdout).expect("utf8 help");
    assert!(help_out.contains("--env-from-file"));
    assert!(help_out.contains("--fd-from-file"));
    assert!(help_out.contains("--clear-env"));
}

#[test]
fn env_from_file_preserves_pid_and_hides_secret_from_cmdline() {
    let dir = TempDirGuard::new(Path::new("/dev/shm"), "env-valid");
    let secret_path = dir.path().join("db_pass");
    let canary = "s3cr3t-canary-token-9f8e7d6c5b4a";
    write_secret(&secret_path, canary.as_bytes(), 0o400);

    let child = Command::new(bin_path())
        .args([
            "--env-from-file",
            &format!("TEST_CANARY_VAR={}", secret_path.display()),
            "--",
            "/bin/sh",
            "-c",
            "printf '%s|%s|' \"$$\" \"$TEST_CANARY_VAR\"; tr '\\0' ' ' < /proc/$$/cmdline",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn oxi-env-exec");
    let expected_pid = child.id().to_string();
    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parts: Vec<&str> = stdout.splitn(3, '|').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], expected_pid, "execvp must preserve PID");
    assert_eq!(parts[1], canary);
    assert!(
        !parts[2].contains(canary),
        "secret leaked into /proc/pid/cmdline: {}",
        parts[2]
    );
}

#[test]
fn sealed_memfd_delivers_multiline_and_binary_secret_absent_from_environ() {
    let dir = TempDirGuard::new(Path::new("/dev/shm"), "memfd");
    let pem_path = dir.path().join("tls_key.pem");
    let pem_secret = "-----BEGIN PRIVATE KEY-----\nCANARY_MEMFD_KEY_7a6b5c4d\nline-two\n-----END PRIVATE KEY-----\n";
    write_secret(&pem_path, pem_secret.as_bytes(), 0o400);

    let bin_path_file = dir.path().join("raw.bin");
    let binary_secret: Vec<u8> = vec![0xde, 0xad, 0x00, 0xbe, 0xef, b'\n', 0x42];
    write_secret(&bin_path_file, &binary_secret, 0o400);

    // Proof 1: multi-line secret delivered via /proc/self/fd/<N>, absent from /proc/self/environ,
    // and kernel refuses writes to the sealed descriptor.
    let output = Command::new(bin_path())
        .args([
            "--fd-from-file",
            &format!("TLS_KEY_FD={}", pem_path.display()),
            "--",
            "/bin/sh",
            "-c",
            "set -eu
case \"$TLS_KEY_FD\" in /proc/self/fd/*) ;; *) echo BAD_FD_PATH >&2; exit 11 ;; esac
if tr '\\0' '\\n' < /proc/self/environ | grep -q 'CANARY_MEMFD_KEY_7a6b5c4d'; then
  echo LEAKED_IN_ENVIRON >&2
  exit 12
fi
if (printf 'tamper' >> \"$TLS_KEY_FD\") 2>/dev/null; then
  echo SEAL_WRITE_FAILED >&2
  exit 13
fi
cat \"$TLS_KEY_FD\"",
        ])
        .output()
        .expect("run memfd test");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, pem_secret.as_bytes());

    // Proof 2: binary payload containing NUL bytes survives sealed memfd delivery intact.
    let bin_out = Command::new(bin_path())
        .args([
            "--fd-from-file",
            &format!("BIN_KEY_FD={}", bin_path_file.display()),
            "--",
            "/bin/sh",
            "-c",
            "cat \"$BIN_KEY_FD\"",
        ])
        .output()
        .expect("run binary memfd test");
    assert!(bin_out.status.success());
    assert_eq!(bin_out.stdout, binary_secret);
}

#[test]
fn memfd_unit_seals_and_cloexec_and_redacted_debug() {
    let secret = validate_fd_secret_bytes(
        "MY_FD",
        Zeroizing::new(b"CANARY_MEMFD_UNIT_SECRET".to_vec()),
    )
    .expect("valid fd secret");
    assert!(!format!("{secret:?}").contains("CANARY_MEMFD_UNIT_SECRET"));

    let sealed = create_sealed_secret_fd("MY_FD", &secret).expect("create sealed memfd");
    assert!(!format!("{sealed:?}").contains("CANARY_MEMFD_UNIT_SECRET"));
    assert_eq!(
        sealed.proc_fd_path(),
        format!("/proc/self/fd/{}", sealed.raw_fd())
    );

    // Verify F_GET_SEALS via /proc/self/fd/<N>.
    let reopened = File::open(sealed.proc_fd_path()).expect("reopen memfd");
    let seals_bits = fcntl(&reopened, FcntlArg::F_GET_SEALS).expect("F_GET_SEALS");
    let seals = SealFlag::from_bits_truncate(seals_bits);
    assert!(seals.contains(SealFlag::F_SEAL_WRITE));
    assert!(seals.contains(SealFlag::F_SEAL_SHRINK));
    assert!(seals.contains(SealFlag::F_SEAL_GROW));
    assert!(seals.contains(SealFlag::F_SEAL_SEAL));

    // Verify FD_CLOEXEC directly on the actual memfd descriptor before and after clear_cloexec().
    assert!(
        sealed.is_cloexec().expect("is_cloexec before"),
        "FD_CLOEXEC must be set on sealed memfd before clear_cloexec()"
    );
    sealed.clear_cloexec().expect("clear cloexec");
    assert!(
        !sealed.is_cloexec().expect("is_cloexec after"),
        "FD_CLOEXEC must be cleared on sealed memfd after clear_cloexec()"
    );
}

#[test]
fn rejects_parent_symlink_and_leaf_symlink_and_lexical_traversal() {
    let dir = TempDirGuard::new(Path::new("/dev/shm"), "symlinks");
    let real_sub = dir.path().join("real_sub");
    fs::create_dir(&real_sub).expect("create real_sub");
    fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o700)).expect("chmod real_sub");

    let real_file = real_sub.join("secret");
    write_secret(&real_file, b"valid-secret", 0o400);

    // Parent directory symlink MUST be rejected.
    let link_sub = dir.path().join("link_sub");
    symlink(&real_sub, &link_sub).expect("symlink parent");
    let via_parent_symlink = link_sub.join("secret");
    let err = read_plaintext_secret_file(&via_parent_symlink, MAX_ENV_SECRET_BYTES, "test")
        .expect_err("parent symlink must fail");
    assert_eq!(err.kind(), ErrorKind::Policy);

    // End-to-end binary check for parent symlink.
    let out = Command::new(bin_path())
        .args([
            "--env-from-file",
            &format!("S={}", via_parent_symlink.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run parent symlink");
    assert_eq!(out.status.code(), Some(1));

    // Leaf symlink MUST be rejected.
    let leaf_link = real_sub.join("leaf_link");
    symlink(&real_file, &leaf_link).expect("symlink leaf");
    assert!(read_plaintext_secret_file(&leaf_link, MAX_ENV_SECRET_BYTES, "test").is_err());

    // Relative, dot, dot-dot, empty '//', and trailing slash paths MUST be rejected.
    assert!(parse_strict_absolute_path(Path::new("relative/path"), "t").is_err());
    assert!(parse_strict_absolute_path(Path::new("/dev/shm/./secret"), "t").is_err());
    assert!(parse_strict_absolute_path(Path::new("/dev/shm/a/../secret"), "t").is_err());
    assert!(parse_strict_absolute_path(Path::new("/dev/shm//secret"), "t").is_err());
    assert!(parse_strict_absolute_path(Path::new("/dev/shm/"), "t").is_err());
    assert!(parse_strict_absolute_path(Path::new("/"), "t").is_err());
}

#[test]
fn rejects_unsafe_file_modes_parent_modes_hardlinks_and_non_regular_files() {
    let dir = TempDirGuard::new(Path::new("/dev/shm"), "fs-guards");

    // Unsafe file modes: 0644, 0640, 0604, 0620, 0602.
    for (name, mode) in [
        ("m644", 0o644),
        ("m640", 0o640),
        ("m604", 0o604),
        ("m620", 0o620),
        ("m602", 0o602),
    ] {
        let p = dir.path().join(name);
        write_secret(&p, b"valid-secret", mode);
        assert!(
            read_plaintext_secret_file(&p, MAX_ENV_SECRET_BYTES, name).is_err(),
            "mode {mode:04o} must be rejected"
        );
    }

    // Safe modes: 0400 and 0600 accepted.
    for (name, mode) in [("m400", 0o400), ("m600", 0o600)] {
        let p = dir.path().join(name);
        write_secret(&p, b"valid-secret", mode);
        assert!(
            read_plaintext_secret_file(&p, MAX_ENV_SECRET_BYTES, name).is_ok(),
            "mode {mode:04o} should be accepted"
        );
    }

    // Hardlink (st_nlink == 2) rejected.
    let hl_orig = dir.path().join("hl_orig");
    let hl_copy = dir.path().join("hl_copy");
    write_secret(&hl_orig, b"valid-secret", 0o400);
    fs::hard_link(&hl_orig, &hl_copy).expect("create hardlink");
    assert!(read_plaintext_secret_file(&hl_orig, MAX_ENV_SECRET_BYTES, "hl").is_err());

    // World-writable / group-writable parent directory WITHOUT sticky bit rejected.
    for (name, mode) in [("world_dir", 0o777), ("group_dir", 0o770)] {
        let sub = dir.path().join(name);
        fs::create_dir(&sub).expect("create sub");
        fs::set_permissions(&sub, fs::Permissions::from_mode(mode)).expect("chmod sub");
        let p = sub.join("secret");
        write_secret(&p, b"valid-secret", 0o400);
        assert!(
            read_plaintext_secret_file(&p, MAX_ENV_SECRET_BYTES, name).is_err(),
            "parent dir mode {mode:04o} without sticky bit must be rejected"
        );
    }

    // Sticky directory owned by effective UID (mode 1777) accepted.
    let sticky_dir = dir.path().join("sticky_dir");
    fs::create_dir(&sticky_dir).expect("create sticky");
    fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1777)).expect("chmod sticky");
    let sticky_file = sticky_dir.join("secret");
    write_secret(&sticky_file, b"valid-secret", 0o400);
    assert!(read_plaintext_secret_file(&sticky_file, MAX_ENV_SECRET_BYTES, "sticky").is_ok());

    // Non-sticky writable ancestor directory (0777 or 0770) MUST be rejected even when
    // the immediate child directory is 0700 and the leaf file is 0400.
    for (name, mode) in [("world_ancestor", 0o777), ("group_ancestor", 0o770)] {
        let ancestor = dir.path().join(name);
        fs::create_dir(&ancestor).expect("create ancestor");
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(mode)).expect("chmod ancestor");
        let safe_child = ancestor.join("safe_child");
        fs::create_dir(&safe_child).expect("create safe_child");
        fs::set_permissions(&safe_child, fs::Permissions::from_mode(0o700))
            .expect("chmod safe_child");
        let secret_path = safe_child.join("secret");
        write_secret(&secret_path, b"valid-secret", 0o400);

        let err = read_plaintext_secret_file(&secret_path, MAX_ENV_SECRET_BYTES, name)
            .expect_err("non-sticky writable ancestor must be rejected");
        assert_eq!(err.kind(), ErrorKind::Policy);

        let out = Command::new(bin_path())
            .args([
                "--env-from-file",
                &format!("ANC_VAR={}", secret_path.display()),
                "--",
                "/bin/true",
            ])
            .output()
            .expect("run ancestor rejection binary check");
        assert_eq!(
            out.status.code(),
            Some(1),
            "binary must reject secret under non-sticky ancestor mode {mode:04o}"
        );
    }

    // FIFO rejected immediately without hanging (O_NONBLOCK + S_IFREG).
    let fifo = dir.path().join("named_pipe");
    mkfifo(&fifo, Mode::from_bits_truncate(0o600)).expect("mkfifo");
    assert!(read_plaintext_secret_file(&fifo, MAX_ENV_SECRET_BYTES, "fifo").is_err());

    // Directory path rejected.
    assert!(read_plaintext_secret_file(dir.path(), MAX_ENV_SECRET_BYTES, "dir").is_err());
}

#[test]
fn rejects_non_tmpfs_persistent_disk_secret() {
    let dir = TempDirGuard::new(Path::new("/var/tmp"), "nontmpfs");
    let path = dir.path().join("secret");
    write_secret(&path, b"disk-secret", 0o400);

    let file = File::open(&path).expect("open disk file");
    let fs_type = fstatfs(&file).expect("fstatfs").filesystem_type();
    if fs_type != TMPFS_MAGIC {
        assert!(read_plaintext_secret_file(&path, MAX_ENV_SECRET_BYTES, "disk").is_err());
        let out = Command::new(bin_path())
            .args([
                "--env-from-file",
                &format!("DISK_VAR={}", path.display()),
                "--",
                "/bin/true",
            ])
            .output()
            .expect("run non-tmpfs env test");
        assert_eq!(out.status.code(), Some(1));

        let fd_out = Command::new(bin_path())
            .args([
                "--fd-from-file",
                &format!("DISK_FD={}", path.display()),
                "--",
                "/bin/true",
            ])
            .output()
            .expect("run non-tmpfs fd test");
        assert_eq!(fd_out.status.code(), Some(1));
    }
}

#[test]
fn value_policy_and_size_boundaries() {
    // Env mode negatives: empty, whitespace, embedded newline, trailing newline, CR, NUL, bad UTF-8, >4096.
    assert!(validate_env_secret_bytes("V", Zeroizing::new(Vec::new())).is_err());
    assert!(validate_env_secret_bytes("V", Zeroizing::new(b"   \t  ".to_vec())).is_err());
    assert!(validate_env_secret_bytes("V", Zeroizing::new(b"a\nb".to_vec())).is_err());
    assert!(validate_env_secret_bytes("V", Zeroizing::new(b"secret\n".to_vec())).is_err());
    assert!(validate_env_secret_bytes("V", Zeroizing::new(b"secret\r".to_vec())).is_err());
    assert!(validate_env_secret_bytes("V", Zeroizing::new(b"abc\0def".to_vec())).is_err());
    assert!(validate_env_secret_bytes("V", Zeroizing::new(vec![0xff, 0xfe])).is_err());
    assert!(
        validate_env_secret_bytes("V", Zeroizing::new(vec![b'a'; MAX_ENV_SECRET_BYTES + 1]))
            .is_err()
    );

    // Env mode exact boundary 4096 accepted.
    let ok_env = validate_env_secret_bytes("V", Zeroizing::new(vec![b'a'; MAX_ENV_SECRET_BYTES]))
        .expect("4096 bytes accepted");
    assert_eq!(ok_env.len(), MAX_ENV_SECRET_BYTES);
    assert!(!format!("{ok_env:?}").contains("aaaa"));

    // FD mode exact boundary 65536 accepted, 0 and 65537 rejected.
    assert!(validate_fd_secret_bytes("V", Zeroizing::new(Vec::new())).is_err());
    assert!(
        validate_fd_secret_bytes("V", Zeroizing::new(vec![b'x'; MAX_FD_SECRET_BYTES + 1])).is_err()
    );
    let ok_fd = validate_fd_secret_bytes("V", Zeroizing::new(vec![b'x'; MAX_FD_SECRET_BYTES]))
        .expect("65536 bytes accepted");
    assert_eq!(ok_fd.len(), MAX_FD_SECRET_BYTES);
}

#[test]
fn dangerous_var_blocklist_and_duplicate_rejection() {
    for blocked in BLOCKED_TARGET_ENV_VARS
        .iter()
        .copied()
        .chain(["LD_SHOW_AUXV", "LD_BIND_NOW"])
    {
        let err = validate_secret_target_var_name(blocked)
            .expect_err("blocked variable must be rejected");
        assert_eq!(err.kind(), ErrorKind::Policy);

        let args = vec![
            OsString::from("--env-from-file"),
            OsString::from(format!("{blocked}=/dev/shm/x")),
            OsString::from("--"),
            OsString::from("/bin/true"),
        ];
        assert!(
            parse_args(&args).is_err(),
            "{blocked} must be rejected in CLI"
        );

        let fd_args = vec![
            OsString::from("--fd-from-file"),
            OsString::from(format!("{blocked}=/dev/shm/x")),
            OsString::from("--"),
            OsString::from("/bin/true"),
        ];
        assert!(
            parse_args(&fd_args).is_err(),
            "{blocked} must be rejected in --fd-from-file"
        );
    }

    // Duplicate target variable across env and fd flags rejected.
    let dup = parse_args(&[
        OsString::from("--env-from-file"),
        OsString::from("MY_SECRET=/dev/shm/a"),
        OsString::from("--fd-from-file"),
        OsString::from("MY_SECRET=/dev/shm/b"),
        OsString::from("--"),
        OsString::from("/bin/true"),
    ]);
    assert!(dup.is_err());

    // Invalid variable syntax rejected.
    for bad in ["", "1BAD", "BAD-NAME", "BAD.NAME"] {
        assert!(validate_secret_target_var_name(bad).is_err());
    }
    let too_long = "A".repeat(129);
    assert!(validate_secret_target_var_name(&too_long).is_err());
}

#[test]
fn clear_env_and_keep_env_behavior() {
    let dir = TempDirGuard::new(Path::new("/dev/shm"), "clearenv");
    let secret_path = dir.path().join("tok");
    write_secret(&secret_path, b"tok-value-123", 0o400);

    // --keep-env without --clear-env must fail with usage error (exit 2).
    let bad = Command::new(bin_path())
        .args([
            "--keep-env",
            "PATH",
            "--env-from-file",
            &format!("TOK={}", secret_path.display()),
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run invalid keep-env");
    assert_eq!(bad.status.code(), Some(2));

    // Collision between --keep-env and secret target must fail with exit 2.
    let collide = parse_args(&[
        OsString::from("--clear-env"),
        OsString::from("--keep-env"),
        OsString::from("TOK"),
        OsString::from("--env-from-file"),
        OsString::from("TOK=/dev/shm/tok"),
        OsString::from("--"),
        OsString::from("/bin/true"),
    ]);
    assert!(collide.is_err());

    // --clear-env strips inherited vars except those listed in --keep-env, plus injected secrets.
    let out = Command::new(bin_path())
        .env("SHOULD_BE_STRIPPED", "gone")
        .env("SHOULD_BE_KEPT", "preserved-val")
        .args([
            "--clear-env",
            "--keep-env",
            "SHOULD_BE_KEPT",
            "--keep-env",
            "PATH",
            "--env-from-file",
            &format!("TOK={}", secret_path.display()),
            "--",
            "/bin/sh",
            "-c",
            "printf '%s|%s|%s' \"${SHOULD_BE_STRIPPED:-UNSET}\" \"${SHOULD_BE_KEPT:-UNSET}\" \"$TOK\"",
        ])
        .output()
        .expect("run clear-env test");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf8"),
        "UNSET|preserved-val|tok-value-123"
    );

    // Valid parse check for CliAction::Exec.
    let parsed = parse_args(&[
        OsString::from("--clear-env"),
        OsString::from("--keep-env"),
        OsString::from("PATH"),
        OsString::from("--env-from-file"),
        OsString::from("TOK=/dev/shm/tok"),
        OsString::from("--"),
        OsString::from("/bin/true"),
    ])
    .expect("valid parse");
    assert!(matches!(parsed, CliAction::Exec(_)));
}

#[test]
fn stderr_never_leaks_secret_content_on_any_failure_path() {
    let dir = TempDirGuard::new(Path::new("/dev/shm"), "stderr-leak");
    let canary = "CANARY_SECRET_NEVER_IN_STDERR_4f3e2d1c";

    // 1. Multiline failure.
    let p_nl = dir.path().join("nl");
    write_secret(&p_nl, format!("{canary}\nsecond-line").as_bytes(), 0o400);

    // 2. Oversized failure (> 4096).
    let p_big = dir.path().join("big");
    let mut big = canary.as_bytes().to_vec();
    big.extend(vec![b'Z'; MAX_ENV_SECRET_BYTES]);
    write_secret(&p_big, &big, 0o400);

    // 3. Invalid UTF-8 containing canary.
    let p_utf8 = dir.path().join("utf8");
    let mut bad_utf8 = canary.as_bytes().to_vec();
    bad_utf8.extend([0xff, 0xfe]);
    write_secret(&p_utf8, &bad_utf8, 0o400);

    // 4. Unsafe mode containing canary.
    let p_mode = dir.path().join("mode");
    write_secret(&p_mode, canary.as_bytes(), 0o644);

    // 5. Valid secret but nonexistent target binary (exit 126).
    let p_ok = dir.path().join("ok");
    write_secret(&p_ok, canary.as_bytes(), 0o400);

    for (path, target, expected_code) in [
        (&p_nl, "/bin/true", 1),
        (&p_big, "/bin/true", 1),
        (&p_utf8, "/bin/true", 1),
        (&p_mode, "/bin/true", 1),
        (&p_ok, "/nonexistent-binary-oxi-env-exec-test", 126),
    ] {
        let out = Command::new(bin_path())
            .args([
                "--env-from-file",
                &format!("CANARY_VAR={}", path.display()),
                "--",
                target,
            ])
            .output()
            .expect("run failure case");
        assert_eq!(out.status.code(), Some(expected_code));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stderr.contains(canary),
            "canary leaked into stderr for {}: {stderr}",
            path.display()
        );
        assert!(
            !stdout.contains(canary),
            "canary leaked into stdout for {}: {stdout}",
            path.display()
        );
    }
}
