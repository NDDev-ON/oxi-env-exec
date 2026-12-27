#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

//! Dedicated integration test process proving kernel process hardening:
//! - `harden_process()` enforces `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=(0, 0)`
//! - `oxi-env-exec` child inherits `Max core file size = 0 / 0` across `execvp`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use nix::sys::prctl;
use nix::sys::resource::{Resource, getrlimit};
use oxi_env_exec::exec::harden_process;

#[test]
fn harden_process_sets_pr_set_dumpable_zero_and_rlimit_core_zero() {
    harden_process().expect("harden_process must succeed");

    let dumpable = prctl::get_dumpable().expect("PR_GET_DUMPABLE");
    assert!(
        !dumpable,
        "PR_SET_DUMPABLE must be 0 after harden_process()"
    );

    let (soft, hard) = getrlimit(Resource::RLIMIT_CORE).expect("getrlimit(RLIMIT_CORE)");
    assert_eq!(soft, 0, "RLIMIT_CORE soft limit must be 0");
    assert_eq!(hard, 0, "RLIMIT_CORE hard limit must be 0");
}

#[test]
fn exec_child_inherits_zero_core_file_limit() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = Path::new("/dev/shm").join(format!(
        "oxi-env-exec-harden-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod dir");
    let secret = dir.join("s");
    fs::write(&secret, b"hardening-test-secret").expect("write secret");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o400)).expect("chmod secret");

    let output = Command::new(env!("CARGO_BIN_EXE_oxi-env-exec"))
        .args([
            "--env-from-file",
            &format!("H_SECRET={}", secret.display()),
            "--",
            "/bin/sh",
            "-c",
            "grep 'Max core file size' /proc/self/limits",
        ])
        .output()
        .expect("run oxi-env-exec");
    let _ = fs::remove_dir_all(&dir);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let line = String::from_utf8(output.stdout).expect("utf8 limits");
    let fields: Vec<&str> = line.split_whitespace().collect();
    // Format: Max core file size <soft> <hard> bytes
    assert!(
        fields.len() >= 6 && fields[4] == "0" && fields[5] == "0",
        "expected Max core file size soft=0 hard=0, got: {line}"
    );
}
