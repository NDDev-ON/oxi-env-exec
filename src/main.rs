#![forbid(unsafe_code)]

//! Hardened `oxi-env-exec` binary entrypoint.

use std::io::Write;
use std::process::ExitCode;

fn install_secret_free_panic_hook() {
    std::panic::set_hook(Box::new(|_| {
        let _ = std::io::stderr().write_all(b"oxi-env-exec: fatal internal error\n");
    }));
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    install_secret_free_panic_hook();
    oxi_env_exec::exec::run_from_env()
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    install_secret_free_panic_hook();
    eprintln!("oxi-env-exec: only supported on Linux");
    ExitCode::from(1)
}
