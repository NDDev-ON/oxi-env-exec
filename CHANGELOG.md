# Changelog

All notable changes to `oxi-env-exec` are documented in this file.

## 0.1.0

Initial Apache-2.0 release of `oxi-env-exec`.

### Added

- Minimal hardened Linux `execvp` wrapper (`default = []`) with `#![forbid(unsafe_code)]`, `panic = "abort"`, PID 1 preservation, and only two direct dependencies (`nix` + `zeroize`).
- Component-by-component `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` path traversal from `/`, full-path ancestor directory ownership and sticky/writable safety enforcement, `S_IFREG`, `st_nlink == 1`, `st_mode & 0o077 == 0 && st_mode & 0o6000 == 0`, `st_uid == geteuid()`, and `tmpfs` / `ramfs` verification (`fstatfs`).
- Kernel process hardening (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=(0, 0)`) prior to loading any secret, zeroizing single-allocation direct-`read` secret buffers, redacted `Debug` implementations, and secret-free error/panic handling.
- Sealed anonymous `memfd` delivery (`--fd-from-file`) with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, keeping secrets out of `/proc/<pid>/environ`.
- Environment hygiene (`--clear-env`, `--keep-env`) and fail-closed dangerous variable blocklist (`LD_*`, `GLIBC_TUNABLES`, `GCONV_PATH`, `HOSTALIASES`, `LOCPATH`, `NLSPATH`, `TMPDIR`, `BASH_ENV`, `ENV`, `CDPATH`, `IFS`, `PROMPT_COMMAND`, `ZDOTDIR`, `PYTHONINSPECT`, `PYTHONPATH`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5LIB`, `PERL5OPT`, `PERLLIB`, `RUBYLIB`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `SSLKEYLOGFILE`, `PATH`, `HOME`, `SHELL`).
- Opt-in `--features age` in-memory decryption (`--age-identity-file`, `--age-identity-fd`, `--env-from-age`, `--fd-from-age`) supporting classic X25519 and post-quantum `MLKEM768-X25519` keys plus binary and ASCII-armored ciphertexts.
- Comprehensive `/dev/shm` and `/var/tmp` adversarial integration tests and free GitHub-hosted CI, CodeQL, and SLSA-attested static musl release workflows.
