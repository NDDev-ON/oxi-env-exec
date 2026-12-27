# Threat Model

This document defines the security boundaries, protected assets, attacker models, concrete kernel and Rust mitigations, and honest residual risks of `oxi-env-exec`.

## 1. Protected Assets

1. **Plaintext secret values** stored in owner-only, memory-backed (`tmpfs` / `ramfs`) files or decrypted in memory from `age` ciphertexts.
2. **Optional `age` private identity keys** supplied via `--age-identity-file` or `--age-identity-fd`.
3. **Target process integrity**: preventing secret injection from hijacking the dynamic linker, shell startup scripts, or runtime interpreter options of the executed binary.

## 2. Trust Boundaries

- **Trusted**:
  - The Linux kernel and its `openat`, `fstat`, `fstatfs`, `memfd_create`, `F_ADD_SEALS`, `prctl`, `setrlimit`, and `execvp` enforcement.
  - The container/service orchestrator or init process that invokes `oxi-env-exec` with trusted CLI arguments and stages `0400` secret files on `tmpfs`/`ramfs` (or passes an `age` identity FD).
  - The target executable invoked after `--`.
- **Untrusted / Adversarially Checked**:
  - Other unprivileged local users or processes on the same host/container namespace.
  - Filesystem paths where symlinks, hardlinks, FIFOs, persistent-disk files, or overly permissive directories/files may be planted or raced.
  - Secret file contents (which could be oversized, malformed, binary, contain control characters, or trigger error paths).
  - Optional `.age` ciphertext files (which may live on untrusted or read-only storage and may be truncated, tampered, oversized, or scrypt-encrypted).

## 3. Mitigated Threats

| Threat | Mitigation | Implementation |
| --- | --- | --- |
| Secret exposure in `docker inspect`, `ps`, or `/proc/<pid>/cmdline` | Secret values are never passed on argv; only file paths or FD numbers are parsed before reading secret files directly | `src/cli.rs`, `src/exec.rs` |
| Shell injection and PID 1 loss | Direct `CommandExt::exec` (`execvp`) replaces the current process image with zero shell invocation | `src/exec.rs` |
| Intermediate symlink swap & TOCTOU races | Reject relative paths, `.`, `..`, `//`, and trailing `/`; traverse component-by-component from `/` via `openat(..., O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC)`; open leaf via `openat(dirfd, leaf, O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC \| O_NONBLOCK)` | `src/fs_guard.rs` |
| World/group-readable, wrong-UID, or hardlinked secret files | Verify `fstat` on the already-open FD: `S_IFREG`, `st_nlink == 1`, `st_mode & 0o077 == 0`, no SUID/SGID (`0o6000`), `st_uid == geteuid()` | `src/fs_guard.rs` |
| Ancestor directory rename/swap attacks across full path | Verify `fstat` on **every** ancestor directory descriptor walked from `/` through the immediate parent: owned by `root` or `geteuid()`, and not group/other writable (`0o022`) unless the sticky bit (`0o1000`, e.g., `/dev/shm`) is set | `src/fs_guard.rs` |
| Persistent-disk plaintext leakage | Verify `fstatfs` on the open FD is strictly `TMPFS_MAGIC` or `RAMFS_MAGIC` for all plaintext secret files and `--age-identity-file`; zero production escape hatches exist | `src/fs_guard.rs` |
| FIFO / device hang DoS | Leaf opens include `O_NONBLOCK`, followed immediately by `S_IFREG` verification | `src/fs_guard.rs` |
| Same-UID `ptrace` attachment and core dumps while secrets are loaded | Enforce `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=(0, 0)` fail-closed before opening any secret file; `RLIMIT_CORE=(0, 0)` hard limit is permanently inherited by the child across `execvp` | `src/exec.rs` |
| `/proc/<pid>/environ` exposure of high-sensitivity secrets | `--fd-from-file` and `--fd-from-age` place secret bytes inside an anonymous `memfd` sealed with `F_SEAL_WRITE \| F_SEAL_SHRINK \| F_SEAL_GROW \| F_SEAL_SEAL` and expose only `/proc/self/fd/<N>` in env | `src/memfd.rs` |
| Loader / interpreter environment hijacking | Fail-closed blocklist rejects all `LD_*` variables plus `GLIBC_TUNABLES`, `GCONV_PATH`, `HOSTALIASES`, `LOCPATH`, `NLSPATH`, `TMPDIR`, `BASH_ENV`, `ENV`, `CDPATH`, `IFS`, `PROMPT_COMMAND`, `ZDOTDIR`, `PYTHONINSPECT`, `PYTHONPATH`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5LIB`, `PERL5OPT`, `PERLLIB`, `RUBYLIB`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `SSLKEYLOGFILE`, `PATH`, `HOME`, `SHELL` as secret targets; `--clear-env` / `--keep-env` strips unwanted inherited vars | `src/policy.rs`, `src/cli.rs` |
| Secret leakage via stderr, `Debug`, or panics | Fixed secret-free error strings, redacted `Debug` impls on secret/keyring/plan types, secret-free panic hook, and `panic = "abort"` in release builds | `src/error.rs`, `src/policy.rs`, `src/main.rs` |
| Residual heap/stack copies and allocator reallocation residue | Pre-allocate exact `max_bytes + 1` bytes inside `zeroize::Zeroizing<Vec<u8>>` and read directly via an explicit `read(&mut buf[total..])` loop (avoiding stdlib `read_to_end`'s 32-byte unzeroized stack probe and guaranteeing zero reallocations); convert to `Zeroizing<String>` via `mem::swap` without cloning; drop secret buffers and `age` keyring before `execvp` | `src/fs_guard.rs`, `src/age_decrypt.rs`, `src/policy.rs`, `src/exec.rs` |
| Identity FD leakage or named-FIFO spoofing (`--age-identity-fd`) | Restricts `S_IFIFO` identity FDs to anonymous `PIPEFS_MAGIC` pipes or owner-only (`mode & 0o6077 == 0`) non-blocking FIFOs; RAII guard unconditionally closes the inherited identity FD before creating output memfds or calling `execvp` | `src/fs_guard.rs` |
| Unbounded memory allocation / AEAD tampering (`--features age`) | Bounded ciphertext (`<= 131,072` B) and bounded decrypted stream (`<= 4,096` B env / `<= 65,536` B fd); authenticated ChaCha20-Poly1305 decryption via audited `age` crate; passphrase (`scrypt`) ciphertexts rejected fail-closed | `src/age_decrypt.rs` |

## 4. Honest Residual Risks & Non-Goals

No userspace wrapper can defend against every kernel-level or application-level threat. Operators MUST account for the following residual risks:

1. **Host `root` or `CAP_SYS_PTRACE` / `CAP_DAC_READ_SEARCH`**: A privileged host user or kernel-level attacker can inspect any process's memory, file descriptors, or `tmpfs` mounts. `oxi-env-exec` is a defense-in-depth boundary against unprivileged exposure and misconfiguration, not a hardware enclave.
2. **`/proc/<pid>/environ` visibility in `--env-from-file` / `--env-from-age` mode**: When secrets are passed as environment variables, Linux exposes `/proc/<pid>/environ` to same-UID processes (and to child processes spawned by the target unless the target clears its environment). Use `--fd-from-file` or `--fd-from-age` whenever the target application can read secrets from a file path (`/proc/self/fd/<N>`).
3. **`PR_SET_DUMPABLE` reset across `execve`**: Calling `prctl(PR_SET_DUMPABLE, 0)` protects `oxi-env-exec` itself while loading, validating, and decrypting secrets prior to `execvp`. On Linux, `execve` of a normal readable non-SUID executable resets the process dumpable flag back to `SUID_DUMP_USER` (`1`), while the `RLIMIT_CORE=(0, 0)` hard limit **remains permanently enforced** across `execvp` and all descendants. High-security target services that also want same-UID `ptrace` protection after `execve` should call `prctl(PR_SET_DUMPABLE, 0)` early in their own startup.
4. **Target process behavior**: Once `execvp` transfers control, `oxi-env-exec` is gone. A target application that logs its own environment, dumps debug configuration, or writes secrets to disk can still leak them.
5. **Memory swapping of `tmpfs` or process pages**: On Linux, `tmpfs` pages and unlocked heap pages can be swapped to unencrypted swap partitions if swap is enabled on the host. Production hosts handling secrets should disable unencrypted swap or use encrypted swap / `ramfs` / `mlock`-capable isolation at the host level.
6. **Optional `age` feature supply-chain surface**: The default build (`default = []`) has a 5-crate dependency graph (`nix`, `libc`, `bitflags`, `cfg-if`, `zeroize` + build-dep `cfg_aliases`). Enabling `--features age` pulls in the pure-Rust `age` cryptography and localization tree (`chacha20poly1305`, `x25519-dalek`, `ml-kem`, `hpke`, `i18n-embed`, etc.) with zero OpenSSL and permissive licenses. Operators who only need `tmpfs` secret injection should deploy the tiny default core binary.
