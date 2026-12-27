# `oxi-env-exec`

Hardened Linux `exec` wrapper that injects bounded secrets from owner-only, memory-backed (`tmpfs` / `ramfs`) files—or optional in-memory `age` decryption—into a child process while preserving PID 1, invoking zero shells, and preventing argv/cmdline leakage.

## Features

- **Minimal hardened core (`default = []`)**: Pure Rust 2024 with `#![forbid(unsafe_code)]`, `panic = "abort"` in release builds, zero OpenSSL, and only two direct dependencies (`nix` + `zeroize`).
- **PID 1 & zero-shell `execvp`**: Replaces its own process image directly via `execvp`, preserving PID 1 signal delivery without spawning an intermediate shell or child wrapper.
- **No symlink or TOCTOU gaps**: Traverses every secret path strictly component-by-component from `/` using `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and opens the leaf with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`.
- **Fail-closed descriptor verification**: Enforces regular file (`S_IFREG`), single hard link (`st_nlink == 1`), owner-only mode (`st_mode & 0o077 == 0 && st_mode & 0o6000 == 0`), owner match (`st_uid == geteuid()`), full-path ancestor directory ownership and sticky/writable safety, and `tmpfs` / `ramfs` backing (`fstatfs`).
- **Kernel process hardening**: Enforces `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=(0, 0)` before reading any secret material.
- **Sealed `memfd` FD delivery (`--fd-from-file`)**: Writes bounded multi-line or binary secrets (up to 64 KiB) to an anonymous `memfd` sealed with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` and passes `/proc/self/fd/<N>` in the environment so secret bytes never enter `/proc/<pid>/environ`.
- **Environment hygiene & injection defense**: Supports `--clear-env` and `--keep-env VAR`, rejects duplicate target names, and blocks dangerous loader/runtime variables (`LD_*`, `GLIBC_TUNABLES`, `GCONV_PATH`, `HOSTALIASES`, `LOCPATH`, `NLSPATH`, `TMPDIR`, `BASH_ENV`, `ENV`, `CDPATH`, `IFS`, `PROMPT_COMMAND`, `ZDOTDIR`, `PYTHONINSPECT`, `PYTHONPATH`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5LIB`, `PERL5OPT`, `PERLLIB`, `RUBYLIB`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `SSLKEYLOGFILE`, `PATH`, `HOME`, `SHELL`).
- **Optional `age` in-memory decryption (`--features age`, OFF by default)**: Decrypts standard binary or ASCII-armored `age` files (classic X25519 and post-quantum `MLKEM768-X25519`) strictly in memory using an owner-only `tmpfs`/`ramfs` identity file or pre-opened identity FD (closed before `execvp`), with zero plaintext ever written to disk.

## Usage

### Inject single-line secrets into environment variables

```sh
oxi-env-exec \
  --env-from-file DB_PASSWORD=/run/secrets/db_password \
  --env-from-file API_TOKEN=/run/secrets/api_token \
  -- /usr/local/bin/my-service --listen 127.0.0.1:8080
```

### Deliver multi-line or high-sensitivity secrets via sealed `memfd`

```sh
oxi-env-exec \
  --fd-from-file TLS_KEY_PATH=/run/secrets/tls.key \
  --clear-env \
  --keep-env PATH \
  --keep-env HOME \
  -- /usr/local/bin/my-service
```

The target process receives `TLS_KEY_PATH=/proc/self/fd/<N>` and reads the immutable secret bytes directly from that path without the secret ever appearing in `/proc/<pid>/environ`.

### Optional in-memory `age` decryption (`--features age`)

Build with `--features age`:

```sh
cargo build --release --locked --features age
```

Decrypt read-only `.age` ciphertexts on regular disk using an owner-only `tmpfs` identity file or pre-opened FD (`>= 3`):

```sh
oxi-env-exec \
  --age-identity-file /run/secrets/age.key \
  --env-from-age DB_PASSWORD=/etc/app/secrets/db_password.age \
  --fd-from-age TLS_KEY_PATH=/etc/app/secrets/tls_key.age \
  -- /usr/local/bin/my-service
```

Or pass the identity via a pre-opened pipe/memfd without any identity path on disk (the identity FD is closed before `execvp`):

```sh
oxi-env-exec \
  --age-identity-fd 3 \
  --env-from-age DB_PASSWORD=/etc/app/secrets/db_password.age \
  -- /usr/local/bin/my-service 3</run/secrets/age.key
```

## Value & Size Policy

| Mode | Max Size | Allowed Content | Filesystem Requirement |
| --- | --- | --- | --- |
| `--env-from-file` | 4,096 bytes | Non-empty, non-whitespace-only UTF-8, zero `NUL`/`\r`/`\n` | `tmpfs` or `ramfs`, `mode & 0o077 == 0 && mode & 0o6000 == 0` (e.g., `0400`/`0600`), `nlink == 1`, `uid == euid` |
| `--fd-from-file` | 65,536 bytes | Non-empty arbitrary bytes (multi-line PEM, JSON, binary) | `tmpfs` or `ramfs`, `mode & 0o077 == 0 && mode & 0o6000 == 0` (e.g., `0400`/`0600`), `nlink == 1`, `uid == euid` |
| `--age-identity-file` | 16,384 bytes | Valid `age` identity file (`AGE-SECRET-KEY-1...` / `PQ`) | `tmpfs` or `ramfs`, `mode & 0o077 == 0 && mode & 0o6000 == 0` (e.g., `0400`/`0600`), `nlink == 1`, `uid == euid` |
| `--env-from-age` | 131,072 B ciphertext / 4,096 B plaintext | Same plaintext rules as `--env-from-file` | Ciphertext allowed on regular read-only disk (step-wise `O_NOFOLLOW`) |
| `--fd-from-age` | 131,072 B ciphertext / 65,536 B plaintext | Same plaintext rules as `--fd-from-file` | Ciphertext allowed on regular read-only disk (step-wise `O_NOFOLLOW`) |

## Exit Codes

- `0`: `--help` / `--version` succeeded (otherwise replaced by target process exit code after `execvp`)
- `1`: Security policy violation, filesystem/FD check failure, or `age` decryption error
- `2`: CLI argument usage or flag conflict error
- `126`: `execvp` failed to launch the target executable

## Building Static Linux Binaries

```sh
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --locked --target x86_64-unknown-linux-musl
```

## Security & Documentation

- [THREAT_MODEL.md](THREAT_MODEL.md) — Trust boundaries, mitigated threats, and honest residual risks
- [SECURITY.md](SECURITY.md) — Private vulnerability reporting process
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development workflow and verification commands
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).
