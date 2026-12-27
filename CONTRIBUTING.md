# Contributing to `oxi-env-exec`

Thank you for contributing to `oxi-env-exec`. All contributions are accepted under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Prerequisites

- Stable Linux Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (`rustfmt`, `clippy`).
- `just`, `cargo-deny`, `gitleaks`, and `actionlint` for full local CI parity.
- Optional static musl target (`rustup target add x86_64-unknown-linux-musl`) for static release verification.

## Engineering Rules

Read [THREAT_MODEL.md](THREAT_MODEL.md) before modifying filesystem guards, process hardening, environment filtering, `memfd` sealing, or optional `age` decryption:

1. **Pure Rust 2024:** Zero `unsafe`, zero `#[allow(...)]` or `#[expect(...)]`, zero `unwrap()`/`expect()`/`panic!()` in `src/`, and zero OpenSSL/`native-tls`.
2. **Zero bespoke cryptography:** Never implement custom ciphers, MACs, or KDFs. Keep `default = []` free of cryptographic crates; optional encryption stays behind `--features age` using the standard `age` crate only.
3. **Fail-closed security invariants:** Never weaken `O_NOFOLLOW`, `tmpfs`/`ramfs`, `st_nlink == 1`, `st_uid == geteuid()`, mode `0o077 == 0`, parent-directory safety, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, or the dangerous variable blocklist.
4. **Secret-free diagnostics:** Error messages, `Debug` implementations, and panic output must never include secret bytes or key material.
5. **License & attribution hygiene:** Preserve `LICENSE`, `NOTICE`, and verify `cargo deny check licenses sources bans` passes for both default and `--all-features`.
6. **Signed commits & PRs:** Sign commits (`git commit -S`), use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`), and keep `just verify` green.
