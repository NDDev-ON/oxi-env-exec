# Oxi Env Exec (`NDDev-Technocracy-OpenNetwork/oxi-env-exec`)

Hardened Linux secret-injection `exec` wrapper with a minimal `tmpfs`/`ramfs` core (`default = []`), sealed `memfd` FD delivery, and opt-in in-memory `age` decryption (`--features age`).

## Documentation Map

- Threat model and residual risks: [THREAT_MODEL.md](THREAT_MODEL.md)
- Usage and CLI reference: [README.md](README.md)
- Contribution rules and verification: [CONTRIBUTING.md](CONTRIBUTING.md)
- Vulnerability reporting: [SECURITY.md](SECURITY.md)

## Commands

- `just fix` — Format Rust sources (`cargo fmt --all`)
- `just check-hygiene` — Offline formatting, forbidden pattern (`unsafe`, `allow`/`expect`, OpenSSL/`native-tls`), and workflow checks
- `just check` — Hygiene, strict Clippy (default and `--all-features`), `rustdoc`, and `cargo-deny`
- `just test` — Full Linux adversarial unit and integration tests (default and `--all-features`)
- `just build` — Release binaries (default core and `--features age`)
- `just verify` — Full local CI suite

## Engineering Rules

Work in a topic branch from `main`. Link a tracking issue to a signed pull request against `main`. Let [CI](.github/workflows/ci.yaml) verify the full change on GitHub-hosted runners.

1. **Rust 2024 & zero unsafe:** Keep `#![forbid(unsafe_code)]`, zero `#[allow(...)]` or `#[expect(...)]`, zero `unwrap()`/`expect()`/`panic!()` in `src/`, and zero `openssl`/`openssl-sys`/`native-tls`.
2. **Minimal core dependency boundary:** Keep `default = []` limited to `nix` and `zeroize`. Never pull cryptographic, HTTP, or async runtime dependencies into the default build, and never implement bespoke cryptography.
3. **Fail-closed security invariants:** Never relax path-walk `O_NOFOLLOW`, `tmpfs`/`ramfs`, `st_nlink == 1`, `st_uid == geteuid()`, owner-only permissions, parent-directory safety, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, or the dangerous-variable blocklist.
4. **Apache-2.0 & public hygiene:** Keep all code, comments, docs, issues, and PRs in English. Never commit private hostnames, internal URLs, secrets, keys, or non-permissive dependencies.
