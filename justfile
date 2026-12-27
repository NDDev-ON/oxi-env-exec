set shell := ["bash", "-euo", "pipefail", "-c"]

[private]
default:
    @just --list

# Format all Rust sources
fix:
    cargo fmt --all

# Offline formatting, forbidden pattern, OpenSSL, and workflow hygiene checks
check-hygiene:
    cargo fmt --all -- --check
    @if grep -rnE '#!?\[\s*(allow|expect)\(' src/ tests/; then echo "FAIL: allow/expect attributes are forbidden" >&2; exit 1; fi
    @if grep -rnE '\bunsafe\b' src/ tests/; then echo "FAIL: forbidden unsafe keyword found" >&2; exit 1; fi
    @if [ -f Cargo.lock ] && grep -qE '^name = "(openssl|openssl-sys|native-tls|ring|rsa)"' Cargo.lock; then echo "FAIL: forbidden OpenSSL, native-tls, ring, or rsa dependency found in Cargo.lock" >&2; exit 1; fi
    @if command -v actionlint >/dev/null 2>&1; then actionlint -color=false; fi
    @echo "CHECK_HYGIENE_OK"

# Full Rust static checks (default core and optional age feature)
check: check-hygiene
    cargo clippy --no-default-features --all-targets --locked -- -D warnings
    cargo clippy --no-default-features --lib --bins --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::todo -D clippy::unimplemented
    cargo clippy --all-features --all-targets --locked -- -D warnings
    cargo clippy --all-features --lib --bins --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::todo -D clippy::unimplemented
    RUSTDOCFLAGS="-D warnings" cargo doc --no-default-features --no-deps --locked
    RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps --locked
    @if command -v cargo-deny >/dev/null 2>&1; then cargo deny --no-default-features check licenses sources bans && cargo deny --all-features check licenses sources bans; fi

# Run full Linux test suites (default core and optional age feature)
test:
    cargo test --no-default-features --locked
    cargo test --all-features --locked

# Build release binaries for default core and optional age feature with remapped paths
build:
    #!/usr/bin/env bash
    set -euo pipefail
    CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
    SYSROOT="$(rustc --print sysroot)"
    export RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=${CARGO_DIR}=/cargo --remap-path-prefix=${PWD}=/src --remap-path-prefix=${SYSROOT}=/rustc"
    cargo build --release --locked --no-default-features
    cargo build --release --locked --features age

# Full verification suite
verify: check test build
