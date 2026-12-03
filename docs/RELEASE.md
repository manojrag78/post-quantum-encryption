# Release Engineering Guide

## Versioning

**QuantumShield** follows [Semantic Versioning](https://semver.org/). All workspace crates and `quantumshield-crypto` npm packages share the same synchronized version.

## Pre-Release Checklist

1. `cargo fmt --all -- --check` passes.
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings` passes.
3. `cargo test --workspace --all-features --release` passes (all NIST ACVP KATs + security tests).
4. `node tests/cross-runtime/run.mjs` and `bun tests/cross-runtime/run.mjs` pass.
5. `cargo audit` and `cargo deny check` pass with no unacknowledged advisories.
6. `CHANGELOG.md` is updated with release notes.

## Publishing Pipeline

Tagging `vX.Y.Z` triggers `.github/workflows/release.yml`, which:
1. Builds native `.node` binaries for Linux (x64/ARM64), macOS (x64/ARM64), and Windows (x64/ARM64).
2. Publishes `quantumshield-crypto` to npm with `--provenance`.
3. Publishes Rust crates to `crates.io` in topological dependency order.
4. Creates a signed GitHub Release with attached native artifacts.
