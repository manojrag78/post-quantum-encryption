# Contributing to QuantumShield

Thank you for contributing to **QuantumShield** (`QuantumShield/pqc`).

## Development Rules

1. All cryptographic operations must reside in Rust crates; language bindings (`bindings/node`, `bindings/javascript`, `bindings/typescript`, `bindings/bun`, `bindings/python`, `bindings/go`) are thin wrappers only.
2. Never invent cryptographic primitives or modify NIST specifications.
3. Never log or expose secret key material in `Debug`, `Display`, or error messages.
4. Every algorithm must be accompanied by official NIST KAT/ACVP tests and negative validation tests.
5. Run the checks before submitting changes:
   - Rust: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo test --workspace --all-features`
   - Node.js / Bun: `node tests/cross-runtime/run.mjs` (and `bun tests/cross-runtime/run.mjs`)
   - Python: `maturin develop --release` in `bindings/python`
   - Go: `cargo build -p quantumshield-pqc-ffi --release` and `go build ./...` in `bindings/go`
