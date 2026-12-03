# Contributing to QuantumShield

Thank you for contributing to **QuantumShield** (`QuantumShield/pqc`).

## Development Rules

1. All cryptographic operations must reside in Rust crates; JS/TS packages are thin bindings only.
2. Never invent cryptographic primitives or modify NIST specifications.
3. Never log or expose secret key material in `Debug`, `Display`, or error messages.
4. Every algorithm must be accompanied by official NIST KAT/ACVP tests and negative validation tests.
5. Run `cargo fmt --check`, `cargo clippy --workspace --all-targets`, and `cargo test --workspace` before submitting changes.
