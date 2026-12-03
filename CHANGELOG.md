# Changelog

All notable changes to **QuantumShield** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **NIST FIPS PQC Algorithms**:
  - `quantumshield-pqc-ml-kem` (FIPS 203: ML-KEM-512, ML-KEM-768, ML-KEM-1024) with NIST ACVP KAT tests.
  - `quantumshield-pqc-ml-dsa` (FIPS 204: ML-DSA-44, ML-DSA-65, ML-DSA-87) with NIST ACVP KAT tests.
  - `quantumshield-pqc-slh-dsa` (FIPS 205: all 12 SHA2/SHAKE `128s/f`, `192s/f`, `256s/f` parameter sets) with NIST ACVP KAT tests.
- **Experimental Opt-In Algorithms**:
  - `quantumshield-pqc-fn-dsa-experimental` (FN-DSA / Draft FIPS 206, `experimental-fn-dsa` feature).
  - `quantumshield-pqc-hqc-experimental` (HQC, `experimental-hqc` feature).
- **Symmetric, Hashing & Hybrid Encryption**:
  - `quantumshield-pqc-hash` (SHA-2, SHA-3, SHAKE128/256, HKDF-SHA256/384/512).
  - `quantumshield-pqc-symmetric` (AES-256-GCM, ChaCha20-Poly1305).
  - `QSHD` v1 authenticated hybrid encryption envelope (`quantumshield-pqc::hybrid`) supporting single-shot and chunked streaming.
- **Multi-Language Bindings (`bindings/`)**:
  - Node.js / JS / TS / Bun (`bindings/node` via NAPI-RS, `bindings/javascript`, `bindings/typescript`, `bindings/bun`).
  - Python (`bindings/python` via PyO3 0.29).
  - Go & C FFI (`bindings/go` via `cgo` and `bindings/go/ffi` C-ABI library).
- **CI/CD & Security**:
  - GitHub Actions CI for Rust (`fmt`, `clippy`, tests, feature checks), `cargo-audit`/`cargo-deny`, Node.js & Bun cross-runtime tests, Python bindings, and Go `cgo` bindings.
