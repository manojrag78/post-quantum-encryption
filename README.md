# QuantumShield

**QuantumShield** (`quantumshield-crypto` / `quantumshield-pqc`) is a modular, Rust-powered Post-Quantum Cryptography SDK implementing NIST-standardized cryptographic algorithms (FIPS 203, FIPS 204, FIPS 205) alongside `QSHD` hybrid encryption, hashing, and symmetric AEADs, with native bindings for JavaScript/TypeScript (Node.js & Bun), Python, and Go/C.

> **Project Status (`v0.1.0`)**: Core FIPS 203/204/205 algorithms, `QSHD` hybrid encryption, and multi-language bindings are implemented and verified against NIST ACVP KAT vectors. Experimental algorithms (`FN-DSA`, `HQC`) are opt-in and disabled by default. Pending an independent third-party security audit before production use.

## Algorithm Matrix

| Algorithm | Standard | Parameter Sets | Implementation Status | Test Status | Experimental | Known Limitations |
| --- | --- | --- | --- | --- | --- | --- |
| ML-KEM | NIST FIPS 203 | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | **Implemented** (`quantumshield-pqc-ml-kem`) | **Passed** (NIST ACVP KATs + roundtrip/negative) | No | Key serialization uses 64-byte `(d \|\| z)` seed |
| ML-DSA | NIST FIPS 204 | ML-DSA-44, ML-DSA-65, ML-DSA-87 | **Implemented** (`quantumshield-pqc-ml-dsa`) | **Passed** (NIST ACVP KATs + roundtrip/negative) | No | Key serialization uses 32-byte FIPS 204 seed (`xi`) |
| SLH-DSA | NIST FIPS 205 | SHA2/SHAKE 128s/f, 192s/f, 256s/f (12 sets) | **Implemented** (`quantumshield-pqc-slh-dsa`) | **Passed** (NIST ACVP KATs + all 12 roundtrip/negative) | No | Uses `slh-dsa 0.2.0-rc.5` (pre-release RustCrypto crate; large signatures 7.8–49.8 KB) |
| FN-DSA | Draft FIPS 206 | FN-DSA-512, FN-DSA-1024 | **Implemented** (`quantumshield-pqc-fn-dsa-experimental`) | **Passed** (roundtrip/negative) | **Yes** | Draft standard; disabled by default (`experimental-fn-dsa` feature) |
| HQC | Draft FIPS 207 / Round 4 | HQC-128, HQC-192, HQC-256 | **Implemented** (`quantumshield-pqc-hqc-experimental`) | **Passed** (roundtrip/negative) | **Yes** | Draft standard; disabled by default (`experimental-hqc` feature) |

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Cryptographic Design](docs/CRYPTOGRAPHIC_DESIGN.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Dual-licensed under [MIT OR Apache-2.0](LICENSE).
