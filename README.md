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

## Algorithm Selection & Usability Guide

| Algorithm | Best Use Cases | Recommended Parameter Set | Notes |
| --- | --- | --- | --- |
| **ML-KEM** (FIPS 203) | Key exchange, TLS/session setup, hybrid encryption | `ML-KEM-768` (default), `ML-KEM-1024` (long-term) | Fast, compact keys and ciphertexts. |
| **ML-DSA** (FIPS 204) | General-purpose signatures, API auth, code signing, email signing | `ML-DSA-65` (default), `ML-DSA-87` (Category 5) | Fast signing/verification; ~2.4–4.6 KB signatures. |
| **SLH-DSA** (FIPS 205) | Root CAs, firmware/bootloader signing, long-term archival | `128s`/`192s` (small sigs), `128f`/`192f` (fast sign) | Hash-based conservative security; 7.8–49.8 KB signatures. |
| **FN-DSA** *(experimental)* | Bandwidth-constrained signatures (IoT, DNSSEC) | `FN-DSA-512` / `FN-DSA-1024` | Smallest lattice signatures; draft standard. |
| **HQC** *(experimental)* | Code-based KEM backup/diversity | `HQC-128` / `HQC-192` / `HQC-256` | Larger keys/ciphertexts; draft standard. |
| **QSHD Hybrid** | Encrypting files, messages, and emails at rest or in transit | `ML-KEM-768` + `HKDF-SHA256` + `AES-256-GCM` / `ChaCha20-Poly1305` | Supports streaming (`encrypt_stream` / `decrypt_stream`) in 64 KiB authenticated chunks. |

### Storing & Searching Encrypted Emails
- **Single-storage encryption**: Store each email once as a `QSHD` envelope (`hybrid::encrypt` for bodies, `hybrid::encrypt_stream` for large attachments, or `hybrid::encrypt_multi` / `hybrid::decrypt_multi` for multiple recipients in one `QSHD` v2 envelope), using `key_id` to identify the recipient key and `aad` to bind headers (`Message-ID`, `From`, `To`, `Date`). Optionally sign with `ML-DSA-65` for sender authenticity.
- **Zero-re-encryption key rotation**: Use `hybrid::rotate_multi_recipient` to rotate a recipient's `ML-KEM` key in a `QSHD` v2 envelope without re-encrypting the email body or attachments.
- **Full-text search (recommended)**: Maintain a single local search index (e.g., SQLite FTS) encrypted with `QSHD` / `AES-256-GCM`, decrypt it in memory when unlocked, and fetch/decrypt only matching `QSHD` email blobs.
- **Exact-match server search**: Use `hash::derive_blind_index_key` and `hash::blind_index` to compute domain-separated HMAC-SHA256 tokens for normalized fields (`From`, `To`, keywords) alongside the `QSHD` blob.

## License

Dual-licensed under [MIT OR Apache-2.0](LICENSE).
