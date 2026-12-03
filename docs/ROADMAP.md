# QuantumShield — Implementation Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| **1. Architecture** | Repo layout, Cargo workspace, docs, threat model, build validation | **Done** |
| **2. Cryptographic Foundation** | CSPRNG, `zeroize`, `subtle`, error types, SHA-2/SHA-3/SHAKE, HKDF, AES-256-GCM, ChaCha20-Poly1305 | **Done** |
| **3. ML-KEM (FIPS 203)** | ML-KEM-512, 768, 1024 + NIST ACVP/KAT vectors + negative tests | **Done** |
| **4. ML-DSA (FIPS 204)** | ML-DSA-44, 65, 87 + NIST ACVP/KAT vectors + negative tests | **Done** |
| **5. SLH-DSA (FIPS 205)** | All 12 SHA2 & SHAKE parameter sets + NIST ACVP/KAT vectors | **Done** |
| **6. Hybrid Encryption** | KEM-based key establishment, HKDF, AES-256-GCM, ChaCha20-Poly1305, versioned envelope, chunked streaming | **Done** |
| **7. Native Bindings** | NAPI-RS bindings (`quantumshield-pqc-node`), Node.js & Bun verification | **Done** |
| **8. Runtime Support** | Node.js, JS, TS, Bun parity & cross-runtime test suite | **Done** |
| **9. Modular Imports** | `quantumshield-crypto/*` subpath exports, Cargo feature selection | **Done** |
| **10. Security Validation** | KATs, fuzzing (`cargo-fuzz`), side-channel review, `deny.toml` | **Done** |
| **11. Experimental Algorithms** | Isolated opt-in FN-DSA & HQC modules (disabled by default) | **Done** |
| **12. Production Release** | Documentation, examples, benchmarks, CI/CD, npm & crates.io release prep | **Done** |
