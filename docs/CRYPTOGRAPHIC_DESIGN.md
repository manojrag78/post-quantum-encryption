# QuantumShield — Cryptographic Design & Specification Mapping

## 1. NIST Specification Mapping

| Algorithm Family | NIST Standard | Parameter Sets | Status |
| --- | --- | --- | --- |
| **ML-KEM** | FIPS 203 | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | Implemented (KAT-verified) |
| **ML-DSA** | FIPS 204 | ML-DSA-44, ML-DSA-65, ML-DSA-87 | Implemented (KAT-verified) |
| **SLH-DSA** | FIPS 205 | SHA2-{128s,128f,192s,192f,256s,256f}, SHAKE-{128s,128f,192s,192f,256s,256f} | Implemented (KAT-verified) |
| **FN-DSA (Falcon)** | Draft FIPS 206 (Pending) | FN-DSA-512, FN-DSA-1024 | Implemented (Experimental / Disabled by default) |
| **HQC** | NIST Round 4 Selected (Draft Pending) | HQC-128, HQC-192, HQC-256 | Implemented (Experimental / Disabled by default) |

## 2. Cryptographic Dependency Analysis

All external cryptographic crates must be vetted for maintenance, RustCrypto/PQClean provenance, `no_std`/memory safety, zeroization support, and Apache-2.0/MIT licensing:

| Purpose | Candidate Crate(s) | Rationale |
| --- | --- | --- |
| **CSPRNG** | `rand_core` + `getrandom` | OS-backed CSPRNG (`BCryptGenRandom` on Windows, `getrandom` on Linux, `SecRandomCopyBytes` on macOS). |
| **Zeroization & Constant-Time** | `zeroize`, `subtle` | Industry-standard RustCrypto crates for memory wiping and constant-time primitives. |
| **Hashing & XOF** | `sha2`, `sha3` (RustCrypto) | Audited, pure-Rust implementations of SHA-256/384/512, SHA3-256/512, SHAKE128/256. |
| **KDF** | `hkdf` (RustCrypto) | RFC 5869 HKDF over SHA-256 / SHA-384 / SHA-512. |
| **AEAD** | `aes-gcm`, `chacha20poly1305` (RustCrypto) | Audited AEADs with hardware acceleration (AES-NI / ARMv8) where available. |
| **ML-KEM (FIPS 203)** | `ml-kem` (RustCrypto) or `fips203` | Pure-Rust FIPS 203 implementation; verified directly against official NIST ACVP KAT vectors. |
| **ML-DSA (FIPS 204)** | `ml-dsa` (RustCrypto) or `fips204` | Pure-Rust FIPS 204 implementation; verified directly against official NIST ACVP KAT vectors. |
| **SLH-DSA (FIPS 205)** | `slh-dsa` (RustCrypto) or `fips205` | Pure-Rust FIPS 205 implementation; verified directly against all 12 NIST ACVP KAT parameter sets. |

*Note: Exact crate versions will be locked in `Cargo.lock` and verified with `cargo-audit` and `cargo-deny` as each milestone is implemented.*

## 3. Hybrid Encryption Envelope Design (Milestone 6)

ML-KEM is **never** used directly to encrypt arbitrary data. Instead:

1. **Key Establishment**: `ML-KEM.Encaps(pk)` produces `(ct_kem, ss)`.
2. **Key Derivation**: `HKDF-SHA256(salt = ct_kem, ikm = ss, info = "quantumshield-pqc-HYBRID-V1" || header_bytes)` derives a 256-bit content encryption key (`cek`) and base nonce/IV material.
3. **Authenticated Encryption**: `AES-256-GCM` or `ChaCha20-Poly1305` encrypts the plaintext with `AAD = header_bytes || user_aad`.
4. **Envelope Format (V1)**:
   - `magic` (4 bytes): `"QSHD"`
   - `version` (1 byte): `0x01`
   - `kem_id` (1 byte): explicit enum (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`)
   - `aead_id` (1 byte): explicit enum (`AES-256-GCM`, `ChaCha20-Poly1305`)
   - `flags` (1 byte): e.g., `chunked`, `has_key_id`
   - `key_id` (optional, length-prefixed)
   - `kem_ciphertext` (length-prefixed)
   - `nonce` (12 bytes)
   - `ciphertext_and_tag`

### Chunked / Streaming Encryption
For large files/streams:
- Each chunk `i` (0-indexed `u64`) uses a derived per-chunk nonce `nonce_i = base_nonce XOR (0x00000000 || i_le64)` (or HKDF-derived per-stream key + counter) and `AAD = header_bytes || i_le64 || is_final_u8`.
- Prevents chunk reordering, duplication, and truncation attacks.
