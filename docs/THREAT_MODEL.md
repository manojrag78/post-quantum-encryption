# QuantumShield — Threat Model

## 1. Assets to Protect

1. **Private / Secret Keys**: ML-KEM decapsulation keys (`dk`), ML-DSA signing keys (`sk`), SLH-DSA secret keys (`sk`).
2. **Shared Secrets & Derived Keys**: ML-KEM shared secrets (`K`), HKDF-derived symmetric keys.
3. **Plaintext Payloads**: Application data encrypted via the hybrid encryption envelope.
4. **Message Integrity & Authenticity**: Signed messages and ciphertext metadata (version, algorithm IDs, AAD).

## 2. Threat Actors & Adversary Capabilities

- **Passive / Store-Now-Decrypt-Later (SNDL) Adversary**: Captures ciphertexts today to decrypt with a future cryptanalytically relevant quantum computer (CRQC).
- **Active Network / Chosen-Ciphertext Adversary**: Modifies ciphertexts, swaps algorithm identifiers (downgrade attack), truncates or reorders chunked streams, or submits malformed public keys/ciphertexts.
- **Local / Side-Channel Observer**: Attempts to extract secrets via timing variations, unzeroized heap/stack memory, crash dumps, or error/log leakage.
- **Supply-Chain Adversary**: Attempts to compromise dependencies, native binary artifacts, or npm/crates.io releases.

## 3. Security Controls & Mitigations

| Threat | Mitigation |
| --- | --- |
| **Algorithm Downgrade / Substitution** | Versioned ciphertext envelope includes explicit KEM & AEAD identifiers; all envelope header fields are bound into AEAD Associated Authenticated Data (AAD). No silent fallback. |
| **Malformed Key / Ciphertext / Signature** | Strict length, domain, and modulus/encoding validation at the Rust boundary before cryptographic processing. Implicit rejection in ML-KEM (FIPS 203). |
| **Nonce Reuse** | Fresh CSPRNG nonces (`OsRng` / `getrandom`) per encryption; deterministic counter-based nonce derivation with unique per-message key/salt for chunked streams. |
| **Chunk Truncation / Reordering / Replay** | Chunked encryption binds `(stream_id, chunk_index, is_final)` into each chunk's AAD and enforces strict monotonic index verification and final-chunk marker. |
| **Memory Leakage** | `Zeroize` + `ZeroizeOnDrop` on all secret key types, shared secrets, and derived symmetric keys. Custom `Debug` implementations redact secret bytes. |
| **Timing Side-Channels** | Constant-time comparisons (`subtle::ConstantTimeEq`) for MACs, shared secrets, and sensitive branches; rely on audited constant-time Rust implementations. |
| **Supply-Chain Compromise** | `cargo-audit`, `cargo-deny`, pinned lockfiles, npm provenance (`--provenance`), and reproducible GitHub Actions release builds. |

## 4. Out-of-Scope / Non-Goals

- **Physical / Invasive Hardware Attacks** (e.g., DPA, fault injection, EM emanation) are outside the software SDK threat model.
- **FIPS 140-3 Module Validation**: Passing NIST ACVP/KAT vectors demonstrates specification conformance, **not** FIPS 140-3 cryptographic module certification (which requires accredited lab validation).
