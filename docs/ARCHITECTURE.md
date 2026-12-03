# QuantumShield — System Architecture

## 1. Overview

**QuantumShield** (`quantumshield-crypto` on npm, `quantumshield-pqc` on crates.io) is a modular, Rust-powered Post-Quantum Cryptography (PQC) SDK implementing NIST-standardized cryptographic algorithms (FIPS 203, FIPS 204, FIPS 205) alongside vetted symmetric, hashing, and hybrid encryption primitives, with native bindings for Node.js, TypeScript, JavaScript, and Bun via NAPI-RS.

All cryptographic operations execute exclusively inside the Rust core. JavaScript and TypeScript packages act strictly as typed, ergonomic wrappers over the native Node-API layer.

## 2. Layered System Architecture

```text
+-------------------------------------------------------------------+
|                   Consumer Applications                           |
|   Node.js (ESM/CJS)  |  TypeScript  |  Bun  |  Native Rust        |
+-------------------------------------------------------------------+
|              JavaScript / TypeScript SDK Layer                    |
|   quantumshield-crypto/ml-kem | quantumshield-crypto/ml-dsa | quantumshield-crypto/slh-dsa | ...      |
+-------------------------------------------------------------------+
|              Native Binding Layer (NAPI-RS / PyO3)                 |
|   bindings/node (Node-API v9) | bindings/python (PyO3 / abi3-py39)            |
+-------------------------------------------------------------------+
|              Umbrella & Feature Gate Layer                        |
|   crates/quantumshield-pqc  (Cargo features: ml-kem, ml-dsa, slh-dsa, ...)  |
+-------------------------------------------------------------------+
|              Rust Cryptographic Core                              |
|   quantumshield-pqc-core (errors, traits, zeroization, RNG, validation)     |
|   quantumshield-pqc-hash | quantumshield-pqc-symmetric | quantumshield-pqc-kem | quantumshield-pqc-sigs   |
|   quantumshield-pqc-ml-kem | quantumshield-pqc-ml-dsa | quantumshield-pqc-slh-dsa               |
|   [experimental, opt-in] quantumshield-pqc-fn-dsa-experimental, hqc         |
+-------------------------------------------------------------------+
```

### Design Principles

1. **Single Cryptographic Source of Truth**: Zero cryptographic logic in JS/TS.
2. **Compile-Time Modularity**: Unused algorithms are excluded via Cargo features at compile time, reducing binary size and attack surface.
3. **Strict Secret Isolation**: Secret keys are wrapped in zeroizing types (`Zeroize` / `ZeroizeOnDrop`), never serialized as plain strings, and never included in `Debug` or error outputs.
4. **No Silent Fallbacks**: Algorithm identifiers are explicit and authenticated; mismatches or unsupported parameters fail fast with typed errors.
5. **Runtime Parity**: Node.js and Bun share the same NAPI-RS native addon ABI (`Node-API`), with runtime-specific compatibility shims isolated to `bindings/bun` if needed.

## 3. Repository Structure

```text
quantumshield-pqc/
├── crates/
│   ├── quantumshield-pqc/                     # Umbrella Rust crate with Cargo feature flags
│   ├── quantumshield-pqc-core/                # Error types, secret wrappers, RNG, traits, validation
│   ├── quantumshield-pqc-hash/                # SHA-2, SHA-3, SHAKE128/256, HKDF
│   ├── quantumshield-pqc-symmetric/           # AES-256-GCM, ChaCha20-Poly1305, hybrid envelope
│   ├── quantumshield-pqc-kem/                 # KEM trait abstractions & shared types
│   ├── quantumshield-pqc-signatures/          # Signature trait abstractions & shared types
│   ├── quantumshield-pqc-ml-kem/              # FIPS 203 (ML-KEM-512, 768, 1024)
│   ├── quantumshield-pqc-ml-dsa/              # FIPS 204 (ML-DSA-44, 65, 87)
│   ├── quantumshield-pqc-slh-dsa/             # FIPS 205 (all 12 SHA2/SHAKE parameter sets)
│   ├── quantumshield-pqc-fn-dsa-experimental/ # Experimental FN-DSA / Falcon (disabled by default)
│   └── quantumshield-pqc-hqc-experimental/    # Experimental HQC (disabled by default)
├── bindings/
│   ├── node/                                  # NAPI-RS Node.js & Bun native bridge
│   ├── python/                                # PyO3 Python native bridge
│   ├── go/                                    # Go cgo wrapper & C-ABI FFI bridge (bindings/go/ffi)
│   ├── javascript/                            # quantumshield-crypto ESM/JS entrypoints & native loader
│   ├── typescript/                            # TypeScript types, wrappers & subpath exports
│   └── bun/                                   # Bun compatibility layer & verification harness
├── tests/
│   ├── kat/                         # Official NIST ACVP / KAT vectors
│   ├── interoperability/            # Cross-implementation tests
│   ├── security/                    # Negative, invalid input, zeroization tests
│   ├── fuzz/                        # cargo-fuzz targets
│   └── cross-runtime/               # Node.js vs Bun parity tests
├── examples/
│   ├── rust/
│   ├── nodejs/
│   ├── typescript/
│   ├── javascript/
│   └── bun/
├── benches/                         # Criterion (Rust) and JS/Bun benchmarks
├── docs/                            # Architecture, threat model, crypto design, guides
├── scripts/                         # Build, KAT fetch/verify, release scripts
├── .github/workflows/               # CI/CD pipelines
├── Cargo.toml                       # Cargo workspace definition
├── package.json                     # npm workspace / quantumshield-crypto root manifest
└── LICENSE                          # Dual MIT / Apache-2.0
```

## 4. Cargo Workspace & Feature Architecture

Every algorithm family lives in its own crate and is gated in `crates/quantumshield-pqc/Cargo.toml` and `bindings/node/Cargo.toml`:

```toml
[features]
default = []

ml-kem = ["dep:quantumshield-pqc-ml-kem", "dep:quantumshield-pqc-kem"]
ml-dsa = ["dep:quantumshield-pqc-ml-dsa", "dep:quantumshield-pqc-signatures"]
slh-dsa = ["dep:quantumshield-pqc-slh-dsa", "dep:quantumshield-pqc-signatures"]

aes-gcm = ["quantumshield-pqc-symmetric/aes-gcm"]
chacha20-poly1305 = ["quantumshield-pqc-symmetric/chacha20-poly1305"]

sha3 = ["quantumshield-pqc-hash/sha3"]
sha2 = ["quantumshield-pqc-hash/sha2"]

experimental-fn-dsa = ["dep:quantumshield-pqc-fn-dsa-experimental", "dep:quantumshield-pqc-signatures"]
experimental-hqc = ["dep:quantumshield-pqc-hqc-experimental", "dep:quantumshield-pqc-kem"]

full = [
    "ml-kem",
    "ml-dsa",
    "slh-dsa",
    "aes-gcm",
    "chacha20-poly1305",
    "sha3",
    "sha2",
]
```

Note: `experimental-fn-dsa` and `experimental-hqc` are **never** included in `default` or `full`.

## 5. Native Binding & Modular npm Export Architecture

### NAPI-RS (`bindings/node`)
- Targets Node-API (`napi` v2+ / `napi-rs`).
- Exposes `Uint8Array` / `Buffer` zero-copy or minimal-copy binary interfaces.
- Provides `async` (`AsyncTask`) methods for CPU-intensive operations (e.g., SLH-DSA signing, keygen) to avoid blocking the Node.js/Bun event loop, alongside synchronous variants where appropriate.
- Feature-gated Rust modules ensure custom native builds only compile enabled algorithms.

### Modular `quantumshield-crypto` Subpath Exports
`package.json` defines explicit `exports` for each domain:
- `quantumshield-crypto/ml-kem`
- `quantumshield-crypto/ml-dsa`
- `quantumshield-crypto/slh-dsa`
- `quantumshield-crypto/encryption`
- `quantumshield-crypto/hash`
- `quantumshield-crypto/symmetric`

Each subpath resolves to an independent ESM entrypoint (`.mjs` + `.d.mts`) that lazily binds only its required native symbols from the platform-specific `quantumshield-crypto-<platform>` optional dependency.

## 6. Bun Compatibility Strategy

Bun implements Node-API (`napi`) natively. Our strategy:
1. Restrict `bindings/node` to well-supported Node-API v8/v9 primitives (avoiding V8-internal or `uv_*` private symbols).
2. Avoid Node-specific `Buffer` assumptions where `Uint8Array` works identically in both Node.js and Bun.
3. Run the full `tests/cross-runtime/` suite on both `node` and `bun` in CI for every PR.
