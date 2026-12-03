# Installation Guide

## Node.js / TypeScript / JavaScript

```bash
npm install quantumshield-crypto
```

Requires Node.js `>= 20.0.0`. Prebuilt native `.node` binaries are resolved automatically for Linux (x64, ARM64), macOS (Intel, Apple Silicon), and Windows (x64, ARM64).

## Bun

```bash
bun add quantumshield-crypto
```

## Rust

Add `quantumshield-pqc` to `Cargo.toml` with only the features your application requires:

```toml
[dependencies]
quantumshield-pqc = { version = "0.1.0", features = ["ml-kem", "ml-dsa", "hybrid"] }
```

To enable everything except experimental modules:

```toml
[dependencies]
quantumshield-pqc = { version = "0.1.0", features = ["full"] }
```
