# Development Guide

## Prerequisites

- **Rust**: Stable toolchain (`>= 1.81`), `rustfmt`, `clippy`
- **Windows**: Visual Studio Build Tools (Desktop development with C++ + Windows 10/11 SDK)
- **Node.js**: `>= 20.0.0`
- **Bun**: `>= 1.1.0`

## Common Commands

```powershell
# Format & lint Rust workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run all Rust unit, KAT, and security tests
cargo test --workspace --all-features --release

# Build the NAPI-RS native addon
cargo build -p quantumshield-pqc-node --release
Copy-Item target\release\quantumshield_pqc_node.dll packages\javascript\quantumshield-pqc.win32-x64-msvc.node -Force

# Run cross-runtime tests on Node.js and Bun
node tests/cross-runtime/run.mjs
bun tests/cross-runtime/run.mjs
```

## Compile-Time Feature Stripping

To build a custom native addon containing only `ml-kem`:

```powershell
cargo build -p quantumshield-pqc-node --release --no-default-features --features ml-kem
```
