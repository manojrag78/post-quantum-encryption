# QuantumShield API Reference

## JavaScript / TypeScript / Node.js / Bun (`quantumshield-crypto`)

### `quantumshield-crypto/ml-kem`
Exports: `mlKem512`, `mlKem768`, `mlKem1024`
- `generateKeyPair(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }>`
- `encapsulate(publicKey: Uint8Array): Promise<{ ciphertext: Uint8Array; sharedSecret: Uint8Array }>`
- `decapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array>`
- `derivePublicKey(privateKey: Uint8Array): Uint8Array`

### `quantumshield-crypto/ml-dsa`
Exports: `mlDsa44`, `mlDsa65`, `mlDsa87`
- `generateKeyPair(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }>`
- `sign(privateKey: Uint8Array, message: Uint8Array | string, context?: Uint8Array | string): Promise<Uint8Array>`
- `verify(publicKey: Uint8Array, message: Uint8Array | string, signature: Uint8Array, context?: Uint8Array | string): Promise<boolean>`

### `quantumshield-crypto/slh-dsa`
Export: `slhDsa` with 12 instances: `sha2_128s`, `sha2_128f`, `sha2_192s`, `sha2_192f`, `sha2_256s`, `sha2_256f`, `shake_128s`, `shake_128f`, `shake_192s`, `shake_192f`, `shake_256s`, `shake_256f`.
- Each instance provides `generateKeyPair()`, `sign(privateKey, message, context?)`, `verify(publicKey, message, signature, context?)`.

### `quantumshield-crypto/encryption`
- `encrypt({ algorithm?, aead?, plaintext, recipientPublicKey, keyId?, aad? }): Promise<Uint8Array>`
- `decrypt({ algorithm?, ciphertext, recipientPrivateKey, aad? }): Promise<{ plaintext: Uint8Array; version: number; kem: string; aead: string; keyId?: Uint8Array }>`

### `quantumshield-crypto/hash`
- `sha2`: `sha256(data)`, `sha384(data)`, `sha512(data)`, `hkdfSha256(ikm, outLen, salt?, info?)`
- `sha3`: `sha3_256(data)`, `sha3_512(data)`, `shake128(data, outLen)`, `shake256(data, outLen)`

### `quantumshield-crypto/symmetric`
- `aesGcm.encrypt(key, nonce, plaintext, aad?)` / `decrypt(key, nonce, ciphertext, aad?)`
- `chacha20Poly1305.encrypt(key, nonce, plaintext, aad?)` / `decrypt(key, nonce, ciphertext, aad?)`

---

## Rust (`quantumshield-pqc`)

Enable only what you need via Cargo features:
- `ml-kem`, `ml-dsa`, `slh-dsa`, `aes-gcm`, `chacha20-poly1305`, `sha2`, `sha3`, `hybrid`, `full`.
- Experimental (opt-in only): `experimental-fn-dsa`, `experimental-hqc`.
