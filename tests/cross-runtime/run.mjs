import assert from "node:assert/strict";
import { mlKem512, mlKem768, mlKem1024 } from "quantumshield-crypto/ml-kem";
import { mlDsa44, mlDsa65, mlDsa87 } from "quantumshield-crypto/ml-dsa";
import { slhDsa } from "quantumshield-crypto/slh-dsa";
import { encrypt, decrypt } from "quantumshield-crypto/encryption";
import { sha2, sha3 } from "quantumshield-crypto/hash";
import { aesGcm, chacha20Poly1305 } from "quantumshield-crypto/symmetric";
import { zeroize } from "quantumshield-crypto";

const runtime = typeof Bun !== "undefined" ? `Bun ${Bun.version}` : `Node.js ${process.version}`;
console.log(`Running QuantumShield cross-runtime suite on ${runtime}...`);

// 1. ML-KEM (512, 768, 1024)
for (const kem of [mlKem512, mlKem768, mlKem1024]) {
  const keys = await kem.generateKeyPair();
  assert.deepEqual(kem.derivePublicKey(keys.privateKey), keys.publicKey);
  const enc = await kem.encapsulate(keys.publicKey);
  const ss = await kem.decapsulate(keys.privateKey, enc.ciphertext);
  assert.deepEqual(enc.sharedSecret, ss, `${kem.algorithm} shared secret mismatch`);

  // Tampered ciphertext yields different shared secret (implicit rejection)
  const badCt = new Uint8Array(enc.ciphertext);
  badCt[0] ^= 0xff;
  const badSs = await kem.decapsulate(keys.privateKey, badCt);
  assert.notDeepEqual(badSs, ss);
}
console.log("  [PASS] ML-KEM (512, 768, 1024)");

// 2. ML-DSA (44, 65, 87)
for (const dsa of [mlDsa44, mlDsa65, mlDsa87]) {
  const keys = await dsa.generateKeyPair();
  const msg = "QuantumShield FIPS 204 message";
  const sig = await dsa.sign(keys.privateKey, msg, "ctx-v1");
  assert.equal(await dsa.verify(keys.publicKey, msg, sig, "ctx-v1"), true);
  assert.equal(await dsa.verify(keys.publicKey, "tampered", sig, "ctx-v1"), false);
  assert.equal(await dsa.verify(keys.publicKey, msg, sig, "wrong-ctx"), false);
}
console.log("  [PASS] ML-DSA (44, 65, 87)");

// 3. SLH-DSA (SHA2-128f & SHAKE-128f)
for (const slh of [slhDsa.sha2_128f, slhDsa.shake_128f]) {
  const keys = await slh.generateKeyPair();
  const msg = "QuantumShield FIPS 205 message";
  const sig = await slh.sign(keys.privateKey, msg, "slh-ctx");
  assert.equal(await slh.verify(keys.publicKey, msg, sig, "slh-ctx"), true);
  assert.equal(await slh.verify(keys.publicKey, "tampered", sig, "slh-ctx"), false);
}
console.log("  [PASS] SLH-DSA (SHA2-128f, SHAKE-128f)");

// 4. Hybrid Encryption (ML-KEM-768 + AES-256-GCM & ChaCha20-Poly1305)
{
  const keys = await mlKem768.generateKeyPair();
  for (const aead of ["AES-256-GCM", "ChaCha20-Poly1305"]) {
    const ciphertext = await encrypt({
      algorithm: "ML-KEM-768",
      aead,
      plaintext: "Sensitive application data",
      recipientPublicKey: keys.publicKey,
      keyId: "kid-1",
      aad: "app-aad",
    });
    const decrypted = await decrypt({
      ciphertext,
      recipientPrivateKey: keys.privateKey,
      aad: "app-aad",
    });
    assert.equal(new TextDecoder().decode(decrypted.plaintext), "Sensitive application data");
    assert.equal(decrypted.kem, "ML-KEM-768");
    assert.equal(decrypted.aead, aead);

    // Wrong AAD must reject
    await assert.rejects(() =>
      decrypt({ ciphertext, recipientPrivateKey: keys.privateKey, aad: "wrong-aad" })
    );
  }
}
console.log("  [PASS] Hybrid Encryption (AES-256-GCM, ChaCha20-Poly1305)");

// 5. Hashing & HKDF
{
  const d256 = sha2.sha256("abc");
  assert.equal(
    Buffer.from(d256).toString("hex"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
  const d3 = sha3.sha3_256("");
  assert.equal(
    Buffer.from(d3).toString("hex"),
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
  );
  const xof = sha3.shake128("", 16);
  assert.equal(Buffer.from(xof).toString("hex"), "7f9c2ba4e88f827d616045507605853e");
  const okm = sha2.hkdfSha256("ikm", 32, "salt", "info");
  assert.equal(okm.length, 32);
}
console.log("  [PASS] Hash & HKDF (SHA-2, SHA-3, SHAKE, HKDF)");

// 6. Symmetric AEAD
{
  const key = new Uint8Array(32).fill(0x11);
  const nonce = new Uint8Array(12).fill(0x22);
  for (const cipher of [aesGcm, chacha20Poly1305]) {
    const ct = cipher.encrypt(key, nonce, "hello symmetric", "aad");
    const pt = cipher.decrypt(key, nonce, ct, "aad");
    assert.equal(new TextDecoder().decode(pt), "hello symmetric");
    assert.throws(() => cipher.decrypt(key, nonce, ct, "bad-aad"));
  }
}
console.log("  [PASS] Symmetric AEAD (AES-256-GCM, ChaCha20-Poly1305)");

// 7. JS zeroize helper
{
  const secret = new Uint8Array([1, 2, 3, 4, 5]);
  zeroize(secret);
  assert.deepEqual(secret, new Uint8Array(5));
}
console.log("  [PASS] JS zeroize helper");

console.log(`All QuantumShield cross-runtime tests passed on ${runtime}!`);
