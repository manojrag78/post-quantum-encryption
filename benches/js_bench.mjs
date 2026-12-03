import { performance } from "node:perf_hooks";
import { mlKem768 } from "quantumshield-crypto/ml-kem";
import { mlDsa65 } from "quantumshield-crypto/ml-dsa";
import { slhDsa } from "quantumshield-crypto/slh-dsa";
import { encrypt, decrypt } from "quantumshield-crypto/encryption";

const runtime = typeof Bun !== "undefined" ? `Bun ${Bun.version}` : `Node.js ${process.version}`;

async function bench(label, iterations, fn) {
  // Warmup
  for (let i = 0; i < 3; i++) await fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i++) await fn();
  const elapsedMs = performance.now() - start;
  const avgMs = elapsedMs / iterations;
  const opsPerSec = (iterations / elapsedMs) * 1000;
  console.log(`${label.padEnd(32)} ${avgMs.toFixed(3)} ms/op (${opsPerSec.toFixed(1)} ops/s)`);
}

console.log(`=== QuantumShield Benchmark (${runtime}) ===`);

const kemKeys = await mlKem768.generateKeyPair();
await bench("ML-KEM-768 keygen", 100, () => mlKem768.generateKeyPair());
const enc = await mlKem768.encapsulate(kemKeys.publicKey);
await bench("ML-KEM-768 encapsulate", 100, () => mlKem768.encapsulate(kemKeys.publicKey));
await bench("ML-KEM-768 decapsulate", 100, () =>
  mlKem768.decapsulate(kemKeys.privateKey, enc.ciphertext)
);

const dsaKeys = await mlDsa65.generateKeyPair();
const msg = new Uint8Array(256).fill(0x41);
await bench("ML-DSA-65 keygen", 50, () => mlDsa65.generateKeyPair());
const sig = await mlDsa65.sign(dsaKeys.privateKey, msg);
await bench("ML-DSA-65 sign", 50, () => mlDsa65.sign(dsaKeys.privateKey, msg));
await bench("ML-DSA-65 verify", 50, () => mlDsa65.verify(dsaKeys.publicKey, msg, sig));

const slhKeys = await slhDsa.sha2_128f.generateKeyPair();
const slhSig = await slhDsa.sha2_128f.sign(slhKeys.privateKey, msg);
await bench("SLH-DSA-SHA2-128f sign", 5, () => slhDsa.sha2_128f.sign(slhKeys.privateKey, msg));
await bench("SLH-DSA-SHA2-128f verify", 20, () =>
  slhDsa.sha2_128f.verify(slhKeys.publicKey, msg, slhSig)
);

const payload = new Uint8Array(4096).fill(0x55);
await bench("Hybrid encrypt (4 KiB)", 100, () =>
  encrypt({ algorithm: "ML-KEM-768", plaintext: payload, recipientPublicKey: kemKeys.publicKey })
);
const env = await encrypt({
  algorithm: "ML-KEM-768",
  plaintext: payload,
  recipientPublicKey: kemKeys.publicKey,
});
await bench("Hybrid decrypt (4 KiB)", 100, () =>
  decrypt({ ciphertext: env, recipientPrivateKey: kemKeys.privateKey })
);
