import { mlKem768 } from "quantumshield-crypto/ml-kem";
import { mlDsa65 } from "quantumshield-crypto/ml-dsa";
import { encrypt, decrypt } from "quantumshield-crypto/encryption";

const keys = await mlKem768.generateKeyPair();
const ciphertext = await encrypt({
  algorithm: "ML-KEM-768",
  plaintext: "Hello from Bun!",
  recipientPublicKey: keys.publicKey,
});
const result = await decrypt({
  ciphertext,
  recipientPrivateKey: keys.privateKey,
});
console.log("Bun decrypted:", new TextDecoder().decode(result.plaintext));

const dsa = await mlDsa65.generateKeyPair();
const sig = await mlDsa65.sign(dsa.privateKey, "Bun ML-DSA-65");
console.log("Bun verified:", await mlDsa65.verify(dsa.publicKey, "Bun ML-DSA-65", sig));
