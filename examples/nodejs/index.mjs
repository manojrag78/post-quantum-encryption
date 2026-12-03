import { mlKem768 } from "quantumshield-crypto/ml-kem";
import { mlDsa65 } from "quantumshield-crypto/ml-dsa";
import { encrypt, decrypt } from "quantumshield-crypto/encryption";

const kemKeys = await mlKem768.generateKeyPair();
const ciphertext = await encrypt({
  algorithm: "ML-KEM-768",
  plaintext: "Sensitive application data",
  recipientPublicKey: kemKeys.publicKey,
});
const decrypted = await decrypt({
  ciphertext,
  recipientPrivateKey: kemKeys.privateKey,
});
console.log("Decrypted:", new TextDecoder().decode(decrypted.plaintext));

const dsaKeys = await mlDsa65.generateKeyPair();
const sig = await mlDsa65.sign(dsaKeys.privateKey, "Hello QuantumShield");
console.log("ML-DSA-65 valid:", await mlDsa65.verify(dsaKeys.publicKey, "Hello QuantumShield", sig));
