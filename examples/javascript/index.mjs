import { mlKem768 } from "quantumshield-crypto/ml-kem";
import { mlDsa65 } from "quantumshield-crypto/ml-dsa";

const kemKeys = await mlKem768.generateKeyPair();
const { ciphertext, sharedSecret } = await mlKem768.encapsulate(kemKeys.publicKey);
const decapsulated = await mlKem768.decapsulate(kemKeys.privateKey, ciphertext);
console.log("ML-KEM-768 shared secret bytes:", sharedSecret.length, decapsulated.length);

const dsaKeys = await mlDsa65.generateKeyPair();
const sig = await mlDsa65.sign(dsaKeys.privateKey, "QuantumShield JS example");
console.log("Signature verified:", await mlDsa65.verify(dsaKeys.publicKey, "QuantumShield JS example", sig));
