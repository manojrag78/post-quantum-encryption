import { mlKem768 } from "quantumshield-crypto/ml-kem";
import { mlDsa65 } from "quantumshield-crypto/ml-dsa";
import { encrypt, decrypt } from "quantumshield-crypto/encryption";

async function main(): Promise<void> {
  const keys = await mlKem768.generateKeyPair();
  const encrypted = await encrypt({
    algorithm: "ML-KEM-768",
    aead: "ChaCha20-Poly1305",
    plaintext: "Typed QuantumShield message",
    recipientPublicKey: keys.publicKey,
  });
  const decrypted = await decrypt({
    ciphertext: encrypted,
    recipientPrivateKey: keys.privateKey,
  });
  console.log(new TextDecoder().decode(decrypted.plaintext));

  const sigKeys = await mlDsa65.generateKeyPair();
  const sig = await mlDsa65.sign(sigKeys.privateKey, "TS payload");
  console.log("Verified:", await mlDsa65.verify(sigKeys.publicKey, "TS payload", sig));
}

main();
