import { requireFeature, toBytes } from "./native.mjs";

const KEM_ID_MAP = {
  1: "ML-KEM-512",
  2: "ML-KEM-768",
  3: "ML-KEM-1024",
};

function inferKemFromEnvelope(envelope) {
  if (!(envelope instanceof Uint8Array) || envelope.length < 8) {
    throw new Error("Invalid hybrid ciphertext envelope");
  }
  const kem = KEM_ID_MAP[envelope[5]];
  if (!kem) {
    throw new Error("Unsupported or unknown KEM identifier in hybrid envelope");
  }
  return kem;
}

export async function encrypt({
  algorithm = "ML-KEM-768",
  aead = "AES-256-GCM",
  plaintext,
  recipientPublicKey,
  keyId,
  aad,
}) {
  const addon = requireFeature("hybrid");
  const ptBytes = toBytes(plaintext);
  const keyIdBytes = keyId === undefined ? undefined : toBytes(keyId);
  const aadBytes = aad === undefined ? undefined : toBytes(aad);
  return addon.hybridEncrypt(
    algorithm,
    aead,
    recipientPublicKey,
    ptBytes,
    keyIdBytes,
    aadBytes
  );
}

export async function decrypt({
  algorithm,
  ciphertext,
  recipientPrivateKey,
  aad,
}) {
  const addon = requireFeature("hybrid");
  const kem = algorithm ?? inferKemFromEnvelope(ciphertext);
  const aadBytes = aad === undefined ? undefined : toBytes(aad);
  return addon.hybridDecrypt(kem, recipientPrivateKey, ciphertext, aadBytes);
}
