import { requireFeature } from "./native.mjs";

function makeMlKem(algorithm) {
  return {
    algorithm,
    async generateKeyPair() {
      const addon = requireFeature("ml-kem");
      return addon.mlKemGenerateKeypair(algorithm);
    },
    async encapsulate(publicKey) {
      const addon = requireFeature("ml-kem");
      return addon.mlKemEncapsulate(algorithm, publicKey);
    },
    async decapsulate(privateKey, ciphertext) {
      const addon = requireFeature("ml-kem");
      return addon.mlKemDecapsulate(algorithm, privateKey, ciphertext);
    },
    derivePublicKey(privateKey) {
      const addon = requireFeature("ml-kem");
      return addon.mlKemDerivePublicKey(algorithm, privateKey);
    },
  };
}

export const mlKem512 = makeMlKem("ML-KEM-512");
export const mlKem768 = makeMlKem("ML-KEM-768");
export const mlKem1024 = makeMlKem("ML-KEM-1024");
