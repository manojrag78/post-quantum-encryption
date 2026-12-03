import { requireFeature, toBytes } from "./native.mjs";

function makeMlDsa(algorithm) {
  return {
    algorithm,
    async generateKeyPair() {
      const addon = requireFeature("ml-dsa");
      return addon.mlDsaGenerateKeypair(algorithm);
    },
    async sign(privateKey, message, context) {
      const addon = requireFeature("ml-dsa");
      const ctx = context === undefined ? undefined : toBytes(context);
      return addon.mlDsaSign(algorithm, privateKey, toBytes(message), ctx);
    },
    async verify(publicKey, message, signature, context) {
      const addon = requireFeature("ml-dsa");
      const ctx = context === undefined ? undefined : toBytes(context);
      return addon.mlDsaVerify(algorithm, publicKey, toBytes(message), signature, ctx);
    },
  };
}

export const mlDsa44 = makeMlDsa("ML-DSA-44");
export const mlDsa65 = makeMlDsa("ML-DSA-65");
export const mlDsa87 = makeMlDsa("ML-DSA-87");
