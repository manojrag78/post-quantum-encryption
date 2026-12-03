import { requireFeature, toBytes } from "./native.mjs";

function makeSlhDsa(algorithm) {
  return {
    algorithm,
    async generateKeyPair() {
      const addon = requireFeature("slh-dsa");
      return addon.slhDsaGenerateKeypair(algorithm);
    },
    async sign(privateKey, message, context) {
      const addon = requireFeature("slh-dsa");
      const ctx = context === undefined ? undefined : toBytes(context);
      return addon.slhDsaSign(algorithm, privateKey, toBytes(message), ctx);
    },
    async verify(publicKey, message, signature, context) {
      const addon = requireFeature("slh-dsa");
      const ctx = context === undefined ? undefined : toBytes(context);
      return addon.slhDsaVerify(algorithm, publicKey, toBytes(message), signature, ctx);
    },
  };
}

export const slhDsa = {
  sha2_128s: makeSlhDsa("SLH-DSA-SHA2-128s"),
  sha2_128f: makeSlhDsa("SLH-DSA-SHA2-128f"),
  sha2_192s: makeSlhDsa("SLH-DSA-SHA2-192s"),
  sha2_192f: makeSlhDsa("SLH-DSA-SHA2-192f"),
  sha2_256s: makeSlhDsa("SLH-DSA-SHA2-256s"),
  sha2_256f: makeSlhDsa("SLH-DSA-SHA2-256f"),
  shake_128s: makeSlhDsa("SLH-DSA-SHAKE-128s"),
  shake_128f: makeSlhDsa("SLH-DSA-SHAKE-128f"),
  shake_192s: makeSlhDsa("SLH-DSA-SHAKE-192s"),
  shake_192f: makeSlhDsa("SLH-DSA-SHAKE-192f"),
  shake_256s: makeSlhDsa("SLH-DSA-SHAKE-256s"),
  shake_256f: makeSlhDsa("SLH-DSA-SHAKE-256f"),
};
