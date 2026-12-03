import { requireFeature, toBytes } from "./native.mjs";

export const sha2 = {
  sha256(data) {
    return requireFeature("sha2").sha256(toBytes(data));
  },
  sha384(data) {
    return requireFeature("sha2").sha384(toBytes(data));
  },
  sha512(data) {
    return requireFeature("sha2").sha512(toBytes(data));
  },
  hkdfSha256(ikm, outLen, salt, info) {
    return requireFeature("sha2").hkdfSha256(
      toBytes(ikm),
      outLen,
      salt === undefined ? undefined : toBytes(salt),
      info === undefined ? undefined : toBytes(info)
    );
  },
};

export const sha3 = {
  sha3_256(data) {
    return requireFeature("sha3").sha3256(toBytes(data));
  },
  sha3_512(data) {
    return requireFeature("sha3").sha3512(toBytes(data));
  },
  shake128(data, outLen) {
    return requireFeature("sha3").shake128(toBytes(data), outLen);
  },
  shake256(data, outLen) {
    return requireFeature("sha3").shake256(toBytes(data), outLen);
  },
};
