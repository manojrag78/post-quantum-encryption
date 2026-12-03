import { loadNative, zeroize } from "./native.mjs";

export * from "./ml-kem.mjs";
export * from "./ml-dsa.mjs";
export * from "./slh-dsa.mjs";
export * from "./encryption.mjs";
export * from "./hash.mjs";
export * from "./symmetric.mjs";
export { zeroize };

export function supportedFeatures() {
  return loadNative().supportedFeatures();
}
