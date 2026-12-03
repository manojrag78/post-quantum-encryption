import { requireFeature, toBytes } from "./native.mjs";

export const aesGcm = {
  encrypt(key, nonce, plaintext, aad) {
    return requireFeature("aes-gcm").aes256GcmEncrypt(
      key,
      nonce,
      toBytes(plaintext),
      aad === undefined ? undefined : toBytes(aad)
    );
  },
  decrypt(key, nonce, ciphertext, aad) {
    return requireFeature("aes-gcm").aes256GcmDecrypt(
      key,
      nonce,
      ciphertext,
      aad === undefined ? undefined : toBytes(aad)
    );
  },
};

export const chacha20Poly1305 = {
  encrypt(key, nonce, plaintext, aad) {
    return requireFeature("chacha20-poly1305").chacha20Poly1305Encrypt(
      key,
      nonce,
      toBytes(plaintext),
      aad === undefined ? undefined : toBytes(aad)
    );
  },
  decrypt(key, nonce, ciphertext, aad) {
    return requireFeature("chacha20-poly1305").chacha20Poly1305Decrypt(
      key,
      nonce,
      ciphertext,
      aad === undefined ? undefined : toBytes(aad)
    );
  },
};
