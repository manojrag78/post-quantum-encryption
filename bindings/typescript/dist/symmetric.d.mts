export interface AeadCipher {
  encrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array | string,
    aad?: Uint8Array | string
  ): Uint8Array;
  decrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    aad?: Uint8Array | string
  ): Uint8Array;
}

export declare const aesGcm: AeadCipher;
export declare const chacha20Poly1305: AeadCipher;
