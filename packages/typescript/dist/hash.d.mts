export declare const sha2: {
  sha256(data: Uint8Array | string): Uint8Array;
  sha384(data: Uint8Array | string): Uint8Array;
  sha512(data: Uint8Array | string): Uint8Array;
  hkdfSha256(
    ikm: Uint8Array | string,
    outLen: number,
    salt?: Uint8Array | string,
    info?: Uint8Array | string
  ): Uint8Array;
};

export declare const sha3: {
  sha3_256(data: Uint8Array | string): Uint8Array;
  sha3_512(data: Uint8Array | string): Uint8Array;
  shake128(data: Uint8Array | string, outLen: number): Uint8Array;
  shake256(data: Uint8Array | string, outLen: number): Uint8Array;
};
