export type SlhDsaAlgorithm =
  | "SLH-DSA-SHA2-128s"
  | "SLH-DSA-SHA2-128f"
  | "SLH-DSA-SHA2-192s"
  | "SLH-DSA-SHA2-192f"
  | "SLH-DSA-SHA2-256s"
  | "SLH-DSA-SHA2-256f"
  | "SLH-DSA-SHAKE-128s"
  | "SLH-DSA-SHAKE-128f"
  | "SLH-DSA-SHAKE-192s"
  | "SLH-DSA-SHAKE-192f"
  | "SLH-DSA-SHAKE-256s"
  | "SLH-DSA-SHAKE-256f";

export interface SlhDsaKeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface SlhDsaInstance {
  readonly algorithm: SlhDsaAlgorithm;
  generateKeyPair(): Promise<SlhDsaKeyPair>;
  sign(
    privateKey: Uint8Array,
    message: Uint8Array | string,
    context?: Uint8Array | string
  ): Promise<Uint8Array>;
  verify(
    publicKey: Uint8Array,
    message: Uint8Array | string,
    signature: Uint8Array,
    context?: Uint8Array | string
  ): Promise<boolean>;
}

export declare const slhDsa: {
  readonly sha2_128s: SlhDsaInstance;
  readonly sha2_128f: SlhDsaInstance;
  readonly sha2_192s: SlhDsaInstance;
  readonly sha2_192f: SlhDsaInstance;
  readonly sha2_256s: SlhDsaInstance;
  readonly sha2_256f: SlhDsaInstance;
  readonly shake_128s: SlhDsaInstance;
  readonly shake_128f: SlhDsaInstance;
  readonly shake_192s: SlhDsaInstance;
  readonly shake_192f: SlhDsaInstance;
  readonly shake_256s: SlhDsaInstance;
  readonly shake_256f: SlhDsaInstance;
};
