export type MlDsaAlgorithm = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

export interface MlDsaKeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface MlDsaInstance {
  readonly algorithm: MlDsaAlgorithm;
  generateKeyPair(): Promise<MlDsaKeyPair>;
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

export declare const mlDsa44: MlDsaInstance;
export declare const mlDsa65: MlDsaInstance;
export declare const mlDsa87: MlDsaInstance;
