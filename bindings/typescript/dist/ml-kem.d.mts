export type MlKemAlgorithm = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";

export interface MlKemKeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface MlKemEncapsulation {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
}

export interface MlKemInstance {
  readonly algorithm: MlKemAlgorithm;
  generateKeyPair(): Promise<MlKemKeyPair>;
  encapsulate(publicKey: Uint8Array): Promise<MlKemEncapsulation>;
  decapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array>;
  derivePublicKey(privateKey: Uint8Array): Uint8Array;
}

export declare const mlKem512: MlKemInstance;
export declare const mlKem768: MlKemInstance;
export declare const mlKem1024: MlKemInstance;
