import type { MlKemAlgorithm } from "./ml-kem.mjs";

export type HybridAeadAlgorithm = "AES-256-GCM" | "ChaCha20-Poly1305";

export interface HybridEncryptOptions {
  algorithm?: MlKemAlgorithm;
  aead?: HybridAeadAlgorithm;
  plaintext: Uint8Array | string;
  recipientPublicKey: Uint8Array;
  keyId?: Uint8Array | string;
  aad?: Uint8Array | string;
}

export interface HybridDecryptOptions {
  algorithm?: MlKemAlgorithm;
  ciphertext: Uint8Array;
  recipientPrivateKey: Uint8Array;
  aad?: Uint8Array | string;
}

export interface HybridDecryptResult {
  plaintext: Uint8Array;
  version: number;
  kem: MlKemAlgorithm;
  aead: HybridAeadAlgorithm;
  keyId?: Uint8Array;
}

export declare function encrypt(options: HybridEncryptOptions): Promise<Uint8Array>;
export declare function decrypt(options: HybridDecryptOptions): Promise<HybridDecryptResult>;
