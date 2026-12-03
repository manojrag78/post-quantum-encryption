#ifndef QUANTUMSHIELD_PQC_H
#define QUANTUMSHIELD_PQC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Algorithm IDs for ML-KEM */
#define QSHIELD_ML_KEM_512  1
#define QSHIELD_ML_KEM_768  2
#define QSHIELD_ML_KEM_1024 3

/* Algorithm IDs for AEAD */
#define QSHIELD_AEAD_AES_256_GCM       1
#define QSHIELD_AEAD_CHACHA20_POLY1305 2

/* Algorithm IDs for ML-DSA */
#define QSHIELD_ML_DSA_44 1
#define QSHIELD_ML_DSA_65 2
#define QSHIELD_ML_DSA_87 3

void qshield_free_bytes(uint8_t *ptr, size_t len);

int32_t qshield_ml_kem_generate_keypair(
    uint8_t alg,
    uint8_t **pk_out, size_t *pk_len,
    uint8_t **sk_out, size_t *sk_len
);

int32_t qshield_hybrid_encrypt(
    uint8_t kem_alg,
    uint8_t aead_alg,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *pt, size_t pt_len,
    const uint8_t *key_id, size_t key_id_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t **out, size_t *out_len
);

int32_t qshield_hybrid_decrypt(
    uint8_t kem_alg,
    const uint8_t *sk, size_t sk_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t **out, size_t *out_len
);

int32_t qshield_ml_dsa_generate_keypair(
    uint8_t alg,
    uint8_t **pk_out, size_t *pk_len,
    uint8_t **sk_out, size_t *sk_len
);

int32_t qshield_ml_dsa_sign(
    uint8_t alg,
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t **out, size_t *out_len
);

int32_t qshield_ml_dsa_verify(
    uint8_t alg,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len,
    const uint8_t *ctx, size_t ctx_len
);

int32_t qshield_aes_gcm_encrypt(
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *pt, size_t pt_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t **out, size_t *out_len
);

int32_t qshield_aes_gcm_decrypt(
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t **out, size_t *out_len
);

#ifdef __cplusplus
}
#endif

#endif
