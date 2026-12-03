//! Basic `QuantumShield` Rust example demonstrating ML-KEM-768, ML-DSA-65,
//! and Hybrid Encryption.

use quantumshield_pqc::hybrid::{self, EncryptOptions, HybridAead, RecipientPublicKey, RecipientSecretKey};
use quantumshield_pqc::ml_dsa::{self, MlDsa65};
use quantumshield_pqc::ml_kem::{self, MlKem768};

fn main() -> quantumshield_pqc::Result<()> {
    // 1. ML-KEM-768 key exchange
    let (kem_pk, kem_sk) = ml_kem::generate_keypair::<MlKem768>()?;
    let (ct, ss_sender) = ml_kem::encapsulate(&kem_pk)?;
    let ss_recipient = ml_kem::decapsulate(&kem_sk, &ct)?;
    assert!(ss_sender.ct_eq(&ss_recipient));

    // 2. Hybrid Encryption (ML-KEM-768 + HKDF-SHA256 + AES-256-GCM)
    let rec_pk = RecipientPublicKey::MlKem768(kem_pk);
    let rec_sk = RecipientSecretKey::MlKem768(kem_sk);
    let envelope = hybrid::encrypt(
        &rec_pk,
        b"Confidential QuantumShield payload",
        &EncryptOptions {
            aead: HybridAead::Aes256Gcm,
            key_id: Some(b"key-1"),
            aad: b"example-aad",
        },
    )?;
    let (plaintext, meta) = hybrid::decrypt(&rec_sk, &envelope, b"example-aad")?;
    assert_eq!(plaintext.expose_secret(), b"Confidential QuantumShield payload");
    println!("Decrypted with {:?} / {:?}", meta.kem, meta.aead);

    // 3. ML-DSA-65 signature
    let (dsa_pk, dsa_sk) = ml_dsa::generate_keypair::<MlDsa65>()?;
    let sig = ml_dsa::sign(&dsa_sk, b"Signed document")?;
    assert!(ml_dsa::verify(&dsa_pk, b"Signed document", &sig));
    Ok(())
}
