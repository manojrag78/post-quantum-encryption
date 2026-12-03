//! Security validation, negative input, and downgrade-resistance tests for `QuantumShield`.

use quantumshield_pqc::hybrid::{
    self, EncryptOptions, HybridAead, RecipientPublicKey, RecipientSecretKey,
};
use quantumshield_pqc::ml_dsa::{self, MlDsa44, MlDsa65, MlDsa87};
use quantumshield_pqc::ml_kem::{self, MlKem1024, MlKem512, MlKem768};
use std::io::Cursor;

#[test]
fn ml_kem_rejects_non_canonical_modulus_public_key() {
    // FIPS 203 requires 12-bit coefficients < q = 3329.
    // All-0xFF bytes encode coefficients = 4095 >= 3329 and must be rejected.
    let invalid_512 = vec![0xFFu8; ml_kem::PublicKey::<MlKem512>::byte_len()];
    assert!(ml_kem::PublicKey::<MlKem512>::from_bytes(&invalid_512).is_err());

    let invalid_768 = vec![0xFFu8; ml_kem::PublicKey::<MlKem768>::byte_len()];
    assert!(ml_kem::PublicKey::<MlKem768>::from_bytes(&invalid_768).is_err());

    let invalid_1024 = vec![0xFFu8; ml_kem::PublicKey::<MlKem1024>::byte_len()];
    assert!(ml_kem::PublicKey::<MlKem1024>::from_bytes(&invalid_1024).is_err());
}

#[test]
fn ml_dsa_rejects_cross_parameter_keys_and_signatures() {
    let (pk44, sk44) = ml_dsa::generate_keypair::<MlDsa44>().unwrap();
    let (pk65, _) = ml_dsa::generate_keypair::<MlDsa65>().unwrap();
    let (_, sk87) = ml_dsa::generate_keypair::<MlDsa87>().unwrap();

    assert!(ml_dsa::PublicKey::<MlDsa65>::from_bytes(&pk44.to_bytes()).is_err());
    assert!(ml_dsa::PublicKey::<MlDsa87>::from_bytes(&pk65.to_bytes()).is_err());

    let sig44 = ml_dsa::sign(&sk44, b"test").unwrap();
    assert!(ml_dsa::Signature::<MlDsa65>::from_bytes(&sig44.to_bytes()).is_err());

    let sig87 = ml_dsa::sign(&sk87, b"test").unwrap();
    assert!(ml_dsa::Signature::<MlDsa44>::from_bytes(&sig87.to_bytes()).is_err());
}

#[test]
fn hybrid_rejects_cross_kem_key_and_header_mutations() {
    let (pk768, _) = ml_kem::generate_keypair::<MlKem768>().unwrap();
    let (_, sk512) = ml_kem::generate_keypair::<MlKem512>().unwrap();
    let (_, sk768) = ml_kem::generate_keypair::<MlKem768>().unwrap();

    let rec_pk = RecipientPublicKey::MlKem768(pk768);
    let rec_sk_wrong = RecipientSecretKey::MlKem512(sk512);
    let rec_sk_right = RecipientSecretKey::MlKem768(sk768);

    let env = hybrid::encrypt(
        &rec_pk,
        b"classified",
        &EncryptOptions {
            aead: HybridAead::Aes256Gcm,
            key_id: Some(b"k1"),
            aad: b"aad",
        },
    )
    .unwrap();

    // Cross-KEM secret key must fail
    assert!(hybrid::decrypt(&rec_sk_wrong, &env, b"aad").is_err());

    // Wrong magic
    let mut bad_magic = env.clone();
    bad_magic[0] ^= 0x01;
    assert!(hybrid::decrypt(&rec_sk_right, &bad_magic, b"aad").is_err());

    // Wrong version
    let mut bad_ver = env.clone();
    bad_ver[4] = 0x02;
    assert!(hybrid::decrypt(&rec_sk_right, &bad_ver, b"aad").is_err());

    // Unknown flags
    let mut bad_flags = env.clone();
    bad_flags[7] |= 0x80;
    assert!(hybrid::decrypt(&rec_sk_right, &bad_flags, b"aad").is_err());

    // Truncated envelope
    for len in [0, 4, 8, 20, env.len() - 1] {
        assert!(hybrid::decrypt(&rec_sk_right, &env[..len], b"aad").is_err());
    }
}

#[test]
fn hybrid_stream_rejects_chunk_swap_and_duplication() {
    let (pk768, sk768) = ml_kem::generate_keypair::<MlKem768>().unwrap();
    let recipient_pub = RecipientPublicKey::MlKem768(pk768);
    let recipient_sec = RecipientSecretKey::MlKem768(sk768);

    let plaintext: Vec<u8> = (0u8..128).collect();
    let mut stream = Vec::new();
    hybrid::encrypt_stream(
        &recipient_pub,
        Cursor::new(&plaintext),
        &mut stream,
        32,
        &EncryptOptions::default(),
    )
    .unwrap();

    // Find header end: magic(4)+ver(1)+kem(1)+aead(1)+flags(1)+ct_len(2)+ct(1088)+nonce(12) = 1110
    let header_len = 8 + 2 + 1088 + 12;
    // Chunk 0 frame: flag(1) + len(4) + (32 + 16) = 53 bytes
    let chunk_frame_len = 5 + 32 + 16;
    let c0_start = header_len;
    let c1_start = header_len + chunk_frame_len;
    let c2_start = c1_start + chunk_frame_len;

    // Swap chunk 0 and chunk 1 -> must fail authentication
    let mut swapped = stream.clone();
    let (left, right) = swapped.split_at_mut(c1_start);
    left[c0_start..c1_start].swap_with_slice(&mut right[..chunk_frame_len]);
    let mut out = Vec::new();
    assert!(hybrid::decrypt_stream(&recipient_sec, Cursor::new(&swapped), &mut out, &[]).is_err());

    // Duplicate chunk 0 -> must fail authentication
    let mut duplicated = Vec::new();
    duplicated.extend_from_slice(&stream[..c1_start]);
    duplicated.extend_from_slice(&stream[c0_start..c1_start]);
    duplicated.extend_from_slice(&stream[c2_start..]);
    let mut out2 = Vec::new();
    assert!(
        hybrid::decrypt_stream(&recipient_sec, Cursor::new(&duplicated), &mut out2, &[]).is_err()
    );
}
