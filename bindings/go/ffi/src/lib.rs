//! C-ABI FFI bridge for `QuantumShield` (used by Go `cgo` and C/C++).

#![allow(clippy::similar_names, clippy::missing_safety_doc)]

use core::slice;
use quantumshield_pqc::hybrid::{
    self, EncryptOptions, HybridAead, HybridKem, RecipientPublicKey, RecipientSecretKey,
};
use quantumshield_pqc::ml_dsa::{self, MlDsa44, MlDsa65, MlDsa87};
use quantumshield_pqc::ml_kem::{self, MlKem1024, MlKem512, MlKem768};
use quantumshield_pqc::symmetric;

const OK: i32 = 0;
const ERR_INVALID_ARG: i32 = -1;
const ERR_CRYPTO: i32 = -2;

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

unsafe fn write_vec(data: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) {
    let mut boxed = data.into_boxed_slice();
    unsafe {
        *out_len = boxed.len();
        *out_ptr = boxed.as_mut_ptr();
    }
    core::mem::forget(boxed);
}

/// Free a byte buffer previously allocated by `QuantumShield` FFI functions.
#[no_mangle]
pub unsafe extern "C" fn qshield_free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        let slice_ptr = core::ptr::slice_from_raw_parts_mut(ptr, len);
        let mut boxed = Box::from_raw(slice_ptr);
        for b in &mut *boxed {
            core::ptr::write_volatile(b, 0);
        }
    }
}

/// Generate an ML-KEM keypair (`1=512`, `2=768`, `3=1024`).
#[no_mangle]
pub unsafe extern "C" fn qshield_ml_kem_generate_keypair(
    alg: u8,
    pk_out: *mut *mut u8,
    pk_len: *mut usize,
    sk_out: *mut *mut u8,
    sk_len: *mut usize,
) -> i32 {
    if pk_out.is_null() || pk_len.is_null() || sk_out.is_null() || sk_len.is_null() {
        return ERR_INVALID_ARG;
    }
    let res: Result<(Vec<u8>, Vec<u8>), i32> = match alg {
        1 => ml_kem::generate_keypair::<MlKem512>()
            .and_then(|(pk, sk)| Ok((pk.to_bytes(), sk.to_bytes()?.expose_secret().to_vec())))
            .map_err(|_| ERR_CRYPTO),
        2 => ml_kem::generate_keypair::<MlKem768>()
            .and_then(|(pk, sk)| Ok((pk.to_bytes(), sk.to_bytes()?.expose_secret().to_vec())))
            .map_err(|_| ERR_CRYPTO),
        3 => ml_kem::generate_keypair::<MlKem1024>()
            .and_then(|(pk, sk)| Ok((pk.to_bytes(), sk.to_bytes()?.expose_secret().to_vec())))
            .map_err(|_| ERR_CRYPTO),
        _ => Err(ERR_INVALID_ARG),
    };
    match res {
        Ok((pk, sk)) => {
            unsafe {
                write_vec(pk, pk_out, pk_len);
                write_vec(sk, sk_out, sk_len);
            }
            OK
        }
        Err(code) => code,
    }
}

/// Encrypt plaintext using hybrid ML-KEM + AEAD (`QSHD` envelope).
#[no_mangle]
pub unsafe extern "C" fn qshield_hybrid_encrypt(
    kem_alg: u8,
    aead_alg: u8,
    pk: *const u8,
    pk_len: usize,
    pt: *const u8,
    pt_len: usize,
    key_id: *const u8,
    key_id_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return ERR_INVALID_ARG;
    }
    let kem = match kem_alg {
        1 => HybridKem::MlKem512,
        2 => HybridKem::MlKem768,
        3 => HybridKem::MlKem1024,
        _ => return ERR_INVALID_ARG,
    };
    let aead = match aead_alg {
        1 => HybridAead::Aes256Gcm,
        2 => HybridAead::ChaCha20Poly1305,
        _ => return ERR_INVALID_ARG,
    };

    let pk_bytes = unsafe { slice_from_raw(pk, pk_len) };
    let pt_bytes = unsafe { slice_from_raw(pt, pt_len) };
    let kid_slice = unsafe { slice_from_raw(key_id, key_id_len) };
    let aad_bytes = unsafe { slice_from_raw(aad, aad_len) };

    let Ok(recipient) = RecipientPublicKey::from_bytes(kem, pk_bytes) else {
        return ERR_INVALID_ARG;
    };
    let opts = EncryptOptions {
        aead,
        key_id: if kid_slice.is_empty() {
            None
        } else {
            Some(kid_slice)
        },
        aad: aad_bytes,
    };
    match hybrid::encrypt(&recipient, pt_bytes, &opts) {
        Ok(env) => {
            unsafe { write_vec(env, out, out_len) };
            OK
        }
        Err(_) => ERR_CRYPTO,
    }
}

/// Decrypt a `QSHD` hybrid ciphertext envelope.
#[no_mangle]
pub unsafe extern "C" fn qshield_hybrid_decrypt(
    kem_alg: u8,
    sk: *const u8,
    sk_len: usize,
    ct: *const u8,
    ct_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return ERR_INVALID_ARG;
    }
    let kem = match kem_alg {
        1 => HybridKem::MlKem512,
        2 => HybridKem::MlKem768,
        3 => HybridKem::MlKem1024,
        _ => return ERR_INVALID_ARG,
    };
    let sk_bytes = unsafe { slice_from_raw(sk, sk_len) };
    let ct_bytes = unsafe { slice_from_raw(ct, ct_len) };
    let aad_bytes = unsafe { slice_from_raw(aad, aad_len) };

    let Ok(recipient_sk) = RecipientSecretKey::from_bytes(kem, sk_bytes) else {
        return ERR_INVALID_ARG;
    };
    match hybrid::decrypt(&recipient_sk, ct_bytes, aad_bytes) {
        Ok((pt, _meta)) => {
            unsafe { write_vec(pt.expose_secret().to_vec(), out, out_len) };
            OK
        }
        Err(_) => ERR_CRYPTO,
    }
}

/// Generate an ML-DSA keypair (`1=44`, `2=65`, `3=87`).
#[no_mangle]
pub unsafe extern "C" fn qshield_ml_dsa_generate_keypair(
    alg: u8,
    pk_out: *mut *mut u8,
    pk_len: *mut usize,
    sk_out: *mut *mut u8,
    sk_len: *mut usize,
) -> i32 {
    if pk_out.is_null() || pk_len.is_null() || sk_out.is_null() || sk_len.is_null() {
        return ERR_INVALID_ARG;
    }
    let res: Result<(Vec<u8>, Vec<u8>), i32> = match alg {
        1 => ml_dsa::generate_keypair::<MlDsa44>()
            .map(|(pk, sk)| (pk.to_bytes(), sk.to_bytes().expose_secret().to_vec()))
            .map_err(|_| ERR_CRYPTO),
        2 => ml_dsa::generate_keypair::<MlDsa65>()
            .map(|(pk, sk)| (pk.to_bytes(), sk.to_bytes().expose_secret().to_vec()))
            .map_err(|_| ERR_CRYPTO),
        3 => ml_dsa::generate_keypair::<MlDsa87>()
            .map(|(pk, sk)| (pk.to_bytes(), sk.to_bytes().expose_secret().to_vec()))
            .map_err(|_| ERR_CRYPTO),
        _ => Err(ERR_INVALID_ARG),
    };
    match res {
        Ok((pk, sk)) => {
            unsafe {
                write_vec(pk, pk_out, pk_len);
                write_vec(sk, sk_out, sk_len);
            }
            OK
        }
        Err(code) => code,
    }
}

/// Sign a message with ML-DSA (`1=44`, `2=65`, `3=87`).
#[no_mangle]
pub unsafe extern "C" fn qshield_ml_dsa_sign(
    alg: u8,
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return ERR_INVALID_ARG;
    }
    let sk_bytes = unsafe { slice_from_raw(sk, sk_len) };
    let msg_bytes = unsafe { slice_from_raw(msg, msg_len) };
    let ctx_bytes = unsafe { slice_from_raw(ctx, ctx_len) };

    let res: Result<Vec<u8>, i32> = match alg {
        1 => ml_dsa::SecretKey::<MlDsa44>::from_bytes(sk_bytes)
            .and_then(|s| ml_dsa::sign_with_context(&s, msg_bytes, ctx_bytes))
            .map(|sig| sig.to_bytes())
            .map_err(|_| ERR_CRYPTO),
        2 => ml_dsa::SecretKey::<MlDsa65>::from_bytes(sk_bytes)
            .and_then(|s| ml_dsa::sign_with_context(&s, msg_bytes, ctx_bytes))
            .map(|sig| sig.to_bytes())
            .map_err(|_| ERR_CRYPTO),
        3 => ml_dsa::SecretKey::<MlDsa87>::from_bytes(sk_bytes)
            .and_then(|s| ml_dsa::sign_with_context(&s, msg_bytes, ctx_bytes))
            .map(|sig| sig.to_bytes())
            .map_err(|_| ERR_CRYPTO),
        _ => Err(ERR_INVALID_ARG),
    };
    match res {
        Ok(sig) => {
            unsafe { write_vec(sig, out, out_len) };
            OK
        }
        Err(code) => code,
    }
}

/// Verify an ML-DSA signature (`1` = valid, `0` = invalid, `< 0` = error).
#[no_mangle]
pub unsafe extern "C" fn qshield_ml_dsa_verify(
    alg: u8,
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
    ctx: *const u8,
    ctx_len: usize,
) -> i32 {
    let pk_bytes = unsafe { slice_from_raw(pk, pk_len) };
    let msg_bytes = unsafe { slice_from_raw(msg, msg_len) };
    let sig_bytes = unsafe { slice_from_raw(sig, sig_len) };
    let ctx_bytes = unsafe { slice_from_raw(ctx, ctx_len) };

    let valid = match alg {
        1 => {
            let Ok(p) = ml_dsa::PublicKey::<MlDsa44>::from_bytes(pk_bytes) else {
                return 0;
            };
            let Ok(s) = ml_dsa::Signature::<MlDsa44>::from_bytes(sig_bytes) else {
                return 0;
            };
            ml_dsa::verify_with_context(&p, msg_bytes, ctx_bytes, &s)
        }
        2 => {
            let Ok(p) = ml_dsa::PublicKey::<MlDsa65>::from_bytes(pk_bytes) else {
                return 0;
            };
            let Ok(s) = ml_dsa::Signature::<MlDsa65>::from_bytes(sig_bytes) else {
                return 0;
            };
            ml_dsa::verify_with_context(&p, msg_bytes, ctx_bytes, &s)
        }
        3 => {
            let Ok(p) = ml_dsa::PublicKey::<MlDsa87>::from_bytes(pk_bytes) else {
                return 0;
            };
            let Ok(s) = ml_dsa::Signature::<MlDsa87>::from_bytes(sig_bytes) else {
                return 0;
            };
            ml_dsa::verify_with_context(&p, msg_bytes, ctx_bytes, &s)
        }
        _ => return ERR_INVALID_ARG,
    };
    i32::from(valid)
}

/// Encrypt with AES-256-GCM (32-byte key, 12-byte nonce).
#[no_mangle]
pub unsafe extern "C" fn qshield_aes_gcm_encrypt(
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    pt: *const u8,
    pt_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return ERR_INVALID_ARG;
    }
    let Ok(k): Result<&[u8; 32], _> = unsafe { slice_from_raw(key, key_len) }.try_into() else {
        return ERR_INVALID_ARG;
    };
    let Ok(n): Result<&[u8; 12], _> = unsafe { slice_from_raw(nonce, nonce_len) }.try_into() else {
        return ERR_INVALID_ARG;
    };
    let pt_bytes = unsafe { slice_from_raw(pt, pt_len) };
    let aad_bytes = unsafe { slice_from_raw(aad, aad_len) };
    match symmetric::aes_256_gcm::encrypt(k, n, pt_bytes, aad_bytes) {
        Ok(ct) => {
            unsafe { write_vec(ct, out, out_len) };
            OK
        }
        Err(_) => ERR_CRYPTO,
    }
}

/// Decrypt with AES-256-GCM (32-byte key, 12-byte nonce).
#[no_mangle]
pub unsafe extern "C" fn qshield_aes_gcm_decrypt(
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ct: *const u8,
    ct_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() {
        return ERR_INVALID_ARG;
    }
    let Ok(k): Result<&[u8; 32], _> = unsafe { slice_from_raw(key, key_len) }.try_into() else {
        return ERR_INVALID_ARG;
    };
    let Ok(n): Result<&[u8; 12], _> = unsafe { slice_from_raw(nonce, nonce_len) }.try_into() else {
        return ERR_INVALID_ARG;
    };
    let ct_bytes = unsafe { slice_from_raw(ct, ct_len) };
    let aad_bytes = unsafe { slice_from_raw(aad, aad_len) };
    match symmetric::aes_256_gcm::decrypt(k, n, ct_bytes, aad_bytes) {
        Ok(pt) => {
            unsafe { write_vec(pt.expose_secret().to_vec(), out, out_len) };
            OK
        }
        Err(_) => ERR_CRYPTO,
    }
}
