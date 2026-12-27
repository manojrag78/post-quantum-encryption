//! Authenticated Encryption with Associated Data (AEAD) primitives for `QuantumShield`.
//!
//! Supports AES-256-GCM (`aes-gcm` feature) and ChaCha20-Poly1305
//! (`chacha20-poly1305` feature). Hybrid envelope formatting is implemented in
//! `quantumshield_pqc::hybrid`.

pub use quantumshield_pqc_core::{Error, Result};

#[cfg(any(feature = "aes-gcm", feature = "chacha20-poly1305"))]
mod aead_common {
    use aes_gcm_or_chacha_core::Aead;
    use quantumshield_pqc_core::{rng, Error, Result, SecretVec};

    /// Standard 96-bit nonce length for AES-256-GCM and ChaCha20-Poly1305.
    pub const NONCE_LEN: usize = 12;
    /// Standard 256-bit key length for AES-256-GCM and ChaCha20-Poly1305.
    pub const KEY_LEN: usize = 32;

    #[cfg(feature = "aes-gcm")]
    use aes_gcm::aead as aes_gcm_or_chacha_core;
    #[cfg(all(not(feature = "aes-gcm"), feature = "chacha20-poly1305"))]
    use chacha20poly1305::aead as aes_gcm_or_chacha_core;

    pub(crate) fn encrypt_with_cipher<C: Aead>(
        cipher: &C,
        nonce: &aes_gcm_or_chacha_core::Nonce<C>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        cipher
            .encrypt(
                nonce,
                aes_gcm_or_chacha_core::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::AeadFailure)
    }

    pub(crate) fn decrypt_with_cipher<C: Aead>(
        cipher: &C,
        nonce: &aes_gcm_or_chacha_core::Nonce<C>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<SecretVec> {
        let pt = cipher
            .decrypt(
                nonce,
                aes_gcm_or_chacha_core::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::AeadFailure)?;
        Ok(SecretVec::from_vec(pt))
    }

    pub(crate) fn random_nonce() -> Result<[u8; NONCE_LEN]> {
        rng::random_array::<NONCE_LEN>()
    }
}

#[cfg(any(feature = "aes-gcm", feature = "chacha20-poly1305"))]
pub use aead_common::{KEY_LEN, NONCE_LEN};

#[cfg(feature = "aes-gcm")]
pub mod aes_256_gcm {
    //! AES-256-GCM AEAD operations.

    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use quantumshield_pqc_core::{Result, SecretVec};

    use crate::aead_common::{
        decrypt_with_cipher, encrypt_with_cipher, random_nonce, KEY_LEN, NONCE_LEN,
    };

    /// Encrypt `plaintext` with AES-256-GCM using explicit `key`, `nonce`, and `aad`.
    ///
    /// # Errors
    /// Returns [`quantumshield_pqc_core::Error::AeadFailure`] if encryption fails.
    pub fn encrypt(
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new(key.into());
        encrypt_with_cipher(&cipher, Nonce::from_slice(nonce), plaintext, aad)
    }

    /// Decrypt `ciphertext` with AES-256-GCM using explicit `key`, `nonce`, and `aad`.
    ///
    /// # Errors
    /// Returns [`quantumshield_pqc_core::Error::AeadFailure`] if authentication fails.
    pub fn decrypt(
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<SecretVec> {
        let cipher = Aes256Gcm::new(key.into());
        decrypt_with_cipher(&cipher, Nonce::from_slice(nonce), ciphertext, aad)
    }

    /// Encrypt `plaintext` with AES-256-GCM using a freshly generated 96-bit OS CSPRNG nonce.
    ///
    /// # Errors
    /// Returns [`quantumshield_pqc_core::Error::RngFailure`] or [`quantumshield_pqc_core::Error::AeadFailure`].
    pub fn seal_random_nonce(
        key: &[u8; KEY_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
        let nonce = random_nonce()?;
        let ct = encrypt(key, &nonce, plaintext, aad)?;
        Ok((nonce, ct))
    }
}

#[cfg(feature = "chacha20-poly1305")]
pub mod chacha20_poly1305_impl {
    //! ChaCha20-Poly1305 AEAD operations.

    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
    use quantumshield_pqc_core::{Result, SecretVec};

    use crate::aead_common::{
        decrypt_with_cipher, encrypt_with_cipher, random_nonce, KEY_LEN, NONCE_LEN,
    };

    /// Encrypt `plaintext` with ChaCha20-Poly1305 using explicit `key`, `nonce`, and `aad`.
    ///
    /// # Errors
    /// Returns [`quantumshield_pqc_core::Error::AeadFailure`] if encryption fails.
    pub fn encrypt(
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(key.into());
        encrypt_with_cipher(&cipher, Nonce::from_slice(nonce), plaintext, aad)
    }

    /// Decrypt `ciphertext` with ChaCha20-Poly1305 using explicit `key`, `nonce`, and `aad`.
    ///
    /// # Errors
    /// Returns [`quantumshield_pqc_core::Error::AeadFailure`] if authentication fails.
    pub fn decrypt(
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<SecretVec> {
        let cipher = ChaCha20Poly1305::new(key.into());
        decrypt_with_cipher(&cipher, Nonce::from_slice(nonce), ciphertext, aad)
    }

    /// Encrypt `plaintext` with ChaCha20-Poly1305 using a freshly generated 96-bit OS CSPRNG nonce.
    ///
    /// # Errors
    /// Returns [`quantumshield_pqc_core::Error::RngFailure`] or [`quantumshield_pqc_core::Error::AeadFailure`].
    pub fn seal_random_nonce(
        key: &[u8; KEY_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
        let nonce = random_nonce()?;
        let ct = encrypt(key, &nonce, plaintext, aad)?;
        Ok((nonce, ct))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "aes-gcm")]
    #[test]
    fn aes_256_gcm_roundtrip_and_tamper() {
        let key = [0x42u8; 32];
        let aad = b"quantumshield-pqc-aad";
        let pt = b"post-quantum secret payload";
        let (nonce, mut ct) = crate::aes_256_gcm::seal_random_nonce(&key, pt, aad).unwrap();
        let dec = crate::aes_256_gcm::decrypt(&key, &nonce, &ct, aad).unwrap();
        assert_eq!(dec.expose_secret(), pt);

        // Wrong AAD must fail
        assert!(crate::aes_256_gcm::decrypt(&key, &nonce, &ct, b"wrong-aad").is_err());

        // Tampered ciphertext must fail
        ct[0] ^= 0x01;
        assert!(crate::aes_256_gcm::decrypt(&key, &nonce, &ct, aad).is_err());
    }

    #[cfg(feature = "chacha20-poly1305")]
    #[test]
    fn chacha20_poly1305_roundtrip_and_tamper() {
        let key = [0x24u8; 32];
        let aad = b"quantumshield-pqc-aad";
        let pt = b"post-quantum secret payload";
        let (nonce, mut ct) =
            crate::chacha20_poly1305_impl::seal_random_nonce(&key, pt, aad).unwrap();
        let dec = crate::chacha20_poly1305_impl::decrypt(&key, &nonce, &ct, aad).unwrap();
        assert_eq!(dec.expose_secret(), pt);

        // Wrong AAD must fail
        assert!(crate::chacha20_poly1305_impl::decrypt(&key, &nonce, &ct, b"wrong-aad").is_err());

        // Tampered ciphertext must fail
        ct[0] ^= 0x01;
        assert!(crate::chacha20_poly1305_impl::decrypt(&key, &nonce, &ct, aad).is_err());
    }
}
