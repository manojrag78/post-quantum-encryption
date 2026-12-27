//! Cryptographic hash functions, extendable-output functions (XOFs), and
//! HKDF key derivation for `QuantumShield`.

pub use quantumshield_pqc_core::{Error, Result};

#[cfg(feature = "sha2")]
pub mod sha2_impl {
    //! SHA-2 (SHA-256, SHA-384, SHA-512) and RFC 5869 HKDF.

    use hkdf::Hkdf;
    use quantumshield_pqc_core::{Error, Result, SecretBytes, SecretVec};
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use zeroize::Zeroize;

    /// Compute SHA-256 digest of `data`.
    #[must_use]
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    /// Compute SHA-384 digest of `data`.
    #[must_use]
    pub fn sha384(data: &[u8]) -> [u8; 48] {
        Sha384::digest(data).into()
    }

    /// Compute SHA-512 digest of `data`.
    #[must_use]
    pub fn sha512(data: &[u8]) -> [u8; 64] {
        Sha512::digest(data).into()
    }

    /// Derive `out_len` secret bytes using HKDF-SHA256 (RFC 5869).
    ///
    /// # Errors
    /// Returns [`Error::KdfFailure`] if `out_len` exceeds `255 * 32` bytes.
    pub fn hkdf_sha256(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<SecretVec> {
        let hk = Hkdf::<Sha256>::new(salt, ikm);
        let mut okm = vec![0u8; out_len];
        if hk.expand(info, &mut okm).is_err() {
            okm.zeroize();
            return Err(Error::KdfFailure("HKDF-SHA256 output length too large"));
        }
        Ok(SecretVec::from_vec(okm))
    }

    /// Derive a fixed-size secret key using HKDF-SHA256 (RFC 5869).
    ///
    /// # Errors
    /// Returns [`Error::KdfFailure`] if `N` exceeds `255 * 32` bytes.
    pub fn hkdf_sha256_fixed<const N: usize>(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
    ) -> Result<SecretBytes<N>> {
        let hk = Hkdf::<Sha256>::new(salt, ikm);
        let mut okm = [0u8; N];
        if hk.expand(info, &mut okm).is_err() {
            okm.zeroize();
            return Err(Error::KdfFailure("HKDF-SHA256 output length too large"));
        }
        Ok(SecretBytes::from_array(okm))
    }

    /// Compute RFC 2104 HMAC-SHA256.
    #[must_use]
    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        const BLOCK_LEN: usize = 64;
        let mut key_block = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            let hashed = Sha256::digest(key);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; BLOCK_LEN];
        let mut opad = [0x5cu8; BLOCK_LEN];
        for i in 0..BLOCK_LEN {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(data);
        let inner_digest = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        let out: [u8; 32] = outer.finalize().into();

        key_block.zeroize();
        ipad.zeroize();
        opad.zeroize();
        out
    }

    /// Derive a 256-bit blind-index search key from `master_key` and `context`.
    ///
    /// # Errors
    /// Returns [`Error::KdfFailure`] if HKDF expansion fails.
    pub fn derive_blind_index_key(master_key: &[u8], context: &[u8]) -> Result<SecretBytes<32>> {
        hkdf_sha256_fixed::<32>(Some(b"QuantumShield-BlindIndex-v1"), master_key, context)
    }

    /// Compute a keyed blind-index token for exact-match search on encrypted records.
    ///
    /// Length-prefixes `field` to prevent boundary collisions between `field` and `value`.
    #[must_use]
    pub fn blind_index(search_key: &[u8; 32], field: &[u8], value: &[u8]) -> [u8; 32] {
        let field_len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        let mut input = Vec::with_capacity(4 + field.len() + value.len());
        input.extend_from_slice(&field_len.to_be_bytes());
        input.extend_from_slice(field);
        input.extend_from_slice(value);
        hmac_sha256(search_key, &input)
    }

    /// Derive `out_len` secret bytes using HKDF-SHA384 (RFC 5869).
    ///
    /// # Errors
    /// Returns [`Error::KdfFailure`] if `out_len` exceeds `255 * 48` bytes.
    pub fn hkdf_sha384(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<SecretVec> {
        let hk = Hkdf::<Sha384>::new(salt, ikm);
        let mut okm = vec![0u8; out_len];
        if hk.expand(info, &mut okm).is_err() {
            okm.zeroize();
            return Err(Error::KdfFailure("HKDF-SHA384 output length too large"));
        }
        Ok(SecretVec::from_vec(okm))
    }

    /// Derive `out_len` secret bytes using HKDF-SHA512 (RFC 5869).
    ///
    /// # Errors
    /// Returns [`Error::KdfFailure`] if `out_len` exceeds `255 * 64` bytes.
    pub fn hkdf_sha512(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<SecretVec> {
        let hk = Hkdf::<Sha512>::new(salt, ikm);
        let mut okm = vec![0u8; out_len];
        if hk.expand(info, &mut okm).is_err() {
            okm.zeroize();
            return Err(Error::KdfFailure("HKDF-SHA512 output length too large"));
        }
        Ok(SecretVec::from_vec(okm))
    }

    /// Domain-separated key derivation built on HKDF-SHA256.
    ///
    /// Encodes a length-prefixed domain separator before `context` to prevent
    /// cross-domain key confusion.
    ///
    /// # Errors
    /// Returns [`Error::KdfFailure`] if `N` exceeds `255 * 32` bytes or `domain`
    /// length exceeds `u32::MAX`.
    pub fn derive_domain_key<const N: usize>(
        domain: &[u8],
        salt: Option<&[u8]>,
        ikm: &[u8],
        context: &[u8],
    ) -> Result<SecretBytes<N>> {
        let domain_len = u32::try_from(domain.len())
            .map_err(|_| Error::KdfFailure("domain separator too long"))?;
        let mut info = Vec::with_capacity(14 + 4 + domain.len() + context.len());
        info.extend_from_slice(b"QUANTUMSHIELD-PQC-KDF-V1");
        info.extend_from_slice(&domain_len.to_le_bytes());
        info.extend_from_slice(domain);
        info.extend_from_slice(context);
        hkdf_sha256_fixed::<N>(salt, ikm, &info)
    }
}

#[cfg(feature = "sha3")]
pub mod sha3_impl {
    //! SHA-3 (SHA3-256, SHA3-512) and SHAKE (SHAKE128, SHAKE256).

    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use sha3::{Digest, Sha3_256, Sha3_512, Shake128, Shake256};

    /// Compute SHA3-256 digest of `data`.
    #[must_use]
    pub fn sha3_256(data: &[u8]) -> [u8; 32] {
        Sha3_256::digest(data).into()
    }

    /// Compute SHA3-512 digest of `data`.
    #[must_use]
    pub fn sha3_512(data: &[u8]) -> [u8; 64] {
        Sha3_512::digest(data).into()
    }

    /// Compute SHAKE128 extendable output of `out_len` bytes.
    #[must_use]
    pub fn shake128(data: &[u8], out_len: usize) -> Vec<u8> {
        let mut hasher = Shake128::default();
        hasher.update(data);
        let mut reader = hasher.finalize_xof();
        let mut out = vec![0u8; out_len];
        reader.read(&mut out);
        out
    }

    /// Compute SHAKE128 fixed-size output of `N` bytes.
    #[must_use]
    pub fn shake128_fixed<const N: usize>(data: &[u8]) -> [u8; N] {
        let mut hasher = Shake128::default();
        hasher.update(data);
        let mut reader = hasher.finalize_xof();
        let mut out = [0u8; N];
        reader.read(&mut out);
        out
    }

    /// Compute SHAKE256 extendable output of `out_len` bytes.
    #[must_use]
    pub fn shake256(data: &[u8], out_len: usize) -> Vec<u8> {
        let mut hasher = Shake256::default();
        hasher.update(data);
        let mut reader = hasher.finalize_xof();
        let mut out = vec![0u8; out_len];
        reader.read(&mut out);
        out
    }

    /// Compute SHAKE256 fixed-size output of `N` bytes.
    #[must_use]
    pub fn shake256_fixed<const N: usize>(data: &[u8]) -> [u8; N] {
        let mut hasher = Shake256::default();
        hasher.update(data);
        let mut reader = hasher.finalize_xof();
        let mut out = [0u8; N];
        reader.read(&mut out);
        out
    }
}

#[cfg(feature = "sha2")]
pub use sha2_impl::*;

#[cfg(feature = "sha3")]
pub use sha3_impl::*;

#[cfg(test)]
mod tests {
    #[cfg(feature = "sha2")]
    #[test]
    fn sha256_nist_abc() {
        let digest = crate::sha256(b"abc");
        assert_eq!(
            hex::encode(digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = crate::hkdf_sha256(Some(&salt), &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(okm.expose_secret()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[cfg(feature = "sha3")]
    #[test]
    fn sha3_256_empty() {
        let digest = crate::sha3_256(b"");
        assert_eq!(
            hex::encode(digest),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[cfg(feature = "sha3")]
    #[test]
    fn shake128_empty() {
        let out = crate::shake128(b"", 16);
        assert_eq!(hex::encode(out), "7f9c2ba4e88f827d616045507605853e");
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn blind_index_is_deterministic_and_domain_separated() {
        let k1 = crate::derive_blind_index_key(b"master-secret", b"mailbox-1").unwrap();
        let k2 = crate::derive_blind_index_key(b"master-secret", b"mailbox-2").unwrap();
        assert_ne!(k1.expose_secret(), k2.expose_secret());

        let t1 = crate::blind_index(k1.expose_secret(), b"from", b"alice@example.com");
        let t2 = crate::blind_index(k1.expose_secret(), b"from", b"alice@example.com");
        let t3 = crate::blind_index(k1.expose_secret(), b"to", b"alice@example.com");
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
    }
}
