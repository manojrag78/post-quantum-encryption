//! NIST FIPS 204 (ML-DSA) implementation for `QuantumShield`.
//!
//! Supports all three standardized parameter sets:
//! - [`MlDsa44`] (Security Category 2)
//! - [`MlDsa65`] (Security Category 3)
//! - [`MlDsa87`] (Security Category 5)
//!
//! Secret keys are zeroized on drop and redacted in `Debug`.

use core::fmt;
use ml_dsa::{
    common::typenum::Unsigned,
    signature::{
        rand_core::{TryCryptoRng, TryRng},
        Keypair,
    },
    KeyExport, KeySizeUser, MlDsaParams,
};
use quantumshield_pqc_core::{rng, Error, Result, SecretBytes};
use quantumshield_pqc_signatures::{SignatureAlgorithm, SignatureScheme};
use zeroize::ZeroizeOnDrop;

/// Length of an ML-DSA private key seed (`xi`) in bytes (FIPS 204).
pub const SEED_LEN: usize = 32;
/// Maximum allowed FIPS 204 context string length in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Adapter bridging `quantumshield_pqc_core::rng::fill_random` to `rand_core 0.10` `TryCryptoRng`.
struct QuantumShieldOsRng;

impl TryRng for QuantumShieldOsRng {
    type Error = Error;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        rng::fill_random(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        rng::fill_random(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Self::Error> {
        rng::fill_random(dest)
    }
}

impl TryCryptoRng for QuantumShieldOsRng {}

/// Marker trait linking an `QuantumShield` ML-DSA parameter set to its `ml_dsa` parameter type.
pub trait MlDsaParameterSet: Send + Sync + 'static {
    /// Underlying `ml_dsa` parameter set.
    type Inner: MlDsaParams + Send + Sync;
    /// Canonical algorithm identifier.
    const ALGORITHM: SignatureAlgorithm;
    /// Public key size in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Signature size in bytes.
    const SIGNATURE_LEN: usize;
}

macro_rules! impl_ml_dsa_param {
    ($name:ident, $inner:ty, $alg:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        pub struct $name;

        impl MlDsaParameterSet for $name {
            type Inner = $inner;
            const ALGORITHM: SignatureAlgorithm = $alg;
            const PUBLIC_KEY_LEN: usize =
                <ml_dsa::VerifyingKey<$inner> as KeySizeUser>::KeySize::USIZE;
            const SIGNATURE_LEN: usize = core::mem::size_of::<ml_dsa::EncodedSignature<$inner>>();
        }

        impl SignatureScheme for $name {
            type PublicKey = PublicKey<$name>;
            type SecretKey = SecretKey<$name>;
            type Signature = Signature<$name>;

            const ALGORITHM: SignatureAlgorithm = $alg;
            const PUBLIC_KEY_LEN: usize = <$name as MlDsaParameterSet>::PUBLIC_KEY_LEN;
            const SIGNATURE_LEN: usize = <$name as MlDsaParameterSet>::SIGNATURE_LEN;

            fn generate_keypair() -> Result<(Self::PublicKey, Self::SecretKey)> {
                generate_keypair::<$name>()
            }

            fn sign(secret_key: &Self::SecretKey, message: &[u8]) -> Result<Self::Signature> {
                sign(secret_key, message)
            }

            fn verify(
                public_key: &Self::PublicKey,
                message: &[u8],
                signature: &Self::Signature,
            ) -> bool {
                verify(public_key, message, signature)
            }
        }
    };
}

impl_ml_dsa_param!(
    MlDsa44,
    ml_dsa::MlDsa44,
    SignatureAlgorithm::MlDsa44,
    "ML-DSA-44 parameter set (NIST FIPS 204, Category 2)."
);
impl_ml_dsa_param!(
    MlDsa65,
    ml_dsa::MlDsa65,
    SignatureAlgorithm::MlDsa65,
    "ML-DSA-65 parameter set (NIST FIPS 204, Category 3)."
);
impl_ml_dsa_param!(
    MlDsa87,
    ml_dsa::MlDsa87,
    SignatureAlgorithm::MlDsa87,
    "ML-DSA-87 parameter set (NIST FIPS 204, Category 5)."
);

/// ML-DSA verifying (public) key.
pub struct PublicKey<P: MlDsaParameterSet> {
    pub(crate) inner: ml_dsa::VerifyingKey<P::Inner>,
}

impl<P: MlDsaParameterSet> Clone for PublicKey<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: MlDsaParameterSet> PartialEq for PublicKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: MlDsaParameterSet> Eq for PublicKey<P> {}

impl<P: MlDsaParameterSet> fmt::Debug for PublicKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlDsaPublicKey({}, {} bytes)",
            P::ALGORITHM.as_str(),
            P::PUBLIC_KEY_LEN
        )
    }
}

impl<P: MlDsaParameterSet> PublicKey<P> {
    /// Public key size in bytes.
    #[must_use]
    pub const fn byte_len() -> usize {
        P::PUBLIC_KEY_LEN
    }

    /// Serialize the public key to bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }

    /// Deserialize a public key from bytes, validating its exact length.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the byte length does not match.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::PUBLIC_KEY_LEN {
            return Err(Error::InvalidKey("unexpected ML-DSA public key length"));
        }
        let enc = ml_dsa::EncodedVerifyingKey::<P::Inner>::try_from(bytes)
            .map_err(|_| Error::InvalidKey("unexpected ML-DSA public key length"))?;
        Ok(Self {
            inner: ml_dsa::VerifyingKey::<P::Inner>::decode(&enc),
        })
    }
}

/// ML-DSA signing (private) key.
///
/// Zeroized on drop and redacted in `Debug`. Serialized as the 32-byte FIPS 204
/// seed (`xi`).
#[derive(ZeroizeOnDrop)]
pub struct SecretKey<P: MlDsaParameterSet> {
    pub(crate) inner: ml_dsa::SigningKey<P::Inner>,
}

impl<P: MlDsaParameterSet> fmt::Debug for SecretKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaSecretKey({}, [REDACTED])", P::ALGORITHM.as_str())
    }
}

impl<P: MlDsaParameterSet> SecretKey<P> {
    /// Derive the corresponding [`PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> PublicKey<P> {
        PublicKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// Serialize the signing key as its 32-byte FIPS 204 seed.
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes<SEED_LEN> {
        let seed = self.inner.to_seed();
        let mut raw = [0u8; SEED_LEN];
        raw.copy_from_slice(seed.as_slice());
        SecretBytes::from_array(raw)
    }

    /// Reconstruct a [`SecretKey`] from its 32-byte FIPS 204 seed.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `bytes.len() != 32`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SEED_LEN {
            return Err(Error::InvalidKey("ML-DSA private seed must be 32 bytes"));
        }
        let seed = ml_dsa::Seed::try_from(bytes)
            .map_err(|_| Error::InvalidKey("ML-DSA private seed must be 32 bytes"))?;
        Ok(Self {
            inner: ml_dsa::SigningKey::<P::Inner>::from_seed(&seed),
        })
    }
}

/// ML-DSA digital signature.
pub struct Signature<P: MlDsaParameterSet> {
    pub(crate) inner: ml_dsa::Signature<P::Inner>,
}

impl<P: MlDsaParameterSet> Clone for Signature<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: MlDsaParameterSet> PartialEq for Signature<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: MlDsaParameterSet> Eq for Signature<P> {}

impl<P: MlDsaParameterSet> fmt::Debug for Signature<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlDsaSignature({}, {} bytes)",
            P::ALGORITHM.as_str(),
            P::SIGNATURE_LEN
        )
    }
}

impl<P: MlDsaParameterSet> Signature<P> {
    /// Signature size in bytes.
    #[must_use]
    pub const fn byte_len() -> usize {
        P::SIGNATURE_LEN
    }

    /// Serialize the signature to bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.encode().to_vec()
    }

    /// Deserialize and validate a signature from bytes (FIPS 204 `sigDecode`).
    ///
    /// # Errors
    /// Returns [`Error::InvalidSignature`] if the length or encoding is invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::SIGNATURE_LEN {
            return Err(Error::InvalidSignature(
                "unexpected ML-DSA signature length",
            ));
        }
        let inner = ml_dsa::Signature::<P::Inner>::try_from(bytes)
            .map_err(|_| Error::InvalidSignature("ML-DSA signature failed FIPS 204 decode"))?;
        Ok(Self { inner })
    }
}

/// Generate an ML-DSA keypair for parameter set `P` using the OS CSPRNG.
///
/// # Errors
/// Returns [`Error::RngFailure`] if random generation fails.
pub fn generate_keypair<P: MlDsaParameterSet>() -> Result<(PublicKey<P>, SecretKey<P>)> {
    let seed_bytes = rng::random_secret::<SEED_LEN>()?;
    let sk = SecretKey::<P>::from_bytes(seed_bytes.expose_secret())?;
    let pk = sk.public_key();
    Ok((pk, sk))
}

/// Sign `message` using hedged FIPS 204 signing with an empty context string.
///
/// # Errors
/// Returns [`Error::RngFailure`] if randomness generation fails.
pub fn sign<P: MlDsaParameterSet>(
    secret_key: &SecretKey<P>,
    message: &[u8],
) -> Result<Signature<P>> {
    sign_with_context(secret_key, message, &[])
}

/// Sign `message` with an explicit FIPS 204 context string (`ctx.len() <= 255`).
///
/// # Errors
/// Returns [`Error::InvalidInput`] if `context.len() > 255`, or [`Error::RngFailure`]
/// if random generation fails.
pub fn sign_with_context<P: MlDsaParameterSet>(
    secret_key: &SecretKey<P>,
    message: &[u8],
    context: &[u8],
) -> Result<Signature<P>> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidInput("ML-DSA context exceeds 255 bytes"));
    }
    let mut os_rng = QuantumShieldOsRng;
    let inner = secret_key
        .inner
        .expanded_key()
        .sign_randomized(message, context, &mut os_rng)
        .map_err(|_| Error::RngFailure)?;
    Ok(Signature { inner })
}

/// Sign `message` deterministically (FIPS 204 optional deterministic mode).
///
/// # Errors
/// Returns [`Error::InvalidInput`] if `context.len() > 255`.
pub fn sign_deterministic<P: MlDsaParameterSet>(
    secret_key: &SecretKey<P>,
    message: &[u8],
    context: &[u8],
) -> Result<Signature<P>> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidInput("ML-DSA context exceeds 255 bytes"));
    }
    let inner = secret_key
        .inner
        .expanded_key()
        .sign_deterministic(message, context)
        .map_err(|_| Error::InvalidInput("ML-DSA deterministic signing failed"))?;
    Ok(Signature { inner })
}

/// Verify `signature` over `message` against `public_key` (empty context).
#[must_use]
pub fn verify<P: MlDsaParameterSet>(
    public_key: &PublicKey<P>,
    message: &[u8],
    signature: &Signature<P>,
) -> bool {
    verify_with_context(public_key, message, &[], signature)
}

/// Verify `signature` over `message` and `context` against `public_key`.
#[must_use]
pub fn verify_with_context<P: MlDsaParameterSet>(
    public_key: &PublicKey<P>,
    message: &[u8],
    context: &[u8],
    signature: &Signature<P>,
) -> bool {
    if context.len() > MAX_CONTEXT_LEN {
        return false;
    }
    public_key
        .inner
        .verify_with_context(message, context, &signature.inner)
}

#[cfg(test)]
mod kat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_and_negative<P: MlDsaParameterSet>(
        expected_pk_len: usize,
        expected_sig_len: usize,
    ) {
        assert_eq!(PublicKey::<P>::byte_len(), expected_pk_len);
        assert_eq!(Signature::<P>::byte_len(), expected_sig_len);

        let (pk, sk) = generate_keypair::<P>().unwrap();

        // Serialization roundtrips
        let pk_bytes = pk.to_bytes();
        assert_eq!(pk_bytes.len(), expected_pk_len);
        let pk2 = PublicKey::<P>::from_bytes(&pk_bytes).unwrap();
        assert_eq!(pk, pk2);

        let sk_seed = sk.to_bytes();
        let sk2 = SecretKey::<P>::from_bytes(sk_seed.expose_secret()).unwrap();
        assert_eq!(sk2.public_key(), pk);

        // SecretKey Debug redacts secrets
        assert!(format!("{sk:?}").contains("REDACTED"));

        // Sign & verify roundtrip (hedged + context)
        let msg = b"QuantumShield FIPS 204 test message";
        let ctx = b"QuantumShield-context";
        let sig = sign_with_context(&sk2, msg, ctx).unwrap();
        let sig_bytes = sig.to_bytes();
        assert_eq!(sig_bytes.len(), expected_sig_len);
        let sig2 = Signature::<P>::from_bytes(&sig_bytes).unwrap();

        assert!(verify_with_context(&pk2, msg, ctx, &sig2));
        // Wrong message / wrong context must fail
        assert!(!verify_with_context(&pk2, b"tampered", ctx, &sig2));
        assert!(!verify_with_context(&pk2, msg, b"wrong-ctx", &sig2));
        assert!(!verify(&pk2, msg, &sig2));

        // Tampered signature must fail
        let mut bad_sig_bytes = sig_bytes;
        bad_sig_bytes[0] ^= 0xFF;
        if let Ok(bad_sig) = Signature::<P>::from_bytes(&bad_sig_bytes) {
            assert!(!verify_with_context(&pk2, msg, ctx, &bad_sig));
        }

        // Negative length & context checks
        assert!(PublicKey::<P>::from_bytes(&pk_bytes[..pk_bytes.len() - 1]).is_err());
        assert!(SecretKey::<P>::from_bytes(&[0u8; 31]).is_err());
        assert!(Signature::<P>::from_bytes(&bad_sig_bytes[..bad_sig_bytes.len() - 1]).is_err());
        assert!(sign_with_context(&sk2, msg, &[0u8; 256]).is_err());
    }

    #[test]
    fn ml_dsa_44_roundtrip_and_negative() {
        roundtrip_and_negative::<MlDsa44>(1312, 2420);
    }

    #[test]
    fn ml_dsa_65_roundtrip_and_negative() {
        roundtrip_and_negative::<MlDsa65>(1952, 3309);
    }

    #[test]
    fn ml_dsa_87_roundtrip_and_negative() {
        roundtrip_and_negative::<MlDsa87>(2592, 4627);
    }
}
