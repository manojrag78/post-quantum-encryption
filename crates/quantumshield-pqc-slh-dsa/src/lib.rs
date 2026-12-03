//! NIST FIPS 205 (SLH-DSA) implementation for `QuantumShield`.
//!
//! Supports all twelve standardized parameter sets:
//! - SHA2: [`Sha2_128s`], [`Sha2_128f`], [`Sha2_192s`], [`Sha2_192f`], [`Sha2_256s`], [`Sha2_256f`]
//! - SHAKE: [`Shake128s`], [`Shake128f`], [`Shake192s`], [`Shake192f`], [`Shake256s`], [`Shake256f`]
//!
//! Secret keys are redacted in `Debug` and exported via [`SecretVec`] (zeroized on drop).

use core::fmt;
use quantumshield_pqc_core::{rng, Error, Result, SecretVec};
use quantumshield_pqc_signatures::{SignatureAlgorithm, SignatureScheme};
use slh_dsa::{signature::Keypair, ParameterSet};
use zeroize::Zeroize;

/// Maximum allowed FIPS 205 context string length in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Marker trait linking an `QuantumShield` SLH-DSA parameter set to its `slh_dsa` parameter type.
pub trait SlhDsaParameterSet: Send + Sync + 'static {
    /// Underlying `slh_dsa` parameter set.
    type Inner: ParameterSet + Send + Sync;
    /// Canonical algorithm identifier.
    const ALGORITHM: SignatureAlgorithm;
    /// Public key size in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Secret key size in bytes.
    const SECRET_KEY_LEN: usize;
    /// Signature size in bytes.
    const SIGNATURE_LEN: usize;
}

macro_rules! impl_slh_dsa_param {
    ($name:ident, $inner:ty, $alg:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        pub struct $name;

        impl SlhDsaParameterSet for $name {
            type Inner = $inner;
            const ALGORITHM: SignatureAlgorithm = $alg;
            const PUBLIC_KEY_LEN: usize = core::mem::size_of::<slh_dsa::VerifyingKey<$inner>>();
            const SECRET_KEY_LEN: usize = core::mem::size_of::<slh_dsa::SigningKey<$inner>>();
            const SIGNATURE_LEN: usize = core::mem::size_of::<slh_dsa::Signature<$inner>>();
        }

        impl SignatureScheme for $name {
            type PublicKey = PublicKey<$name>;
            type SecretKey = SecretKey<$name>;
            type Signature = Signature<$name>;

            const ALGORITHM: SignatureAlgorithm = $alg;
            const PUBLIC_KEY_LEN: usize = <$name as SlhDsaParameterSet>::PUBLIC_KEY_LEN;
            const SIGNATURE_LEN: usize = <$name as SlhDsaParameterSet>::SIGNATURE_LEN;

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

impl_slh_dsa_param!(
    Sha2_128s,
    slh_dsa::Sha2_128s,
    SignatureAlgorithm::SlhDsaSha2_128s,
    "SLH-DSA-SHA2-128s parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Sha2_128f,
    slh_dsa::Sha2_128f,
    SignatureAlgorithm::SlhDsaSha2_128f,
    "SLH-DSA-SHA2-128f parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Sha2_192s,
    slh_dsa::Sha2_192s,
    SignatureAlgorithm::SlhDsaSha2_192s,
    "SLH-DSA-SHA2-192s parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Sha2_192f,
    slh_dsa::Sha2_192f,
    SignatureAlgorithm::SlhDsaSha2_192f,
    "SLH-DSA-SHA2-192f parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Sha2_256s,
    slh_dsa::Sha2_256s,
    SignatureAlgorithm::SlhDsaSha2_256s,
    "SLH-DSA-SHA2-256s parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Sha2_256f,
    slh_dsa::Sha2_256f,
    SignatureAlgorithm::SlhDsaSha2_256f,
    "SLH-DSA-SHA2-256f parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Shake128s,
    slh_dsa::Shake128s,
    SignatureAlgorithm::SlhDsaShake128s,
    "SLH-DSA-SHAKE-128s parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Shake128f,
    slh_dsa::Shake128f,
    SignatureAlgorithm::SlhDsaShake128f,
    "SLH-DSA-SHAKE-128f parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Shake192s,
    slh_dsa::Shake192s,
    SignatureAlgorithm::SlhDsaShake192s,
    "SLH-DSA-SHAKE-192s parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Shake192f,
    slh_dsa::Shake192f,
    SignatureAlgorithm::SlhDsaShake192f,
    "SLH-DSA-SHAKE-192f parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Shake256s,
    slh_dsa::Shake256s,
    SignatureAlgorithm::SlhDsaShake256s,
    "SLH-DSA-SHAKE-256s parameter set (NIST FIPS 205)."
);
impl_slh_dsa_param!(
    Shake256f,
    slh_dsa::Shake256f,
    SignatureAlgorithm::SlhDsaShake256f,
    "SLH-DSA-SHAKE-256f parameter set (NIST FIPS 205)."
);

/// SLH-DSA verifying (public) key.
pub struct PublicKey<P: SlhDsaParameterSet> {
    pub(crate) inner: slh_dsa::VerifyingKey<P::Inner>,
}

impl<P: SlhDsaParameterSet> Clone for PublicKey<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: SlhDsaParameterSet> PartialEq for PublicKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: SlhDsaParameterSet> Eq for PublicKey<P> {}

impl<P: SlhDsaParameterSet> fmt::Debug for PublicKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SlhDsaPublicKey({}, {} bytes)",
            P::ALGORITHM.as_str(),
            P::PUBLIC_KEY_LEN
        )
    }
}

impl<P: SlhDsaParameterSet> PublicKey<P> {
    /// Public key size in bytes.
    #[must_use]
    pub const fn byte_len() -> usize {
        P::PUBLIC_KEY_LEN
    }

    /// Serialize the public key to bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_vec()
    }

    /// Deserialize a public key from bytes, validating its exact length.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the byte length does not match.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let inner = slh_dsa::VerifyingKey::<P::Inner>::try_from(bytes)
            .map_err(|_| Error::InvalidKey("unexpected SLH-DSA public key length"))?;
        Ok(Self { inner })
    }
}

/// SLH-DSA signing (private) key.
///
/// Redacted in `Debug` and serialized into zeroizing [`SecretVec`].
pub struct SecretKey<P: SlhDsaParameterSet> {
    pub(crate) inner: slh_dsa::SigningKey<P::Inner>,
}

impl<P: SlhDsaParameterSet> fmt::Debug for SecretKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SlhDsaSecretKey({}, [REDACTED])", P::ALGORITHM.as_str())
    }
}

impl<P: SlhDsaParameterSet> SecretKey<P> {
    /// Derive the corresponding [`PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> PublicKey<P> {
        PublicKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// Serialize the signing key into a zeroizing [`SecretVec`].
    #[must_use]
    pub fn to_bytes(&self) -> SecretVec {
        SecretVec::from_vec(self.inner.to_vec())
    }

    /// Deserialize a [`SecretKey`] from bytes.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the byte length does not match.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let inner = slh_dsa::SigningKey::<P::Inner>::try_from(bytes)
            .map_err(|_| Error::InvalidKey("unexpected SLH-DSA secret key length"))?;
        Ok(Self { inner })
    }
}

/// SLH-DSA digital signature.
pub struct Signature<P: SlhDsaParameterSet> {
    pub(crate) inner: slh_dsa::Signature<P::Inner>,
}

impl<P: SlhDsaParameterSet> Clone for Signature<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: SlhDsaParameterSet> PartialEq for Signature<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: SlhDsaParameterSet> Eq for Signature<P> {}

impl<P: SlhDsaParameterSet> fmt::Debug for Signature<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SlhDsaSignature({}, {} bytes)",
            P::ALGORITHM.as_str(),
            P::SIGNATURE_LEN
        )
    }
}

impl<P: SlhDsaParameterSet> Signature<P> {
    /// Signature size in bytes.
    #[must_use]
    pub const fn byte_len() -> usize {
        P::SIGNATURE_LEN
    }

    /// Serialize the signature to bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_vec()
    }

    /// Deserialize a signature from bytes, validating its exact length.
    ///
    /// # Errors
    /// Returns [`Error::InvalidSignature`] if the byte length does not match.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let inner = slh_dsa::Signature::<P::Inner>::try_from(bytes)
            .map_err(|_| Error::InvalidSignature("unexpected SLH-DSA signature length"))?;
        Ok(Self { inner })
    }
}

/// Generate an SLH-DSA keypair for parameter set `P` using the OS CSPRNG.
///
/// # Errors
/// Returns [`Error::RngFailure`] if random generation fails.
pub fn generate_keypair<P: SlhDsaParameterSet>() -> Result<(PublicKey<P>, SecretKey<P>)> {
    let n = P::SECRET_KEY_LEN / 4;
    let mut seeds = vec![0u8; 3 * n];
    rng::fill_random(&mut seeds)?;
    let inner = slh_dsa::SigningKey::<P::Inner>::slh_keygen_internal(
        &seeds[..n],
        &seeds[n..2 * n],
        &seeds[2 * n..3 * n],
    );
    seeds.zeroize();
    let sk = SecretKey { inner };
    let pk = sk.public_key();
    Ok((pk, sk))
}

/// Sign `message` using hedged FIPS 205 signing with an empty context string.
///
/// # Errors
/// Returns [`Error::RngFailure`] if random generation fails.
pub fn sign<P: SlhDsaParameterSet>(
    secret_key: &SecretKey<P>,
    message: &[u8],
) -> Result<Signature<P>> {
    sign_with_context(secret_key, message, &[])
}

/// Sign `message` with an explicit FIPS 205 context string (`ctx.len() <= 255`).
///
/// # Errors
/// Returns [`Error::InvalidInput`] if `context.len() > 255`, or [`Error::RngFailure`]
/// if random generation fails.
pub fn sign_with_context<P: SlhDsaParameterSet>(
    secret_key: &SecretKey<P>,
    message: &[u8],
    context: &[u8],
) -> Result<Signature<P>> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidInput("SLH-DSA context exceeds 255 bytes"));
    }
    let n = P::SECRET_KEY_LEN / 4;
    let mut opt_rand = vec![0u8; n];
    rng::fill_random(&mut opt_rand)?;
    let inner = secret_key
        .inner
        .try_sign_with_context(message, context, Some(&opt_rand))
        .map_err(|_| Error::InvalidInput("SLH-DSA signing failed"))?;
    opt_rand.zeroize();
    Ok(Signature { inner })
}

/// Verify `signature` over `message` against `public_key` (empty context).
#[must_use]
pub fn verify<P: SlhDsaParameterSet>(
    public_key: &PublicKey<P>,
    message: &[u8],
    signature: &Signature<P>,
) -> bool {
    verify_with_context(public_key, message, &[], signature)
}

/// Verify `signature` over `message` and `context` against `public_key`.
#[must_use]
pub fn verify_with_context<P: SlhDsaParameterSet>(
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
        .try_verify_with_context(message, context, &signature.inner)
        .is_ok()
}

#[cfg(test)]
mod kat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_and_negative<P: SlhDsaParameterSet>() {
        let (pk, sk) = generate_keypair::<P>().unwrap();

        let pk_bytes = pk.to_bytes();
        let pk2 = PublicKey::<P>::from_bytes(&pk_bytes).unwrap();
        assert_eq!(pk, pk2);

        let sk_bytes = sk.to_bytes();
        let sk2 = SecretKey::<P>::from_bytes(sk_bytes.expose_secret()).unwrap();
        assert_eq!(sk2.public_key(), pk);

        assert!(format!("{sk:?}").contains("REDACTED"));

        let msg = b"QuantumShield FIPS 205 test message";
        let ctx = b"QuantumShield-slh-ctx";
        let sig = sign_with_context(&sk2, msg, ctx).unwrap();
        let sig_bytes = sig.to_bytes();
        let sig2 = Signature::<P>::from_bytes(&sig_bytes).unwrap();

        assert!(verify_with_context(&pk2, msg, ctx, &sig2));
        assert!(!verify_with_context(&pk2, b"tampered", ctx, &sig2));
        assert!(!verify_with_context(&pk2, msg, b"wrong", &sig2));
        assert!(!verify(&pk2, msg, &sig2));

        let mut bad_sig = sig_bytes;
        bad_sig[0] ^= 0xFF;
        let bad_sig = Signature::<P>::from_bytes(&bad_sig).unwrap();
        assert!(!verify_with_context(&pk2, msg, ctx, &bad_sig));

        assert!(PublicKey::<P>::from_bytes(&pk_bytes[..pk_bytes.len() - 1]).is_err());
        assert!(
            SecretKey::<P>::from_bytes(&sk_bytes.expose_secret()[..sk_bytes.len() - 1]).is_err()
        );
        assert!(Signature::<P>::from_bytes(&bad_sig.to_bytes()[..10]).is_err());
    }

    #[test]
    fn all_twelve_parameter_sets_roundtrip_and_negative() {
        roundtrip_and_negative::<Sha2_128s>();
        roundtrip_and_negative::<Sha2_128f>();
        roundtrip_and_negative::<Sha2_192s>();
        roundtrip_and_negative::<Sha2_192f>();
        roundtrip_and_negative::<Sha2_256s>();
        roundtrip_and_negative::<Sha2_256f>();
        roundtrip_and_negative::<Shake128s>();
        roundtrip_and_negative::<Shake128f>();
        roundtrip_and_negative::<Shake192s>();
        roundtrip_and_negative::<Shake192f>();
        roundtrip_and_negative::<Shake256s>();
        roundtrip_and_negative::<Shake256f>();
    }
}
