//! NIST FIPS 203 (ML-KEM) implementation for `QuantumShield`.
//!
//! Supports all three standardized parameter sets:
//! - [`MlKem512`] (Security Category 1)
//! - [`MlKem768`] (Security Category 3)
//! - [`MlKem1024`] (Security Category 5)
//!
//! Secret keys and shared secrets are zeroized on drop and redacted in `Debug`.

use core::fmt;
use ml_kem::{
    array::{typenum::Unsigned, Array},
    kem::Kem,
    Decapsulate, Encapsulate, KeyExport,
};
use quantumshield_pqc_core::{Error, Result, SecretBytes};
use quantumshield_pqc_kem::{KemAlgorithm, KemScheme};
use zeroize::ZeroizeOnDrop;

/// Length of an ML-KEM private key seed (`d || z`) in bytes (FIPS 203).
pub const SEED_LEN: usize = 64;
/// Length of an ML-KEM shared secret in bytes (FIPS 203).
pub const SHARED_SECRET_LEN: usize = 32;

/// Shared secret established by ML-KEM encapsulation/decapsulation.
pub type SharedSecret = SecretBytes<SHARED_SECRET_LEN>;

/// Internal bridge trait connecting an `QuantumShield` ML-KEM parameter set to `ml_kem`.
pub trait MlKemParameterSet: Send + Sync + 'static {
    /// Canonical algorithm identifier.
    const ALGORITHM: KemAlgorithm;
    /// Encapsulation key size in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Ciphertext size in bytes.
    const CIPHERTEXT_LEN: usize;

    #[doc(hidden)]
    type Ek: Clone + PartialEq + Eq + Send + Sync;
    #[doc(hidden)]
    type Dk: ZeroizeOnDrop + Send + Sync;
    #[doc(hidden)]
    type Ct: Clone + PartialEq + Eq + Send + Sync;

    #[doc(hidden)]
    fn generate_inner() -> (Self::Ek, Self::Dk);
    #[doc(hidden)]
    fn ek_to_bytes(ek: &Self::Ek) -> Vec<u8>;
    #[doc(hidden)]
    fn ek_from_bytes(bytes: &[u8]) -> Result<Self::Ek>;
    #[doc(hidden)]
    fn dk_public_key(dk: &Self::Dk) -> Self::Ek;
    #[doc(hidden)]
    fn dk_to_seed(dk: &Self::Dk) -> Result<SecretBytes<SEED_LEN>>;
    #[doc(hidden)]
    fn dk_from_seed(seed: ml_kem::Seed) -> Self::Dk;
    #[doc(hidden)]
    fn encaps(ek: &Self::Ek) -> (Self::Ct, SharedSecret);
    #[doc(hidden)]
    fn decaps(dk: &Self::Dk, ct: &Self::Ct) -> SharedSecret;
    #[doc(hidden)]
    fn ct_as_slice(ct: &Self::Ct) -> &[u8];
    #[doc(hidden)]
    fn ct_from_bytes(bytes: &[u8]) -> Result<Self::Ct>;
    #[cfg(test)]
    #[doc(hidden)]
    fn encaps_deterministic(ek: &Self::Ek, m: &ml_kem::B32) -> (Self::Ct, SharedSecret);
}

macro_rules! impl_ml_kem_param {
    ($name:ident, $inner:ty, $alg:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        pub struct $name;

        impl MlKemParameterSet for $name {
            const ALGORITHM: KemAlgorithm = $alg;
            const PUBLIC_KEY_LEN: usize =
                <<$inner as Kem>::EncapsulationKey as ml_kem::KeySizeUser>::KeySize::USIZE;
            const CIPHERTEXT_LEN: usize = <$inner as Kem>::CiphertextSize::USIZE;

            type Ek = ml_kem::EncapsulationKey<$inner>;
            type Dk = ml_kem::DecapsulationKey<$inner>;
            type Ct = ml_kem::Ciphertext<$inner>;

            fn generate_inner() -> (Self::Ek, Self::Dk) {
                let (dk, ek) = <$inner as Kem>::generate_keypair();
                (ek, dk)
            }

            fn ek_to_bytes(ek: &Self::Ek) -> Vec<u8> {
                ek.to_bytes().to_vec()
            }

            fn ek_from_bytes(bytes: &[u8]) -> Result<Self::Ek> {
                let arr = Array::try_from(bytes)
                    .map_err(|_| Error::InvalidKey("unexpected ML-KEM public key length"))?;
                ml_kem::EncapsulationKey::<$inner>::new(&arr).map_err(|_| {
                    Error::InvalidKey("ML-KEM public key failed FIPS 203 modulus check")
                })
            }

            fn dk_public_key(dk: &Self::Dk) -> Self::Ek {
                dk.encapsulation_key().clone()
            }

            fn dk_to_seed(dk: &Self::Dk) -> Result<SecretBytes<SEED_LEN>> {
                let seed = dk
                    .to_seed()
                    .ok_or(Error::InvalidKey("ML-KEM secret key has no seed"))?;
                let mut raw = [0u8; SEED_LEN];
                raw.copy_from_slice(seed.as_slice());
                Ok(SecretBytes::from_array(raw))
            }

            fn dk_from_seed(seed: ml_kem::Seed) -> Self::Dk {
                ml_kem::DecapsulationKey::<$inner>::from_seed(seed)
            }

            fn encaps(ek: &Self::Ek) -> (Self::Ct, SharedSecret) {
                let (ct, ss) = ek.encapsulate();
                let mut raw = [0u8; SHARED_SECRET_LEN];
                raw.copy_from_slice(ss.as_slice());
                (ct, SecretBytes::from_array(raw))
            }

            fn decaps(dk: &Self::Dk, ct: &Self::Ct) -> SharedSecret {
                let ss = dk.decapsulate(ct);
                let mut raw = [0u8; SHARED_SECRET_LEN];
                raw.copy_from_slice(ss.as_slice());
                SecretBytes::from_array(raw)
            }

            fn ct_as_slice(ct: &Self::Ct) -> &[u8] {
                ct.as_slice()
            }

            fn ct_from_bytes(bytes: &[u8]) -> Result<Self::Ct> {
                ml_kem::Ciphertext::<$inner>::try_from(bytes)
                    .map_err(|_| Error::InvalidCiphertext("unexpected ML-KEM ciphertext length"))
            }

            #[cfg(test)]
            fn encaps_deterministic(ek: &Self::Ek, m: &ml_kem::B32) -> (Self::Ct, SharedSecret) {
                let (ct, ss) = ek.encapsulate_deterministic(m);
                let mut raw = [0u8; SHARED_SECRET_LEN];
                raw.copy_from_slice(ss.as_slice());
                (ct, SecretBytes::from_array(raw))
            }
        }

        impl KemScheme for $name {
            type PublicKey = PublicKey<$name>;
            type SecretKey = SecretKey<$name>;
            type Ciphertext = Ciphertext<$name>;

            const ALGORITHM: KemAlgorithm = $alg;
            const PUBLIC_KEY_LEN: usize = <$name as MlKemParameterSet>::PUBLIC_KEY_LEN;
            const CIPHERTEXT_LEN: usize = <$name as MlKemParameterSet>::CIPHERTEXT_LEN;
            const SHARED_SECRET_LEN: usize = SHARED_SECRET_LEN;

            fn generate_keypair() -> Result<(Self::PublicKey, Self::SecretKey)> {
                let (ek, dk) = <$name as MlKemParameterSet>::generate_inner();
                Ok((PublicKey { inner: ek }, SecretKey { inner: dk }))
            }

            fn encapsulate(
                public_key: &Self::PublicKey,
            ) -> Result<(Self::Ciphertext, SharedSecret)> {
                let (ct, ss) = <$name as MlKemParameterSet>::encaps(&public_key.inner);
                Ok((Ciphertext { inner: ct }, ss))
            }

            fn decapsulate(
                secret_key: &Self::SecretKey,
                ciphertext: &Self::Ciphertext,
            ) -> Result<SharedSecret> {
                Ok(<$name as MlKemParameterSet>::decaps(
                    &secret_key.inner,
                    &ciphertext.inner,
                ))
            }
        }
    };
}

impl_ml_kem_param!(
    MlKem512,
    ml_kem::MlKem512,
    KemAlgorithm::MlKem512,
    "ML-KEM-512 parameter set (NIST FIPS 203, Category 1)."
);
impl_ml_kem_param!(
    MlKem768,
    ml_kem::MlKem768,
    KemAlgorithm::MlKem768,
    "ML-KEM-768 parameter set (NIST FIPS 203, Category 3)."
);
impl_ml_kem_param!(
    MlKem1024,
    ml_kem::MlKem1024,
    KemAlgorithm::MlKem1024,
    "ML-KEM-1024 parameter set (NIST FIPS 203, Category 5)."
);

/// ML-KEM encapsulation (public) key.
pub struct PublicKey<P: MlKemParameterSet> {
    pub(crate) inner: P::Ek,
}

impl<P: MlKemParameterSet> Clone for PublicKey<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: MlKemParameterSet> PartialEq for PublicKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: MlKemParameterSet> Eq for PublicKey<P> {}

impl<P: MlKemParameterSet> fmt::Debug for PublicKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlKemPublicKey({}, {} bytes)",
            P::ALGORITHM.as_str(),
            P::PUBLIC_KEY_LEN
        )
    }
}

impl<P: MlKemParameterSet> PublicKey<P> {
    /// Encapsulation key size in bytes.
    #[must_use]
    pub const fn byte_len() -> usize {
        P::PUBLIC_KEY_LEN
    }

    /// Serialize the encapsulation key to bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        P::ek_to_bytes(&self.inner)
    }

    /// Deserialize and validate an encapsulation key from bytes (FIPS 203 modulus check).
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the byte length is wrong or modulus validation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::PUBLIC_KEY_LEN {
            return Err(Error::InvalidKey("unexpected ML-KEM public key length"));
        }
        Ok(Self {
            inner: P::ek_from_bytes(bytes)?,
        })
    }
}

/// ML-KEM decapsulation (private) key.
///
/// Zeroized on drop and redacted in `Debug`. Serialized as the 64-byte FIPS 203
/// `(d || z)` seed.
#[derive(ZeroizeOnDrop)]
pub struct SecretKey<P: MlKemParameterSet> {
    inner: P::Dk,
}

impl<P: MlKemParameterSet> fmt::Debug for SecretKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlKemSecretKey({}, [REDACTED])", P::ALGORITHM.as_str())
    }
}

impl<P: MlKemParameterSet> SecretKey<P> {
    /// Derive the corresponding [`PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> PublicKey<P> {
        PublicKey {
            inner: P::dk_public_key(&self.inner),
        }
    }

    /// Serialize the decapsulation key as its 64-byte FIPS 203 `(d || z)` seed.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if seed material is unavailable.
    pub fn to_bytes(&self) -> Result<SecretBytes<SEED_LEN>> {
        P::dk_to_seed(&self.inner)
    }

    /// Reconstruct a [`SecretKey`] from its 64-byte FIPS 203 `(d || z)` seed.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `bytes.len() != 64`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SEED_LEN {
            return Err(Error::InvalidKey("ML-KEM private seed must be 64 bytes"));
        }
        let seed = ml_kem::Seed::try_from(bytes)
            .map_err(|_| Error::InvalidKey("ML-KEM private seed must be 64 bytes"))?;
        Ok(Self {
            inner: P::dk_from_seed(seed),
        })
    }
}

/// ML-KEM ciphertext.
pub struct Ciphertext<P: MlKemParameterSet> {
    pub(crate) inner: P::Ct,
}

impl<P: MlKemParameterSet> Clone for Ciphertext<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: MlKemParameterSet> PartialEq for Ciphertext<P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<P: MlKemParameterSet> Eq for Ciphertext<P> {}

impl<P: MlKemParameterSet> fmt::Debug for Ciphertext<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlKemCiphertext({}, {} bytes)",
            P::ALGORITHM.as_str(),
            P::CIPHERTEXT_LEN
        )
    }
}

impl<P: MlKemParameterSet> Ciphertext<P> {
    /// Ciphertext size in bytes.
    #[must_use]
    pub const fn byte_len() -> usize {
        P::CIPHERTEXT_LEN
    }

    /// Serialize the ciphertext to bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        P::ct_as_slice(&self.inner).to_vec()
    }

    /// Deserialize a ciphertext from bytes, validating its exact length.
    ///
    /// # Errors
    /// Returns [`Error::InvalidCiphertext`] if the byte length does not match.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::CIPHERTEXT_LEN {
            return Err(Error::InvalidCiphertext(
                "unexpected ML-KEM ciphertext length",
            ));
        }
        Ok(Self {
            inner: P::ct_from_bytes(bytes)?,
        })
    }
}

impl<P: MlKemParameterSet> AsRef<[u8]> for Ciphertext<P> {
    fn as_ref(&self) -> &[u8] {
        P::ct_as_slice(&self.inner)
    }
}

/// Generate an ML-KEM keypair for parameter set `P`.
///
/// # Errors
/// Returns [`Error::RngFailure`] if random generation fails.
pub fn generate_keypair<
    P: MlKemParameterSet + KemScheme<PublicKey = PublicKey<P>, SecretKey = SecretKey<P>>,
>() -> Result<(PublicKey<P>, SecretKey<P>)> {
    P::generate_keypair()
}

/// Encapsulate a shared secret to `public_key`.
///
/// # Errors
/// Returns [`Error::InvalidKey`] or [`Error::RngFailure`] on failure.
pub fn encapsulate<
    P: MlKemParameterSet + KemScheme<PublicKey = PublicKey<P>, Ciphertext = Ciphertext<P>>,
>(
    public_key: &PublicKey<P>,
) -> Result<(Ciphertext<P>, SharedSecret)> {
    P::encapsulate(public_key)
}

/// Decapsulate `ciphertext` using `secret_key`.
///
/// # Errors
/// Returns [`Error::InvalidCiphertext`] if `ciphertext` is malformed.
pub fn decapsulate<
    P: MlKemParameterSet + KemScheme<SecretKey = SecretKey<P>, Ciphertext = Ciphertext<P>>,
>(
    secret_key: &SecretKey<P>,
    ciphertext: &Ciphertext<P>,
) -> Result<SharedSecret> {
    P::decapsulate(secret_key, ciphertext)
}

#[cfg(test)]
mod kat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_and_negative<
        P: MlKemParameterSet
            + KemScheme<
                PublicKey = PublicKey<P>,
                SecretKey = SecretKey<P>,
                Ciphertext = Ciphertext<P>,
            >,
    >(
        expected_pk_len: usize,
        expected_ct_len: usize,
    ) {
        assert_eq!(PublicKey::<P>::byte_len(), expected_pk_len);
        assert_eq!(Ciphertext::<P>::byte_len(), expected_ct_len);

        let (pk, sk) = generate_keypair::<P>().unwrap();

        // Serialization roundtrips
        let pk_bytes = pk.to_bytes();
        assert_eq!(pk_bytes.len(), expected_pk_len);
        let pk2 = PublicKey::<P>::from_bytes(&pk_bytes).unwrap();
        assert_eq!(pk, pk2);

        let sk_seed = sk.to_bytes().unwrap();
        let sk2 = SecretKey::<P>::from_bytes(sk_seed.expose_secret()).unwrap();
        assert_eq!(sk2.public_key(), pk);

        // SecretKey Debug redacts secrets
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("REDACTED"));

        // Encapsulate / Decapsulate roundtrip
        let (ct, ss_send) = encapsulate(&pk2).unwrap();
        let ct_bytes = ct.to_bytes();
        assert_eq!(ct_bytes.len(), expected_ct_len);
        let ct2 = Ciphertext::<P>::from_bytes(&ct_bytes).unwrap();

        let ss_recv = decapsulate(&sk2, &ct2).unwrap();
        assert!(ss_send.ct_eq(&ss_recv));

        // FIPS 203 implicit rejection: modified ciphertext yields different shared secret
        let mut bad_ct_bytes = ct_bytes;
        bad_ct_bytes[0] ^= 0xFF;
        let bad_ct = Ciphertext::<P>::from_bytes(&bad_ct_bytes).unwrap();
        let ss_bad = decapsulate(&sk2, &bad_ct).unwrap();
        assert!(!ss_send.ct_eq(&ss_bad));

        // Negative length checks
        assert!(PublicKey::<P>::from_bytes(&pk_bytes[..pk_bytes.len() - 1]).is_err());
        assert!(SecretKey::<P>::from_bytes(&[0u8; 63]).is_err());
        assert!(Ciphertext::<P>::from_bytes(&bad_ct_bytes[..bad_ct_bytes.len() - 1]).is_err());
    }

    #[test]
    fn ml_kem_512_roundtrip_and_negative() {
        roundtrip_and_negative::<MlKem512>(800, 768);
    }

    #[test]
    fn ml_kem_768_roundtrip_and_negative() {
        roundtrip_and_negative::<MlKem768>(1184, 1088);
    }

    #[test]
    fn ml_kem_1024_roundtrip_and_negative() {
        roundtrip_and_negative::<MlKem1024>(1568, 1568);
    }
}
