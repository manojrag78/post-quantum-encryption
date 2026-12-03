//! EXPERIMENTAL: HQC (NIST Round 4 selected, Draft FIPS 207 pending).
//!
//! **WARNING**: HQC is not yet a finalized NIST FIPS standard and is **disabled by
//! default** in `QuantumShield` (excluded from `default` and `full` features).
//! Do NOT use this module in production or advertise it as an approved FIPS standard.

use core::fmt;
use hqc_kem::{hqc128, hqc192, hqc256, Hqc128, Hqc192, Hqc256};
use quantumshield_pqc_core::{rng, Error, Result, SecretBytes, SecretVec};
use zeroize::Zeroize;

/// Adapter bridging `quantumshield_pqc_core::rng` to `hqc_kem`'s `rand_core 0.10` `CryptoRng`.
struct ExperimentalHqcRng;

impl rand::TryRng for ExperimentalHqcRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        assert!(rng::fill_random(&mut buf).is_ok());
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        assert!(rng::fill_random(&mut buf).is_ok());
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Self::Error> {
        assert!(rng::fill_random(dest).is_ok());
        Ok(())
    }
}

impl rand::TryCryptoRng for ExperimentalHqcRng {}

/// Supported experimental HQC parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HqcVariant {
    /// HQC-128 (NIST Level 1, Draft FIPS 207).
    Hqc128,
    /// HQC-192 (NIST Level 3, Draft FIPS 207).
    Hqc192,
    /// HQC-256 (NIST Level 5, Draft FIPS 207).
    Hqc256,
}

/// Experimental HQC public (encapsulation) key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    variant: HqcVariant,
    bytes: Vec<u8>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExperimentalHqcPublicKey({:?}, {} bytes)",
            self.variant,
            self.bytes.len()
        )
    }
}

impl PublicKey {
    /// Serialize the public key to bytes.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Deserialize an HQC public key, validating its exact length.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the byte length does not match.
    pub fn from_bytes(variant: HqcVariant, bytes: &[u8]) -> Result<Self> {
        let expected = match variant {
            HqcVariant::Hqc128 => hqc128::PUBLIC_KEY_SIZE,
            HqcVariant::Hqc192 => hqc192::PUBLIC_KEY_SIZE,
            HqcVariant::Hqc256 => hqc256::PUBLIC_KEY_SIZE,
        };
        if bytes.len() != expected {
            return Err(Error::InvalidKey("unexpected HQC public key length"));
        }
        Ok(Self {
            variant,
            bytes: bytes.to_vec(),
        })
    }
}

/// Experimental HQC secret (decapsulation) key, zeroized on drop and redacted in `Debug`.
pub struct SecretKey {
    variant: HqcVariant,
    bytes: SecretVec,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExperimentalHqcSecretKey({:?}, [REDACTED])",
            self.variant
        )
    }
}

impl SecretKey {
    /// Expose the serialized secret key bytes.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        self.bytes.expose_secret()
    }

    /// Deserialize an HQC secret key, validating its exact length.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the byte length does not match.
    pub fn from_bytes(variant: HqcVariant, bytes: &[u8]) -> Result<Self> {
        let expected = match variant {
            HqcVariant::Hqc128 => hqc128::SECRET_KEY_SIZE,
            HqcVariant::Hqc192 => hqc192::SECRET_KEY_SIZE,
            HqcVariant::Hqc256 => hqc256::SECRET_KEY_SIZE,
        };
        if bytes.len() != expected {
            return Err(Error::InvalidKey("unexpected HQC secret key length"));
        }
        Ok(Self {
            variant,
            bytes: SecretVec::from_slice(bytes),
        })
    }
}

fn to_ss_array(ss: &[u8]) -> Result<SecretBytes<32>> {
    let arr: [u8; 32] = ss
        .try_into()
        .map_err(|_| Error::InvalidInput("unexpected HQC shared secret length"))?;
    Ok(SecretBytes::from_array(arr))
}

/// Generate an experimental HQC keypair.
///
/// # Errors
/// Returns [`Error::RngFailure`] if random generation fails.
pub fn generate_keypair(variant: HqcVariant) -> Result<(PublicKey, SecretKey)> {
    let mut os_rng = ExperimentalHqcRng;
    let (pk_bytes, mut sk_bytes) = match variant {
        HqcVariant::Hqc128 => {
            let (ek, dk) = Hqc128::generate_key(&mut os_rng);
            (ek.as_ref().to_vec(), dk.as_ref().to_vec())
        }
        HqcVariant::Hqc192 => {
            let (ek, dk) = Hqc192::generate_key(&mut os_rng);
            (ek.as_ref().to_vec(), dk.as_ref().to_vec())
        }
        HqcVariant::Hqc256 => {
            let (ek, dk) = Hqc256::generate_key(&mut os_rng);
            (ek.as_ref().to_vec(), dk.as_ref().to_vec())
        }
    };
    let sk = SecretKey {
        variant,
        bytes: SecretVec::from_slice(&sk_bytes),
    };
    sk_bytes.zeroize();
    let pk = PublicKey {
        variant,
        bytes: pk_bytes,
    };
    Ok((pk, sk))
}

/// Encapsulate a 32-byte shared secret to an experimental HQC public key.
///
/// # Errors
/// Returns [`Error::InvalidKey`] if the public key encoding is invalid.
pub fn encapsulate(public_key: &PublicKey) -> Result<(Vec<u8>, SecretBytes<32>)> {
    let mut os_rng = ExperimentalHqcRng;
    let (ct, ss) = match public_key.variant {
        HqcVariant::Hqc128 => {
            let ek = hqc128::EncapsulationKey::try_from(public_key.bytes.as_slice())
                .map_err(|_| Error::InvalidKey("invalid HQC-128 public key"))?;
            let (ct, ss) = ek.encapsulate(&mut os_rng);
            (ct.as_ref().to_vec(), to_ss_array(ss.as_ref())?)
        }
        HqcVariant::Hqc192 => {
            let ek = hqc192::EncapsulationKey::try_from(public_key.bytes.as_slice())
                .map_err(|_| Error::InvalidKey("invalid HQC-192 public key"))?;
            let (ct, ss) = ek.encapsulate(&mut os_rng);
            (ct.as_ref().to_vec(), to_ss_array(ss.as_ref())?)
        }
        HqcVariant::Hqc256 => {
            let ek = hqc256::EncapsulationKey::try_from(public_key.bytes.as_slice())
                .map_err(|_| Error::InvalidKey("invalid HQC-256 public key"))?;
            let (ct, ss) = ek.encapsulate(&mut os_rng);
            (ct.as_ref().to_vec(), to_ss_array(ss.as_ref())?)
        }
    };
    Ok((ct, ss))
}

/// Decapsulate an experimental HQC ciphertext using `secret_key`.
///
/// # Errors
/// Returns [`Error::InvalidKey`] or [`Error::InvalidCiphertext`] if inputs are malformed.
pub fn decapsulate(secret_key: &SecretKey, ciphertext: &[u8]) -> Result<SecretBytes<32>> {
    match secret_key.variant {
        HqcVariant::Hqc128 => {
            let dk = hqc128::DecapsulationKey::try_from(secret_key.bytes.expose_secret())
                .map_err(|_| Error::InvalidKey("invalid HQC-128 secret key"))?;
            let ct = hqc128::Ciphertext::try_from(ciphertext)
                .map_err(|_| Error::InvalidCiphertext("invalid HQC-128 ciphertext"))?;
            to_ss_array(dk.decapsulate(&ct).as_ref())
        }
        HqcVariant::Hqc192 => {
            let dk = hqc192::DecapsulationKey::try_from(secret_key.bytes.expose_secret())
                .map_err(|_| Error::InvalidKey("invalid HQC-192 secret key"))?;
            let ct = hqc192::Ciphertext::try_from(ciphertext)
                .map_err(|_| Error::InvalidCiphertext("invalid HQC-192 ciphertext"))?;
            to_ss_array(dk.decapsulate(&ct).as_ref())
        }
        HqcVariant::Hqc256 => {
            let dk = hqc256::DecapsulationKey::try_from(secret_key.bytes.expose_secret())
                .map_err(|_| Error::InvalidKey("invalid HQC-256 secret key"))?;
            let ct = hqc256::Ciphertext::try_from(ciphertext)
                .map_err(|_| Error::InvalidCiphertext("invalid HQC-256 ciphertext"))?;
            to_ss_array(dk.decapsulate(&ct).as_ref())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hqc_experimental_roundtrip_and_negative() {
        for variant in [HqcVariant::Hqc128, HqcVariant::Hqc192, HqcVariant::Hqc256] {
            let (pk, sk) = generate_keypair(variant).unwrap();
            assert!(format!("{sk:?}").contains("REDACTED"));

            let pk2 = PublicKey::from_bytes(variant, pk.to_bytes()).unwrap();
            let sk2 = SecretKey::from_bytes(variant, sk.to_bytes()).unwrap();

            let (mut ct, ss_send) = encapsulate(&pk2).unwrap();
            let ss_recv = decapsulate(&sk2, &ct).unwrap();
            assert!(ss_send.ct_eq(&ss_recv));

            // Tampered ciphertext yields different shared secret (implicit rejection)
            ct[0] ^= 0xFF;
            let ss_bad = decapsulate(&sk2, &ct).unwrap();
            assert!(!ss_send.ct_eq(&ss_bad));

            // Invalid length rejected
            assert!(PublicKey::from_bytes(variant, &[0u8; 10]).is_err());
            assert!(decapsulate(&sk2, &[0u8; 10]).is_err());
        }
    }
}
