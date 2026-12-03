//! EXPERIMENTAL: FN-DSA / Falcon (Draft FIPS 206).
//!
//! **WARNING**: FN-DSA (FIPS 206) is a draft NIST standard and is **disabled by
//! default** in `QuantumShield` (excluded from `default` and `full` features).
//! Do NOT use this module in production or advertise it as an approved FIPS standard.

use core::fmt;
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard,
    SigningKey, SigningKeyStandard, VerifyingKey, VerifyingKeyStandard, DOMAIN_NONE,
    FN_DSA_LOGN_1024, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use quantumshield_pqc_core::{rng, Error, Result, SecretVec};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// Adapter bridging `quantumshield_pqc_core::rng` to `rand_core 0.6` `CryptoRng + RngCore`.
struct ExperimentalOsRng;

impl RngCore for ExperimentalOsRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert!(
            rng::fill_random(dest).is_ok(),
            "OS CSPRNG failure in FN-DSA experimental rng"
        );
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        rng::fill_random(dest)
            .map_err(|_| rand_core::Error::from(core::num::NonZeroU32::new(1).unwrap()))
    }
}

impl CryptoRng for ExperimentalOsRng {}

/// Supported experimental FN-DSA parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FnDsaVariant {
    /// FN-DSA-512 (`logn = 9`, NIST Level 1, Draft FIPS 206).
    FnDsa512,
    /// FN-DSA-1024 (`logn = 10`, NIST Level 5, Draft FIPS 206).
    FnDsa1024,
}

impl FnDsaVariant {
    const fn logn(self) -> u32 {
        match self {
            Self::FnDsa512 => FN_DSA_LOGN_512,
            Self::FnDsa1024 => FN_DSA_LOGN_1024,
        }
    }
}

/// Experimental FN-DSA public (verifying) key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    variant: FnDsaVariant,
    bytes: Vec<u8>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExperimentalFnDsaPublicKey({:?}, {} bytes)",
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

    /// Deserialize and validate an FN-DSA public key.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if decoding fails.
    pub fn from_bytes(variant: FnDsaVariant, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != vrfy_key_size(variant.logn()) {
            return Err(Error::InvalidKey("unexpected FN-DSA public key length"));
        }
        let _vk = VerifyingKeyStandard::decode(bytes)
            .ok_or(Error::InvalidKey("invalid FN-DSA public key encoding"))?;
        Ok(Self {
            variant,
            bytes: bytes.to_vec(),
        })
    }
}

/// Experimental FN-DSA secret (signing) key, zeroized on drop and redacted in `Debug`.
pub struct SecretKey {
    variant: FnDsaVariant,
    bytes: SecretVec,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExperimentalFnDsaSecretKey({:?}, [REDACTED])",
            self.variant
        )
    }
}

impl SecretKey {
    /// Export the serialized secret key bytes into a zeroizing [`SecretVec`].
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        self.bytes.expose_secret()
    }

    /// Deserialize and validate an FN-DSA secret key.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if decoding fails.
    pub fn from_bytes(variant: FnDsaVariant, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sign_key_size(variant.logn()) {
            return Err(Error::InvalidKey("unexpected FN-DSA secret key length"));
        }
        let sk = SigningKeyStandard::decode(bytes)
            .ok_or(Error::InvalidKey("invalid FN-DSA secret key encoding"))?;
        if sk.get_logn() != variant.logn() {
            return Err(Error::InvalidKey("FN-DSA secret key variant mismatch"));
        }
        Ok(Self {
            variant,
            bytes: SecretVec::from_slice(bytes),
        })
    }
}

/// Generate an experimental FN-DSA keypair.
///
/// # Errors
/// Returns [`Error::RngFailure`] if random generation fails.
pub fn generate_keypair(variant: FnDsaVariant) -> Result<(PublicKey, SecretKey)> {
    let logn = variant.logn();
    let mut sk_buf = vec![0u8; sign_key_size(logn)];
    let mut pk_buf = vec![0u8; vrfy_key_size(logn)];
    let mut kg = KeyPairGeneratorStandard::default();
    let mut os_rng = ExperimentalOsRng;
    kg.keygen(logn, &mut os_rng, &mut sk_buf, &mut pk_buf);

    let sk = SecretKey {
        variant,
        bytes: SecretVec::from_slice(&sk_buf),
    };
    sk_buf.zeroize();
    let pk = PublicKey {
        variant,
        bytes: pk_buf,
    };
    Ok((pk, sk))
}

/// Sign `message` with an experimental FN-DSA secret key.
///
/// # Errors
/// Returns [`Error::InvalidKey`] if the key fails decoding.
pub fn sign(secret_key: &SecretKey, message: &[u8]) -> Result<Vec<u8>> {
    let mut sk = SigningKeyStandard::decode(secret_key.bytes.expose_secret())
        .ok_or(Error::InvalidKey("invalid FN-DSA secret key"))?;
    let mut sig = vec![0u8; signature_size(sk.get_logn())];
    let mut os_rng = ExperimentalOsRng;
    sk.sign(&mut os_rng, &DOMAIN_NONE, &HASH_ID_RAW, message, &mut sig);
    Ok(sig)
}

/// Verify an experimental FN-DSA signature.
#[must_use]
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    let Some(vk) = VerifyingKeyStandard::decode(&public_key.bytes) else {
        return false;
    };
    vk.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fn_dsa_experimental_roundtrip_and_negative() {
        for variant in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024] {
            let (pk, sk) = generate_keypair(variant).unwrap();
            assert!(format!("{sk:?}").contains("REDACTED"));

            let pk2 = PublicKey::from_bytes(variant, pk.to_bytes()).unwrap();
            let sk2 = SecretKey::from_bytes(variant, sk.to_bytes()).unwrap();

            let msg = b"Experimental FN-DSA draft FIPS 206";
            let mut sig = sign(&sk2, msg).unwrap();
            assert!(verify(&pk2, msg, &sig));
            assert!(!verify(&pk2, b"tampered", &sig));

            sig[0] ^= 0xFF;
            assert!(!verify(&pk2, msg, &sig));
        }
    }
}
