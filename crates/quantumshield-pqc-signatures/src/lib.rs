//! Digital signature abstractions for `QuantumShield`.

pub use quantumshield_pqc_core::{Error, Result, SecretBytes, SecretVec};

/// Supported post-quantum digital signature parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// NIST FIPS 204 ML-DSA-44 (Category 2).
    MlDsa44,
    /// NIST FIPS 204 ML-DSA-65 (Category 3).
    MlDsa65,
    /// NIST FIPS 204 ML-DSA-87 (Category 5).
    MlDsa87,
    /// NIST FIPS 205 SLH-DSA-SHA2-128s.
    SlhDsaSha2_128s,
    /// NIST FIPS 205 SLH-DSA-SHA2-128f.
    SlhDsaSha2_128f,
    /// NIST FIPS 205 SLH-DSA-SHA2-192s.
    SlhDsaSha2_192s,
    /// NIST FIPS 205 SLH-DSA-SHA2-192f.
    SlhDsaSha2_192f,
    /// NIST FIPS 205 SLH-DSA-SHA2-256s.
    SlhDsaSha2_256s,
    /// NIST FIPS 205 SLH-DSA-SHA2-256f.
    SlhDsaSha2_256f,
    /// NIST FIPS 205 SLH-DSA-SHAKE-128s.
    SlhDsaShake128s,
    /// NIST FIPS 205 SLH-DSA-SHAKE-128f.
    SlhDsaShake128f,
    /// NIST FIPS 205 SLH-DSA-SHAKE-192s.
    SlhDsaShake192s,
    /// NIST FIPS 205 SLH-DSA-SHAKE-192f.
    SlhDsaShake192f,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256s.
    SlhDsaShake256s,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256f.
    SlhDsaShake256f,
}

impl SignatureAlgorithm {
    /// Canonical algorithm identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
            Self::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            Self::SlhDsaSha2_192f => "SLH-DSA-SHA2-192f",
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s",
            Self::SlhDsaSha2_256f => "SLH-DSA-SHA2-256f",
            Self::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
            Self::SlhDsaShake192f => "SLH-DSA-SHAKE-192f",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
        }
    }
}

/// Trait implemented by concrete post-quantum signature schemes.
pub trait SignatureScheme {
    /// Public (verifying) key type.
    type PublicKey: Clone;
    /// Secret (signing) key type.
    type SecretKey;
    /// Signature type.
    type Signature: Clone;

    /// Canonical algorithm identifier.
    const ALGORITHM: SignatureAlgorithm;
    /// Public key size in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Signature size in bytes.
    const SIGNATURE_LEN: usize;

    /// Generate a fresh keypair using the OS CSPRNG.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] if random generation fails.
    fn generate_keypair() -> Result<(Self::PublicKey, Self::SecretKey)>;

    /// Sign `message` with `secret_key` (empty context).
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] or [`Error::InvalidInput`] on failure.
    fn sign(secret_key: &Self::SecretKey, message: &[u8]) -> Result<Self::Signature>;

    /// Verify `signature` over `message` against `public_key` (empty context).
    #[must_use]
    fn verify(public_key: &Self::PublicKey, message: &[u8], signature: &Self::Signature) -> bool;
}
