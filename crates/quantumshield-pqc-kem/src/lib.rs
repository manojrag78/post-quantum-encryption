//! Key Encapsulation Mechanism (KEM) abstractions for `QuantumShield`.

pub use quantumshield_pqc_core::{Error, Result, SecretBytes, SecretVec};

/// Supported Key Encapsulation Mechanism (KEM) parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KemAlgorithm {
    /// NIST FIPS 203 ML-KEM-512 (Category 1).
    MlKem512,
    /// NIST FIPS 203 ML-KEM-768 (Category 3).
    MlKem768,
    /// NIST FIPS 203 ML-KEM-1024 (Category 5).
    MlKem1024,
}

impl KemAlgorithm {
    /// Canonical algorithm identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
}

/// Trait implemented by concrete KEM parameter sets.
pub trait KemScheme {
    /// Public (encapsulation) key type.
    type PublicKey: Clone;
    /// Secret (decapsulation) key type.
    type SecretKey;
    /// Ciphertext type.
    type Ciphertext: Clone;

    /// Canonical algorithm identifier.
    const ALGORITHM: KemAlgorithm;
    /// Encapsulation key size in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Ciphertext size in bytes.
    const CIPHERTEXT_LEN: usize;
    /// Shared secret size in bytes.
    const SHARED_SECRET_LEN: usize;

    /// Generate a fresh keypair using the OS CSPRNG.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] if random generation fails.
    fn generate_keypair() -> Result<(Self::PublicKey, Self::SecretKey)>;

    /// Encapsulate a fresh shared secret to `public_key`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] or [`Error::RngFailure`] on failure.
    fn encapsulate(public_key: &Self::PublicKey) -> Result<(Self::Ciphertext, SecretBytes<32>)>;

    /// Decapsulate `ciphertext` using `secret_key`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidCiphertext`] if `ciphertext` is malformed.
    fn decapsulate(
        secret_key: &Self::SecretKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<SecretBytes<32>>;
}
