//! Core types, error definitions, secret handling, CSPRNG, and constant-time
//! utilities for `QuantumShield`.

pub mod ct;
pub mod rng;
pub mod secret;

use core::fmt;

pub use ct::constant_time_eq;
pub use secret::{SecretBytes, SecretVec};

/// Canonical error type for `QuantumShield` operations.
///
/// Error messages never include secret key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Invalid key length or encoding.
    InvalidKey(&'static str),
    /// Invalid ciphertext length or encoding.
    InvalidCiphertext(&'static str),
    /// Invalid signature length or encoding.
    InvalidSignature(&'static str),
    /// Invalid nonce length or parameters.
    InvalidNonce(&'static str),
    /// Invalid input length or parameter.
    InvalidInput(&'static str),
    /// Signature verification failed.
    VerificationFailed,
    /// Requested algorithm or parameter set is not enabled or unsupported.
    UnsupportedAlgorithm(&'static str),
    /// Random number generation failure.
    RngFailure,
    /// Key derivation failure (e.g., invalid HKDF output length).
    KdfFailure(&'static str),
    /// Symmetric encryption or decryption failure.
    AeadFailure,
    /// Functionality is scheduled for a later milestone and not yet implemented.
    NotImplemented(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(msg) => write!(f, "invalid key: {msg}"),
            Self::InvalidCiphertext(msg) => write!(f, "invalid ciphertext: {msg}"),
            Self::InvalidSignature(msg) => write!(f, "invalid signature: {msg}"),
            Self::InvalidNonce(msg) => write!(f, "invalid nonce: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::VerificationFailed => write!(f, "signature verification failed"),
            Self::UnsupportedAlgorithm(alg) => write!(f, "unsupported algorithm: {alg}"),
            Self::RngFailure => write!(f, "random number generation failed"),
            Self::KdfFailure(msg) => write!(f, "KDF failure: {msg}"),
            Self::AeadFailure => write!(f, "AEAD operation failed"),
            Self::NotImplemented(item) => write!(f, "not yet implemented: {item}"),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias for `QuantumShield` operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_is_non_empty() {
        let err = Error::UnsupportedAlgorithm("ML-KEM-768");
        assert!(err.to_string().contains("ML-KEM-768"));
    }

    #[test]
    fn secret_debug_redacts_bytes() {
        let s = SecretBytes::from_array([0xAB; 32]);
        let dbg = format!("{s:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("171"));
    }

    #[test]
    fn ct_eq_works() {
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"world"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }

    #[test]
    fn rng_generates_bytes() {
        let a = rng::random_secret::<32>().expect("rng should succeed");
        let b = rng::random_secret::<32>().expect("rng should succeed");
        assert!(!a.ct_eq(&b));
    }
}
