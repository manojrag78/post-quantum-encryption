//! # `QuantumShield`
//!
//! Modular Post-Quantum Cryptography SDK implementing NIST-standardized
//! algorithms with compile-time feature selection.

pub use quantumshield_pqc_core::{Error, Result};

#[cfg(feature = "ml-kem")]
pub use quantumshield_pqc_kem::KemScheme;
#[cfg(feature = "ml-kem")]
pub use quantumshield_pqc_ml_kem as ml_kem;

#[cfg(feature = "ml-dsa")]
pub use quantumshield_pqc_ml_dsa as ml_dsa;

#[cfg(feature = "slh-dsa")]
pub use quantumshield_pqc_slh_dsa as slh_dsa;

#[cfg(any(feature = "aes-gcm", feature = "chacha20-poly1305"))]
pub use quantumshield_pqc_symmetric as symmetric;

#[cfg(any(feature = "sha2", feature = "sha3"))]
pub use quantumshield_pqc_hash as hash;

#[cfg(feature = "experimental-fn-dsa")]
pub use quantumshield_pqc_fn_dsa_experimental as experimental_fn_dsa;

#[cfg(feature = "experimental-hqc")]
pub use quantumshield_pqc_hqc_experimental as experimental_hqc;

#[cfg(all(
    feature = "ml-kem",
    feature = "sha2",
    any(feature = "aes-gcm", feature = "chacha20-poly1305")
))]
pub mod hybrid;
