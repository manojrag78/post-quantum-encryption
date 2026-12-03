//! Cryptographically secure random number generation (CSPRNG).

pub use rand_core::OsRng;

use crate::{Error, Result, SecretBytes};

/// Fill `dest` with cryptographically secure random bytes from the OS CSPRNG.
///
/// # Errors
/// Returns [`Error::RngFailure`] if the underlying OS CSPRNG fails.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::getrandom(dest).map_err(|_| Error::RngFailure)
}

/// Generate `N` cryptographically secure random bytes wrapped in [`SecretBytes`].
///
/// # Errors
/// Returns [`Error::RngFailure`] if the underlying OS CSPRNG fails.
pub fn random_secret<const N: usize>() -> Result<SecretBytes<N>> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(SecretBytes::from_array(buf))
}

/// Generate `N` cryptographically secure random bytes (e.g. for nonces or salts).
///
/// # Errors
/// Returns [`Error::RngFailure`] if the underlying OS CSPRNG fails.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}
