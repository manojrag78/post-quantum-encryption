//! Zeroizing secret key and secret buffer wrappers.

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ct::constant_time_eq;

/// Fixed-size secret byte buffer that is zeroized on drop and redacted in `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize> {
    inner: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    /// Construct a [`SecretBytes`] by taking ownership of a fixed-size array.
    #[must_use]
    pub const fn from_array(bytes: [u8; N]) -> Self {
        Self { inner: bytes }
    }

    /// Expose the underlying secret bytes.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; N] {
        &self.inner
    }

    /// Constant-time equality comparison against another [`SecretBytes`].
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.inner, &other.inner)
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {N}])")
    }
}

/// Variable-length secret byte buffer that is zeroized on drop and redacted in `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretVec {
    inner: Vec<u8>,
}

impl SecretVec {
    /// Construct a [`SecretVec`] from a `Vec<u8>`, taking ownership without extra copies.
    #[must_use]
    pub const fn from_vec(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Construct a [`SecretVec`] by copying from a slice.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self {
            inner: bytes.to_vec(),
        }
    }

    /// Expose the underlying secret byte slice.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.inner
    }

    /// Return the length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Return `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Constant-time equality comparison against another [`SecretVec`].
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.inner, &other.inner)
    }
}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec([REDACTED; {}])", self.inner.len())
    }
}
