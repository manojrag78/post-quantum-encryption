//! Constant-time utility functions.

use subtle::ConstantTimeEq;

/// Compare two byte slices in constant time.
///
/// Returns `false` immediately if lengths differ, and compares contents in
/// constant time when lengths are equal.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}
