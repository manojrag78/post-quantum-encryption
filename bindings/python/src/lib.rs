//! `PyO3` native Python bindings for `QuantumShield`.
//!
//! Calls directly into the `quantumshield-pqc` Rust core so Python apps share
//! identical NIST FIPS 203/204/205 behavior and `QSHD` hybrid wire format with
//! Rust, Node.js, and Bun.

#![allow(clippy::needless_pass_by_value, clippy::similar_names)]

use ::quantumshield_pqc::Error;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

fn to_py_err(err: Error) -> PyErr {
    PyValueError::new_err(err.to_string())
}

/// Return compile-time enabled cryptographic features in this native module.
#[pyfunction]
#[must_use]
pub fn supported_features() -> Vec<&'static str> {
    let mut feats = Vec::new();
    if cfg!(feature = "ml-kem") {
        feats.push("ml-kem");
    }
    if cfg!(feature = "ml-dsa") {
        feats.push("ml-dsa");
    }
    if cfg!(feature = "slh-dsa") {
        feats.push("slh-dsa");
    }
    if cfg!(feature = "aes-gcm") {
        feats.push("aes-gcm");
    }
    if cfg!(feature = "chacha20-poly1305") {
        feats.push("chacha20-poly1305");
    }
    if cfg!(feature = "sha3") {
        feats.push("sha3");
    }
    if cfg!(feature = "sha2") {
        feats.push("sha2");
    }
    if cfg!(feature = "hybrid") {
        feats.push("hybrid");
    }
    feats
}

#[cfg(feature = "ml-kem")]
mod py_ml_kem {
    use super::{to_py_err, PyBytes, PyResult, Python};
    use ::quantumshield_pqc::ml_kem::{self, MlKem1024, MlKem512, MlKem768};
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    #[pyfunction]
    #[pyo3(signature = (algorithm = "ML-KEM-768"))]
    pub fn ml_kem_generate_keypair<'py>(
        py: Python<'py>,
        algorithm: &str,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        match algorithm {
            "ML-KEM-512" => {
                let (pk, sk) = ml_kem::generate_keypair::<MlKem512>().map_err(to_py_err)?;
                let sk_bytes = sk.to_bytes().map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &pk.to_bytes()),
                    PyBytes::new(py, sk_bytes.expose_secret()),
                ))
            }
            "ML-KEM-768" => {
                let (pk, sk) = ml_kem::generate_keypair::<MlKem768>().map_err(to_py_err)?;
                let sk_bytes = sk.to_bytes().map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &pk.to_bytes()),
                    PyBytes::new(py, sk_bytes.expose_secret()),
                ))
            }
            "ML-KEM-1024" => {
                let (pk, sk) = ml_kem::generate_keypair::<MlKem1024>().map_err(to_py_err)?;
                let sk_bytes = sk.to_bytes().map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &pk.to_bytes()),
                    PyBytes::new(py, sk_bytes.expose_secret()),
                ))
            }
            other => Err(PyValueError::new_err(format!(
                "Unsupported ML-KEM algorithm: {other}"
            ))),
        }
    }

    #[pyfunction]
    #[pyo3(signature = (private_key, algorithm = "ML-KEM-768"))]
    pub fn ml_kem_derive_public_key<'py>(
        py: Python<'py>,
        private_key: &[u8],
        algorithm: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        match algorithm {
            "ML-KEM-512" => {
                let sk =
                    ml_kem::SecretKey::<MlKem512>::from_bytes(private_key).map_err(to_py_err)?;
                Ok(PyBytes::new(py, &sk.public_key().to_bytes()))
            }
            "ML-KEM-768" => {
                let sk =
                    ml_kem::SecretKey::<MlKem768>::from_bytes(private_key).map_err(to_py_err)?;
                Ok(PyBytes::new(py, &sk.public_key().to_bytes()))
            }
            "ML-KEM-1024" => {
                let sk =
                    ml_kem::SecretKey::<MlKem1024>::from_bytes(private_key).map_err(to_py_err)?;
                Ok(PyBytes::new(py, &sk.public_key().to_bytes()))
            }
            other => Err(PyValueError::new_err(format!(
                "Unsupported ML-KEM algorithm: {other}"
            ))),
        }
    }

    #[pyfunction]
    #[pyo3(signature = (public_key, algorithm = "ML-KEM-768"))]
    pub fn ml_kem_encapsulate<'py>(
        py: Python<'py>,
        public_key: &[u8],
        algorithm: &str,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        match algorithm {
            "ML-KEM-512" => {
                let pk =
                    ml_kem::PublicKey::<MlKem512>::from_bytes(public_key).map_err(to_py_err)?;
                let (ct, ss) = ml_kem::encapsulate(&pk).map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &ct.to_bytes()),
                    PyBytes::new(py, ss.expose_secret()),
                ))
            }
            "ML-KEM-768" => {
                let pk =
                    ml_kem::PublicKey::<MlKem768>::from_bytes(public_key).map_err(to_py_err)?;
                let (ct, ss) = ml_kem::encapsulate(&pk).map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &ct.to_bytes()),
                    PyBytes::new(py, ss.expose_secret()),
                ))
            }
            "ML-KEM-1024" => {
                let pk =
                    ml_kem::PublicKey::<MlKem1024>::from_bytes(public_key).map_err(to_py_err)?;
                let (ct, ss) = ml_kem::encapsulate(&pk).map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &ct.to_bytes()),
                    PyBytes::new(py, ss.expose_secret()),
                ))
            }
            other => Err(PyValueError::new_err(format!(
                "Unsupported ML-KEM algorithm: {other}"
            ))),
        }
    }

    #[pyfunction]
    #[pyo3(signature = (private_key, ciphertext, algorithm = "ML-KEM-768"))]
    pub fn ml_kem_decapsulate<'py>(
        py: Python<'py>,
        private_key: &[u8],
        ciphertext: &[u8],
        algorithm: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        match algorithm {
            "ML-KEM-512" => {
                let sk =
                    ml_kem::SecretKey::<MlKem512>::from_bytes(private_key).map_err(to_py_err)?;
                let ct =
                    ml_kem::Ciphertext::<MlKem512>::from_bytes(ciphertext).map_err(to_py_err)?;
                let ss = ml_kem::decapsulate(&sk, &ct).map_err(to_py_err)?;
                Ok(PyBytes::new(py, ss.expose_secret()))
            }
            "ML-KEM-768" => {
                let sk =
                    ml_kem::SecretKey::<MlKem768>::from_bytes(private_key).map_err(to_py_err)?;
                let ct =
                    ml_kem::Ciphertext::<MlKem768>::from_bytes(ciphertext).map_err(to_py_err)?;
                let ss = ml_kem::decapsulate(&sk, &ct).map_err(to_py_err)?;
                Ok(PyBytes::new(py, ss.expose_secret()))
            }
            "ML-KEM-1024" => {
                let sk =
                    ml_kem::SecretKey::<MlKem1024>::from_bytes(private_key).map_err(to_py_err)?;
                let ct =
                    ml_kem::Ciphertext::<MlKem1024>::from_bytes(ciphertext).map_err(to_py_err)?;
                let ss = ml_kem::decapsulate(&sk, &ct).map_err(to_py_err)?;
                Ok(PyBytes::new(py, ss.expose_secret()))
            }
            other => Err(PyValueError::new_err(format!(
                "Unsupported ML-KEM algorithm: {other}"
            ))),
        }
    }
}

#[cfg(feature = "ml-dsa")]
mod py_ml_dsa {
    use super::{to_py_err, PyBytes, PyResult, Python};
    use ::quantumshield_pqc::ml_dsa::{self, MlDsa44, MlDsa65, MlDsa87};
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    #[pyfunction]
    #[pyo3(signature = (algorithm = "ML-DSA-65"))]
    pub fn ml_dsa_generate_keypair<'py>(
        py: Python<'py>,
        algorithm: &str,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        match algorithm {
            "ML-DSA-44" => {
                let (pk, sk) = ml_dsa::generate_keypair::<MlDsa44>().map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &pk.to_bytes()),
                    PyBytes::new(py, sk.to_bytes().expose_secret()),
                ))
            }
            "ML-DSA-65" => {
                let (pk, sk) = ml_dsa::generate_keypair::<MlDsa65>().map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &pk.to_bytes()),
                    PyBytes::new(py, sk.to_bytes().expose_secret()),
                ))
            }
            "ML-DSA-87" => {
                let (pk, sk) = ml_dsa::generate_keypair::<MlDsa87>().map_err(to_py_err)?;
                Ok((
                    PyBytes::new(py, &pk.to_bytes()),
                    PyBytes::new(py, sk.to_bytes().expose_secret()),
                ))
            }
            other => Err(PyValueError::new_err(format!(
                "Unsupported ML-DSA algorithm: {other}"
            ))),
        }
    }

    #[pyfunction]
    #[pyo3(signature = (private_key, message, context = None, algorithm = "ML-DSA-65"))]
    pub fn ml_dsa_sign<'py>(
        py: Python<'py>,
        private_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        algorithm: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let ctx = context.unwrap_or(&[]);
        match algorithm {
            "ML-DSA-44" => {
                let sk =
                    ml_dsa::SecretKey::<MlDsa44>::from_bytes(private_key).map_err(to_py_err)?;
                let sig = ml_dsa::sign_with_context(&sk, message, ctx).map_err(to_py_err)?;
                Ok(PyBytes::new(py, &sig.to_bytes()))
            }
            "ML-DSA-65" => {
                let sk =
                    ml_dsa::SecretKey::<MlDsa65>::from_bytes(private_key).map_err(to_py_err)?;
                let sig = ml_dsa::sign_with_context(&sk, message, ctx).map_err(to_py_err)?;
                Ok(PyBytes::new(py, &sig.to_bytes()))
            }
            "ML-DSA-87" => {
                let sk =
                    ml_dsa::SecretKey::<MlDsa87>::from_bytes(private_key).map_err(to_py_err)?;
                let sig = ml_dsa::sign_with_context(&sk, message, ctx).map_err(to_py_err)?;
                Ok(PyBytes::new(py, &sig.to_bytes()))
            }
            other => Err(PyValueError::new_err(format!(
                "Unsupported ML-DSA algorithm: {other}"
            ))),
        }
    }

    #[pyfunction]
    #[pyo3(signature = (public_key, message, signature, context = None, algorithm = "ML-DSA-65"))]
    pub fn ml_dsa_verify(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        context: Option<&[u8]>,
        algorithm: &str,
    ) -> PyResult<bool> {
        let ctx = context.unwrap_or(&[]);
        match algorithm {
            "ML-DSA-44" => {
                let Ok(pk) = ml_dsa::PublicKey::<MlDsa44>::from_bytes(public_key) else {
                    return Ok(false);
                };
                let Ok(sig) = ml_dsa::Signature::<MlDsa44>::from_bytes(signature) else {
                    return Ok(false);
                };
                Ok(ml_dsa::verify_with_context(&pk, message, ctx, &sig))
            }
            "ML-DSA-65" => {
                let Ok(pk) = ml_dsa::PublicKey::<MlDsa65>::from_bytes(public_key) else {
                    return Ok(false);
                };
                let Ok(sig) = ml_dsa::Signature::<MlDsa65>::from_bytes(signature) else {
                    return Ok(false);
                };
                Ok(ml_dsa::verify_with_context(&pk, message, ctx, &sig))
            }
            "ML-DSA-87" => {
                let Ok(pk) = ml_dsa::PublicKey::<MlDsa87>::from_bytes(public_key) else {
                    return Ok(false);
                };
                let Ok(sig) = ml_dsa::Signature::<MlDsa87>::from_bytes(signature) else {
                    return Ok(false);
                };
                Ok(ml_dsa::verify_with_context(&pk, message, ctx, &sig))
            }
            other => Err(PyValueError::new_err(format!(
                "Unsupported ML-DSA algorithm: {other}"
            ))),
        }
    }
}

#[cfg(all(
    feature = "ml-kem",
    feature = "sha2",
    any(feature = "aes-gcm", feature = "chacha20-poly1305")
))]
mod py_hybrid {
    use super::{to_py_err, PyBytes, PyDict, PyResult, Python};
    use ::quantumshield_pqc::hybrid::{
        self, EncryptOptions, HybridAead, HybridKem, RecipientPublicKey, RecipientSecretKey,
    };
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    fn parse_kem(name: &str) -> PyResult<HybridKem> {
        match name {
            "ML-KEM-512" => Ok(HybridKem::MlKem512),
            "ML-KEM-768" => Ok(HybridKem::MlKem768),
            "ML-KEM-1024" => Ok(HybridKem::MlKem1024),
            other => Err(PyValueError::new_err(format!(
                "Unsupported KEM algorithm: {other}"
            ))),
        }
    }

    fn parse_aead(name: &str) -> PyResult<HybridAead> {
        match name {
            "AES-256-GCM" => Ok(HybridAead::Aes256Gcm),
            "ChaCha20-Poly1305" => Ok(HybridAead::ChaCha20Poly1305),
            other => Err(PyValueError::new_err(format!(
                "Unsupported AEAD algorithm: {other}"
            ))),
        }
    }

    const fn kem_name(kem: HybridKem) -> &'static str {
        match kem {
            HybridKem::MlKem512 => "ML-KEM-512",
            HybridKem::MlKem768 => "ML-KEM-768",
            HybridKem::MlKem1024 => "ML-KEM-1024",
        }
    }

    const fn aead_name(aead: HybridAead) -> &'static str {
        match aead {
            HybridAead::Aes256Gcm => "AES-256-GCM",
            HybridAead::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        }
    }

    #[pyfunction]
    #[pyo3(signature = (plaintext, recipient_public_key, algorithm = "ML-KEM-768", aead = "AES-256-GCM", key_id = None, aad = None))]
    pub fn encrypt<'py>(
        py: Python<'py>,
        plaintext: &[u8],
        recipient_public_key: &[u8],
        algorithm: &str,
        aead: &str,
        key_id: Option<&[u8]>,
        aad: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let kem = parse_kem(algorithm)?;
        let aead_alg = parse_aead(aead)?;
        let pk = RecipientPublicKey::from_bytes(kem, recipient_public_key).map_err(to_py_err)?;
        let opts = EncryptOptions {
            aead: aead_alg,
            key_id,
            aad: aad.unwrap_or(&[]),
        };
        let out = hybrid::encrypt(&pk, plaintext, &opts).map_err(to_py_err)?;
        Ok(PyBytes::new(py, &out))
    }

    #[pyfunction]
    #[pyo3(signature = (ciphertext, recipient_private_key, algorithm = "ML-KEM-768", aad = None))]
    pub fn decrypt<'py>(
        py: Python<'py>,
        ciphertext: &[u8],
        recipient_private_key: &[u8],
        algorithm: &str,
        aad: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let kem = parse_kem(algorithm)?;
        let sk = RecipientSecretKey::from_bytes(kem, recipient_private_key).map_err(to_py_err)?;
        let (pt, meta) = hybrid::decrypt(&sk, ciphertext, aad.unwrap_or(&[])).map_err(to_py_err)?;

        let dict = PyDict::new(py);
        dict.set_item("plaintext", PyBytes::new(py, pt.expose_secret()))?;
        dict.set_item("version", meta.version)?;
        dict.set_item("kem", kem_name(meta.kem))?;
        dict.set_item("aead", aead_name(meta.aead))?;
        match meta.key_id {
            Some(id) => dict.set_item("key_id", PyBytes::new(py, &id))?,
            None => dict.set_item("key_id", py.None())?,
        }
        Ok(dict)
    }
}

#[cfg(any(feature = "aes-gcm", feature = "chacha20-poly1305"))]
mod py_symmetric {
    use super::{to_py_err, PyBytes, PyResult, Python};
    use ::quantumshield_pqc::symmetric;
    use pyo3::prelude::*;

    #[cfg(any(feature = "aes-gcm", feature = "chacha20-poly1305"))]
    fn parse_key_nonce<'a>(
        key: &'a [u8],
        nonce: &'a [u8],
    ) -> PyResult<(&'a [u8; 32], &'a [u8; 12])> {
        let k: &[u8; 32] = key
            .try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("key must be 32 bytes"))?;
        let n: &[u8; 12] = nonce
            .try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("nonce must be 12 bytes"))?;
        Ok((k, n))
    }

    #[cfg(feature = "aes-gcm")]
    #[pyfunction]
    #[pyo3(signature = (key, nonce, plaintext, aad = None))]
    pub fn aes_gcm_encrypt<'py>(
        py: Python<'py>,
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (k, n) = parse_key_nonce(key, nonce)?;
        let out = symmetric::aes_256_gcm::encrypt(k, n, plaintext, aad.unwrap_or(&[]))
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &out))
    }

    #[cfg(feature = "aes-gcm")]
    #[pyfunction]
    #[pyo3(signature = (key, nonce, ciphertext, aad = None))]
    pub fn aes_gcm_decrypt<'py>(
        py: Python<'py>,
        key: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (k, n) = parse_key_nonce(key, nonce)?;
        let out = symmetric::aes_256_gcm::decrypt(k, n, ciphertext, aad.unwrap_or(&[]))
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, out.expose_secret()))
    }

    #[cfg(feature = "chacha20-poly1305")]
    #[pyfunction]
    #[pyo3(signature = (key, nonce, plaintext, aad = None))]
    pub fn chacha20_poly1305_encrypt<'py>(
        py: Python<'py>,
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (k, n) = parse_key_nonce(key, nonce)?;
        let out = symmetric::chacha20_poly1305_impl::encrypt(k, n, plaintext, aad.unwrap_or(&[]))
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &out))
    }

    #[cfg(feature = "chacha20-poly1305")]
    #[pyfunction]
    #[pyo3(signature = (key, nonce, ciphertext, aad = None))]
    pub fn chacha20_poly1305_decrypt<'py>(
        py: Python<'py>,
        key: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (k, n) = parse_key_nonce(key, nonce)?;
        let out = symmetric::chacha20_poly1305_impl::decrypt(k, n, ciphertext, aad.unwrap_or(&[]))
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, out.expose_secret()))
    }
}

#[cfg(any(feature = "sha2", feature = "sha3"))]
mod py_hash {
    use super::{to_py_err, PyBytes, PyResult, Python};
    use ::quantumshield_pqc::hash;
    use pyo3::prelude::*;

    #[cfg(feature = "sha2")]
    #[pyfunction]
    pub fn sha256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &hash::sha256(data))
    }

    #[cfg(feature = "sha2")]
    #[pyfunction]
    pub fn sha512<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &hash::sha512(data))
    }

    #[cfg(feature = "sha2")]
    #[pyfunction]
    #[pyo3(signature = (ikm, output_len, salt = None, info = None))]
    pub fn hkdf_sha256<'py>(
        py: Python<'py>,
        ikm: &[u8],
        output_len: usize,
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let okm =
            hash::hkdf_sha256(salt, ikm, info.unwrap_or(&[]), output_len).map_err(to_py_err)?;
        Ok(PyBytes::new(py, okm.expose_secret()))
    }

    #[cfg(feature = "sha3")]
    #[pyfunction]
    pub fn sha3_256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &hash::sha3_256(data))
    }

    #[cfg(feature = "sha3")]
    #[pyfunction]
    pub fn sha3_512<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &hash::sha3_512(data))
    }

    #[cfg(feature = "sha3")]
    #[pyfunction]
    pub fn shake128<'py>(py: Python<'py>, data: &[u8], output_len: usize) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &hash::shake128(data, output_len))
    }

    #[cfg(feature = "sha3")]
    #[pyfunction]
    pub fn shake256<'py>(py: Python<'py>, data: &[u8], output_len: usize) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &hash::shake256(data, output_len))
    }
}

/// Python module entrypoint (`import quantumshield_pqc`).
#[pymodule]
fn quantumshield_pqc(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(supported_features, m)?)?;

    #[cfg(feature = "ml-kem")]
    {
        m.add_function(wrap_pyfunction!(py_ml_kem::ml_kem_generate_keypair, m)?)?;
        m.add_function(wrap_pyfunction!(py_ml_kem::ml_kem_derive_public_key, m)?)?;
        m.add_function(wrap_pyfunction!(py_ml_kem::ml_kem_encapsulate, m)?)?;
        m.add_function(wrap_pyfunction!(py_ml_kem::ml_kem_decapsulate, m)?)?;
    }

    #[cfg(feature = "ml-dsa")]
    {
        m.add_function(wrap_pyfunction!(py_ml_dsa::ml_dsa_generate_keypair, m)?)?;
        m.add_function(wrap_pyfunction!(py_ml_dsa::ml_dsa_sign, m)?)?;
        m.add_function(wrap_pyfunction!(py_ml_dsa::ml_dsa_verify, m)?)?;
    }

    #[cfg(all(
        feature = "ml-kem",
        feature = "sha2",
        any(feature = "aes-gcm", feature = "chacha20-poly1305")
    ))]
    {
        m.add_function(wrap_pyfunction!(py_hybrid::encrypt, m)?)?;
        m.add_function(wrap_pyfunction!(py_hybrid::decrypt, m)?)?;
    }

    #[cfg(feature = "aes-gcm")]
    {
        m.add_function(wrap_pyfunction!(py_symmetric::aes_gcm_encrypt, m)?)?;
        m.add_function(wrap_pyfunction!(py_symmetric::aes_gcm_decrypt, m)?)?;
    }

    #[cfg(feature = "chacha20-poly1305")]
    {
        m.add_function(wrap_pyfunction!(
            py_symmetric::chacha20_poly1305_encrypt,
            m
        )?)?;
        m.add_function(wrap_pyfunction!(
            py_symmetric::chacha20_poly1305_decrypt,
            m
        )?)?;
    }

    #[cfg(feature = "sha2")]
    {
        m.add_function(wrap_pyfunction!(py_hash::sha256, m)?)?;
        m.add_function(wrap_pyfunction!(py_hash::sha512, m)?)?;
        m.add_function(wrap_pyfunction!(py_hash::hkdf_sha256, m)?)?;
    }

    #[cfg(feature = "sha3")]
    {
        m.add_function(wrap_pyfunction!(py_hash::sha3_256, m)?)?;
        m.add_function(wrap_pyfunction!(py_hash::sha3_512, m)?)?;
        m.add_function(wrap_pyfunction!(py_hash::shake128, m)?)?;
        m.add_function(wrap_pyfunction!(py_hash::shake256, m)?)?;
    }

    Ok(())
}
