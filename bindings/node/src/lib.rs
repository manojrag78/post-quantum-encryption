//! NAPI-RS native Node-API bindings for `QuantumShield` (Node.js and Bun).
//!
//! All cryptographic operations execute in the Rust core. Every algorithm family
//! is feature-gated so custom native builds can exclude unused algorithms at
//! compile time.

#![allow(clippy::needless_pass_by_value)]

use napi::bindgen_prelude::*;
use napi_derive::napi;
use quantumshield_pqc::Error;

#[allow(dead_code)]
fn to_napi_err(err: Error) -> napi::Error {
    napi::Error::from_reason(err.to_string())
}

#[allow(dead_code)]
async fn run_blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> std::result::Result<T, Error> + Send + 'static,
{
    napi::tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| napi::Error::from_reason(format!("worker task failed: {e}")))?
        .map_err(to_napi_err)
}

/// Keypair returned across the Node-API boundary as binary buffers.
#[napi(object)]
pub struct NativeKeyPair {
    /// Serialized public key bytes.
    pub public_key: Uint8Array,
    /// Serialized private key bytes (seed).
    pub private_key: Uint8Array,
}

/// Result of ML-KEM encapsulation.
#[napi(object)]
pub struct NativeEncapsulation {
    /// Serialized ML-KEM ciphertext.
    pub ciphertext: Uint8Array,
    /// 32-byte shared secret.
    pub shared_secret: Uint8Array,
}

/// Result of hybrid decryption.
#[napi(object)]
pub struct NativeHybridDecryptResult {
    /// Decrypted plaintext bytes.
    pub plaintext: Uint8Array,
    /// Protocol version.
    pub version: u8,
    /// KEM identifier string.
    pub kem: String,
    /// AEAD identifier string.
    pub aead: String,
    /// Optional key identifier from envelope header.
    pub key_id: Option<Uint8Array>,
}

/// Return the list of compile-time enabled cryptographic features in this native binary.
#[napi]
#[must_use]
pub fn supported_features() -> Vec<String> {
    let mut feats = Vec::new();
    if cfg!(feature = "ml-kem") {
        feats.push("ml-kem".to_owned());
    }
    if cfg!(feature = "ml-dsa") {
        feats.push("ml-dsa".to_owned());
    }
    if cfg!(feature = "slh-dsa") {
        feats.push("slh-dsa".to_owned());
    }
    if cfg!(feature = "aes-gcm") {
        feats.push("aes-gcm".to_owned());
    }
    if cfg!(feature = "chacha20-poly1305") {
        feats.push("chacha20-poly1305".to_owned());
    }
    if cfg!(feature = "sha2") {
        feats.push("sha2".to_owned());
    }
    if cfg!(feature = "sha3") {
        feats.push("sha3".to_owned());
    }
    if cfg!(feature = "hybrid") {
        feats.push("hybrid".to_owned());
    }
    feats
}

// ---------------------------------------------------------------------------
// ML-KEM (FIPS 203)
// ---------------------------------------------------------------------------

#[cfg(feature = "ml-kem")]
pub use ml_kem_bindings::*;

#[cfg(feature = "ml-kem")]
mod ml_kem_bindings {
    use super::{
        run_blocking, to_napi_err, NativeEncapsulation, NativeKeyPair, Result, Uint8Array,
    };
    use napi_derive::napi;
    use quantumshield_pqc::ml_kem::{
        self, Ciphertext, MlKem1024, MlKem512, MlKem768, MlKemParameterSet, PublicKey, SecretKey,
    };
    use quantumshield_pqc::{Error, KemScheme};

    fn keygen_for<P>() -> std::result::Result<(Vec<u8>, Vec<u8>), Error>
    where
        P: MlKemParameterSet + KemScheme<PublicKey = PublicKey<P>, SecretKey = SecretKey<P>>,
    {
        let (pk, sk) = ml_kem::generate_keypair::<P>()?;
        let sk_bytes = sk.to_bytes()?;
        Ok((pk.to_bytes(), sk_bytes.expose_secret().to_vec()))
    }

    fn encaps_for<P>(pk_bytes: &[u8]) -> std::result::Result<(Vec<u8>, Vec<u8>), Error>
    where
        P: MlKemParameterSet + KemScheme<PublicKey = PublicKey<P>, Ciphertext = Ciphertext<P>>,
    {
        let pk = PublicKey::<P>::from_bytes(pk_bytes)?;
        let (ct, ss) = ml_kem::encapsulate(&pk)?;
        Ok((ct.to_bytes(), ss.expose_secret().to_vec()))
    }

    fn decaps_for<P>(sk_bytes: &[u8], ct_bytes: &[u8]) -> std::result::Result<Vec<u8>, Error>
    where
        P: MlKemParameterSet + KemScheme<SecretKey = SecretKey<P>, Ciphertext = Ciphertext<P>>,
    {
        let sk = SecretKey::<P>::from_bytes(sk_bytes)?;
        let ct = Ciphertext::<P>::from_bytes(ct_bytes)?;
        let ss = ml_kem::decapsulate(&sk, &ct)?;
        Ok(ss.expose_secret().to_vec())
    }

    /// Generate an ML-KEM keypair (`"ML-KEM-512"`, `"ML-KEM-768"`, or `"ML-KEM-1024"`).
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm is unsupported or RNG fails.
    #[napi]
    pub async fn ml_kem_generate_keypair(algorithm: String) -> Result<NativeKeyPair> {
        let (pk, sk) = run_blocking(move || match algorithm.as_str() {
            "ML-KEM-512" => keygen_for::<MlKem512>(),
            "ML-KEM-768" => keygen_for::<MlKem768>(),
            "ML-KEM-1024" => keygen_for::<MlKem1024>(),
            _ => Err(Error::UnsupportedAlgorithm("unknown ML-KEM parameter set")),
        })
        .await?;
        Ok(NativeKeyPair {
            public_key: Uint8Array::new(pk),
            private_key: Uint8Array::new(sk),
        })
    }

    /// Encapsulate a shared secret to an ML-KEM public key.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm or public key is invalid.
    #[napi]
    pub async fn ml_kem_encapsulate(
        algorithm: String,
        public_key: Uint8Array,
    ) -> Result<NativeEncapsulation> {
        let pk_vec = public_key.to_vec();
        let (ct, ss) = run_blocking(move || match algorithm.as_str() {
            "ML-KEM-512" => encaps_for::<MlKem512>(&pk_vec),
            "ML-KEM-768" => encaps_for::<MlKem768>(&pk_vec),
            "ML-KEM-1024" => encaps_for::<MlKem1024>(&pk_vec),
            _ => Err(Error::UnsupportedAlgorithm("unknown ML-KEM parameter set")),
        })
        .await?;
        Ok(NativeEncapsulation {
            ciphertext: Uint8Array::new(ct),
            shared_secret: Uint8Array::new(ss),
        })
    }

    /// Decapsulate an ML-KEM ciphertext using the recipient's 64-byte private seed.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm, key, or ciphertext is invalid.
    #[napi]
    pub async fn ml_kem_decapsulate(
        algorithm: String,
        private_key: Uint8Array,
        ciphertext: Uint8Array,
    ) -> Result<Uint8Array> {
        let sk_vec = private_key.to_vec();
        let ct_vec = ciphertext.to_vec();
        let ss = run_blocking(move || match algorithm.as_str() {
            "ML-KEM-512" => decaps_for::<MlKem512>(&sk_vec, &ct_vec),
            "ML-KEM-768" => decaps_for::<MlKem768>(&sk_vec, &ct_vec),
            "ML-KEM-1024" => decaps_for::<MlKem1024>(&sk_vec, &ct_vec),
            _ => Err(Error::UnsupportedAlgorithm("unknown ML-KEM parameter set")),
        })
        .await?;
        Ok(Uint8Array::new(ss))
    }

    /// Derive the public key bytes from a 64-byte ML-KEM private seed.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm or private key is invalid.
    #[napi]
    pub fn ml_kem_derive_public_key(
        algorithm: String,
        private_key: Uint8Array,
    ) -> Result<Uint8Array> {
        let sk_slice = private_key.as_ref();
        let pk = match algorithm.as_str() {
            "ML-KEM-512" => SecretKey::<MlKem512>::from_bytes(sk_slice)
                .map(|sk| sk.public_key().to_bytes())
                .map_err(to_napi_err)?,
            "ML-KEM-768" => SecretKey::<MlKem768>::from_bytes(sk_slice)
                .map(|sk| sk.public_key().to_bytes())
                .map_err(to_napi_err)?,
            "ML-KEM-1024" => SecretKey::<MlKem1024>::from_bytes(sk_slice)
                .map(|sk| sk.public_key().to_bytes())
                .map_err(to_napi_err)?,
            _ => {
                return Err(to_napi_err(Error::UnsupportedAlgorithm(
                    "unknown ML-KEM parameter set",
                )));
            }
        };
        Ok(Uint8Array::new(pk))
    }
}

// ---------------------------------------------------------------------------
// ML-DSA (FIPS 204)
// ---------------------------------------------------------------------------

#[cfg(feature = "ml-dsa")]
pub use ml_dsa_bindings::*;

#[cfg(feature = "ml-dsa")]
mod ml_dsa_bindings {
    use super::{run_blocking, NativeKeyPair, Result, Uint8Array};
    use napi_derive::napi;
    use quantumshield_pqc::ml_dsa::{
        self, MlDsa44, MlDsa65, MlDsa87, MlDsaParameterSet, PublicKey, SecretKey, Signature,
    };
    use quantumshield_pqc::Error;

    fn keygen_for<P: MlDsaParameterSet>() -> std::result::Result<(Vec<u8>, Vec<u8>), Error> {
        let (pk, sk) = ml_dsa::generate_keypair::<P>()?;
        Ok((pk.to_bytes(), sk.to_bytes().expose_secret().to_vec()))
    }

    fn sign_for<P: MlDsaParameterSet>(
        sk_bytes: &[u8],
        msg: &[u8],
        ctx: &[u8],
    ) -> std::result::Result<Vec<u8>, Error> {
        let sk = SecretKey::<P>::from_bytes(sk_bytes)?;
        let sig = ml_dsa::sign_with_context(&sk, msg, ctx)?;
        Ok(sig.to_bytes())
    }

    fn verify_for<P: MlDsaParameterSet>(
        pk_bytes: &[u8],
        msg: &[u8],
        sig_bytes: &[u8],
        ctx: &[u8],
    ) -> std::result::Result<bool, Error> {
        let pk = PublicKey::<P>::from_bytes(pk_bytes)?;
        let sig = Signature::<P>::from_bytes(sig_bytes)?;
        Ok(ml_dsa::verify_with_context(&pk, msg, ctx, &sig))
    }

    /// Generate an ML-DSA keypair (`"ML-DSA-44"`, `"ML-DSA-65"`, or `"ML-DSA-87"`).
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm is unsupported or RNG fails.
    #[napi]
    pub async fn ml_dsa_generate_keypair(algorithm: String) -> Result<NativeKeyPair> {
        let (pk, sk) = run_blocking(move || match algorithm.as_str() {
            "ML-DSA-44" => keygen_for::<MlDsa44>(),
            "ML-DSA-65" => keygen_for::<MlDsa65>(),
            "ML-DSA-87" => keygen_for::<MlDsa87>(),
            _ => Err(Error::UnsupportedAlgorithm("unknown ML-DSA parameter set")),
        })
        .await?;
        Ok(NativeKeyPair {
            public_key: Uint8Array::new(pk),
            private_key: Uint8Array::new(sk),
        })
    }

    /// Sign a message with ML-DSA using an optional FIPS 204 context string.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm, key, or context is invalid.
    #[napi]
    pub async fn ml_dsa_sign(
        algorithm: String,
        private_key: Uint8Array,
        message: Uint8Array,
        context: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let sk_vec = private_key.to_vec();
        let msg_vec = message.to_vec();
        let ctx_vec = context.map(|c| c.to_vec()).unwrap_or_default();
        let sig = run_blocking(move || match algorithm.as_str() {
            "ML-DSA-44" => sign_for::<MlDsa44>(&sk_vec, &msg_vec, &ctx_vec),
            "ML-DSA-65" => sign_for::<MlDsa65>(&sk_vec, &msg_vec, &ctx_vec),
            "ML-DSA-87" => sign_for::<MlDsa87>(&sk_vec, &msg_vec, &ctx_vec),
            _ => Err(Error::UnsupportedAlgorithm("unknown ML-DSA parameter set")),
        })
        .await?;
        Ok(Uint8Array::new(sig))
    }

    /// Verify an ML-DSA signature.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm or key/signature encoding is invalid.
    #[napi]
    pub async fn ml_dsa_verify(
        algorithm: String,
        public_key: Uint8Array,
        message: Uint8Array,
        signature: Uint8Array,
        context: Option<Uint8Array>,
    ) -> Result<bool> {
        let pk_vec = public_key.to_vec();
        let msg_vec = message.to_vec();
        let sig_vec = signature.to_vec();
        let ctx_vec = context.map(|c| c.to_vec()).unwrap_or_default();
        run_blocking(move || match algorithm.as_str() {
            "ML-DSA-44" => verify_for::<MlDsa44>(&pk_vec, &msg_vec, &sig_vec, &ctx_vec),
            "ML-DSA-65" => verify_for::<MlDsa65>(&pk_vec, &msg_vec, &sig_vec, &ctx_vec),
            "ML-DSA-87" => verify_for::<MlDsa87>(&pk_vec, &msg_vec, &sig_vec, &ctx_vec),
            _ => Err(Error::UnsupportedAlgorithm("unknown ML-DSA parameter set")),
        })
        .await
    }
}

// ---------------------------------------------------------------------------
// SLH-DSA (FIPS 205)
// ---------------------------------------------------------------------------

#[cfg(feature = "slh-dsa")]
pub use slh_dsa_bindings::*;

#[cfg(feature = "slh-dsa")]
mod slh_dsa_bindings {
    use super::{run_blocking, NativeKeyPair, Result, Uint8Array};
    use napi_derive::napi;
    use quantumshield_pqc::slh_dsa::{
        self, PublicKey, SecretKey, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f,
        Sha2_256s, Shake128f, Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature,
        SlhDsaParameterSet,
    };
    use quantumshield_pqc::Error;

    fn keygen_for<P: SlhDsaParameterSet>() -> std::result::Result<(Vec<u8>, Vec<u8>), Error> {
        let (pk, sk) = slh_dsa::generate_keypair::<P>()?;
        Ok((pk.to_bytes(), sk.to_bytes().expose_secret().to_vec()))
    }

    fn sign_for<P: SlhDsaParameterSet>(
        sk_bytes: &[u8],
        msg: &[u8],
        ctx: &[u8],
    ) -> std::result::Result<Vec<u8>, Error> {
        let sk = SecretKey::<P>::from_bytes(sk_bytes)?;
        let sig = slh_dsa::sign_with_context(&sk, msg, ctx)?;
        Ok(sig.to_bytes())
    }

    fn verify_for<P: SlhDsaParameterSet>(
        pk_bytes: &[u8],
        msg: &[u8],
        sig_bytes: &[u8],
        ctx: &[u8],
    ) -> std::result::Result<bool, Error> {
        let pk = PublicKey::<P>::from_bytes(pk_bytes)?;
        let sig = Signature::<P>::from_bytes(sig_bytes)?;
        Ok(slh_dsa::verify_with_context(&pk, msg, ctx, &sig))
    }

    macro_rules! dispatch_slh {
        ($alg:expr, $fn_name:ident $(, $arg:expr)*) => {
            match $alg {
                "SLH-DSA-SHA2-128s" => $fn_name::<Sha2_128s>($($arg),*),
                "SLH-DSA-SHA2-128f" => $fn_name::<Sha2_128f>($($arg),*),
                "SLH-DSA-SHA2-192s" => $fn_name::<Sha2_192s>($($arg),*),
                "SLH-DSA-SHA2-192f" => $fn_name::<Sha2_192f>($($arg),*),
                "SLH-DSA-SHA2-256s" => $fn_name::<Sha2_256s>($($arg),*),
                "SLH-DSA-SHA2-256f" => $fn_name::<Sha2_256f>($($arg),*),
                "SLH-DSA-SHAKE-128s" => $fn_name::<Shake128s>($($arg),*),
                "SLH-DSA-SHAKE-128f" => $fn_name::<Shake128f>($($arg),*),
                "SLH-DSA-SHAKE-192s" => $fn_name::<Shake192s>($($arg),*),
                "SLH-DSA-SHAKE-192f" => $fn_name::<Shake192f>($($arg),*),
                "SLH-DSA-SHAKE-256s" => $fn_name::<Shake256s>($($arg),*),
                "SLH-DSA-SHAKE-256f" => $fn_name::<Shake256f>($($arg),*),
                _ => Err(Error::UnsupportedAlgorithm("unknown SLH-DSA parameter set")),
            }
        };
    }

    /// Generate an SLH-DSA keypair for any of the 12 FIPS 205 parameter sets.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm is unsupported or RNG fails.
    #[napi]
    pub async fn slh_dsa_generate_keypair(algorithm: String) -> Result<NativeKeyPair> {
        let (pk, sk) = run_blocking(move || dispatch_slh!(algorithm.as_str(), keygen_for)).await?;
        Ok(NativeKeyPair {
            public_key: Uint8Array::new(pk),
            private_key: Uint8Array::new(sk),
        })
    }

    /// Sign a message with SLH-DSA using an optional FIPS 205 context string.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm, key, or context is invalid.
    #[napi]
    pub async fn slh_dsa_sign(
        algorithm: String,
        private_key: Uint8Array,
        message: Uint8Array,
        context: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let sk_vec = private_key.to_vec();
        let msg_vec = message.to_vec();
        let ctx_vec = context.map(|c| c.to_vec()).unwrap_or_default();
        let sig = run_blocking(move || {
            dispatch_slh!(algorithm.as_str(), sign_for, &sk_vec, &msg_vec, &ctx_vec)
        })
        .await?;
        Ok(Uint8Array::new(sig))
    }

    /// Verify an SLH-DSA signature.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm or key/signature encoding is invalid.
    #[napi]
    pub async fn slh_dsa_verify(
        algorithm: String,
        public_key: Uint8Array,
        message: Uint8Array,
        signature: Uint8Array,
        context: Option<Uint8Array>,
    ) -> Result<bool> {
        let pk_vec = public_key.to_vec();
        let msg_vec = message.to_vec();
        let sig_vec = signature.to_vec();
        let ctx_vec = context.map(|c| c.to_vec()).unwrap_or_default();
        run_blocking(move || {
            dispatch_slh!(
                algorithm.as_str(),
                verify_for,
                &pk_vec,
                &msg_vec,
                &sig_vec,
                &ctx_vec
            )
        })
        .await
    }
}

// ---------------------------------------------------------------------------
// Hybrid Encryption
// ---------------------------------------------------------------------------

#[cfg(feature = "hybrid")]
pub use hybrid_bindings::*;

#[cfg(feature = "hybrid")]
mod hybrid_bindings {
    use super::{run_blocking, NativeHybridDecryptResult, Result, Uint8Array};
    use napi_derive::napi;
    use quantumshield_pqc::hybrid::{
        self, EncryptOptions, HybridAead, HybridKem, RecipientPublicKey, RecipientSecretKey,
    };
    use quantumshield_pqc::Error;

    fn parse_kem(s: &str) -> std::result::Result<HybridKem, Error> {
        match s {
            "ML-KEM-512" => Ok(HybridKem::MlKem512),
            "ML-KEM-768" => Ok(HybridKem::MlKem768),
            "ML-KEM-1024" => Ok(HybridKem::MlKem1024),
            _ => Err(Error::UnsupportedAlgorithm("unknown hybrid KEM algorithm")),
        }
    }

    fn parse_aead(s: &str) -> std::result::Result<HybridAead, Error> {
        match s {
            "AES-256-GCM" => Ok(HybridAead::Aes256Gcm),
            "ChaCha20-Poly1305" => Ok(HybridAead::ChaCha20Poly1305),
            _ => Err(Error::UnsupportedAlgorithm("unknown hybrid AEAD algorithm")),
        }
    }

    /// Encrypt `plaintext` for a recipient's ML-KEM public key using the versioned hybrid envelope.
    ///
    /// # Errors
    /// Returns a Node-API error if the algorithm, public key, or encryption fails.
    #[napi]
    pub async fn hybrid_encrypt(
        kem: String,
        aead: String,
        recipient_public_key: Uint8Array,
        plaintext: Uint8Array,
        key_id: Option<Uint8Array>,
        associated_data: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let pk_vec = recipient_public_key.to_vec();
        let plaintext_vec = plaintext.to_vec();
        let key_id_vec = key_id.map(|k| k.to_vec());
        let aad_vec = associated_data.map(|a| a.to_vec()).unwrap_or_default();

        let env = run_blocking(move || {
            let kem_alg = parse_kem(&kem)?;
            let aead_alg = parse_aead(&aead)?;
            let pk = RecipientPublicKey::from_bytes(kem_alg, &pk_vec)?;
            let opts = EncryptOptions {
                aead: aead_alg,
                key_id: key_id_vec.as_deref(),
                aad: &aad_vec,
            };
            hybrid::encrypt(&pk, &plaintext_vec, &opts)
        })
        .await?;
        Ok(Uint8Array::new(env))
    }

    /// Decrypt a versioned hybrid ciphertext envelope using the recipient's 64-byte private seed.
    ///
    /// # Errors
    /// Returns a Node-API error if authentication fails or the envelope is invalid.
    #[napi]
    pub async fn hybrid_decrypt(
        kem: String,
        recipient_private_key: Uint8Array,
        envelope: Uint8Array,
        aad: Option<Uint8Array>,
    ) -> Result<NativeHybridDecryptResult> {
        let sk_vec = recipient_private_key.to_vec();
        let env_vec = envelope.to_vec();
        let aad_vec = aad.map(|a| a.to_vec()).unwrap_or_default();

        let (pt, meta) = run_blocking(move || {
            let kem_alg = parse_kem(&kem)?;
            let sk = RecipientSecretKey::from_bytes(kem_alg, &sk_vec)?;
            hybrid::decrypt(&sk, &env_vec, &aad_vec)
        })
        .await?;

        let kem_str = match meta.kem {
            HybridKem::MlKem512 => "ML-KEM-512",
            HybridKem::MlKem768 => "ML-KEM-768",
            HybridKem::MlKem1024 => "ML-KEM-1024",
        };
        let aead_str = match meta.aead {
            HybridAead::Aes256Gcm => "AES-256-GCM",
            HybridAead::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        };

        Ok(NativeHybridDecryptResult {
            plaintext: Uint8Array::new(pt.expose_secret().to_vec()),
            version: meta.version,
            kem: kem_str.to_owned(),
            aead: aead_str.to_owned(),
            key_id: meta.key_id.map(Uint8Array::new),
        })
    }
}

// ---------------------------------------------------------------------------
// Hashing & HKDF
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
pub use sha2_bindings::*;

#[cfg(feature = "sha2")]
mod sha2_bindings {
    use super::{to_napi_err, Result, Uint8Array};
    use napi_derive::napi;
    use quantumshield_pqc::hash;

    /// Compute SHA-256 digest.
    #[napi]
    #[must_use]
    pub fn sha256(data: Uint8Array) -> Uint8Array {
        Uint8Array::new(hash::sha256(data.as_ref()).to_vec())
    }

    /// Compute SHA-384 digest.
    #[napi]
    #[must_use]
    pub fn sha384(data: Uint8Array) -> Uint8Array {
        Uint8Array::new(hash::sha384(data.as_ref()).to_vec())
    }

    /// Compute SHA-512 digest.
    #[napi]
    #[must_use]
    pub fn sha512(data: Uint8Array) -> Uint8Array {
        Uint8Array::new(hash::sha512(data.as_ref()).to_vec())
    }

    /// Derive key material using HKDF-SHA256 (RFC 5869).
    ///
    /// # Errors
    /// Returns a Node-API error if `out_len` exceeds `255 * 32`.
    #[napi]
    pub fn hkdf_sha256(
        ikm: Uint8Array,
        out_len: u32,
        salt: Option<Uint8Array>,
        info: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let salt_slice = salt.as_ref().map(AsRef::as_ref);
        let info_slice = info.as_ref().map_or(&[][..], AsRef::as_ref);
        let okm = hash::hkdf_sha256(salt_slice, ikm.as_ref(), info_slice, out_len as usize)
            .map_err(to_napi_err)?;
        Ok(Uint8Array::new(okm.expose_secret().to_vec()))
    }
}

#[cfg(feature = "sha3")]
pub use sha3_bindings::*;

#[cfg(feature = "sha3")]
mod sha3_bindings {
    use super::Uint8Array;
    use napi_derive::napi;
    use quantumshield_pqc::hash;

    /// Compute SHA3-256 digest.
    #[napi]
    #[must_use]
    pub fn sha3_256(data: Uint8Array) -> Uint8Array {
        Uint8Array::new(hash::sha3_256(data.as_ref()).to_vec())
    }

    /// Compute SHA3-512 digest.
    #[napi]
    #[must_use]
    pub fn sha3_512(data: Uint8Array) -> Uint8Array {
        Uint8Array::new(hash::sha3_512(data.as_ref()).to_vec())
    }

    /// Compute SHAKE128 extendable output.
    #[napi]
    #[must_use]
    pub fn shake128(data: Uint8Array, out_len: u32) -> Uint8Array {
        Uint8Array::new(hash::shake128(data.as_ref(), out_len as usize))
    }

    /// Compute SHAKE256 extendable output.
    #[napi]
    #[must_use]
    pub fn shake256(data: Uint8Array, out_len: u32) -> Uint8Array {
        Uint8Array::new(hash::shake256(data.as_ref(), out_len as usize))
    }
}

// ---------------------------------------------------------------------------
// Symmetric AEAD
// ---------------------------------------------------------------------------

#[cfg(feature = "aes-gcm")]
pub use aes_gcm_bindings::*;

#[cfg(feature = "aes-gcm")]
mod aes_gcm_bindings {
    use super::{to_napi_err, Result, Uint8Array};
    use napi_derive::napi;
    use quantumshield_pqc::symmetric::aes_256_gcm;
    use quantumshield_pqc::Error;

    /// Encrypt with AES-256-GCM (32-byte key, 12-byte nonce).
    ///
    /// # Errors
    /// Returns a Node-API error if key/nonce length is invalid or encryption fails.
    #[napi]
    pub fn aes256_gcm_encrypt(
        key: Uint8Array,
        nonce: Uint8Array,
        plaintext: Uint8Array,
        aad: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let k: [u8; 32] = key
            .as_ref()
            .try_into()
            .map_err(|_| to_napi_err(Error::InvalidKey("AES-256-GCM key must be 32 bytes")))?;
        let n: [u8; 12] = nonce
            .as_ref()
            .try_into()
            .map_err(|_| to_napi_err(Error::InvalidNonce("AES-256-GCM nonce must be 12 bytes")))?;
        let ct = aes_256_gcm::encrypt(
            &k,
            &n,
            plaintext.as_ref(),
            aad.as_ref().map_or(&[][..], AsRef::as_ref),
        )
        .map_err(to_napi_err)?;
        Ok(Uint8Array::new(ct))
    }

    /// Decrypt with AES-256-GCM (32-byte key, 12-byte nonce).
    ///
    /// # Errors
    /// Returns a Node-API error if key/nonce length is invalid or authentication fails.
    #[napi]
    pub fn aes256_gcm_decrypt(
        key: Uint8Array,
        nonce: Uint8Array,
        ciphertext: Uint8Array,
        aad: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let k: [u8; 32] = key
            .as_ref()
            .try_into()
            .map_err(|_| to_napi_err(Error::InvalidKey("AES-256-GCM key must be 32 bytes")))?;
        let n: [u8; 12] = nonce
            .as_ref()
            .try_into()
            .map_err(|_| to_napi_err(Error::InvalidNonce("AES-256-GCM nonce must be 12 bytes")))?;
        let pt = aes_256_gcm::decrypt(
            &k,
            &n,
            ciphertext.as_ref(),
            aad.as_ref().map_or(&[][..], AsRef::as_ref),
        )
        .map_err(to_napi_err)?;
        Ok(Uint8Array::new(pt.expose_secret().to_vec()))
    }
}

#[cfg(feature = "chacha20-poly1305")]
pub use chacha20_bindings::*;

#[cfg(feature = "chacha20-poly1305")]
mod chacha20_bindings {
    use super::{to_napi_err, Result, Uint8Array};
    use napi_derive::napi;
    use quantumshield_pqc::symmetric::chacha20_poly1305_impl;
    use quantumshield_pqc::Error;

    /// Encrypt with ChaCha20-Poly1305 (32-byte key, 12-byte nonce).
    ///
    /// # Errors
    /// Returns a Node-API error if key/nonce length is invalid or encryption fails.
    #[napi]
    pub fn chacha20_poly1305_encrypt(
        key: Uint8Array,
        nonce: Uint8Array,
        plaintext: Uint8Array,
        aad: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let k: [u8; 32] = key.as_ref().try_into().map_err(|_| {
            to_napi_err(Error::InvalidKey("ChaCha20-Poly1305 key must be 32 bytes"))
        })?;
        let n: [u8; 12] = nonce.as_ref().try_into().map_err(|_| {
            to_napi_err(Error::InvalidNonce(
                "ChaCha20-Poly1305 nonce must be 12 bytes",
            ))
        })?;
        let ct = chacha20_poly1305_impl::encrypt(
            &k,
            &n,
            plaintext.as_ref(),
            aad.as_ref().map_or(&[][..], AsRef::as_ref),
        )
        .map_err(to_napi_err)?;
        Ok(Uint8Array::new(ct))
    }

    /// Decrypt with ChaCha20-Poly1305 (32-byte key, 12-byte nonce).
    ///
    /// # Errors
    /// Returns a Node-API error if key/nonce length is invalid or authentication fails.
    #[napi]
    pub fn chacha20_poly1305_decrypt(
        key: Uint8Array,
        nonce: Uint8Array,
        ciphertext: Uint8Array,
        aad: Option<Uint8Array>,
    ) -> Result<Uint8Array> {
        let k: [u8; 32] = key.as_ref().try_into().map_err(|_| {
            to_napi_err(Error::InvalidKey("ChaCha20-Poly1305 key must be 32 bytes"))
        })?;
        let n: [u8; 12] = nonce.as_ref().try_into().map_err(|_| {
            to_napi_err(Error::InvalidNonce(
                "ChaCha20-Poly1305 nonce must be 12 bytes",
            ))
        })?;
        let pt = chacha20_poly1305_impl::decrypt(
            &k,
            &n,
            ciphertext.as_ref(),
            aad.as_ref().map_or(&[][..], AsRef::as_ref),
        )
        .map_err(to_napi_err)?;
        Ok(Uint8Array::new(pt.expose_secret().to_vec()))
    }
}
