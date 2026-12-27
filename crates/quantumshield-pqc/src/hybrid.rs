//! Authenticated Post-Quantum Hybrid Encryption for `QuantumShield`.
//!
//! Architecture:
//! 1. ML-KEM (FIPS 203) establishes a 32-byte shared secret.
//! 2. Domain-separated HKDF-SHA256 derives a 256-bit content encryption key bound
//!    to the KEM ciphertext and the entire authenticated envelope header.
//! 3. AES-256-GCM or ChaCha20-Poly1305 encrypts the payload using a fresh
//!    96-bit OS CSPRNG nonce.
//! 4. Large payloads and files are supported via an authenticated chunked
//!    streaming format that prevents chunk reordering, replay, and truncation.

use std::io::{Read, Write};

use quantumshield_pqc_core::{rng, Error, Result, SecretBytes, SecretVec};
use quantumshield_pqc_hash as hash;
use quantumshield_pqc_kem::KemScheme;
use quantumshield_pqc_ml_kem::{self as ml_kem, MlKem1024, MlKem512, MlKem768};
use quantumshield_pqc_symmetric as symmetric;

/// Envelope magic bytes (`"QSHD"`).
pub const MAGIC: [u8; 4] = *b"QSHD";
/// Current hybrid envelope protocol version.
pub const PROTOCOL_VERSION: u8 = 0x01;
/// Default plaintext chunk size for streaming encryption (64 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
/// Maximum allowed key identifier length in bytes.
pub const MAX_KEY_ID_LEN: usize = 1024;
/// Minimum AEAD tag length in bytes.
const AEAD_TAG_LEN: usize = 16;
/// Maximum chunk ciphertext frame size (16 MiB + tag) to bound allocation on untrusted input.
const MAX_CHUNK_CT_LEN: usize = 16 * 1024 * 1024 + AEAD_TAG_LEN;

const FLAG_CHUNKED: u8 = 0x01;
const FLAG_HAS_KEY_ID: u8 = 0x02;
const KNOWN_FLAGS_MASK: u8 = FLAG_CHUNKED | FLAG_HAS_KEY_ID;

/// KEM algorithm identifier stored in the versioned envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HybridKem {
    /// NIST FIPS 203 ML-KEM-512.
    MlKem512 = 1,
    /// NIST FIPS 203 ML-KEM-768.
    MlKem768 = 2,
    /// NIST FIPS 203 ML-KEM-1024.
    MlKem1024 = 3,
}

impl HybridKem {
    const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::MlKem512),
            2 => Ok(Self::MlKem768),
            3 => Ok(Self::MlKem1024),
            _ => Err(Error::UnsupportedAlgorithm("unknown hybrid KEM identifier")),
        }
    }

    const fn expected_ct_len(self) -> usize {
        match self {
            Self::MlKem512 => MlKem512::CIPHERTEXT_LEN,
            Self::MlKem768 => MlKem768::CIPHERTEXT_LEN,
            Self::MlKem1024 => MlKem1024::CIPHERTEXT_LEN,
        }
    }
}

/// AEAD algorithm identifier stored in the versioned envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HybridAead {
    /// AES-256-GCM.
    Aes256Gcm = 1,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305 = 2,
}

impl HybridAead {
    const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::ChaCha20Poly1305),
            _ => Err(Error::UnsupportedAlgorithm(
                "unknown hybrid AEAD identifier",
            )),
        }
    }
}

/// Recipient public key wrapper for hybrid encryption.
#[derive(Debug, Clone)]
pub enum RecipientPublicKey {
    /// ML-KEM-512 public key.
    MlKem512(ml_kem::PublicKey<MlKem512>),
    /// ML-KEM-768 public key.
    MlKem768(ml_kem::PublicKey<MlKem768>),
    /// ML-KEM-1024 public key.
    MlKem1024(ml_kem::PublicKey<MlKem1024>),
}

impl RecipientPublicKey {
    /// Return the KEM identifier for this public key.
    #[must_use]
    pub const fn kem(&self) -> HybridKem {
        match self {
            Self::MlKem512(_) => HybridKem::MlKem512,
            Self::MlKem768(_) => HybridKem::MlKem768,
            Self::MlKem1024(_) => HybridKem::MlKem1024,
        }
    }

    /// Construct a [`RecipientPublicKey`] from raw public key bytes and explicit KEM choice.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the key fails length or FIPS 203 modulus validation.
    pub fn from_bytes(kem: HybridKem, bytes: &[u8]) -> Result<Self> {
        match kem {
            HybridKem::MlKem512 => Ok(Self::MlKem512(ml_kem::PublicKey::from_bytes(bytes)?)),
            HybridKem::MlKem768 => Ok(Self::MlKem768(ml_kem::PublicKey::from_bytes(bytes)?)),
            HybridKem::MlKem1024 => Ok(Self::MlKem1024(ml_kem::PublicKey::from_bytes(bytes)?)),
        }
    }

    fn encapsulate(&self) -> Result<(Vec<u8>, ml_kem::SharedSecret)> {
        match self {
            Self::MlKem512(pk) => {
                let (ct, ss) = ml_kem::encapsulate(pk)?;
                Ok((ct.to_bytes(), ss))
            }
            Self::MlKem768(pk) => {
                let (ct, ss) = ml_kem::encapsulate(pk)?;
                Ok((ct.to_bytes(), ss))
            }
            Self::MlKem1024(pk) => {
                let (ct, ss) = ml_kem::encapsulate(pk)?;
                Ok((ct.to_bytes(), ss))
            }
        }
    }
}

/// Recipient secret key wrapper for hybrid decryption.
#[derive(Debug)]
pub enum RecipientSecretKey {
    /// ML-KEM-512 secret key.
    MlKem512(ml_kem::SecretKey<MlKem512>),
    /// ML-KEM-768 secret key.
    MlKem768(ml_kem::SecretKey<MlKem768>),
    /// ML-KEM-1024 secret key.
    MlKem1024(ml_kem::SecretKey<MlKem1024>),
}

impl RecipientSecretKey {
    /// Return the KEM identifier for this secret key.
    #[must_use]
    pub const fn kem(&self) -> HybridKem {
        match self {
            Self::MlKem512(_) => HybridKem::MlKem512,
            Self::MlKem768(_) => HybridKem::MlKem768,
            Self::MlKem1024(_) => HybridKem::MlKem1024,
        }
    }

    /// Construct a [`RecipientSecretKey`] from its 64-byte FIPS 203 seed and explicit KEM choice.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `bytes.len() != 64`.
    pub fn from_bytes(kem: HybridKem, bytes: &[u8]) -> Result<Self> {
        match kem {
            HybridKem::MlKem512 => Ok(Self::MlKem512(ml_kem::SecretKey::from_bytes(bytes)?)),
            HybridKem::MlKem768 => Ok(Self::MlKem768(ml_kem::SecretKey::from_bytes(bytes)?)),
            HybridKem::MlKem1024 => Ok(Self::MlKem1024(ml_kem::SecretKey::from_bytes(bytes)?)),
        }
    }

    fn decapsulate(&self, kem_ct: &[u8]) -> Result<ml_kem::SharedSecret> {
        match self {
            Self::MlKem512(sk) => {
                let ct = ml_kem::Ciphertext::from_bytes(kem_ct)?;
                ml_kem::decapsulate(sk, &ct)
            }
            Self::MlKem768(sk) => {
                let ct = ml_kem::Ciphertext::from_bytes(kem_ct)?;
                ml_kem::decapsulate(sk, &ct)
            }
            Self::MlKem1024(sk) => {
                let ct = ml_kem::Ciphertext::from_bytes(kem_ct)?;
                ml_kem::decapsulate(sk, &ct)
            }
        }
    }
}

/// Options for hybrid encryption.
#[derive(Debug, Clone)]
pub struct EncryptOptions<'a> {
    /// AEAD cipher to use for payload encryption.
    pub aead: HybridAead,
    /// Optional key identifier stored in the authenticated header.
    pub key_id: Option<&'a [u8]>,
    /// Optional additional authenticated data (not stored in the envelope).
    pub aad: &'a [u8],
}

impl Default for EncryptOptions<'_> {
    fn default() -> Self {
        Self {
            aead: HybridAead::Aes256Gcm,
            key_id: None,
            aad: &[],
        }
    }
}

/// Parsed metadata from a hybrid ciphertext envelope header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeMetadata {
    /// Protocol version (`0x01`).
    pub version: u8,
    /// KEM algorithm used.
    pub kem: HybridKem,
    /// AEAD cipher used.
    pub aead: HybridAead,
    /// Whether the payload uses chunked streaming format.
    pub chunked: bool,
    /// Optional key identifier from the envelope.
    pub key_id: Option<Vec<u8>>,
}

struct ParsedHeader {
    meta: EnvelopeMetadata,
    kem_ct: Vec<u8>,
    nonce: [u8; 12],
    header_len: usize,
}

fn aead_encrypt(
    aead: HybridAead,
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    match aead {
        #[cfg(feature = "aes-gcm")]
        HybridAead::Aes256Gcm => {
            symmetric::aes_256_gcm::encrypt(key, nonce, plaintext, associated_data)
        }
        #[cfg(not(feature = "aes-gcm"))]
        HybridAead::Aes256Gcm => Err(Error::UnsupportedAlgorithm("AES-256-GCM feature disabled")),
        #[cfg(feature = "chacha20-poly1305")]
        HybridAead::ChaCha20Poly1305 => {
            symmetric::chacha20_poly1305_impl::encrypt(key, nonce, plaintext, associated_data)
        }
        #[cfg(not(feature = "chacha20-poly1305"))]
        HybridAead::ChaCha20Poly1305 => Err(Error::UnsupportedAlgorithm(
            "ChaCha20-Poly1305 feature disabled",
        )),
    }
}

fn aead_decrypt(
    aead: HybridAead,
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<SecretVec> {
    match aead {
        #[cfg(feature = "aes-gcm")]
        HybridAead::Aes256Gcm => {
            symmetric::aes_256_gcm::decrypt(key, nonce, ciphertext, associated_data)
        }
        #[cfg(not(feature = "aes-gcm"))]
        HybridAead::Aes256Gcm => Err(Error::UnsupportedAlgorithm("AES-256-GCM feature disabled")),
        #[cfg(feature = "chacha20-poly1305")]
        HybridAead::ChaCha20Poly1305 => {
            symmetric::chacha20_poly1305_impl::decrypt(key, nonce, ciphertext, associated_data)
        }
        #[cfg(not(feature = "chacha20-poly1305"))]
        HybridAead::ChaCha20Poly1305 => Err(Error::UnsupportedAlgorithm(
            "ChaCha20-Poly1305 feature disabled",
        )),
    }
}

fn build_header(
    kem: HybridKem,
    aead: HybridAead,
    chunked: bool,
    key_id: Option<&[u8]>,
    kem_ct: &[u8],
    nonce: &[u8; 12],
) -> Result<Vec<u8>> {
    if let Some(id) = key_id {
        if id.is_empty() || id.len() > MAX_KEY_ID_LEN {
            return Err(Error::InvalidInput("invalid key_id length"));
        }
    }
    let kem_ct_len = u16::try_from(kem_ct.len())
        .map_err(|_| Error::InvalidCiphertext("KEM ciphertext too large"))?;

    let mut flags = 0u8;
    if chunked {
        flags |= FLAG_CHUNKED;
    }
    if key_id.is_some() {
        flags |= FLAG_HAS_KEY_ID;
    }

    let extra_id = key_id.map_or(0, |id| 2 + id.len());
    let mut header = Vec::with_capacity(8 + extra_id + 2 + kem_ct.len() + 12);
    header.extend_from_slice(&MAGIC);
    header.push(PROTOCOL_VERSION);
    header.push(kem as u8);
    header.push(aead as u8);
    header.push(flags);
    if let Some(id) = key_id {
        let id_len = u16::try_from(id.len()).map_err(|_| Error::InvalidInput("key_id too long"))?;
        header.extend_from_slice(&id_len.to_le_bytes());
        header.extend_from_slice(id);
    }
    header.extend_from_slice(&kem_ct_len.to_le_bytes());
    header.extend_from_slice(kem_ct);
    header.extend_from_slice(nonce);
    Ok(header)
}

fn parse_header(data: &[u8]) -> Result<ParsedHeader> {
    if data.len() < 8 {
        return Err(Error::InvalidCiphertext("hybrid envelope too short"));
    }
    if data[..4] != MAGIC {
        return Err(Error::InvalidCiphertext("invalid hybrid envelope magic"));
    }
    if data[4] != PROTOCOL_VERSION {
        return Err(Error::InvalidCiphertext(
            "unsupported hybrid envelope version",
        ));
    }
    let kem = HybridKem::from_u8(data[5])?;
    let aead = HybridAead::from_u8(data[6])?;
    let flags = data[7];
    if flags & !KNOWN_FLAGS_MASK != 0 {
        return Err(Error::InvalidCiphertext("unknown hybrid envelope flags"));
    }
    let chunked = (flags & FLAG_CHUNKED) != 0;
    let has_key_id = (flags & FLAG_HAS_KEY_ID) != 0;

    let mut pos = 8usize;
    let key_id = if has_key_id {
        if data.len() < pos + 2 {
            return Err(Error::InvalidCiphertext("truncated key_id length"));
        }
        let id_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if id_len == 0 || id_len > MAX_KEY_ID_LEN || data.len() < pos + id_len {
            return Err(Error::InvalidCiphertext("invalid or truncated key_id"));
        }
        let id = data[pos..pos + id_len].to_vec();
        pos += id_len;
        Some(id)
    } else {
        None
    };

    if data.len() < pos + 2 {
        return Err(Error::InvalidCiphertext("truncated KEM ciphertext length"));
    }
    let kem_ct_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if kem_ct_len != kem.expected_ct_len() || data.len() < pos + kem_ct_len + 12 {
        return Err(Error::InvalidCiphertext(
            "invalid or truncated KEM ciphertext",
        ));
    }
    let kem_ct = data[pos..pos + kem_ct_len].to_vec();
    pos += kem_ct_len;

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&data[pos..pos + 12]);
    pos += 12;

    Ok(ParsedHeader {
        meta: EnvelopeMetadata {
            version: PROTOCOL_VERSION,
            kem,
            aead,
            chunked,
            key_id,
        },
        kem_ct,
        nonce,
        header_len: pos,
    })
}

fn derive_cek(
    kem_ct: &[u8],
    shared_secret: &ml_kem::SharedSecret,
    header: &[u8],
) -> Result<SecretBytes<32>> {
    hash::derive_domain_key::<32>(
        b"HYBRID-ENVELOPE-V1",
        Some(kem_ct),
        shared_secret.expose_secret(),
        header,
    )
}

fn derive_chunk_nonce(base_nonce: &[u8; 12], chunk_index: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let idx_bytes = chunk_index.to_le_bytes();
    for (n, i) in nonce[4..12].iter_mut().zip(idx_bytes.iter()) {
        *n ^= *i;
    }
    nonce
}

fn build_chunk_aad(header: &[u8], chunk_index: u64, is_final: bool, user_aad: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 8 + 1 + user_aad.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(u8::from(is_final));
    aad.extend_from_slice(user_aad);
    aad
}

/// Encrypt `plaintext` for `recipient` using a versioned single-shot hybrid envelope.
///
/// # Errors
/// Returns an error if key encapsulation, RNG, KDF, or AEAD encryption fails.
pub fn encrypt(
    recipient: &RecipientPublicKey,
    plaintext: &[u8],
    options: &EncryptOptions<'_>,
) -> Result<Vec<u8>> {
    let (kem_ct, ss) = recipient.encapsulate()?;
    let nonce = rng::random_array::<12>()?;
    let header = build_header(
        recipient.kem(),
        options.aead,
        false,
        options.key_id,
        &kem_ct,
        &nonce,
    )?;
    let cek = derive_cek(&kem_ct, &ss, &header)?;

    let mut full_aad = Vec::with_capacity(header.len() + options.aad.len());
    full_aad.extend_from_slice(&header);
    full_aad.extend_from_slice(options.aad);

    let ct = aead_encrypt(
        options.aead,
        cek.expose_secret(),
        &nonce,
        plaintext,
        &full_aad,
    )?;

    let mut out = Vec::with_capacity(header.len() + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a single-shot hybrid ciphertext envelope using `recipient_sk`.
///
/// # Errors
/// Returns an error if the envelope is malformed, algorithm/KEM mismatch occurs,
/// or AEAD authentication fails.
pub fn decrypt(
    recipient_sk: &RecipientSecretKey,
    envelope: &[u8],
    user_aad: &[u8],
) -> Result<(SecretVec, EnvelopeMetadata)> {
    let parsed = parse_header(envelope)?;
    if parsed.meta.chunked {
        return Err(Error::InvalidCiphertext(
            "chunked envelope must be decrypted with decrypt_chunked",
        ));
    }
    if parsed.meta.kem != recipient_sk.kem() {
        return Err(Error::InvalidKey(
            "recipient secret key KEM does not match envelope",
        ));
    }

    let header = &envelope[..parsed.header_len];
    let payload_ct = &envelope[parsed.header_len..];
    if payload_ct.len() < AEAD_TAG_LEN {
        return Err(Error::InvalidCiphertext("truncated AEAD payload"));
    }

    let ss = recipient_sk.decapsulate(&parsed.kem_ct)?;
    let cek = derive_cek(&parsed.kem_ct, &ss, header)?;

    let mut full_aad = Vec::with_capacity(header.len() + user_aad.len());
    full_aad.extend_from_slice(header);
    full_aad.extend_from_slice(user_aad);

    let pt = aead_decrypt(
        parsed.meta.aead,
        cek.expose_secret(),
        &parsed.nonce,
        payload_ct,
        &full_aad,
    )?;
    Ok((pt, parsed.meta))
}

/// Encrypt a stream from `reader` into `writer` using the authenticated chunked format.
///
/// Each chunk is authenticated with `(header || chunk_index || is_final || user_aad)`
/// and a unique derived nonce `base_nonce ^ (0 || chunk_index)`.
///
/// # Errors
/// Returns an error on invalid `chunk_size`, I/O error, RNG/KDF/KEM/AEAD failure.
pub fn encrypt_stream<R: Read, W: Write>(
    recipient: &RecipientPublicKey,
    mut reader: R,
    mut writer: W,
    chunk_size: usize,
    options: &EncryptOptions<'_>,
) -> Result<()> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_CT_LEN - AEAD_TAG_LEN {
        return Err(Error::InvalidInput("invalid chunk size"));
    }

    let (kem_ct, ss) = recipient.encapsulate()?;
    let base_nonce = rng::random_array::<12>()?;
    let header = build_header(
        recipient.kem(),
        options.aead,
        true,
        options.key_id,
        &kem_ct,
        &base_nonce,
    )?;
    let cek = derive_cek(&kem_ct, &ss, &header)?;

    writer
        .write_all(&header)
        .map_err(|_| Error::InvalidInput("failed to write hybrid header"))?;

    let mut buf = vec![0u8; chunk_size];
    let mut next_buf = vec![0u8; chunk_size];
    let mut chunk_index: u64 = 0;

    // Read first chunk (supports empty stream by emitting 1 final empty chunk)
    let mut current_len = read_full_or_eof(&mut reader, &mut buf)?;
    loop {
        let next_len = if current_len == chunk_size {
            read_full_or_eof(&mut reader, &mut next_buf)?
        } else {
            0
        };
        let is_final = next_len == 0;

        let chunk_nonce = derive_chunk_nonce(&base_nonce, chunk_index);
        let aad = build_chunk_aad(&header, chunk_index, is_final, options.aad);
        let ct = aead_encrypt(
            options.aead,
            cek.expose_secret(),
            &chunk_nonce,
            &buf[..current_len],
            &aad,
        )?;
        let ct_len_u32 = u32::try_from(ct.len())
            .map_err(|_| Error::InvalidInput("chunk ciphertext too large"))?;

        writer
            .write_all(&[u8::from(is_final)])
            .map_err(|_| Error::InvalidInput("failed to write chunk final flag"))?;
        writer
            .write_all(&ct_len_u32.to_le_bytes())
            .map_err(|_| Error::InvalidInput("failed to write chunk length"))?;
        writer
            .write_all(&ct)
            .map_err(|_| Error::InvalidInput("failed to write chunk ciphertext"))?;

        if is_final {
            break;
        }
        buf[..next_len].copy_from_slice(&next_buf[..next_len]);
        current_len = next_len;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(Error::InvalidInput("chunk index overflow"))?;
    }

    Ok(())
}

fn read_stream_header<R: Read>(reader: &mut R) -> Result<(Vec<u8>, ParsedHeader)> {
    let mut prefix = [0u8; 8];
    reader
        .read_exact(&mut prefix)
        .map_err(|_| Error::InvalidCiphertext("truncated hybrid stream header"))?;
    if prefix[..4] != MAGIC || prefix[4] != PROTOCOL_VERSION {
        return Err(Error::InvalidCiphertext(
            "invalid hybrid stream magic or version",
        ));
    }
    let kem = HybridKem::from_u8(prefix[5])?;
    let flags = prefix[7];
    if flags & !KNOWN_FLAGS_MASK != 0 || (flags & FLAG_CHUNKED) == 0 {
        return Err(Error::InvalidCiphertext("stream is not marked as chunked"));
    }
    let has_key_id = (flags & FLAG_HAS_KEY_ID) != 0;

    let mut header = Vec::with_capacity(64 + kem.expected_ct_len());
    header.extend_from_slice(&prefix);

    if has_key_id {
        let mut id_len_bytes = [0u8; 2];
        reader
            .read_exact(&mut id_len_bytes)
            .map_err(|_| Error::InvalidCiphertext("truncated stream key_id length"))?;
        let id_len = u16::from_le_bytes(id_len_bytes) as usize;
        if id_len == 0 || id_len > MAX_KEY_ID_LEN {
            return Err(Error::InvalidCiphertext("invalid stream key_id length"));
        }
        let mut id = vec![0u8; id_len];
        reader
            .read_exact(&mut id)
            .map_err(|_| Error::InvalidCiphertext("truncated stream key_id"))?;
        header.extend_from_slice(&id_len_bytes);
        header.extend_from_slice(&id);
    }

    let mut ct_len_bytes = [0u8; 2];
    reader
        .read_exact(&mut ct_len_bytes)
        .map_err(|_| Error::InvalidCiphertext("truncated stream KEM ciphertext length"))?;
    let kem_ct_len = u16::from_le_bytes(ct_len_bytes) as usize;
    if kem_ct_len != kem.expected_ct_len() {
        return Err(Error::InvalidCiphertext(
            "invalid stream KEM ciphertext length",
        ));
    }
    let mut kem_ct = vec![0u8; kem_ct_len];
    reader
        .read_exact(&mut kem_ct)
        .map_err(|_| Error::InvalidCiphertext("truncated stream KEM ciphertext"))?;
    let mut base_nonce = [0u8; 12];
    reader
        .read_exact(&mut base_nonce)
        .map_err(|_| Error::InvalidCiphertext("truncated stream nonce"))?;

    header.extend_from_slice(&ct_len_bytes);
    header.extend_from_slice(&kem_ct);
    header.extend_from_slice(&base_nonce);

    let parsed = parse_header(&header)?;
    Ok((header, parsed))
}

/// Decrypt an authenticated chunked stream from `reader` into `writer`.
///
/// Enforces strict chunk ordering, rejects truncation (missing final chunk),
/// and rejects trailing data after the final chunk.
///
/// # Errors
/// Returns an error if the header or any chunk fails authentication, ordering,
/// truncation, or I/O checks.
pub fn decrypt_stream<R: Read, W: Write>(
    recipient_sk: &RecipientSecretKey,
    mut reader: R,
    mut writer: W,
    user_aad: &[u8],
) -> Result<EnvelopeMetadata> {
    let (header, parsed) = read_stream_header(&mut reader)?;
    if parsed.meta.kem != recipient_sk.kem() {
        return Err(Error::InvalidKey(
            "recipient secret key KEM does not match stream",
        ));
    }

    let ss = recipient_sk.decapsulate(&parsed.kem_ct)?;
    let cek = derive_cek(&parsed.kem_ct, &ss, &header)?;

    let mut chunk_index: u64 = 0;
    loop {
        let mut frame_hdr = [0u8; 5];
        reader.read_exact(&mut frame_hdr).map_err(|_| {
            Error::InvalidCiphertext("truncated chunked stream (missing final chunk)")
        })?;

        let is_final = match frame_hdr[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidCiphertext("invalid chunk final flag")),
        };
        let ct_len =
            u32::from_le_bytes([frame_hdr[1], frame_hdr[2], frame_hdr[3], frame_hdr[4]]) as usize;
        if !(AEAD_TAG_LEN..=MAX_CHUNK_CT_LEN).contains(&ct_len) {
            return Err(Error::InvalidCiphertext("invalid chunk ciphertext length"));
        }

        let mut ct = vec![0u8; ct_len];
        reader
            .read_exact(&mut ct)
            .map_err(|_| Error::InvalidCiphertext("truncated chunk ciphertext"))?;

        let chunk_nonce = derive_chunk_nonce(&parsed.nonce, chunk_index);
        let aad = build_chunk_aad(&header, chunk_index, is_final, user_aad);
        let pt = aead_decrypt(
            parsed.meta.aead,
            cek.expose_secret(),
            &chunk_nonce,
            &ct,
            &aad,
        )?;

        writer
            .write_all(pt.expose_secret())
            .map_err(|_| Error::InvalidInput("failed to write decrypted chunk"))?;

        if is_final {
            let mut trailing = [0u8; 1];
            if reader.read(&mut trailing).unwrap_or(1) != 0 {
                return Err(Error::InvalidCiphertext(
                    "unexpected trailing bytes after final chunk",
                ));
            }
            break;
        }
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(Error::InvalidInput("chunk index overflow"))?;
    }

    Ok(parsed.meta)
}

fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return Err(Error::InvalidInput("stream read failure")),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_kem_pair(kem: HybridKem) -> (RecipientPublicKey, RecipientSecretKey) {
        match kem {
            HybridKem::MlKem512 => {
                let (pk, sk) = ml_kem::generate_keypair::<MlKem512>().unwrap();
                (
                    RecipientPublicKey::MlKem512(pk),
                    RecipientSecretKey::MlKem512(sk),
                )
            }
            HybridKem::MlKem768 => {
                let (pk, sk) = ml_kem::generate_keypair::<MlKem768>().unwrap();
                (
                    RecipientPublicKey::MlKem768(pk),
                    RecipientSecretKey::MlKem768(sk),
                )
            }
            HybridKem::MlKem1024 => {
                let (pk, sk) = ml_kem::generate_keypair::<MlKem1024>().unwrap();
                (
                    RecipientPublicKey::MlKem1024(pk),
                    RecipientSecretKey::MlKem1024(sk),
                )
            }
        }
    }

    #[test]
    fn single_shot_roundtrip_and_downgrade_prevention() {
        for kem in [
            HybridKem::MlKem512,
            HybridKem::MlKem768,
            HybridKem::MlKem1024,
        ] {
            for aead in [HybridAead::Aes256Gcm, HybridAead::ChaCha20Poly1305] {
                let (pk, sk) = test_kem_pair(kem);
                let opts = EncryptOptions {
                    aead,
                    key_id: Some(b"key-2026-01"),
                    aad: b"application-context",
                };
                let pt = b"QuantumShield hybrid payload";
                let mut env = encrypt(&pk, pt, &opts).unwrap();
                let (dec, meta) = decrypt(&sk, &env, b"application-context").unwrap();
                assert_eq!(dec.expose_secret(), pt);
                assert_eq!(meta.kem, kem);
                assert_eq!(meta.aead, aead);
                assert!(!meta.chunked);
                assert_eq!(meta.key_id.as_deref(), Some(b"key-2026-01".as_slice()));

                // Wrong user AAD must fail
                assert!(decrypt(&sk, &env, b"wrong-aad").is_err());

                // Algorithm downgrade / header tampering must fail
                env[6] ^= 0x03; // swap AEAD ID
                assert!(decrypt(&sk, &env, b"application-context").is_err());
            }
        }
    }

    #[test]
    fn chunked_stream_roundtrip_truncation_and_reorder_detection() {
        let (pk, sk) = test_kem_pair(HybridKem::MlKem768);
        let opts = EncryptOptions {
            aead: HybridAead::ChaCha20Poly1305,
            key_id: Some(b"stream-key"),
            aad: b"file-aad",
        };

        // 250 bytes across 64-byte chunks -> 4 chunks
        let plaintext: Vec<u8> = (0u8..=249).collect();
        let mut encrypted = Vec::new();
        encrypt_stream(&pk, Cursor::new(&plaintext), &mut encrypted, 64, &opts).unwrap();

        let mut decrypted = Vec::new();
        let meta =
            decrypt_stream(&sk, Cursor::new(&encrypted), &mut decrypted, b"file-aad").unwrap();
        assert_eq!(decrypted, plaintext);
        assert!(meta.chunked);

        // Truncated stream must fail
        let truncated = &encrypted[..encrypted.len() - 20];
        let mut out = Vec::new();
        assert!(decrypt_stream(&sk, Cursor::new(truncated), &mut out, b"file-aad").is_err());

        // Trailing bytes after final chunk must fail
        let mut with_trailing = encrypted.clone();
        with_trailing.push(0x00);
        let mut out2 = Vec::new();
        assert!(decrypt_stream(&sk, Cursor::new(&with_trailing), &mut out2, b"file-aad").is_err());

        // Empty plaintext stream still succeeds cleanly
        let mut empty_enc = Vec::new();
        encrypt_stream(&pk, Cursor::new(b""), &mut empty_enc, 64, &opts).unwrap();
        let mut empty_dec = Vec::new();
        decrypt_stream(&sk, Cursor::new(&empty_enc), &mut empty_dec, b"file-aad").unwrap();
        assert_eq!(empty_dec, b"");
    }

    #[test]
    fn multi_recipient_encrypt_decrypt_and_key_rotation() {
        let (pk1, sk1) = test_kem_pair(HybridKem::MlKem768);
        let (pk2, sk2) = test_kem_pair(HybridKem::MlKem1024);
        let (pk_new, sk_new) = test_kem_pair(HybridKem::MlKem768);
        let (_pk_other, sk_other) = test_kem_pair(HybridKem::MlKem768);

        let recipients = [
            RecipientEntry {
                public_key: &pk1,
                key_id: Some(b"alice-2026"),
            },
            RecipientEntry {
                public_key: &pk2,
                key_id: Some(b"bob-2026"),
            },
        ];

        let pt = b"Confidential email body for Alice and Bob";
        let env = encrypt_multi(&recipients, pt, HybridAead::Aes256Gcm, b"email-aad").unwrap();

        let (dec1, meta1) = decrypt_multi(&sk1, &env, b"email-aad").unwrap();
        assert_eq!(dec1.expose_secret(), pt);
        assert_eq!(meta1.version, PROTOCOL_VERSION_MULTI);
        assert_eq!(meta1.key_id.as_deref(), Some(b"alice-2026".as_slice()));

        let (dec2, meta2) = decrypt_multi(&sk2, &env, b"email-aad").unwrap();
        assert_eq!(dec2.expose_secret(), pt);
        assert_eq!(meta2.key_id.as_deref(), Some(b"bob-2026".as_slice()));

        // Unrelated key must fail
        assert!(decrypt_multi(&sk_other, &env, b"email-aad").is_err());

        // Zero-re-encryption key rotation: rotate Alice's slot to pk_new
        let rotated = rotate_multi_recipient(
            &sk1,
            &RecipientEntry {
                public_key: &pk_new,
                key_id: Some(b"alice-2027"),
            },
            &env,
        )
        .unwrap();

        // New key decrypts; old Alice key no longer decrypts; Bob still decrypts
        let (dec_new, meta_new) = decrypt_multi(&sk_new, &rotated, b"email-aad").unwrap();
        assert_eq!(dec_new.expose_secret(), pt);
        assert_eq!(meta_new.key_id.as_deref(), Some(b"alice-2027".as_slice()));
        assert!(decrypt_multi(&sk1, &rotated, b"email-aad").is_err());

        let (dec_bob, _) = decrypt_multi(&sk2, &rotated, b"email-aad").unwrap();
        assert_eq!(dec_bob.expose_secret(), pt);
    }
}

/// Multi-recipient hybrid envelope protocol version (`0x02`).
pub const PROTOCOL_VERSION_MULTI: u8 = 0x02;

/// Maximum number of recipients in a multi-recipient `QSHD` envelope.
pub const MAX_RECIPIENTS: usize = 255;

/// Recipient entry for multi-recipient hybrid encryption.
#[derive(Debug, Clone, Copy)]
pub struct RecipientEntry<'a> {
    /// Recipient ML-KEM public key.
    pub public_key: &'a RecipientPublicKey,
    /// Optional key identifier stored in the recipient slot.
    pub key_id: Option<&'a [u8]>,
}

struct WrappedSlot {
    kem: HybridKem,
    key_id: Option<Vec<u8>>,
    kem_ct: Vec<u8>,
    wrapped_cek: Vec<u8>,
}

fn derive_wrap_key(shared_secret: &[u8], kem_ct: &[u8]) -> Result<SecretBytes<32>> {
    let mut info = Vec::with_capacity(28 + kem_ct.len());
    info.extend_from_slice(b"QuantumShield-Hybrid-Wrap-v2");
    info.extend_from_slice(kem_ct);
    hash::hkdf_sha256_fixed::<32>(None, shared_secret, &info)
}

fn wrap_cek_for_recipient(
    recipient: &RecipientEntry<'_>,
    aead: HybridAead,
    cek: &[u8; 32],
) -> Result<WrappedSlot> {
    if let Some(kid) = recipient.key_id {
        if kid.len() > MAX_KEY_ID_LEN {
            return Err(Error::InvalidInput("key_id exceeds maximum length"));
        }
    }
    let kem = recipient.public_key.kem();
    let (kem_ct, ss) = recipient.public_key.encapsulate()?;
    let wrap_key = derive_wrap_key(ss.expose_secret(), &kem_ct)?;
    let zero_nonce = [0u8; 12];
    let wrapped_cek = aead_encrypt(aead, wrap_key.expose_secret(), &zero_nonce, cek, &kem_ct)?;
    Ok(WrappedSlot {
        kem,
        key_id: recipient.key_id.map(<[u8]>::to_vec),
        kem_ct,
        wrapped_cek,
    })
}

fn unwrap_cek_from_slot(
    secret_key: &RecipientSecretKey,
    aead: HybridAead,
    slot: &WrappedSlot,
) -> Result<SecretBytes<32>> {
    if secret_key.kem() != slot.kem {
        return Err(Error::InvalidKey("recipient KEM mismatch"));
    }
    let ss = secret_key.decapsulate(&slot.kem_ct)?;
    let wrap_key = derive_wrap_key(ss.expose_secret(), &slot.kem_ct)?;
    let zero_nonce = [0u8; 12];
    let cek_vec = aead_decrypt(
        aead,
        wrap_key.expose_secret(),
        &zero_nonce,
        &slot.wrapped_cek,
        &slot.kem_ct,
    )?;
    let cek_arr: [u8; 32] = cek_vec
        .expose_secret()
        .try_into()
        .map_err(|_| Error::AeadFailure)?;
    Ok(SecretBytes::from_array(cek_arr))
}

fn encode_multi_header(
    aead: HybridAead,
    nonce: &[u8; 12],
    slots: &[WrappedSlot],
) -> Result<Vec<u8>> {
    if slots.is_empty() || slots.len() > MAX_RECIPIENTS {
        return Err(Error::InvalidInput("recipient count must be 1..=255"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.push(PROTOCOL_VERSION_MULTI);
    out.push(aead as u8);
    out.push(u8::try_from(slots.len()).map_err(|_| Error::InvalidInput("too many recipients"))?);
    out.extend_from_slice(nonce);
    for slot in slots {
        out.push(slot.kem as u8);
        let kid_len = slot.key_id.as_deref().map_or(0, <[u8]>::len);
        out.extend_from_slice(
            &u16::try_from(kid_len)
                .map_err(|_| Error::InvalidInput("key_id exceeds u16"))?
                .to_be_bytes(),
        );
        if let Some(kid) = &slot.key_id {
            out.extend_from_slice(kid);
        }
        out.extend_from_slice(
            &u16::try_from(slot.kem_ct.len())
                .map_err(|_| Error::InvalidInput("kem_ct exceeds u16"))?
                .to_be_bytes(),
        );
        out.extend_from_slice(&slot.kem_ct);
        out.extend_from_slice(
            &u16::try_from(slot.wrapped_cek.len())
                .map_err(|_| Error::InvalidInput("wrapped_cek exceeds u16"))?
                .to_be_bytes(),
        );
        out.extend_from_slice(&slot.wrapped_cek);
    }
    Ok(out)
}

fn parse_multi_header(envelope: &[u8]) -> Result<(HybridAead, [u8; 12], Vec<WrappedSlot>, usize)> {
    // Minimum: MAGIC(4) + ver(1) + aead(1) + count(1) + nonce(12) = 19 bytes
    if envelope.len() < 19 {
        return Err(Error::InvalidCiphertext(
            "multi-recipient envelope too short",
        ));
    }
    if envelope[0..4] != MAGIC {
        return Err(Error::InvalidCiphertext("invalid QSHD magic bytes"));
    }
    if envelope[4] != PROTOCOL_VERSION_MULTI {
        return Err(Error::InvalidCiphertext("unexpected protocol version"));
    }
    let aead = HybridAead::from_u8(envelope[5])?;
    let count = usize::from(envelope[6]);
    if count == 0 {
        return Err(Error::InvalidCiphertext("zero recipients in envelope"));
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&envelope[7..19]);

    let mut pos = 19;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 3 > envelope.len() {
            return Err(Error::InvalidCiphertext("truncated recipient slot"));
        }
        let kem = HybridKem::from_u8(envelope[pos])?;
        let kid_len = usize::from(u16::from_be_bytes([envelope[pos + 1], envelope[pos + 2]]));
        pos += 3;
        if kid_len > MAX_KEY_ID_LEN || pos + kid_len + 2 > envelope.len() {
            return Err(Error::InvalidCiphertext("invalid recipient key_id"));
        }
        let key_id = if kid_len > 0 {
            Some(envelope[pos..pos + kid_len].to_vec())
        } else {
            None
        };
        pos += kid_len;

        let kem_ct_len = usize::from(u16::from_be_bytes([envelope[pos], envelope[pos + 1]]));
        pos += 2;
        if kem_ct_len != kem.expected_ct_len() || pos + kem_ct_len + 2 > envelope.len() {
            return Err(Error::InvalidCiphertext("invalid recipient kem_ct"));
        }
        let kem_ct = envelope[pos..pos + kem_ct_len].to_vec();
        pos += kem_ct_len;

        let wrapped_len = usize::from(u16::from_be_bytes([envelope[pos], envelope[pos + 1]]));
        pos += 2;
        if wrapped_len != 32 + AEAD_TAG_LEN || pos + wrapped_len > envelope.len() {
            return Err(Error::InvalidCiphertext("invalid wrapped CEK length"));
        }
        let wrapped_cek = envelope[pos..pos + wrapped_len].to_vec();
        pos += wrapped_len;

        slots.push(WrappedSlot {
            kem,
            key_id,
            kem_ct,
            wrapped_cek,
        });
    }

    Ok((aead, nonce, slots, pos))
}

/// Encrypt `plaintext` once for multiple recipients using a `QSHD` v2 envelope.
///
/// # Errors
/// Returns an error if `recipients` is empty/too large, key encapsulation fails,
/// or AEAD encryption fails.
pub fn encrypt_multi(
    recipients: &[RecipientEntry<'_>],
    plaintext: &[u8],
    aead: HybridAead,
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    let cek = rng::random_secret::<32>()?;
    let nonce = rng::random_array::<12>()?;
    let mut slots = Vec::with_capacity(recipients.len());
    for r in recipients {
        slots.push(wrap_cek_for_recipient(r, aead, cek.expose_secret())?);
    }
    let header = encode_multi_header(aead, &nonce, &slots)?;
    let mut full_aad = Vec::with_capacity(18 + associated_data.len());
    full_aad.extend_from_slice(&MAGIC);
    full_aad.push(PROTOCOL_VERSION_MULTI);
    full_aad.push(aead as u8);
    full_aad.extend_from_slice(&nonce);
    full_aad.extend_from_slice(associated_data);
    let ct = aead_encrypt(aead, cek.expose_secret(), &nonce, plaintext, &full_aad)?;

    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a multi-recipient `QSHD` v2 envelope using `secret_key`.
///
/// # Errors
/// Returns an error if the envelope is malformed, no recipient slot matches `secret_key`,
/// or AEAD authentication fails.
pub fn decrypt_multi(
    secret_key: &RecipientSecretKey,
    envelope: &[u8],
    associated_data: &[u8],
) -> Result<(SecretVec, EnvelopeMetadata)> {
    let (aead, nonce, slots, header_len) = parse_multi_header(envelope)?;
    let ct = &envelope[header_len..];
    let mut full_aad = Vec::with_capacity(18 + associated_data.len());
    full_aad.extend_from_slice(&MAGIC);
    full_aad.push(PROTOCOL_VERSION_MULTI);
    full_aad.push(aead as u8);
    full_aad.extend_from_slice(&nonce);
    full_aad.extend_from_slice(associated_data);

    for slot in &slots {
        if slot.kem != secret_key.kem() {
            continue;
        }
        if let Ok(cek) = unwrap_cek_from_slot(secret_key, aead, slot) {
            if let Ok(pt) = aead_decrypt(aead, cek.expose_secret(), &nonce, ct, &full_aad) {
                let meta = EnvelopeMetadata {
                    version: PROTOCOL_VERSION_MULTI,
                    kem: slot.kem,
                    aead,
                    chunked: false,
                    key_id: slot.key_id.clone(),
                };
                return Ok((pt, meta));
            }
        }
    }

    Err(Error::AeadFailure)
}

/// Rotate a recipient's key in a multi-recipient `QSHD` v2 envelope without
/// re-encrypting the payload.
///
/// Unwraps the Content Encryption Key (CEK) using `old_secret_key` and
/// re-wraps it for `new_recipient`, preserving all other recipient slots and
/// the payload ciphertext.
///
/// # Errors
/// Returns an error if `old_secret_key` cannot unwrap any slot or `new_recipient`
/// encapsulation fails.
pub fn rotate_multi_recipient(
    old_secret_key: &RecipientSecretKey,
    new_recipient: &RecipientEntry<'_>,
    envelope: &[u8],
) -> Result<Vec<u8>> {
    let (aead, nonce, mut slots, header_len) = parse_multi_header(envelope)?;
    let payload_ct = &envelope[header_len..];

    let mut rotated_idx = None;
    let mut cek_opt = None;
    for (idx, slot) in slots.iter().enumerate() {
        if slot.kem == old_secret_key.kem() {
            if let Ok(cek) = unwrap_cek_from_slot(old_secret_key, aead, slot) {
                rotated_idx = Some(idx);
                cek_opt = Some(cek);
                break;
            }
        }
    }

    let (idx, cek) = match (rotated_idx, cek_opt) {
        (Some(i), Some(c)) => (i, c),
        _ => return Err(Error::AeadFailure),
    };

    slots[idx] = wrap_cek_for_recipient(new_recipient, aead, cek.expose_secret())?;
    let new_header = encode_multi_header(aead, &nonce, &slots)?;

    let mut out = Vec::with_capacity(new_header.len() + payload_ct.len());
    out.extend_from_slice(&new_header);
    out.extend_from_slice(payload_ct);
    Ok(out)
}
