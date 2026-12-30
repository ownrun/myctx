use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use chacha20poly1305::aead::{self, Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::{Hkdf, InvalidLength};
use myctx_secret::{KeyLengthError, SecretKey};
use myctx_types::blob::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_MAX_PLAINTEXT_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES, is_valid_sha256_hex, lcb2_ciphertext_len,
};
use myctx_types::{BlobId, BlobIdError, StoreId, StoreIdError};
use nutype::nutype;
use rand::Rng as _;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::envelope::{GenerationKey, StoreKeyRuntime};
use crate::blob_store::encode_hex_lower;

/// 4-byte `LCB2` leading magic bytes.
pub const LCB2_MAGIC: &[u8; 4] = b"LCB2";

/// 4-byte `LCB2` trailing EOF footer magic bytes.
pub const LCB2_FOOTER_MAGIC: &[u8; 4] = b"2BCL";

/// `LCB2` container wire format version. Version 3 uses the myctx stream key domain.
pub const LCB2_VERSION: u16 = 3;

/// Fixed `log2(chunk_size)` for `LCB2` (`2^20 = 1_048_576` B).
pub const LCB2_CHUNK_LOG2: u8 = 20;

/// Reserved `LCB2` flags byte (must be `0x00`).
pub const LCB2_FLAGS: u8 = 0x00;

/// HKDF-SHA256 `info` string for deriving `stream_key` from `per_blob_dek`.
pub const LCB2_STREAM_KEY_INFO: &[u8] = b"myctx-lcb2-stream-v1";

/// XChaCha20-Poly1305 extended nonce length (`24` bytes).
pub const LCB2_NONCE_BYTES: usize = 24;

/// Exact per-record AAD length (`4 + 16 + 4 + 16 + 4 + 1 = 45` bytes).
pub const LCB2_RECORD_AAD_BYTES: usize = 45;

/// Exact EOF footer AAD prefix length (`0..52`).
pub const LCB2_FOOTER_AAD_BYTES: usize = 52;

// ============================================================================
// Tier 2 / Tier 3: LCB2 Record Framing & 160-Byte Authenticated EOF Footer
// ============================================================================

/// Why a file in the `LCB2` format cannot be written or read.
#[derive(Debug, thiserror::Error)]
pub enum Lcb2Error {
    #[error("LCB2 record plaintext length {0} exceeds maximum chunk size {max}", max = LCB2_CHUNK_BYTES)]
    ChunkTooLong(usize),
    #[error("LCB2 record must have {min} to {max} bytes, not {0}", min = LCB2_RECORD_OVERHEAD_BYTES, max = LCB2_FULL_RECORD_BYTES)]
    RecordLength(usize),
    #[error("XChaCha20-Poly1305 encryption failed")]
    Encrypt(#[source] aead::Error),
    #[error("LCB2 record authentication failed")]
    DamagedRecord(#[source] aead::Error),
    /// Which record it was, if a whole file is read.
    #[error("failed opening LCB2 record {index}")]
    Record {
        index: u64,
        #[source]
        source: Box<Self>,
    },
    #[error("LCB2 footer must be exactly {expected} bytes (got {0})", expected = LCB2_FOOTER_BYTES)]
    FooterLength(usize),
    #[error("invalid LCB2 footer magic")]
    Magic,
    #[error("unsupported LCB2 {field} {found} (expected {expected})")]
    Unsupported {
        field: &'static str,
        found: u16,
        expected: u16,
    },
    #[error("invalid store_id UUIDv7 in LCB2 footer")]
    StoreId(#[source] StoreIdError),
    #[error("invalid blob_id UUIDv7 in LCB2 footer")]
    BlobId(#[source] BlobIdError),
    #[error("LCB2 gen_id must be >= 1")]
    ZeroGeneration,
    #[error("plaintext_len {0} exceeds LCB2_MAX_PLAINTEXT_BYTES")]
    TooLong(u64),
    #[error("LCB2 footer store_id mismatch: expected {expected}, got {found}")]
    OtherStore { expected: StoreId, found: StoreId },
    #[error("LCB2 footer blob_id mismatch: expected {expected}, got {found}")]
    OtherBlob { expected: BlobId, found: BlobId },
    #[error("LCB2 blob references generation {gen_id}, which is not in store {store_id} allowlist")]
    NoKey { gen_id: u32, store_id: StoreId },
    #[error("LCB2 EOF footer authentication failed")]
    DamagedFooter(#[source] aead::Error),
    #[error(transparent)]
    Derive(#[from] InvalidLength),
    #[error(transparent)]
    KeyLength(#[from] KeyLengthError),
    #[error("LCB2 ciphertext too short ({0} bytes, minimum 200)")]
    TooShort(u64),
    #[error(
        "LCB2 ciphertext length mismatch: expected {expected} for plaintext_len {plaintext_len}, got {found}"
    )]
    Length {
        expected: u64,
        plaintext_len: u64,
        found: u64,
    },
    #[error("LCB2 plaintext_len mismatch: footer has {found}, expected {expected}")]
    OtherSize { expected: u64, found: u64 },
    #[error("LCB2 plaintext_sha256 does not match the expected checksum")]
    OtherHash,
    #[error("LCB2 whole-object SHA-256 mismatch against authenticated EOF footer")]
    DamagedContents,
    #[error("LCB2 records do not end where the footer says")]
    RecordsEnd,
    #[error("failed reading LCB2 input")]
    Read(#[source] io::Error),
    #[error("failed writing recovered plaintext")]
    Write(#[source] io::Error),
}

/// Why a part of a file cannot be read. It is about the question and not about the file.
#[derive(Debug, thiserror::Error)]
pub enum RangeError {
    #[error("plaintext_len {0} exceeds LCB2_MAX_PLAINTEXT_BYTES")]
    TooLong(u64),
    #[error("invalid byte range for 0-byte LCB2 blob")]
    OfEmpty,
    #[error("range start {start} >= plaintext_len {plaintext_len}")]
    Start { start: u64, plaintext_len: u64 },
    #[error("range end {end} < start {start}")]
    End { start: u64, end: u64 },
}

/// Each file has its own. The end of the file has it, encrypted with the [`GenerationKey`] of the store.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct FileKey(SecretKey<32>);

impl FileKey {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }
}

/// Encrypts the contents of one file. It is derived from the [`FileKey`] and never saved.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct StreamKey(SecretKey<32>);

/// Derive the domain-separated 32-byte `LCB2` record stream key from `per_blob_dek` and `blob_id`:
/// `HKDF-SHA256(ikm = per_blob_dek, salt = blob_id[16], info = b"myctx-lcb2-stream-v1")`.
pub fn derive_lcb2_stream_key(
    per_blob_dek: &FileKey,
    blob_id: BlobId,
) -> Result<StreamKey, Lcb2Error> {
    let hk = Hkdf::<Sha256>::new(Some(blob_id.as_bytes()), per_blob_dek.as_ref().expose());
    let mut out = vec![0u8; 32];
    hk.expand(LCB2_STREAM_KEY_INFO, &mut out)?;
    Ok(StreamKey::new(out.try_into()?))
}

/// Construct the exact 45-byte per-record Associated Data:
/// `b"LCB2" || store_id[16] || gen_id_be32 || blob_id[16] || chunk_idx_be32 || is_final[1]`.
pub fn build_record_aad(
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    chunk_idx: u32,
    is_final: bool,
) -> [u8; LCB2_RECORD_AAD_BYTES] {
    let mut aad = [0u8; LCB2_RECORD_AAD_BYTES];
    aad[0..4].copy_from_slice(LCB2_MAGIC);
    aad[4..20].copy_from_slice(store_id.as_bytes());
    aad[20..24].copy_from_slice(&gen_id.to_be_bytes());
    aad[24..40].copy_from_slice(blob_id.as_bytes());
    aad[40..44].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[44] = u8::from(is_final);
    aad
}

/// Encrypt a single `LCB2` record with an explicit 24-byte nonce (used directly by deterministic
/// test vectors and internally by `encrypt_lcb2_record`).
pub fn encrypt_lcb2_record_with_nonce(
    stream_key: &StreamKey,
    nonce: &[u8; LCB2_NONCE_BYTES],
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    plaintext: &[u8],
) -> Result<Vec<u8>, Lcb2Error> {
    if plaintext.len() > LCB2_CHUNK_BYTES as usize {
        return Err(Lcb2Error::ChunkTooLong(plaintext.len()));
    }
    let cipher = XChaCha20Poly1305::new(stream_key.as_ref().expose().into());
    let xnonce = XNonce::from(*nonce);
    let ct = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad: aad.as_slice(),
            },
        )
        .map_err(Lcb2Error::Encrypt)?;
    let mut out = Vec::with_capacity(LCB2_NONCE_BYTES + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Encrypt a single `LCB2` record using a fresh 192-bit OS CSPRNG nonce.
pub fn encrypt_lcb2_record(
    stream_key: &StreamKey,
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    plaintext: &[u8],
) -> Result<Vec<u8>, Lcb2Error> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    encrypt_lcb2_record_with_nonce(stream_key, &nonce, aad, plaintext)
}

/// Decrypt and authenticate a single `LCB2` record (`nonce[24] || ct || tag[16]`).
pub fn decrypt_lcb2_record(
    stream_key: &StreamKey,
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    record: &[u8],
) -> Result<Vec<u8>, Lcb2Error> {
    let allowed = LCB2_RECORD_OVERHEAD_BYTES as usize..=LCB2_FULL_RECORD_BYTES as usize;
    let (nonce, ct_and_tag) = record
        .split_first_chunk::<LCB2_NONCE_BYTES>()
        .filter(|_| allowed.contains(&record.len()))
        .ok_or(Lcb2Error::RecordLength(record.len()))?;
    let nonce = XNonce::from(*nonce);
    let cipher = XChaCha20Poly1305::new(stream_key.as_ref().expose().into());
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct_and_tag,
                aad: aad.as_slice(),
            },
        )
        .map_err(Lcb2Error::DamagedRecord)
}

/// Unauthenticated header fields parsed from bytes `0..52` of a 160-byte `LCB2` EOF footer.
/// Must be authenticated via `open_lcb2_footer_*` before trusting any field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lcb2FooterHeader {
    pub store_id: StoreId,
    pub gen_id: u32,
    pub blob_id: BlobId,
    pub plaintext_len: u64,
}

/// Authenticated 160-byte `LCB2` EOF footer with unwrapped `per_blob_dek` and `plaintext_sha256`.
#[derive(Debug)]
pub struct AuthenticatedLcb2Footer {
    pub header: Lcb2FooterHeader,
    pub per_blob_dek: FileKey,
    pub plaintext_sha256: [u8; 32],
}

impl AuthenticatedLcb2Footer {
    pub fn plaintext_sha256_hex(&self) -> String {
        encode_hex_lower(&self.plaintext_sha256)
    }

    /// Constant-time comparison against an expected 64-char lowercase hex SHA-256 checksum.
    pub fn matches_sha256_hex(&self, expected_hex: &str) -> bool {
        if !is_valid_sha256_hex(expected_hex) {
            return false;
        }
        let actual_hex = self.plaintext_sha256_hex();
        bool::from(actual_hex.as_bytes().ct_eq(expected_hex.as_bytes()))
    }
}

/// Parse and structurally validate a 160-byte `LCB2` EOF footer prefix/suffix (before AEAD open).
pub fn parse_lcb2_footer_header(footer_bytes: &[u8]) -> Result<Lcb2FooterHeader, Lcb2Error> {
    if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
        return Err(Lcb2Error::FooterLength(footer_bytes.len()));
    }
    if &footer_bytes[0..4] != LCB2_MAGIC || &footer_bytes[156..160] != LCB2_FOOTER_MAGIC {
        return Err(Lcb2Error::Magic);
    }
    let version = u16::from_be_bytes([footer_bytes[4], footer_bytes[5]]);
    [
        ("version", version, LCB2_VERSION),
        ("chunk_log2", footer_bytes[6].into(), LCB2_CHUNK_LOG2.into()),
        ("flags", footer_bytes[7].into(), LCB2_FLAGS.into()),
    ]
    .into_iter()
    .try_for_each(|(field, found, expected)| {
        if found == expected {
            return Ok(());
        }
        Err(Lcb2Error::Unsupported {
            field,
            found,
            expected,
        })
    })?;

    let mut store_bytes = [0u8; 16];
    store_bytes.copy_from_slice(&footer_bytes[8..24]);
    let store_id = StoreId::from_uuid(Uuid::from_bytes(store_bytes)).map_err(Lcb2Error::StoreId)?;

    let gen_id = u32::from_be_bytes([
        footer_bytes[24],
        footer_bytes[25],
        footer_bytes[26],
        footer_bytes[27],
    ]);
    if gen_id == 0 {
        return Err(Lcb2Error::ZeroGeneration);
    }

    let mut blob_bytes = [0u8; 16];
    blob_bytes.copy_from_slice(&footer_bytes[28..44]);
    let blob_id = BlobId::from_uuid(Uuid::from_bytes(blob_bytes)).map_err(Lcb2Error::BlobId)?;

    let plaintext_len = u64::from_be_bytes([
        footer_bytes[44],
        footer_bytes[45],
        footer_bytes[46],
        footer_bytes[47],
        footer_bytes[48],
        footer_bytes[49],
        footer_bytes[50],
        footer_bytes[51],
    ]);
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(Lcb2Error::TooLong(plaintext_len));
    }

    Ok(Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
    })
}

/// Seal the exact 160-byte authenticated `LCB2` EOF footer using an explicit 24-byte nonce.
pub fn seal_lcb2_footer_with_nonce(
    gen_kek: &GenerationKey,
    footer_nonce: &[u8; LCB2_NONCE_BYTES],
    header: Lcb2FooterHeader,
    per_blob_dek: &FileKey,
    plaintext_sha256: &[u8; 32],
) -> Result<[u8; LCB2_FOOTER_BYTES as usize], Lcb2Error> {
    let Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
    } = header;
    if gen_id == 0 {
        return Err(Lcb2Error::ZeroGeneration);
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(Lcb2Error::TooLong(plaintext_len));
    }

    let mut footer = [0u8; LCB2_FOOTER_BYTES as usize];
    footer[0..4].copy_from_slice(LCB2_MAGIC);
    footer[4..6].copy_from_slice(&LCB2_VERSION.to_be_bytes());
    footer[6] = LCB2_CHUNK_LOG2;
    footer[7] = LCB2_FLAGS;
    footer[8..24].copy_from_slice(store_id.as_bytes());
    footer[24..28].copy_from_slice(&gen_id.to_be_bytes());
    footer[28..44].copy_from_slice(blob_id.as_bytes());
    footer[44..52].copy_from_slice(&plaintext_len.to_be_bytes());
    footer[52..76].copy_from_slice(footer_nonce);

    let mut secret_payload = Zeroizing::new([0u8; 64]);
    secret_payload[0..32].copy_from_slice(per_blob_dek.as_ref().expose());
    secret_payload[32..64].copy_from_slice(plaintext_sha256);

    let cipher = XChaCha20Poly1305::new(gen_kek.as_ref().expose().into());
    let xnonce = XNonce::from(*footer_nonce);
    let wrapped = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: &secret_payload[..],
                aad: &footer[0..LCB2_FOOTER_AAD_BYTES],
            },
        )
        .map_err(Lcb2Error::Encrypt)?;
    footer[76..156].copy_from_slice(&wrapped);
    footer[156..160].copy_from_slice(LCB2_FOOTER_MAGIC);
    Ok(footer)
}

/// Seal the 160-byte authenticated `LCB2` EOF footer with a fresh 192-bit OS CSPRNG nonce.
pub fn seal_lcb2_footer(
    gen_kek: &GenerationKey,
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    plaintext_len: u64,
    per_blob_dek: &FileKey,
    plaintext_sha256: &[u8; 32],
) -> Result<[u8; LCB2_FOOTER_BYTES as usize], Lcb2Error> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    seal_lcb2_footer_with_nonce(
        gen_kek,
        &nonce,
        Lcb2FooterHeader {
            store_id,
            gen_id,
            blob_id,
            plaintext_len,
        },
        per_blob_dek,
        plaintext_sha256,
    )
}

/// Open and authenticate a 160-byte `LCB2` EOF footer using a `gen_id -> gen_kek` lookup closure.
/// `E` is the error of the closure.
pub fn open_lcb2_footer_with_lookup<F, E>(
    footer_bytes: &[u8],
    expected_store_id: StoreId,
    expected_blob_id: BlobId,
    lookup_kek: F,
) -> Result<AuthenticatedLcb2Footer, E>
where
    F: FnOnce(u32) -> Result<Arc<GenerationKey>, E>,
    E: From<Lcb2Error>,
{
    let header = parse_lcb2_footer_header(footer_bytes)?;
    if header.store_id != expected_store_id {
        return Err(Lcb2Error::OtherStore {
            expected: expected_store_id,
            found: header.store_id,
        }
        .into());
    }
    if header.blob_id != expected_blob_id {
        return Err(Lcb2Error::OtherBlob {
            expected: expected_blob_id,
            found: header.blob_id,
        }
        .into());
    }

    let gen_kek = lookup_kek(header.gen_id)?;
    let cipher = XChaCha20Poly1305::new((*gen_kek).as_ref().expose().into());
    let mut footer_nonce = [0u8; LCB2_NONCE_BYTES];
    footer_nonce.copy_from_slice(&footer_bytes[52..76]);
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(footer_nonce),
                Payload {
                    msg: &footer_bytes[76..156],
                    aad: &footer_bytes[0..LCB2_FOOTER_AAD_BYTES],
                },
            )
            .map_err(Lcb2Error::DamagedFooter)?,
    );
    let per_blob_dek = FileKey::new(
        decrypted[0..32]
            .to_vec()
            .try_into()
            .map_err(Lcb2Error::KeyLength)?,
    );
    let mut plaintext_sha256 = [0u8; 32];
    plaintext_sha256.copy_from_slice(&decrypted[32..64]);

    Ok(AuthenticatedLcb2Footer {
        header,
        per_blob_dek,
        plaintext_sha256,
    })
}

/// Open and authenticate a 160-byte `LCB2` EOF footer against an initialized `StoreKeyRuntime`.
pub fn open_lcb2_footer(
    footer_bytes: &[u8],
    runtime: &StoreKeyRuntime,
    expected_blob_id: BlobId,
) -> Result<AuthenticatedLcb2Footer, Lcb2Error> {
    open_lcb2_footer_with_lookup(
        footer_bytes,
        runtime.store_id(),
        expected_blob_id,
        |gen_id| {
            runtime
                .gen_kek(gen_id)
                .map(Arc::clone)
                .ok_or(Lcb2Error::NoKey {
                    gen_id,
                    store_id: runtime.store_id(),
                })
        },
    )
}

/// Computed `LCB2` record-slice plan for an HTTP `Range` or full-object read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lcb2RangePlan {
    pub plaintext_len: u64,
    pub total_ct_len: u64,
    pub num_chunks: u64,
    pub last_rec_len: usize,
    pub start: u64,
    pub end_inclusive: u64,
    pub content_length: u64,
    pub c_first: u64,
    pub c_last: u64,
    pub skip_first: usize,
    pub take_last: usize,
    pub ct_start: u64,
    pub ct_end: u64,
    pub is_full_span: bool,
}

impl Lcb2RangePlan {
    /// Expected number of ciphertext payload bytes to fetch (`ct_end - ct_start + 1`).
    pub fn expected_payload_bytes(&self) -> u64 {
        self.ct_end - self.ct_start + 1
    }

    /// Expected length of encrypted record `idx` in bytes.
    pub fn record_len(&self, idx: u64) -> usize {
        if idx + 1 == self.num_chunks {
            self.last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        }
    }
}

/// Compute `num_chunks` for `plaintext_len` (`1` for 0-byte empty file).
pub fn lcb2_num_chunks(plaintext_len: u64) -> Result<u64, Lcb2Error> {
    if plaintext_len == 0 {
        return Ok(1);
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(Lcb2Error::TooLong(plaintext_len));
    }
    Ok(((plaintext_len - 1) / LCB2_CHUNK_BYTES) + 1)
}

/// Compute exact encrypted record byte length for the final record (`chunk_idx = num_chunks - 1`).
pub fn lcb2_last_record_len(plaintext_len: u64) -> Result<usize, Lcb2Error> {
    if plaintext_len == 0 {
        return Ok(LCB2_RECORD_OVERHEAD_BYTES as usize);
    }
    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_pt_len = plaintext_len - (num_chunks - 1) * LCB2_CHUNK_BYTES;
    Ok((last_pt_len + LCB2_RECORD_OVERHEAD_BYTES) as usize)
}

/// Compute the exact O(1) `LCB2` ciphertext fetch range and chunk bounds for `(start, end_inclusive)`.
pub fn plan_lcb2_range(
    plaintext_len: u64,
    start: u64,
    end_inclusive: Option<u64>,
) -> Result<Lcb2RangePlan, RangeError> {
    let too_long = || RangeError::TooLong(plaintext_len);
    let total_ct_len = lcb2_ciphertext_len(plaintext_len).ok_or_else(too_long)?;
    let num_chunks = lcb2_num_chunks(plaintext_len).map_err(|_too_long| too_long())?;
    let last_rec_len = lcb2_last_record_len(plaintext_len).map_err(|_too_long| too_long())?;

    if plaintext_len == 0 {
        if start != 0 || end_inclusive.is_some() {
            return Err(RangeError::OfEmpty);
        }
        return Ok(Lcb2RangePlan {
            plaintext_len: 0,
            total_ct_len,
            num_chunks: 1,
            last_rec_len: LCB2_RECORD_OVERHEAD_BYTES as usize,
            start: 0,
            end_inclusive: 0,
            content_length: 0,
            c_first: 0,
            c_last: 0,
            skip_first: 0,
            take_last: 0,
            ct_start: 0,
            ct_end: LCB2_RECORD_OVERHEAD_BYTES - 1,
            is_full_span: true,
        });
    }

    if start >= plaintext_len {
        return Err(RangeError::Start {
            start,
            plaintext_len,
        });
    }
    let end = end_inclusive
        .unwrap_or(plaintext_len - 1)
        .min(plaintext_len - 1);
    if end < start {
        return Err(RangeError::End { start, end });
    }
    let content_length = end - start + 1;
    let c_first = start / LCB2_CHUNK_BYTES;
    let c_last = end / LCB2_CHUNK_BYTES;
    let skip_first = (start % LCB2_CHUNK_BYTES) as usize;
    let take_last = ((end % LCB2_CHUNK_BYTES) + 1) as usize;
    // Neither can overflow: there are at most `u32::MAX` records.
    let ct_start = c_first * LCB2_FULL_RECORD_BYTES;
    let ct_end = if c_last + 1 == num_chunks {
        total_ct_len - LCB2_FOOTER_BYTES - 1
    } else {
        (c_last + 1) * LCB2_FULL_RECORD_BYTES - 1
    };
    let is_full_span = c_first == 0 && c_last + 1 == num_chunks;

    Ok(Lcb2RangePlan {
        plaintext_len,
        total_ct_len,
        num_chunks,
        last_rec_len,
        start,
        end_inclusive: end,
        content_length,
        c_first,
        c_last,
        skip_first,
        take_last,
        ct_start,
        ct_end,
        is_full_span,
    })
}

/// Encrypt an in-memory plaintext buffer into a complete `LCB2` object (`records || 160B footer`).
/// Returns `(ciphertext, plaintext_sha256)`.
pub fn encrypt_lcb2_bytes(
    plaintext: &[u8],
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &GenerationKey,
    blob_id: BlobId,
) -> Result<(Vec<u8>, [u8; 32]), Lcb2Error> {
    let plaintext_len = plaintext.len() as u64;
    let expected_ct_len =
        lcb2_ciphertext_len(plaintext_len).ok_or(Lcb2Error::TooLong(plaintext_len))?;
    let num_chunks = lcb2_num_chunks(plaintext_len)?;

    let per_blob_dek = FileKey::generate();
    let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id)?;

    let plaintext_sha256: [u8; 32] = Sha256::digest(plaintext).into();
    let mut out = Vec::with_capacity(usize::try_from(expected_ct_len).unwrap_or(0));

    if plaintext.is_empty() {
        let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
        let rec = encrypt_lcb2_record(&stream_key, &aad, &[])?;
        out.extend_from_slice(&rec);
    } else {
        (0..num_chunks).try_for_each(|chunk_idx| {
            let chunk_idx_u32 = u32::try_from(chunk_idx)
                .map_err(|_out_of_range| Lcb2Error::TooLong(plaintext_len))?;
            let is_final = chunk_idx + 1 == num_chunks;
            let lo = (chunk_idx * LCB2_CHUNK_BYTES) as usize;
            let hi = ((chunk_idx + 1) * LCB2_CHUNK_BYTES).min(plaintext_len) as usize;
            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx_u32, is_final);
            let rec = encrypt_lcb2_record(&stream_key, &aad, &plaintext[lo..hi])?;
            out.extend_from_slice(&rec);
            Ok::<_, Lcb2Error>(())
        })?;
    }

    let footer = seal_lcb2_footer(
        gen_kek,
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
        &per_blob_dek,
        &plaintext_sha256,
    )?;
    out.extend_from_slice(&footer);
    debug_assert_eq!(out.len() as u64, expected_ct_len);
    Ok((out, plaintext_sha256))
}

/// Decrypt and completely authenticate an in-memory `LCB2` object (used by small-object single-trip
/// `GET` fast path so every record and whole-object SHA-256 are verified before sending headers).
pub fn decrypt_lcb2_bytes(
    ciphertext: &[u8],
    runtime: &StoreKeyRuntime,
    expected_blob_id: BlobId,
    expected_external_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<(Vec<u8>, AuthenticatedLcb2Footer), Lcb2Error> {
    let total_ct_len = ciphertext.len() as u64;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        return Err(Lcb2Error::TooShort(total_ct_len));
    }

    let footer_offset = ciphertext.len() - LCB2_FOOTER_BYTES as usize;
    let footer = open_lcb2_footer(&ciphertext[footer_offset..], runtime, expected_blob_id)?;
    let plaintext_len = footer.header.plaintext_len;
    let expected_ct_len =
        lcb2_ciphertext_len(plaintext_len).ok_or(Lcb2Error::TooLong(plaintext_len))?;
    if total_ct_len != expected_ct_len {
        return Err(Lcb2Error::Length {
            expected: expected_ct_len,
            plaintext_len,
            found: total_ct_len,
        });
    }
    if let Some(expected) = expected_external_size
        && plaintext_len != expected
    {
        return Err(Lcb2Error::OtherSize {
            expected,
            found: plaintext_len,
        });
    }
    if let Some(exp_sha) = expected_sha256
        && !footer.matches_sha256_hex(exp_sha)
    {
        return Err(Lcb2Error::OtherHash);
    }

    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;
    let stream_key = derive_lcb2_stream_key(&footer.per_blob_dek, expected_blob_id)?;

    let mut plaintext = Vec::with_capacity(usize::try_from(plaintext_len).unwrap_or(0));
    let mut hasher = Sha256::new();
    let mut offset = 0usize;

    (0..num_chunks).try_for_each(|chunk_idx| {
        let chunk_idx_u32 =
            u32::try_from(chunk_idx).map_err(|_out_of_range| Lcb2Error::TooLong(plaintext_len))?;
        let is_final = chunk_idx + 1 == num_chunks;
        let rec_len = if is_final {
            last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        };
        let end = offset + rec_len;
        if end > footer_offset {
            return Err(Lcb2Error::RecordsEnd);
        }
        let aad = build_record_aad(
            footer.header.store_id,
            footer.header.gen_id,
            expected_blob_id,
            chunk_idx_u32,
            is_final,
        );
        let pt_chunk = decrypt_lcb2_record(&stream_key, &aad, &ciphertext[offset..end])?;
        hasher.update(&pt_chunk);
        plaintext.extend_from_slice(&pt_chunk);
        offset = end;
        Ok(())
    })?;

    if offset != footer_offset || plaintext.len() as u64 != plaintext_len {
        return Err(Lcb2Error::RecordsEnd);
    }

    let computed_sha: [u8; 32] = hasher.finalize().into();
    if !bool::from(computed_sha.ct_eq(&footer.plaintext_sha256)) {
        return Err(Lcb2Error::DamagedContents);
    }
    if let Some(exp_sha) = expected_sha256 {
        let computed_hex = encode_hex_lower(&computed_sha);
        if !bool::from(computed_hex.as_bytes().ct_eq(exp_sha.as_bytes())) {
            return Err(Lcb2Error::OtherHash);
        }
    }

    Ok((plaintext, footer))
}

/// Summary returned by standalone offline [`decrypt_lcb2_reader_to_writer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredBlobInfo {
    pub store_id: StoreId,
    pub gen_id: u32,
    pub blob_id: BlobId,
    pub plaintext_len: u64,
    pub plaintext_sha256_hex: String,
}

/// Standalone O(1)-RAM offline `LCB2` decryptor for Phase 1 `recover-blob` CLI.
///
/// Seeks to the trailing 160-byte EOF footer, authenticates `store_id`, `blob_id`, `gen_id`,
/// `plaintext_len`, and exact ciphertext length bijection, then streams records `0..num_chunks`
/// in O(1) RAM while holding back the final record until whole-object SHA-256 matches
/// `footer.plaintext_sha256`. Zero PostgreSQL dependency. `E` is the error of `lookup_kek`.
pub fn decrypt_lcb2_reader_to_writer<R, W, F, E>(
    reader: &mut R,
    writer: &mut W,
    expected_store_id: StoreId,
    expected_blob_id: BlobId,
    lookup_kek: F,
) -> Result<RecoveredBlobInfo, E>
where
    R: Read + Seek,
    W: Write,
    F: FnOnce(u32) -> Result<Arc<GenerationKey>, E>,
    E: From<Lcb2Error>,
{
    let total_ct_len = reader.seek(SeekFrom::End(0)).map_err(Lcb2Error::Read)?;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        return Err(Lcb2Error::TooShort(total_ct_len).into());
    }

    let footer_offset = total_ct_len - LCB2_FOOTER_BYTES;
    reader
        .seek(SeekFrom::Start(footer_offset))
        .map_err(Lcb2Error::Read)?;
    let mut footer_buf = [0u8; LCB2_FOOTER_BYTES as usize];
    reader
        .read_exact(&mut footer_buf)
        .map_err(Lcb2Error::Read)?;

    let footer =
        open_lcb2_footer_with_lookup(&footer_buf, expected_store_id, expected_blob_id, lookup_kek)?;
    let plaintext_len = footer.header.plaintext_len;
    let expected_ct_len =
        lcb2_ciphertext_len(plaintext_len).ok_or(Lcb2Error::TooLong(plaintext_len))?;
    if total_ct_len != expected_ct_len {
        return Err(Lcb2Error::Length {
            expected: expected_ct_len,
            plaintext_len,
            found: total_ct_len,
        }
        .into());
    }

    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;
    let stream_key = derive_lcb2_stream_key(&footer.per_blob_dek, expected_blob_id)?;

    reader.seek(SeekFrom::Start(0)).map_err(Lcb2Error::Read)?;

    let mut rec_buf = vec![0u8; LCB2_FULL_RECORD_BYTES as usize];
    let mut hasher = Sha256::new();
    let mut written_bytes = 0u64;

    (0..num_chunks)
        .find_map(|chunk_idx| {
            let in_record = |source| Lcb2Error::Record {
                index: chunk_idx,
                source: Box::new(source),
            };
            let mut recover_record = || -> Result<Option<RecoveredBlobInfo>, Lcb2Error> {
                let chunk_idx_u32 = u32::try_from(chunk_idx)
                    .map_err(|_out_of_range| Lcb2Error::TooLong(plaintext_len))?;
                let is_final = chunk_idx + 1 == num_chunks;
                let rec_len = if is_final {
                    last_rec_len
                } else {
                    LCB2_FULL_RECORD_BYTES as usize
                };
                reader
                    .read_exact(&mut rec_buf[..rec_len])
                    .map_err(|err| in_record(Lcb2Error::Read(err)))?;
                let aad = build_record_aad(
                    footer.header.store_id,
                    footer.header.gen_id,
                    expected_blob_id,
                    chunk_idx_u32,
                    is_final,
                );
                let pt_chunk = decrypt_lcb2_record(&stream_key, &aad, &rec_buf[..rec_len])
                    .map_err(in_record)?;
                hasher.update(&pt_chunk);
                written_bytes += pt_chunk.len() as u64;

                if is_final {
                    if written_bytes != plaintext_len {
                        return Err(Lcb2Error::RecordsEnd);
                    }
                    let computed_sha: [u8; 32] = std::mem::take(&mut hasher).finalize().into();
                    if !bool::from(computed_sha.ct_eq(&footer.plaintext_sha256)) {
                        return Err(Lcb2Error::DamagedContents);
                    }
                    if !pt_chunk.is_empty() {
                        writer.write_all(&pt_chunk).map_err(Lcb2Error::Write)?;
                    }
                    writer.flush().map_err(Lcb2Error::Write)?;
                    return Ok(Some(RecoveredBlobInfo {
                        store_id: footer.header.store_id,
                        gen_id: footer.header.gen_id,
                        blob_id: footer.header.blob_id,
                        plaintext_len,
                        plaintext_sha256_hex: encode_hex_lower(&computed_sha),
                    }));
                }

                writer.write_all(&pt_chunk).map_err(Lcb2Error::Write)?;
                Ok(None)
            };
            recover_record().transpose()
        })
        .unwrap_or(Err(Lcb2Error::RecordsEnd))
        .map_err(E::from)
}
