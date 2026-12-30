use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use anyhow::{Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use myctx_secret::SecretKey;
use myctx_types::blob::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_MAX_PLAINTEXT_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES, is_valid_sha256_hex, lcb2_ciphertext_len,
};
use myctx_types::{BlobId, StoreId};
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

/// Poly1305 authentication tag length (`16` bytes).
pub const LCB2_TAG_BYTES: usize = 16;

/// Exact per-record AAD length (`4 + 16 + 4 + 16 + 4 + 1 = 45` bytes).
pub const LCB2_RECORD_AAD_BYTES: usize = 45;

/// Exact EOF footer AAD prefix length (`0..52`).
pub const LCB2_FOOTER_AAD_BYTES: usize = 52;

/// Exact EOF footer `wrapped_dek_and_hash` length (`64` B plaintext + `16` B tag = `80` B).
pub const LCB2_WRAPPED_DEK_AND_HASH_BYTES: usize = 80;

// ============================================================================
// Tier 2 / Tier 3: LCB2 Record Framing & 160-Byte Authenticated EOF Footer
// ============================================================================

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
pub fn derive_lcb2_stream_key(per_blob_dek: &FileKey, blob_id: BlobId) -> Result<StreamKey> {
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
) -> Result<Vec<u8>> {
    if plaintext.len() > LCB2_CHUNK_BYTES as usize {
        anyhow::bail!(
            "LCB2 record plaintext length {} exceeds maximum chunk size {LCB2_CHUNK_BYTES}",
            plaintext.len()
        );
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
        .context("XChaCha20-Poly1305 record encryption failed")?;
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
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    encrypt_lcb2_record_with_nonce(stream_key, &nonce, aad, plaintext)
}

/// Decrypt and authenticate a single `LCB2` record (`nonce[24] || ct || tag[16]`).
pub fn decrypt_lcb2_record(
    stream_key: &StreamKey,
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    record: &[u8],
) -> Result<Vec<u8>> {
    if record.len() < LCB2_RECORD_OVERHEAD_BYTES as usize {
        anyhow::bail!(
            "LCB2 record too short ({} bytes, minimum {LCB2_RECORD_OVERHEAD_BYTES})",
            record.len()
        );
    }
    if record.len() > LCB2_FULL_RECORD_BYTES as usize {
        anyhow::bail!(
            "LCB2 record exceeds maximum length ({} bytes, maximum {LCB2_FULL_RECORD_BYTES})",
            record.len()
        );
    }
    let nonce = XNonce::try_from(&record[0..LCB2_NONCE_BYTES])
        .context("invalid LCB2 record nonce length")?;
    let ct_and_tag = &record[LCB2_NONCE_BYTES..];
    let cipher = XChaCha20Poly1305::new(stream_key.as_ref().expose().into());
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct_and_tag,
                aad: aad.as_slice(),
            },
        )
        .context("LCB2 record authentication failed")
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
pub fn parse_lcb2_footer_header(footer_bytes: &[u8]) -> Result<Lcb2FooterHeader> {
    if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
        anyhow::bail!(
            "LCB2 footer must be exactly {LCB2_FOOTER_BYTES} bytes (got {})",
            footer_bytes.len()
        );
    }
    if &footer_bytes[0..4] != LCB2_MAGIC {
        anyhow::bail!("invalid LCB2 footer leading magic");
    }
    if &footer_bytes[156..160] != LCB2_FOOTER_MAGIC {
        anyhow::bail!("invalid LCB2 footer trailing magic");
    }
    let version = u16::from_be_bytes([footer_bytes[4], footer_bytes[5]]);
    if version != LCB2_VERSION {
        anyhow::bail!("unsupported LCB2 version {version} (expected {LCB2_VERSION})");
    }
    if footer_bytes[6] != LCB2_CHUNK_LOG2 {
        anyhow::bail!(
            "unsupported LCB2 chunk_log2 {} (expected {LCB2_CHUNK_LOG2})",
            footer_bytes[6]
        );
    }
    if footer_bytes[7] != LCB2_FLAGS {
        anyhow::bail!(
            "unsupported LCB2 flags 0x{:02x} (expected 0x00)",
            footer_bytes[7]
        );
    }

    let mut store_bytes = [0u8; 16];
    store_bytes.copy_from_slice(&footer_bytes[8..24]);
    let store_id = StoreId::from_uuid(Uuid::from_bytes(store_bytes))
        .context("invalid store_id UUIDv7 in LCB2 footer")?;

    let gen_id = u32::from_be_bytes([
        footer_bytes[24],
        footer_bytes[25],
        footer_bytes[26],
        footer_bytes[27],
    ]);
    if gen_id == 0 {
        anyhow::bail!("invalid gen_id 0 in LCB2 footer");
    }

    let mut blob_bytes = [0u8; 16];
    blob_bytes.copy_from_slice(&footer_bytes[28..44]);
    let blob_id = BlobId::from_uuid(Uuid::from_bytes(blob_bytes))
        .context("invalid blob_id UUIDv7 in LCB2 footer")?;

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
        anyhow::bail!("LCB2 footer plaintext_len {plaintext_len} exceeds LCB2_MAX_PLAINTEXT_BYTES");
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
) -> Result<[u8; LCB2_FOOTER_BYTES as usize]> {
    let Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
    } = header;
    if gen_id == 0 {
        anyhow::bail!("LCB2 gen_id must be >= 1");
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        anyhow::bail!("plaintext_len {plaintext_len} exceeds LCB2_MAX_PLAINTEXT_BYTES");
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
        .context("XChaCha20-Poly1305 footer encryption failed")?;
    if wrapped.len() != LCB2_WRAPPED_DEK_AND_HASH_BYTES {
        anyhow::bail!(
            "unexpected wrapped_dek_and_hash length {} (expected {LCB2_WRAPPED_DEK_AND_HASH_BYTES})",
            wrapped.len()
        );
    }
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
) -> Result<[u8; LCB2_FOOTER_BYTES as usize]> {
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
pub fn open_lcb2_footer_with_lookup<F>(
    footer_bytes: &[u8],
    expected_store_id: StoreId,
    expected_blob_id: BlobId,
    lookup_kek: F,
) -> Result<AuthenticatedLcb2Footer>
where
    F: FnOnce(u32) -> Result<Arc<GenerationKey>>,
{
    let header = parse_lcb2_footer_header(footer_bytes)?;
    if header.store_id != expected_store_id {
        anyhow::bail!(
            "LCB2 footer store_id mismatch: expected {}, got {}",
            expected_store_id,
            header.store_id
        );
    }
    if header.blob_id != expected_blob_id {
        anyhow::bail!(
            "LCB2 footer blob_id mismatch: expected {}, got {}",
            expected_blob_id,
            header.blob_id
        );
    }

    let gen_kek = lookup_kek(header.gen_id)?;
    let cipher = XChaCha20Poly1305::new((*gen_kek).as_ref().expose().into());
    let footer_nonce =
        XNonce::try_from(&footer_bytes[52..76]).context("invalid LCB2 footer nonce length")?;
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                &footer_nonce,
                Payload {
                    msg: &footer_bytes[76..156],
                    aad: &footer_bytes[0..LCB2_FOOTER_AAD_BYTES],
                },
            )
            .context("LCB2 EOF footer authentication failed")?,
    );
    if decrypted.len() != 64 {
        anyhow::bail!(
            "LCB2 footer decrypted payload length {} != 64",
            decrypted.len()
        );
    }
    let per_blob_dek = FileKey::new(decrypted[0..32].to_vec().try_into()?);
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
) -> Result<AuthenticatedLcb2Footer> {
    open_lcb2_footer_with_lookup(
        footer_bytes,
        runtime.store_id(),
        expected_blob_id,
        |gen_id| {
            let kek = runtime.gen_kek(gen_id).with_context(|| {
                format!(
                    "LCB2 blob references generation {gen_id}, which is not in store {} allowlist",
                    runtime.store_id()
                )
            })?;
            Ok(Arc::clone(kek))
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
pub fn lcb2_num_chunks(plaintext_len: u64) -> Result<u64> {
    if plaintext_len == 0 {
        return Ok(1);
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        anyhow::bail!("plaintext_len {plaintext_len} exceeds LCB2_MAX_PLAINTEXT_BYTES");
    }
    Ok(((plaintext_len - 1) / LCB2_CHUNK_BYTES) + 1)
}

/// Compute exact encrypted record byte length for the final record (`chunk_idx = num_chunks - 1`).
pub fn lcb2_last_record_len(plaintext_len: u64) -> Result<usize> {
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
) -> Result<Lcb2RangePlan> {
    let total_ct_len = lcb2_ciphertext_len(plaintext_len)
        .context("plaintext_len exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;

    if plaintext_len == 0 {
        if start != 0 || end_inclusive.is_some() {
            anyhow::bail!("invalid byte range for 0-byte LCB2 blob");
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
        anyhow::bail!("range start {start} >= plaintext_len {plaintext_len}");
    }
    let end = end_inclusive
        .unwrap_or(plaintext_len - 1)
        .min(plaintext_len - 1);
    if end < start {
        anyhow::bail!("range end {end} < start {start}");
    }
    let content_length = end - start + 1;
    let c_first = start / LCB2_CHUNK_BYTES;
    let c_last = end / LCB2_CHUNK_BYTES;
    let skip_first = (start % LCB2_CHUNK_BYTES) as usize;
    let take_last = ((end % LCB2_CHUNK_BYTES) + 1) as usize;
    let ct_start = c_first
        .checked_mul(LCB2_FULL_RECORD_BYTES)
        .context("LCB2 ct_start overflow")?;
    let ct_end = if c_last + 1 == num_chunks {
        total_ct_len - LCB2_FOOTER_BYTES - 1
    } else {
        (c_last + 1)
            .checked_mul(LCB2_FULL_RECORD_BYTES)
            .context("LCB2 ct_end overflow")?
            - 1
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
) -> Result<(Vec<u8>, [u8; 32])> {
    let plaintext_len = plaintext.len() as u64;
    let expected_ct_len =
        lcb2_ciphertext_len(plaintext_len).context("plaintext exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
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
            let chunk_idx_u32 = u32::try_from(chunk_idx).context("chunk_idx exceeds u32::MAX")?;
            let is_final = chunk_idx + 1 == num_chunks;
            let lo = (chunk_idx * LCB2_CHUNK_BYTES) as usize;
            let hi = ((chunk_idx + 1) * LCB2_CHUNK_BYTES).min(plaintext_len) as usize;
            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx_u32, is_final);
            let rec = encrypt_lcb2_record(&stream_key, &aad, &plaintext[lo..hi])?;
            out.extend_from_slice(&rec);
            anyhow::Ok(())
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
) -> Result<(Vec<u8>, AuthenticatedLcb2Footer)> {
    let total_ct_len = ciphertext.len() as u64;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        anyhow::bail!("LCB2 ciphertext too short ({total_ct_len} bytes, minimum 200)");
    }

    let footer_offset = ciphertext.len() - LCB2_FOOTER_BYTES as usize;
    let footer = open_lcb2_footer(&ciphertext[footer_offset..], runtime, expected_blob_id)?;
    let plaintext_len = footer.header.plaintext_len;
    let expected_ct_len = lcb2_ciphertext_len(plaintext_len)
        .context("LCB2 footer plaintext_len exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
    if total_ct_len != expected_ct_len {
        anyhow::bail!(
            "LCB2 ciphertext length mismatch: expected {expected_ct_len} for plaintext_len {plaintext_len}, got {total_ct_len}"
        );
    }
    if let Some(exp_size) = expected_external_size
        && plaintext_len != exp_size
    {
        anyhow::bail!(
            "LCB2 plaintext_len mismatch: footer has {plaintext_len}, expected {exp_size}"
        );
    }
    if let Some(exp_sha) = expected_sha256
        && !footer.matches_sha256_hex(exp_sha)
    {
        anyhow::bail!(
            "LCB2 footer plaintext_sha256 does not match expected context.record_versions checksum"
        );
    }

    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;
    let stream_key = derive_lcb2_stream_key(&footer.per_blob_dek, expected_blob_id)?;

    let mut plaintext = Vec::with_capacity(usize::try_from(plaintext_len).unwrap_or(0));
    let mut hasher = Sha256::new();
    let mut offset = 0usize;

    (0..num_chunks).try_for_each(|chunk_idx| {
        let chunk_idx_u32 = u32::try_from(chunk_idx).context("chunk_idx exceeds u32::MAX")?;
        let is_final = chunk_idx + 1 == num_chunks;
        let rec_len = if is_final {
            last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        };
        let end = offset + rec_len;
        if end > footer_offset {
            anyhow::bail!("LCB2 record {chunk_idx} overruns EOF footer");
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
        anyhow::Ok(())
    })?;

    if offset != footer_offset {
        anyhow::bail!("LCB2 payload trailing bytes before footer");
    }
    if plaintext.len() as u64 != plaintext_len {
        anyhow::bail!(
            "LCB2 decrypted plaintext length {} != footer plaintext_len {plaintext_len}",
            plaintext.len()
        );
    }

    let computed_sha: [u8; 32] = hasher.finalize().into();
    if !bool::from(computed_sha.ct_eq(&footer.plaintext_sha256)) {
        anyhow::bail!("LCB2 whole-object SHA-256 mismatch against authenticated EOF footer");
    }
    if let Some(exp_sha) = expected_sha256 {
        let computed_hex = encode_hex_lower(&computed_sha);
        if !bool::from(computed_hex.as_bytes().ct_eq(exp_sha.as_bytes())) {
            anyhow::bail!("LCB2 whole-object SHA-256 mismatch against expected checksum");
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
/// `footer.plaintext_sha256`. Zero PostgreSQL dependency.
pub fn decrypt_lcb2_reader_to_writer<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    expected_store_id: StoreId,
    expected_blob_id: BlobId,
    lookup_kek: F,
) -> Result<RecoveredBlobInfo>
where
    R: Read + Seek,
    W: Write,
    F: FnOnce(u32) -> Result<Arc<GenerationKey>>,
{
    let total_ct_len = reader
        .seek(SeekFrom::End(0))
        .context("failed seeking to end of LCB2 input")?;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        anyhow::bail!("LCB2 input too short ({total_ct_len} bytes, minimum 200)");
    }

    let footer_offset = total_ct_len - LCB2_FOOTER_BYTES;
    reader
        .seek(SeekFrom::Start(footer_offset))
        .context("failed seeking to LCB2 EOF footer")?;
    let mut footer_buf = [0u8; LCB2_FOOTER_BYTES as usize];
    reader
        .read_exact(&mut footer_buf)
        .context("failed reading 160-byte LCB2 EOF footer")?;

    let footer =
        open_lcb2_footer_with_lookup(&footer_buf, expected_store_id, expected_blob_id, lookup_kek)?;
    let plaintext_len = footer.header.plaintext_len;
    let expected_ct_len = lcb2_ciphertext_len(plaintext_len)
        .context("LCB2 footer plaintext_len exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
    if total_ct_len != expected_ct_len {
        anyhow::bail!(
            "LCB2 file length mismatch: expected {expected_ct_len} for plaintext_len {plaintext_len}, got {total_ct_len}"
        );
    }

    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;
    let stream_key = derive_lcb2_stream_key(&footer.per_blob_dek, expected_blob_id)?;

    reader
        .seek(SeekFrom::Start(0))
        .context("failed rewinding LCB2 input to record 0")?;

    let mut rec_buf = vec![0u8; LCB2_FULL_RECORD_BYTES as usize];
    let mut hasher = Sha256::new();
    let mut written_bytes = 0u64;

    (0..num_chunks).find_map(|chunk_idx| {
        let mut recover_record = || -> Result<Option<RecoveredBlobInfo>> {
        let chunk_idx_u32 = u32::try_from(chunk_idx).context("chunk_idx exceeds u32::MAX")?;
        let is_final = chunk_idx + 1 == num_chunks;
        let rec_len = if is_final {
            last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        };
        reader
            .read_exact(&mut rec_buf[..rec_len])
            .with_context(|| format!("failed reading LCB2 record {chunk_idx}"))?;
        let aad = build_record_aad(
            footer.header.store_id,
            footer.header.gen_id,
            expected_blob_id,
            chunk_idx_u32,
            is_final,
        );
        let pt_chunk = decrypt_lcb2_record(&stream_key, &aad, &rec_buf[..rec_len])
            .with_context(|| format!("failed authenticating LCB2 record {chunk_idx}"))?;
        hasher.update(&pt_chunk);
        written_bytes = written_bytes
            .checked_add(pt_chunk.len() as u64)
            .context("plaintext length overflow")?;

        if is_final {
            if written_bytes != plaintext_len {
                anyhow::bail!(
                    "LCB2 decrypted byte count {written_bytes} != footer plaintext_len {plaintext_len}"
                );
            }
            let computed_sha: [u8; 32] = std::mem::take(&mut hasher).finalize().into();
            if !bool::from(computed_sha.ct_eq(&footer.plaintext_sha256)) {
                anyhow::bail!("LCB2 whole-object SHA-256 mismatch against authenticated EOF footer");
            }
            if !pt_chunk.is_empty() {
                writer
                    .write_all(&pt_chunk)
                    .context("failed writing final recovered plaintext chunk")?;
            }
            writer
                .flush()
                .context("failed flushing recovered plaintext output")?;
            return Ok(Some(RecoveredBlobInfo {
                store_id: footer.header.store_id,
                gen_id: footer.header.gen_id,
                blob_id: footer.header.blob_id,
                plaintext_len,
                plaintext_sha256_hex: encode_hex_lower(&computed_sha),
            }));
        }

        writer
            .write_all(&pt_chunk)
            .with_context(|| format!("failed writing recovered chunk {chunk_idx}"))?;
        Ok(None)
        };
        recover_record().transpose()
    })
    .context("LCB2 stream ended without final record")?
}
