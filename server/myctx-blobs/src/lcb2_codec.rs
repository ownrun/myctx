use std::collections::HashMap;
use std::future::Future;
use std::io::{Cursor, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use futures_util::stream;
use myctx_age_keys::{ClassicalKeys, ParsedIdentities};
use myctx_types::blob::{
    BlobError, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, is_valid_sha256_hex,
    lcb2_ciphertext_len,
};
use myctx_types::{BlobId, Sha256Hex, StoreId, StoreName};
use rand::Rng as _;
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::io::StreamReader;
use zeroize::Zeroizing;

use crate::blob_store::{BlobRangeStream, encode_hex_lower};
use crate::crypto::{
    AuthenticatedLcb2Footer, Lcb2RangePlan, StoreKeyRuntime, build_record_aad,
    decrypt_gen_kek_envelope, decrypt_lcb2_bytes, decrypt_lcb2_record, derive_lcb2_stream_key,
    encrypt_lcb2_record, open_lcb2_footer, plan_lcb2_range, seal_lcb2_footer,
};
use crate::encrypted_store::KeyEnvelopeBackend;
use crate::options::{EncryptionOptions, RecipientPolicy};

/// Read buffer size for streaming `LCB2` encryption (`64 KiB` keeps RAM O(1)).
const STREAM_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Result of verifying an encrypted `LCB2` blob (`myctx verify-blobs` and migration readback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlobReport {
    pub blob_id: BlobId,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    pub plaintext_sha256_hex: Sha256Hex,
    pub full_payload_verified: bool,
}

/// Final summary emitted by [`Lcb2StreamEncryptor::finish`] and [`encrypt_lcb2_stream_to_writer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lcb2EncryptedStreamSummary {
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    pub plaintext_sha256: [u8; 32],
    pub plaintext_sha256_hex: Sha256Hex,
}

/// Eagerly fetch, decrypt, and constant-time commitment-verify every generation in
/// `encryption.generations` through a [`KeyEnvelopeBackend`], immediately drop & zeroize
/// private `age` identities, and construct the immutable [`StoreKeyRuntime`].
///
/// Returns `(runtime, loaded_identity_count)`.
pub async fn open_runtime_from_envelope_backend(
    store_name: &StoreName,
    encryption: &EncryptionOptions,
    backend: &dyn KeyEnvelopeBackend,
    identities_raw: &SecretString,
) -> Result<(Arc<StoreKeyRuntime>, usize)> {
    let store_id = encryption.store_id;
    if encryption.generations.is_empty() {
        anyhow::bail!("encrypted store {store_name:?} must configure at least one generation");
    }

    let classical_keys = match encryption.recipient_policy {
        RecipientPolicy::LegacyReadOnly => ClassicalKeys::Allowed,
        RecipientPolicy::PqRequired => ClassicalKeys::Refused,
    };
    let identities = ParsedIdentities::parse(identities_raw.expose_secret(), classical_keys)
        .with_context(|| {
            format!("failed parsing age private identities for store {store_name:?}")
        })?;
    let loaded_identity_count = identities.count();

    let mut gen_keks = HashMap::with_capacity(encryption.generations.len());
    for gen_cfg in &encryption.generations {
        let loc = backend.envelope_location(gen_cfg.id);
        let envelope = backend.read_envelope(gen_cfg.id).await.with_context(|| {
            format!(
                "failed reading generation {} KEK envelope at {loc} for store {store_name:?}",
                gen_cfg.id
            )
        })?;
        let kek = decrypt_gen_kek_envelope(
            &envelope.bytes,
            &identities,
            store_id,
            gen_cfg.id,
            &gen_cfg.commitment,
        )
        .with_context(|| {
            format!(
                "failed decrypting/verifying generation {} KEK envelope for store {store_name:?}",
                gen_cfg.id
            )
        })?;
        gen_keks.insert(gen_cfg.id, kek);
    }

    // Drop and zeroize private age identities immediately after eager boot validation.
    drop(identities);

    let runtime = Arc::new(StoreKeyRuntime::new(
        store_id,
        encryption.active_gen,
        gen_keks,
    )?);
    Ok((runtime, loaded_identity_count))
}

/// Shared O(1)-RAM streaming `LCB2` encryptor with 1-chunk final-record lookahead.
///
/// Holds at most `1 MiB` of pending plaintext so `is_final` is determined accurately without
/// knowing plaintext length upfront, handles 0-byte empty blobs cleanly, enforces `max_bytes`,
/// computes whole-object plaintext SHA-256, and seals the 160-byte authenticated EOF footer.
pub struct Lcb2StreamEncryptor {
    store_id: StoreId,
    gen_id: u32,
    gen_kek: Zeroizing<[u8; 32]>,
    blob_id: BlobId,
    per_blob_dek: Zeroizing<[u8; 32]>,
    stream_key: Zeroizing<[u8; 32]>,
    max_bytes: u64,
    plaintext_len: u64,
    ciphertext_len: u64,
    next_chunk_idx: u32,
    pending: Vec<u8>,
    hasher: Sha256,
}

impl Lcb2StreamEncryptor {
    /// Create a new streaming `LCB2` encryptor with a fresh 32-byte OS CSPRNG `per_blob_dek`.
    pub fn new(
        store_id: StoreId,
        gen_id: u32,
        gen_kek: Zeroizing<[u8; 32]>,
        blob_id: BlobId,
        max_bytes: u64,
    ) -> Result<Self, BlobError> {
        let mut per_blob_dek = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *per_blob_dek);
        let stream_key =
            derive_lcb2_stream_key(&per_blob_dek, blob_id).map_err(anyhow::Error::from)?;
        Ok(Self {
            store_id,
            gen_id,
            gen_kek,
            blob_id,
            per_blob_dek,
            stream_key,
            max_bytes,
            plaintext_len: 0,
            ciphertext_len: 0,
            next_chunk_idx: 0,
            pending: Vec::with_capacity(LCB2_CHUNK_BYTES as usize + STREAM_READ_CHUNK_BYTES),
            hasher: Sha256::new(),
        })
    }

    pub fn plaintext_len(&self) -> u64 {
        self.plaintext_len
    }

    pub fn ciphertext_len(&self) -> u64 {
        self.ciphertext_len
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Push plaintext bytes into the encryptor, enforcing `max_bytes` and appending any newly
    /// sealed non-final `LCB2` records (`1_048_616` bytes each) into `out`.
    ///
    /// A record is only emitted once `pending.len() > LCB2_CHUNK_BYTES`, proving that at least
    /// one subsequent byte follows and `is_final` is strictly `false`.
    pub fn push_plaintext(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), BlobError> {
        let chunk_len = LCB2_CHUNK_BYTES as usize;
        std::iter::from_fn(|| {
            if data.is_empty() {
                return None;
            }
            let mut push_next = || {
                // Copy up to enough bytes to either fill `chunk_len + 1` or consume `data`.
                let target = chunk_len + 1;
                let take = if self.pending.len() < target {
                    (target - self.pending.len()).min(data.len())
                } else {
                    0
                };
                if take > 0 {
                    let next_total =
                        self.plaintext_len.checked_add(take as u64).ok_or_else(|| {
                            BlobError::PayloadTooLarge("File exceeds maximum size.".to_string())
                        })?;
                    if next_total > self.max_bytes {
                        return Err(BlobError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {} bytes.",
                            self.max_bytes
                        )));
                    }
                    if lcb2_ciphertext_len(next_total).is_none() {
                        return Err(BlobError::PayloadTooLarge(
                            "File exceeds LCB2 maximum plaintext size.".to_string(),
                        ));
                    }
                    self.plaintext_len = next_total;
                    self.pending.extend_from_slice(&data[..take]);
                    data = &data[take..];
                }

                if self.pending.len() > chunk_len {
                    self.emit_one_non_final_chunk(out)?;
                }
                Ok(())
            };
            Some(push_next())
        })
        .collect()
    }

    fn emit_one_non_final_chunk(&mut self, out: &mut Vec<u8>) -> Result<(), BlobError> {
        let chunk_len = LCB2_CHUNK_BYTES as usize;
        let remainder = self.pending.split_off(chunk_len);
        let chunk = std::mem::replace(&mut self.pending, remainder);
        self.hasher.update(&chunk);
        let aad = build_record_aad(
            self.store_id,
            self.gen_id,
            self.blob_id,
            self.next_chunk_idx,
            false,
        );
        let rec = encrypt_lcb2_record(&self.stream_key, &aad, &chunk).map_err(|e| {
            BlobError::Internal(anyhow::anyhow!("LCB2 record encryption failed: {e}"))
        })?;
        debug_assert_eq!(rec.len(), LCB2_FULL_RECORD_BYTES as usize);
        out.extend_from_slice(&rec);
        self.ciphertext_len = self.ciphertext_len.saturating_add(rec.len() as u64);
        self.next_chunk_idx = self
            .next_chunk_idx
            .checked_add(1)
            .ok_or_else(|| BlobError::PayloadTooLarge("LCB2 chunk index overflow.".to_string()))?;
        Ok(())
    }

    /// Seal the final `LCB2` record (including 0-byte empty blobs) and 160-byte authenticated EOF
    /// footer into `out`.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<Lcb2EncryptedStreamSummary, BlobError> {
        let chunk_len = LCB2_CHUNK_BYTES as usize;
        let non_final_chunks = self.pending.len().saturating_sub(1) / chunk_len;
        (0..non_final_chunks).try_for_each(|_| self.emit_one_non_final_chunk(out))?;

        self.hasher.update(&self.pending);
        let aad = build_record_aad(
            self.store_id,
            self.gen_id,
            self.blob_id,
            self.next_chunk_idx,
            true,
        );
        let final_rec =
            encrypt_lcb2_record(&self.stream_key, &aad, &self.pending).map_err(|e| {
                BlobError::Internal(anyhow::anyhow!("LCB2 final record encryption failed: {e}"))
            })?;
        out.extend_from_slice(&final_rec);
        self.ciphertext_len = self.ciphertext_len.saturating_add(final_rec.len() as u64);

        let plaintext_sha256: [u8; 32] = self.hasher.finalize().into();
        let footer = seal_lcb2_footer(
            &self.gen_kek,
            self.store_id,
            self.gen_id,
            self.blob_id,
            self.plaintext_len,
            &self.per_blob_dek,
            &plaintext_sha256,
        )
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("LCB2 EOF footer seal failed: {e}")))?;
        out.extend_from_slice(&footer);
        self.ciphertext_len = self.ciphertext_len.saturating_add(LCB2_FOOTER_BYTES);

        let plaintext_sha256_hex = Sha256Hex::try_new(encode_hex_lower(&plaintext_sha256))
            .map_err(|e| {
                BlobError::Internal(anyhow::anyhow!("invalid computed sha256 hex: {e}"))
            })?;
        Ok(Lcb2EncryptedStreamSummary {
            plaintext_len: self.plaintext_len,
            ciphertext_len: self.ciphertext_len,
            plaintext_sha256,
            plaintext_sha256_hex,
        })
    }
}

/// Stream plaintext from `reader` through [`Lcb2StreamEncryptor`] into `writer` with O(1) RAM.
pub async fn encrypt_lcb2_stream_to_writer<R, W>(
    mut reader: R,
    mut writer: W,
    store_id: StoreId,
    gen_id: u32,
    gen_kek: Zeroizing<[u8; 32]>,
    blob_id: BlobId,
    max_bytes: u64,
) -> Result<Lcb2EncryptedStreamSummary, BlobError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut encryptor = Lcb2StreamEncryptor::new(store_id, gen_id, gen_kek, blob_id, max_bytes)?;
    let mut read_buf = vec![0u8; STREAM_READ_CHUNK_BYTES];
    let mut ct_buf =
        Vec::with_capacity(LCB2_FULL_RECORD_BYTES as usize + LCB2_FOOTER_BYTES as usize);

    loop {
        let n = reader.read(&mut read_buf).await.map_err(BlobError::Io)?;
        if n == 0 {
            break;
        }
        encryptor.push_plaintext(&read_buf[..n], &mut ct_buf)?;
        if !ct_buf.is_empty() {
            writer.write_all(&ct_buf).await.map_err(BlobError::Io)?;
            ct_buf.clear();
        }
    }

    let summary = encryptor.finish(&mut ct_buf)?;
    if !ct_buf.is_empty() {
        writer.write_all(&ct_buf).await.map_err(BlobError::Io)?;
        ct_buf.clear();
    }
    writer.flush().await.map_err(BlobError::Io)?;
    Ok(summary)
}

/// Validate an authenticated `LCB2` EOF footer against observed ciphertext object length,
/// expected plaintext length (as the caller recorded it), and expected plaintext SHA-256
/// (`context.record_versions.checksum`) in constant time.
pub fn validate_authenticated_footer(
    footer: &AuthenticatedLcb2Footer,
    total_ct_len: u64,
    expected_external_size: Option<u64>,
    expected_sha256: Option<&str>,
    store_name: &StoreName,
    blob_id: BlobId,
) -> Result<(), BlobError> {
    if let Some(sha) = expected_sha256
        && !is_valid_sha256_hex(sha)
    {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "invalid expected_sha256 format passed to encrypted blob store {store_name:?}"
        )));
    }

    let computed_ct_len = lcb2_ciphertext_len(footer.header.plaintext_len).ok_or_else(|| {
        BlobError::Internal(anyhow::anyhow!(
            "LCB2 footer plaintext_len overflow for store {store_name:?} blob {blob_id}"
        ))
    })?;
    if total_ct_len != computed_ct_len {
        tracing::error!(
            store = %store_name,
            blob_id = %blob_id,
            total_ct_len,
            computed_ct_len,
            "LCB2 ciphertext length bijection failed"
        );
        return Err(BlobError::Internal(anyhow::anyhow!(
            "LCB2 object length {total_ct_len} does not match authenticated plaintext_len {} (expected {computed_ct_len})",
            footer.header.plaintext_len
        )));
    }
    if let Some(exp_pt_len) = expected_external_size
        && footer.header.plaintext_len != exp_pt_len
    {
        tracing::error!(
            store = %store_name,
            blob_id = %blob_id,
            footer_pt_len = footer.header.plaintext_len,
            expected_pt_len = exp_pt_len,
            "LCB2 footer plaintext_len mismatch against the recorded size"
        );
        return Err(BlobError::Internal(anyhow::anyhow!(
            "LCB2 plaintext_len mismatch"
        )));
    }
    if let Some(exp_sha) = expected_sha256
        && !footer.matches_sha256_hex(exp_sha)
    {
        tracing::error!(
            store = %store_name,
            blob_id = %blob_id,
            "LCB2 footer plaintext_sha256 mismatch against the recorded checksum"
        );
        return Err(BlobError::Internal(anyhow::anyhow!(
            "LCB2 plaintext_sha256 mismatch against expected checksum"
        )));
    }

    Ok(())
}

struct Lcb2StreamDecryptState {
    upstream: Pin<Box<dyn AsyncRead + Send>>,
    stream_key: Zeroizing<[u8; 32]>,
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    plan: Lcb2RangePlan,
    next_idx: u64,
    bytes_read_ct: u64,
    full_span_hasher: Option<Sha256>,
    expected_footer_sha256: [u8; 32],
    expected_external_sha256: Option<String>,
    rec_buf: Vec<u8>,
    done: bool,
}

/// Build an authenticated streaming `LCB2` [`BlobRangeStream`] over a bounded ciphertext
/// `upstream` reader matching `plan.ct_start..=plan.ct_end`.
///
/// - For 0-byte blobs, eagerly reads and authenticates the 40-byte empty final record and
///   verifies the empty SHA-256 before returning.
/// - For non-empty blobs, decrypts records `plan.c_first..=plan.c_last`, verifies exact upstream
///   byte count (rejecting both truncation and trailing junk), holds back the final plaintext
///   record on full-span reads until whole-object SHA-256 matches both `footer.plaintext_sha256`
///   and `expected_sha256`, and yields exact sliced plaintext bytes.
pub async fn build_lcb2_decrypt_stream(
    mut upstream: Pin<Box<dyn AsyncRead + Send>>,
    blob_id: BlobId,
    footer: AuthenticatedLcb2Footer,
    plan: Lcb2RangePlan,
    expected_sha256: Option<&str>,
) -> Result<BlobRangeStream, BlobError> {
    let stream_key =
        derive_lcb2_stream_key(&footer.per_blob_dek, blob_id).map_err(anyhow::Error::from)?;
    let store_id = footer.header.store_id;
    let gen_id = footer.header.gen_id;

    if plan.plaintext_len == 0 {
        let mut rec = vec![0u8; plan.last_rec_len];
        upstream.read_exact(&mut rec).await.map_err(|e| {
            BlobError::Internal(anyhow::anyhow!("0-byte LCB2 record read failed: {e}"))
        })?;
        let mut extra = [0u8; 1];
        let trailing = upstream.read(&mut extra).await.map_err(|e| {
            BlobError::Internal(anyhow::anyhow!("0-byte LCB2 trailing check failed: {e}"))
        })?;
        if trailing != 0 {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "0-byte LCB2 payload contained unexpected trailing bytes"
            )));
        }
        let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
        let pt = decrypt_lcb2_record(&stream_key, &aad, &rec).map_err(|e| {
            BlobError::Internal(anyhow::anyhow!("0-byte LCB2 record auth failed: {e}"))
        })?;
        if !pt.is_empty() {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "0-byte LCB2 record decrypted to non-empty plaintext"
            )));
        }
        let empty_sha: [u8; 32] = Sha256::digest([]).into();
        if !bool::from(empty_sha.ct_eq(&footer.plaintext_sha256)) {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "0-byte LCB2 footer SHA-256 mismatch"
            )));
        }
        if let Some(exp_sha) = expected_sha256 {
            let empty_hex = encode_hex_lower(&empty_sha);
            if !bool::from(empty_hex.as_bytes().ct_eq(exp_sha.as_bytes())) {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "0-byte LCB2 expected checksum mismatch"
                )));
            }
        }
        return Ok(BlobRangeStream {
            reader: Box::pin(Cursor::new(Vec::new())),
            total_size: 0,
            start: 0,
            end_inclusive: 0,
            content_length: 0,
        });
    }

    let state = Lcb2StreamDecryptState {
        upstream,
        stream_key,
        store_id,
        gen_id,
        blob_id,
        plan,
        next_idx: plan.c_first,
        bytes_read_ct: 0,
        full_span_hasher: if plan.is_full_span {
            Some(Sha256::new())
        } else {
            None
        },
        expected_footer_sha256: footer.plaintext_sha256,
        expected_external_sha256: expected_sha256.map(str::to_string),
        rec_buf: vec![0u8; LCB2_FULL_RECORD_BYTES as usize],
        done: false,
    };

    let chunk_stream = stream::try_unfold(state, |mut st| async move {
        if st.done || st.next_idx > st.plan.c_last {
            return Ok(None);
        }

        let idx = st.next_idx;
        st.next_idx += 1;
        let is_final = idx + 1 == st.plan.num_chunks;
        let rec_len = st.plan.record_len(idx);
        let chunk_idx_u32 = u32::try_from(idx).map_err(|_out_of_range| {
            std::io::Error::new(ErrorKind::InvalidData, "LCB2 chunk_idx exceeds u32::MAX")
        })?;

        st.upstream
            .read_exact(&mut st.rec_buf[..rec_len])
            .await
            .map_err(|e| {
                std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("truncated LCB2 record {idx}: {e}"),
                )
            })?;
        st.bytes_read_ct = st.bytes_read_ct.saturating_add(rec_len as u64);

        let aad = build_record_aad(st.store_id, st.gen_id, st.blob_id, chunk_idx_u32, is_final);
        let pt =
            decrypt_lcb2_record(&st.stream_key, &aad, &st.rec_buf[..rec_len]).map_err(|e| {
                tracing::error!(
                    blob_id = %st.blob_id,
                    chunk_idx = idx,
                    error = %e,
                    "LCB2 streaming record authentication failed"
                );
                std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!("LCB2 record {idx} authentication failed"),
                )
            })?;

        // On last record of requested span, ensure upstream has exact byte count (no trailing junk).
        if idx == st.plan.c_last {
            if st.bytes_read_ct != st.plan.expected_payload_bytes() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "LCB2 upstream ciphertext byte count mismatch",
                ));
            }
            let mut extra = [0u8; 1];
            let trailing = st.upstream.read(&mut extra).await?;
            if trailing != 0 {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "LCB2 upstream payload contained unexpected trailing bytes",
                ));
            }
            st.done = true;
        }

        // Full-span SHA-256 verification: hold back the final plaintext record until whole-object
        // SHA-256 matches BOTH footer.plaintext_sha256 AND expected_sha256.
        if let Some(ref mut hasher) = st.full_span_hasher {
            hasher.update(&pt);
            if idx == st.plan.c_last {
                let computed: [u8; 32] = hasher.finalize_reset().into();
                if !bool::from(computed.ct_eq(&st.expected_footer_sha256)) {
                    tracing::error!(
                        blob_id = %st.blob_id,
                        "CRITICAL: LCB2 full-span SHA-256 mismatch against authenticated EOF footer; aborting stream short of Content-Length"
                    );
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "LCB2 full-span plaintext SHA-256 mismatch against EOF footer",
                    ));
                }
                if let Some(ref exp_hex) = st.expected_external_sha256 {
                    let computed_hex = encode_hex_lower(&computed);
                    if !bool::from(computed_hex.as_bytes().ct_eq(exp_hex.as_bytes())) {
                        tracing::error!(
                            blob_id = %st.blob_id,
                            "CRITICAL: LCB2 full-span SHA-256 mismatch against expected checksum; aborting stream short of Content-Length"
                        );
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidData,
                            "LCB2 full-span plaintext SHA-256 mismatch against expected checksum",
                        ));
                    }
                }
            }
        }

        let lo = if idx == st.plan.c_first {
            st.plan.skip_first
        } else {
            0
        };
        let hi = if idx == st.plan.c_last {
            st.plan.take_last
        } else {
            pt.len()
        };
        if lo > hi || hi > pt.len() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "LCB2 decrypted record length inconsistent with range slice",
            ));
        }
        let out = if lo == 0 && hi == pt.len() {
            Bytes::from(pt)
        } else {
            Bytes::copy_from_slice(&pt[lo..hi])
        };
        Ok(Some((out, st)))
    });

    let reader = StreamReader::new(Box::pin(chunk_stream));
    Ok(BlobRangeStream {
        reader: Box::pin(reader),
        total_size: plan.plaintext_len,
        start: plan.start,
        end_inclusive: plan.end_inclusive,
        content_length: plan.content_length,
    })
}

/// Authenticate raw 160-byte `LCB2` EOF footer bytes and validate ciphertext length, expected
/// plaintext size, and expected SHA-256 against the authenticated header.
pub(crate) fn open_and_validate_lcb2_footer(
    footer_bytes: &[u8],
    runtime: &StoreKeyRuntime,
    store_name: &StoreName,
    blob_id: BlobId,
    total_ct_len: u64,
    expected_external_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<AuthenticatedLcb2Footer, BlobError> {
    let footer = open_lcb2_footer(footer_bytes, runtime, blob_id).map_err(|e| {
        tracing::error!(
            store = %store_name,
            blob_id = %blob_id,
            error = %e,
            "LCB2 EOF footer authentication failed"
        );
        BlobError::Internal(anyhow::anyhow!(
            "LCB2 EOF footer authentication failed: {e}"
        ))
    })?;
    validate_authenticated_footer(
        &footer,
        total_ct_len,
        expected_external_size,
        expected_sha256,
        store_name,
        blob_id,
    )?;
    Ok(footer)
}

/// Authenticate and decrypt a complete small `LCB2` ciphertext buffer into an in-memory
/// full-span [`BlobRangeStream`].
pub(crate) fn decrypt_small_lcb2_to_range_stream(
    ct: &[u8],
    runtime: &StoreKeyRuntime,
    store_name: &StoreName,
    blob_id: BlobId,
    expected_external_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<BlobRangeStream, BlobError> {
    let (plaintext, footer) = decrypt_lcb2_bytes(
        ct,
        runtime,
        blob_id,
        expected_external_size,
        expected_sha256,
    )
    .map_err(|e| {
        tracing::error!(
            store = %store_name,
            blob_id = %blob_id,
            error = %e,
            "LCB2 small-object authentication failed"
        );
        BlobError::Internal(anyhow::anyhow!("LCB2 authentication failed: {e}"))
    })?;
    let total_size = footer.header.plaintext_len;
    let end_out = total_size.saturating_sub(1);
    Ok(BlobRangeStream {
        reader: Box::pin(Cursor::new(plaintext)),
        total_size,
        start: 0,
        end_inclusive: end_out,
        content_length: total_size,
    })
}

/// Single-pass `LCB2` verification using an already-authenticated footer.
///
/// Captures `VerifiedBlobReport` metadata directly from `footer` so callers never perform a
/// redundant second footer fetch after draining the payload stream.
pub async fn verify_lcb2_blob_with_footer<F, Fut>(
    blob_id: BlobId,
    footer: AuthenticatedLcb2Footer,
    total_ct_len: u64,
    expected_sha256: Option<&str>,
    headers_only: bool,
    open_payload: F,
) -> Result<VerifiedBlobReport, BlobError>
where
    F: FnOnce(Lcb2RangePlan) -> Fut,
    Fut: Future<Output = Result<Pin<Box<dyn AsyncRead + Send>>, BlobError>>,
{
    let store_id = footer.header.store_id;
    let gen_id = footer.header.gen_id;
    let plaintext_len = footer.header.plaintext_len;
    let plaintext_sha256_hex = Sha256Hex::try_new(footer.plaintext_sha256_hex())
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("invalid footer sha256 hex: {e}")))?;

    if headers_only {
        return Ok(VerifiedBlobReport {
            blob_id,
            store_id,
            gen_id,
            plaintext_len,
            ciphertext_len: total_ct_len,
            plaintext_sha256_hex,
            full_payload_verified: false,
        });
    }

    let plan = plan_lcb2_range(plaintext_len, 0, None)
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("LCB2 plan error: {e}")))?;
    let upstream = open_payload(plan).await?;
    let mut stream =
        build_lcb2_decrypt_stream(upstream, blob_id, footer, plan, expected_sha256).await?;

    let mut sink = vec![0u8; STREAM_READ_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n =
            stream.reader.read(&mut sink).await.map_err(|e| {
                BlobError::Internal(anyhow::anyhow!("LCB2 verify stream failed: {e}"))
            })?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
    }
    if total_read != stream.total_size {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "LCB2 verify short read: got {total_read} bytes, expected {}",
            stream.total_size
        )));
    }

    Ok(VerifiedBlobReport {
        blob_id,
        store_id,
        gen_id,
        plaintext_len,
        ciphertext_len: total_ct_len,
        plaintext_sha256_hex,
        full_payload_verified: true,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use myctx_types::blob::LCB2_CHUNK_BYTES;

    use super::*;
    use crate::crypto::{decrypt_lcb2_bytes, encrypt_lcb2_bytes, open_lcb2_footer};

    fn make_runtime(store_id: StoreId, gen_id: u32, kek: [u8; 32]) -> Result<StoreKeyRuntime> {
        let mut map = HashMap::new();
        map.insert(gen_id, Zeroizing::new(kek));
        StoreKeyRuntime::new(store_id, gen_id, map)
    }

    #[tokio::test]
    async fn stream_encryptor_matches_one_shot_format_across_boundaries() -> Result<()> {
        let store_id = StoreId::now_v7();
        let gen_id = 1u32;
        let kek = [0x42u8; 32];
        let runtime = make_runtime(store_id, gen_id, kek)?;

        let chunk = LCB2_CHUNK_BYTES as usize;
        let sizes = [0usize, 1, 17, chunk - 1, chunk, chunk + 1, chunk * 2 + 123];

        for size in sizes {
            let blob_id = BlobId::now_v7();
            let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();

            let mut ct_stream = Vec::new();
            let summary = encrypt_lcb2_stream_to_writer(
                Cursor::new(plaintext.clone()),
                &mut ct_stream,
                store_id,
                gen_id,
                Zeroizing::new(kek),
                blob_id,
                (size as u64).max(1024),
            )
            .await?;

            assert_eq!(summary.plaintext_len, size as u64);
            assert_eq!(summary.ciphertext_len, ct_stream.len() as u64);
            assert_eq!(
                Some(summary.ciphertext_len),
                lcb2_ciphertext_len(size as u64)
            );

            // One-shot decryptor must decrypt streaming output identically
            let (dec_pt, footer) = decrypt_lcb2_bytes(
                &ct_stream,
                &runtime,
                blob_id,
                Some(size as u64),
                Some(&summary.plaintext_sha256_hex),
            )?;
            assert_eq!(dec_pt, plaintext);
            assert_eq!(footer.header.plaintext_len, size as u64);

            // Streaming decryptor must also decrypt one-shot output identically
            let (ct_oneshot, oneshot_sha) =
                encrypt_lcb2_bytes(&plaintext, store_id, gen_id, &kek, blob_id)?;
            let footer_slice = &ct_oneshot[ct_oneshot.len() - LCB2_FOOTER_BYTES as usize..];
            let footer2 = open_lcb2_footer(footer_slice, &runtime, blob_id)?;
            let plan = plan_lcb2_range(size as u64, 0, None)?;
            let payload_slice = ct_oneshot[plan.ct_start as usize..=plan.ct_end as usize].to_vec();
            let oneshot_hex = encode_hex_lower(&oneshot_sha);
            let mut dec_stream = build_lcb2_decrypt_stream(
                Box::pin(Cursor::new(payload_slice)),
                blob_id,
                footer2,
                plan,
                Some(&oneshot_hex),
            )
            .await?;
            let mut got = Vec::new();
            dec_stream.reader.read_to_end(&mut got).await?;
            assert_eq!(got, plaintext);
        }

        Ok(())
    }

    #[tokio::test]
    async fn decrypt_stream_rejects_trailing_junk_and_truncation() -> Result<()> {
        let store_id = StoreId::now_v7();
        let gen_id = 1u32;
        let kek = [0x99u8; 32];
        let runtime = make_runtime(store_id, gen_id, kek)?;
        let blob_id = BlobId::now_v7();
        let plaintext = b"hello trailing junk test".to_vec();
        let (ct, sha) = encrypt_lcb2_bytes(&plaintext, store_id, gen_id, &kek, blob_id)?;
        let sha_hex = encode_hex_lower(&sha);
        let footer_bytes = &ct[ct.len() - LCB2_FOOTER_BYTES as usize..];
        let plan = plan_lcb2_range(plaintext.len() as u64, 0, None)?;

        // Trailing extra byte rejected
        let footer = open_lcb2_footer(footer_bytes, &runtime, blob_id)?;
        let mut with_junk = ct[plan.ct_start as usize..=plan.ct_end as usize].to_vec();
        with_junk.push(0xAA);
        let mut stream = build_lcb2_decrypt_stream(
            Box::pin(Cursor::new(with_junk)),
            blob_id,
            footer,
            plan,
            Some(&sha_hex),
        )
        .await?;
        let mut out = Vec::new();
        assert!(stream.reader.read_to_end(&mut out).await.is_err());

        // Truncated record rejected
        let footer = open_lcb2_footer(footer_bytes, &runtime, blob_id)?;
        let truncated = ct[plan.ct_start as usize..plan.ct_end as usize].to_vec();
        let mut stream = build_lcb2_decrypt_stream(
            Box::pin(Cursor::new(truncated)),
            blob_id,
            footer,
            plan,
            Some(&sha_hex),
        )
        .await?;
        let mut out = Vec::new();
        assert!(stream.reader.read_to_end(&mut out).await.is_err());

        Ok(())
    }
}
