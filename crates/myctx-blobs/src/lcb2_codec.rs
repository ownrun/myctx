use std::collections::HashMap;
use std::future::Future;
use std::io::{Cursor, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Context as _;
use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use myctx_age_keys::AgeIdentities;
use myctx_types::blob::{
    BlobError, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, is_valid_sha256_hex,
    lcb2_ciphertext_len,
};
use myctx_types::{BlobId, Sha256Hex, StoreId, StoreName};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::io::StreamReader;

use crate::blob_store::BlobRangeStream;
use crate::crypto::{
    AuthenticatedLcb2Footer, FileKey, GenerationKey, Lcb2RangePlan, StoreKeyRuntime, StreamKey,
    build_record_aad, decrypt_gen_kek_envelope, decrypt_lcb2_bytes, decrypt_lcb2_record,
    derive_lcb2_stream_key, encrypt_lcb2_record, open_lcb2_footer, plan_lcb2_range,
    seal_lcb2_footer,
};
use crate::encrypted_store::{KeyEnvelopeBackend, OpenStoreError};
use crate::options::EncryptionOptions;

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
/// `encryption.generations` through a [`KeyEnvelopeBackend`], and construct the immutable
/// [`StoreKeyRuntime`]. It does not keep the private `age` keys. The caller drops them.
pub async fn open_runtime_from_envelope_backend(
    encryption: &EncryptionOptions,
    backend: &dyn KeyEnvelopeBackend,
    identities: &AgeIdentities,
) -> Result<Arc<StoreKeyRuntime>, OpenStoreError> {
    let store_id = encryption.store_id;
    let mut gen_keks = HashMap::with_capacity(encryption.generations.len());
    for gen_cfg in &encryption.generations {
        let envelope = backend.read_envelope(gen_cfg.id).await?;
        let kek = decrypt_gen_kek_envelope(
            &envelope.bytes,
            identities,
            store_id,
            gen_cfg.id,
            &gen_cfg.commitment,
        )
        .map_err(|source| OpenStoreError::KeyFile {
            location: backend.envelope_location(gen_cfg.id),
            source: Box::new(source),
        })?;
        gen_keks.insert(gen_cfg.id, Arc::new(kek));
    }

    let runtime = StoreKeyRuntime::new(store_id, encryption.active_gen, gen_keks)
        .map_err(OpenStoreError::Generations)?;
    Ok(Arc::new(runtime))
}

/// Shared O(1)-RAM streaming `LCB2` encryptor with 1-chunk final-record lookahead.
///
/// Holds at most `1 MiB` of pending plaintext so `is_final` is determined accurately without
/// knowing plaintext length upfront, handles 0-byte empty blobs cleanly, enforces `max_bytes`,
/// computes whole-object plaintext SHA-256, and seals the 160-byte authenticated EOF footer.
pub struct Lcb2StreamEncryptor {
    store_id: StoreId,
    gen_id: u32,
    gen_kek: Arc<GenerationKey>,
    blob_id: BlobId,
    per_blob_dek: FileKey,
    stream_key: StreamKey,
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
        gen_kek: Arc<GenerationKey>,
        blob_id: BlobId,
        max_bytes: u64,
    ) -> Result<Self, BlobError> {
        let per_blob_dek = FileKey::generate();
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
        let rec = encrypt_lcb2_record(&self.stream_key, &aad, &chunk)
            .context("LCB2 record encryption failed")?;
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
        let final_rec = encrypt_lcb2_record(&self.stream_key, &aad, &self.pending)
            .context("LCB2 final record encryption failed")?;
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
        .context("LCB2 EOF footer seal failed")?;
        out.extend_from_slice(&footer);
        self.ciphertext_len = self.ciphertext_len.saturating_add(LCB2_FOOTER_BYTES);

        let plaintext_sha256_hex = Sha256Hex::try_new(hex::encode(plaintext_sha256))
            .context("invalid computed sha256 hex")?;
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
    gen_kek: Arc<GenerationKey>,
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

/// Check an authenticated footer against the size of the object, and against the size and checksum of the file that
/// the caller recorded.
fn validate_authenticated_footer(
    footer: &AuthenticatedLcb2Footer,
    total_ct_len: u64,
    expected_external_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> anyhow::Result<()> {
    if let Some(sha) = expected_sha256
        && !is_valid_sha256_hex(sha)
    {
        anyhow::bail!("the recorded checksum is not a SHA-256");
    }

    let plaintext_len = footer.header.plaintext_len;
    let computed_ct_len =
        lcb2_ciphertext_len(plaintext_len).context("LCB2 footer plaintext_len overflow")?;
    if total_ct_len != computed_ct_len {
        anyhow::bail!(
            "LCB2 object length {total_ct_len} does not match authenticated plaintext_len {plaintext_len} (expected {computed_ct_len})"
        );
    }
    if let Some(recorded) = expected_external_size
        && plaintext_len != recorded
    {
        anyhow::bail!(
            "LCB2 footer plaintext_len {plaintext_len} is not the recorded size {recorded}"
        );
    }
    if let Some(exp_sha) = expected_sha256
        && !footer.matches_sha256_hex(exp_sha)
    {
        anyhow::bail!("LCB2 footer plaintext_sha256 is not the recorded checksum");
    }
    Ok(())
}

struct Lcb2StreamDecryptState {
    upstream: Pin<Box<dyn AsyncRead + Send>>,
    stream_key: StreamKey,
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    plan: Lcb2RangePlan,
    next_idx: u64,
    bytes_read_ct: u64,
    full_span_hasher: Option<Sha256>,
    expected_footer_sha256: [u8; 32],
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
///   record on full-span reads until whole-object SHA-256 matches `footer.plaintext_sha256`, and
///   yields exact sliced plaintext bytes. Opening the footer has compared that with the checksum
///   of the caller, if there is one.
pub async fn build_lcb2_decrypt_stream(
    mut upstream: Pin<Box<dyn AsyncRead + Send>>,
    blob_id: BlobId,
    footer: AuthenticatedLcb2Footer,
    plan: Lcb2RangePlan,
) -> Result<BlobRangeStream, BlobError> {
    let stream_key =
        derive_lcb2_stream_key(&footer.per_blob_dek, blob_id).map_err(anyhow::Error::from)?;
    let store_id = footer.header.store_id;
    let gen_id = footer.header.gen_id;

    if plan.plaintext_len == 0 {
        let mut rec = vec![0u8; plan.last_rec_len];
        upstream
            .read_exact(&mut rec)
            .await
            .context("0-byte LCB2 record read failed")?;
        let mut extra = [0u8; 1];
        let trailing = upstream
            .read(&mut extra)
            .await
            .context("0-byte LCB2 trailing check failed")?;
        if trailing != 0 {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "0-byte LCB2 payload contained unexpected trailing bytes"
            )));
        }
        let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
        let pt = decrypt_lcb2_record(&stream_key, &aad, &rec)
            .context("0-byte LCB2 record auth failed")?;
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
                    anyhow::Error::from(e).context(format!("truncated LCB2 record {idx}")),
                )
            })?;
        st.bytes_read_ct = st.bytes_read_ct.saturating_add(rec_len as u64);

        let aad = build_record_aad(st.store_id, st.gen_id, st.blob_id, chunk_idx_u32, is_final);
        let pt =
            decrypt_lcb2_record(&st.stream_key, &aad, &st.rec_buf[..rec_len]).map_err(|e| {
                std::io::Error::new(
                    ErrorKind::InvalidData,
                    anyhow::Error::from(e).context(format!("failed opening LCB2 record {idx}")),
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
        // SHA-256 matches footer.plaintext_sha256.
        if let Some(ref mut hasher) = st.full_span_hasher {
            hasher.update(&pt);
            if idx == st.plan.c_last {
                let computed: [u8; 32] = hasher.finalize_reset().into();
                if !bool::from(computed.ct_eq(&st.expected_footer_sha256)) {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "LCB2 full-span plaintext SHA-256 mismatch against EOF footer",
                    ));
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

    // The caller only sees a reader that fails, so its errors name the file.
    let chunk_stream = chunk_stream.map_err(move |err| {
        std::io::Error::new(
            err.kind(),
            anyhow::Error::from(err).context(format!("failed reading blob {blob_id}")),
        )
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
    open_lcb2_footer(footer_bytes, runtime, blob_id)
        .map_err(anyhow::Error::from)
        .and_then(|footer| {
            validate_authenticated_footer(
                &footer,
                total_ct_len,
                expected_external_size,
                expected_sha256,
            )?;
            Ok(footer)
        })
        .with_context(|| format!("failed checking blob {blob_id} of store {store_name}"))
        .map_err(BlobError::Internal)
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
    .with_context(|| format!("failed checking blob {blob_id} of store {store_name}"))?;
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
    let plaintext_sha256_hex =
        Sha256Hex::try_new(footer.plaintext_sha256_hex()).context("invalid footer sha256 hex")?;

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

    let plan = plan_lcb2_range(plaintext_len, 0, None).context("LCB2 plan error")?;
    let upstream = open_payload(plan).await?;
    let mut stream = build_lcb2_decrypt_stream(upstream, blob_id, footer, plan).await?;

    let mut sink = vec![0u8; STREAM_READ_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n = stream
            .reader
            .read(&mut sink)
            .await
            .context("LCB2 verify stream failed")?;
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

    use anyhow::Result;
    use myctx_types::blob::LCB2_CHUNK_BYTES;
    use rstest::rstest;

    use super::*;
    use crate::crypto::lcb2::Lcb2Error;
    use crate::crypto::{decrypt_lcb2_reader_to_writer, encrypt_lcb2_bytes};

    fn make_runtime(
        store_id: StoreId,
        gen_id: u32,
        kek: &Arc<GenerationKey>,
    ) -> Result<StoreKeyRuntime> {
        let keys = HashMap::from([(gen_id, Arc::clone(kek))]);
        Ok(StoreKeyRuntime::new(store_id, gen_id, keys)?)
    }

    #[tokio::test]
    async fn stream_encryptor_matches_one_shot_format_across_boundaries() -> Result<()> {
        let store_id = StoreId::now_v7();
        let gen_id = 1u32;
        let kek = Arc::new(GenerationKey::generate());
        let runtime = make_runtime(store_id, gen_id, &kek)?;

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
                Arc::clone(&kek),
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
            assert_eq!(footer2.plaintext_sha256, oneshot_sha);
            let mut dec_stream = build_lcb2_decrypt_stream(
                Box::pin(Cursor::new(payload_slice)),
                blob_id,
                footer2,
                plan,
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
        let kek = Arc::new(GenerationKey::generate());
        let runtime = make_runtime(store_id, gen_id, &kek)?;
        let blob_id = BlobId::now_v7();
        let plaintext = b"hello trailing junk test".to_vec();
        let (ct, _) = encrypt_lcb2_bytes(&plaintext, store_id, gen_id, &kek, blob_id)?;
        let footer_bytes = &ct[ct.len() - LCB2_FOOTER_BYTES as usize..];
        let plan = plan_lcb2_range(plaintext.len() as u64, 0, None)?;

        // Trailing extra byte rejected
        let footer = open_lcb2_footer(footer_bytes, &runtime, blob_id)?;
        let mut with_junk = ct[plan.ct_start as usize..=plan.ct_end as usize].to_vec();
        with_junk.push(0xAA);
        let mut stream =
            build_lcb2_decrypt_stream(Box::pin(Cursor::new(with_junk)), blob_id, footer, plan)
                .await?;
        let mut out = Vec::new();
        assert!(stream.reader.read_to_end(&mut out).await.is_err());

        // Truncated record rejected
        let footer = open_lcb2_footer(footer_bytes, &runtime, blob_id)?;
        let truncated = ct[plan.ct_start as usize..plan.ct_end as usize].to_vec();
        let mut stream =
            build_lcb2_decrypt_stream(Box::pin(Cursor::new(truncated)), blob_id, footer, plan)
                .await?;
        let mut out = Vec::new();
        assert!(stream.reader.read_to_end(&mut out).await.is_err());

        Ok(())
    }

    #[rstest]
    #[case::no_block(0)]
    #[case::one_of_three(1)]
    #[case::two_of_three(2)]
    #[tokio::test]
    async fn a_stream_that_ends_before_its_last_block_is_refused(
        #[case] blocks: usize,
    ) -> Result<()> {
        let store_id = StoreId::now_v7();
        let kek = Arc::new(GenerationKey::generate());
        let runtime = make_runtime(store_id, 1, &kek)?;
        let blob_id = BlobId::now_v7();
        let chunk = LCB2_CHUNK_BYTES as usize;
        let plaintext = vec![7u8; 2 * chunk + 17];
        let (mut ct, _) = encrypt_lcb2_bytes(&plaintext, store_id, 1, &kek, blob_id)?;
        let end = ct.len() - LCB2_FOOTER_BYTES as usize;
        let footer = open_lcb2_footer(&ct[end..], &runtime, blob_id)?;
        let plan = plan_lcb2_range(plaintext.len() as u64, 0, None)?;
        ct.truncate(blocks * LCB2_FULL_RECORD_BYTES as usize);

        let mut stream =
            build_lcb2_decrypt_stream(Box::pin(Cursor::new(ct)), blob_id, footer, plan).await?;
        let mut out = Vec::new();
        let read = stream.reader.read_to_end(&mut out).await;
        assert!(matches!(read, Err(error) if error.kind() == ErrorKind::UnexpectedEof));
        assert_eq!(out.len(), blocks * chunk);
        Ok(())
    }

    #[tokio::test]
    async fn contents_with_another_hash_than_the_footer_are_refused() -> Result<()> {
        let store_id = StoreId::now_v7();
        let kek = Arc::new(GenerationKey::generate());
        let runtime = make_runtime(store_id, 1, &kek)?;
        let blob_id = BlobId::now_v7();
        let chunk = LCB2_CHUNK_BYTES as usize;

        // How much a reader gets before the end is checked: all but the last chunk.
        for (size, given) in [(0, 0), (17, 0), (chunk + 1, chunk)] {
            let plaintext = vec![7u8; size];
            let (mut ct, sha256) = encrypt_lcb2_bytes(&plaintext, store_id, 1, &kek, blob_id)?;
            let end = ct.len() - LCB2_FOOTER_BYTES as usize;
            let file_key = open_lcb2_footer(&ct[end..], &runtime, blob_id)?.per_blob_dek;
            let other = seal_lcb2_footer(
                &kek,
                store_id,
                1,
                blob_id,
                size as u64,
                &file_key,
                &sha256.map(|byte| !byte),
            )?;
            ct[end..].copy_from_slice(&other);

            assert!(matches!(
                decrypt_lcb2_bytes(&ct, &runtime, blob_id, None, None),
                Err(Lcb2Error::DamagedContents)
            ));

            let mut out = Vec::new();
            let recovered = decrypt_lcb2_reader_to_writer(
                &mut Cursor::new(&ct),
                &mut out,
                store_id,
                blob_id,
                |_| Ok(Arc::clone(&kek)),
            );
            assert!(matches!(recovered, Err(Lcb2Error::DamagedContents)));
            assert_eq!(out.len(), given);

            let footer = open_lcb2_footer(&ct[end..], &runtime, blob_id)?;
            let plan = plan_lcb2_range(size as u64, 0, None)?;
            let records = Cursor::new(ct[..end].to_vec());
            let mut out = Vec::new();
            let read = async {
                let mut stream =
                    build_lcb2_decrypt_stream(Box::pin(records), blob_id, footer, plan).await?;
                stream.reader.read_to_end(&mut out).await?;
                anyhow::Ok(())
            };
            let error = format!("{:#}", read.await.err().context("must be refused")?);
            assert!(error.contains("SHA-256 mismatch"), "{error}");
            assert_eq!(out.len(), given);
        }
        Ok(())
    }
}
