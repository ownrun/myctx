use std::collections::HashMap;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use myctx_age_keys::AgeIdentities;
use myctx_types::blob::{
    BlobDeleteBatchResult, BlobError, BlobListEntry, BlobListPage, BlobMeta, BlobPutResult,
    BlobRef, BoxFuture, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    is_valid_sha256_hex, lcb2_ciphertext_len,
};
use myctx_types::{BlobId, StoreName};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::blob_store::{BlobRangeStream, BlobStore, BlobStoreGc, encode_hex_lower};
use crate::crypto::{
    AuthenticatedLcb2Footer, GenerationKey, Lcb2RangePlan, StoreKeyRuntime, encrypt_lcb2_bytes,
    plan_lcb2_range,
};
use crate::encrypted_store::{
    S3KeyEnvelopeBackend, extract_encrypted_blob_id, resolve_write_gen_kek,
};
pub use crate::lcb2_codec::VerifiedBlobReport;
use crate::lcb2_codec::{
    Lcb2StreamEncryptor, build_lcb2_decrypt_stream, decrypt_small_lcb2_to_range_stream,
    open_and_validate_lcb2_footer, open_runtime_from_envelope_backend,
    verify_lcb2_blob_with_footer,
};
use crate::options::{S3Connection, S3Credentials, S3StoreOptions};
use crate::s3::{CompletedPart, MAX_DELETE_OBJECTS_BATCH, PutCondition, S3Client, S3Error};

/// Application-encrypted (`age 0.13` PQ + `LCB2`) S3-compatible blob store.
#[derive(Clone)]
pub struct S3EncryptedBlobStore {
    store_name: StoreName,
    options: S3StoreOptions,
    client: S3Client,
    runtime: Arc<StoreKeyRuntime>,
    loaded_identity_count: usize,
    conditional_put_unsupported: Arc<AtomicBool>,
}

impl std::fmt::Debug for S3EncryptedBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3EncryptedBlobStore")
            .field("store_name", &self.store_name)
            .field("bucket", &self.options.connection.bucket)
            .field("prefix", &self.options.connection.prefix)
            .field("runtime", &self.runtime)
            .field("upload_cutoff_bytes", &self.options.upload_cutoff_bytes)
            .field("chunks_per_part", &self.options.chunks_per_part)
            .field("loaded_identity_count", &self.loaded_identity_count)
            .finish()
    }
}

/// Drop guard that triggers a best-effort background `AbortMultipartUpload` if a streaming
/// `S3EncryptedBlobStore::put` future is dropped/cancelled mid-transfer.
struct MultipartAbortGuard {
    client: S3Client,
    key: String,
    upload_id: Option<String>,
}

impl MultipartAbortGuard {
    fn new(client: S3Client, key: String, upload_id: String) -> Self {
        Self {
            client,
            key,
            upload_id: Some(upload_id),
        }
    }

    fn disarm(&mut self) {
        self.upload_id = None;
    }

    async fn abort_now(&mut self) {
        if let Some(uid) = self.upload_id.take()
            && let Err(err) = self.client.abort_multipart_upload(&self.key, &uid).await
        {
            tracing::warn!(
                key = %self.key,
                upload_id = %uid,
                error = %err,
                "failed to abort S3 multipart upload"
            );
        }
    }
}

impl Drop for MultipartAbortGuard {
    fn drop(&mut self) {
        if let Some(uid) = self.upload_id.take() {
            let client = self.client.clone();
            let key = self.key.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(err) = client.abort_multipart_upload(&key, &uid).await {
                        tracing::warn!(
                            key = %key,
                            upload_id = %uid,
                            error = %err,
                            "failed to abort S3 multipart upload"
                        );
                    }
                });
            }
        }
    }
}

impl S3EncryptedBlobStore {
    /// Open an encrypted S3 store: eagerly fetch, decrypt, and commitment-verify EVERY generation
    /// in `options.encryption.generations`, and do not keep the private keys.
    pub async fn open(
        store_name: StoreName,
        options: S3StoreOptions,
        credentials: &S3Credentials,
        identities: &AgeIdentities,
    ) -> Result<Self> {
        let client = S3Client::new(&options.connection, credentials)
            .with_context(|| format!("failed initializing S3 client for store {store_name:?}"))?;
        let env_backend = S3KeyEnvelopeBackend::new(client.clone(), options.connection.clone());
        let (runtime, loaded_identity_count) = open_runtime_from_envelope_backend(
            &store_name,
            &options.encryption,
            &env_backend,
            identities,
        )
        .await?;

        Ok(Self {
            store_name,
            options,
            client,
            runtime,
            loaded_identity_count,
            conditional_put_unsupported: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn key_envelope_backend(&self) -> S3KeyEnvelopeBackend {
        S3KeyEnvelopeBackend::new(self.client.clone(), self.options.connection.clone())
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn options(&self) -> &S3StoreOptions {
        &self.options
    }

    pub(crate) fn s3_client(&self) -> &S3Client {
        &self.client
    }

    pub fn key_runtime(&self) -> &Arc<StoreKeyRuntime> {
        &self.runtime
    }

    pub fn loaded_identity_count(&self) -> usize {
        self.loaded_identity_count
    }

    /// Strict `<prefix>/blobs/` key prefix used for `BlobStoreGc::list_page`.
    pub fn blobs_list_prefix(&self) -> String {
        blobs_list_prefix_for(&self.options.connection)
    }

    /// Construct a least-privilege [`S3EncryptedGcStore`] handle sharing this store's `S3Client`.
    pub fn gc_store(&self) -> S3EncryptedGcStore {
        S3EncryptedGcStore::from_client(
            self.store_name.clone(),
            self.options.connection.clone(),
            self.client.clone(),
        )
    }

    /// Verify a single S3 blob's 160-byte EOF footer (and optionally every encrypted record +
    /// whole-object SHA-256) in a single pass without redundant footer re-fetches.
    pub async fn verify_blob(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
        headers_only: bool,
    ) -> Result<VerifiedBlobReport, BlobError> {
        let (footer, footer_etag, total_ct_len, _lm) = self
            .fetch_authenticated_footer(blob_id, expected_external_size, expected_sha256)
            .await?;

        verify_lcb2_blob_with_footer(
            blob_id,
            footer,
            total_ct_len,
            expected_sha256,
            headers_only,
            |plan| async move { self.fetch_payload_reader(blob_id, &footer_etag, plan).await },
        )
        .await
    }

    fn extract_blob_id(&self, blob_ref: &BlobRef) -> Result<BlobId, BlobError> {
        extract_encrypted_blob_id(&self.store_name, blob_ref)
    }

    async fn fetch_authenticated_footer(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> Result<(AuthenticatedLcb2Footer, String, u64, SystemTime), BlobError> {
        if let Some(sha) = expected_sha256
            && !is_valid_sha256_hex(sha)
        {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "invalid expected_sha256 format passed to S3EncryptedBlobStore"
            )));
        }

        let key = self.options.connection.blob_object_key(blob_id);
        let (range_header, expected_ct_len_opt) = match expected_external_size {
            Some(exp_pt_len) => {
                let exp_ct = lcb2_ciphertext_len(exp_pt_len).ok_or_else(|| {
                    BlobError::Internal(anyhow::anyhow!(
                        "expected_external_size {exp_pt_len} exceeds LCB2_MAX_PLAINTEXT_BYTES"
                    ))
                })?;
                (
                    format!("bytes={}-{}", exp_ct - LCB2_FOOTER_BYTES, exp_ct - 1),
                    Some(exp_ct),
                )
            }
            None => (format!("bytes=-{LCB2_FOOTER_BYTES}"), None),
        };

        let resp = match self
            .client
            .get_object(&key, Some(&range_header), None)
            .await
        {
            Ok(r) => r,
            Err(S3Error::NotFound { .. }) => {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            }
            Err(err) => {
                // 416 / 412 / 200-on-Range / transport on footer -> 500 integrity error
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "S3 EOF footer fetch failed for {key}: {err}"
                )));
            }
        };

        let cr = resp.content_range.ok_or_else(|| {
            BlobError::Internal(anyhow::anyhow!(
                "S3 EOF footer Range response missing Content-Range for {key}"
            ))
        })?;
        let total_ct_len = cr.total;
        if let Some(exp_ct) = expected_ct_len_opt
            && (total_ct_len != exp_ct
                || cr.start != exp_ct - LCB2_FOOTER_BYTES
                || cr.end_inclusive != exp_ct - 1)
        {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "S3 EOF footer Content-Range mismatch for {key}: got {cr:?}, expected total {exp_ct}"
            )));
        }
        if cr.end_inclusive - cr.start + 1 != LCB2_FOOTER_BYTES {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "S3 EOF footer Content-Range span != 160 for {key}: {cr:?}"
            )));
        }
        if let Some(cl) = resp.content_length
            && cl != LCB2_FOOTER_BYTES
        {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "S3 EOF footer Content-Length {cl} != 160 for {key}"
            )));
        }

        let footer_etag = resp.etag.clone().ok_or_else(|| {
            BlobError::Internal(anyhow::anyhow!(
                "S3 EOF footer response missing ETag for {key}"
            ))
        })?;
        let modified_at = resp.last_modified.unwrap_or_else(SystemTime::now);
        let footer_bytes = resp
            .into_bytes_bounded(LCB2_FOOTER_BYTES as usize)
            .await
            .map_err(|e| {
                BlobError::Internal(anyhow::anyhow!(
                    "failed reading S3 EOF footer bytes for {key}: {e}"
                ))
            })?;
        if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "S3 EOF footer truncated ({} bytes) for {key}",
                footer_bytes.len()
            )));
        }

        let footer = open_and_validate_lcb2_footer(
            &footer_bytes,
            &self.runtime,
            &self.store_name,
            blob_id,
            total_ct_len,
            expected_external_size,
            expected_sha256,
        )?;

        Ok((footer, footer_etag, total_ct_len, modified_at))
    }

    async fn fetch_payload_reader(
        &self,
        blob_id: BlobId,
        footer_etag: &str,
        plan: Lcb2RangePlan,
    ) -> Result<Pin<Box<dyn AsyncRead + Send>>, BlobError> {
        let key = self.options.connection.blob_object_key(blob_id);
        let payload_range = format!("bytes={}-{}", plan.ct_start, plan.ct_end);
        let resp = match self
            .client
            .get_object(&key, Some(&payload_range), Some(footer_etag))
            .await
        {
            Ok(r) => r,
            Err(S3Error::NotFound { .. }) => {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            }
            Err(err) => {
                tracing::error!(
                    store = %self.store_name,
                    blob_id = %blob_id,
                    error = %err,
                    "S3 ETag-bound payload Range GET failed"
                );
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "S3 payload Range GET failed for {key}: {err}"
                )));
            }
        };

        let expected_payload_bytes = plan.expected_payload_bytes();
        let cr = resp.content_range.ok_or_else(|| {
            BlobError::Internal(anyhow::anyhow!(
                "S3 payload Range GET missing Content-Range for {key}"
            ))
        })?;
        if cr.start != plan.ct_start
            || cr.end_inclusive != plan.ct_end
            || cr.total != plan.total_ct_len
        {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "S3 payload Content-Range mismatch for {key}: got {cr:?}, expected {}-{}/{}",
                plan.ct_start,
                plan.ct_end,
                plan.total_ct_len
            )));
        }
        if let Some(cl) = resp.content_length
            && cl != expected_payload_bytes
        {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "S3 payload Content-Length {cl} != expected {expected_payload_bytes} for {key}"
            )));
        }

        Ok(resp.into_async_read())
    }

    async fn open_payload_stream_with_footer(
        &self,
        blob_id: BlobId,
        footer: AuthenticatedLcb2Footer,
        footer_etag: String,
        plan: Lcb2RangePlan,
        expected_sha256: Option<&str>,
    ) -> Result<BlobRangeStream, BlobError> {
        let upstream = self
            .fetch_payload_reader(blob_id, &footer_etag, plan)
            .await?;
        build_lcb2_decrypt_stream(upstream, blob_id, footer, plan, expected_sha256).await
    }

    /// Encrypt and upload a stream explicitly under `target_gen_id` (which must be loaded in this
    /// store's `StoreKeyRuntime`), allocating a fresh `BlobId` (UUIDv7) and fresh `per_blob_dek`.
    ///
    /// Used by `keys rotate-gen --from <X> --to <Y>` so re-encryption targets `Y` cleanly even
    /// when `active_gen != Y`. Always rejects `RecipientPolicy::LegacyReadOnly`.
    pub async fn put_with_gen(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        target_gen_id: u32,
    ) -> Result<BlobPutResult, BlobError> {
        let (gen_id, gen_kek) = resolve_write_gen_kek(
            &self.store_name,
            self.options.encryption.recipient_policy,
            &self.runtime,
            Some(target_gen_id),
        )?;
        self.put_with_resolved_gen(reader, max_bytes, gen_id, gen_kek)
            .await
    }

    async fn put_with_resolved_gen(
        &self,
        mut reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        gen_id: u32,
        gen_kek: Arc<GenerationKey>,
    ) -> Result<BlobPutResult, BlobError> {
        let store_id = self.runtime.store_id();
        let blob_id = BlobId::now_v7();
        let cutoff_usize = usize::try_from(self.options.upload_cutoff_bytes).unwrap_or(usize::MAX);
        let mut buf = Vec::new();
        let mut scratch = vec![0u8; 64 * 1024];
        let mut hit_eof = false;

        while buf.len() <= cutoff_usize {
            let want = (cutoff_usize + 1 - buf.len()).min(scratch.len());
            let n = reader
                .read(&mut scratch[..want])
                .await
                .map_err(BlobError::Io)?;
            if n == 0 {
                hit_eof = true;
                break;
            }
            let next_len = (buf.len() as u64).checked_add(n as u64).ok_or_else(|| {
                BlobError::PayloadTooLarge("File exceeds maximum size.".to_string())
            })?;
            if next_len > max_bytes {
                return Err(BlobError::PayloadTooLarge(format!(
                    "File exceeds maximum allowed size of {max_bytes} bytes."
                )));
            }
            buf.extend_from_slice(&scratch[..n]);
        }

        if hit_eof && (buf.len() as u64) <= self.options.upload_cutoff_bytes {
            let key = self.options.connection.blob_object_key(blob_id);
            let plaintext_len = buf.len() as u64;
            let (ct, plaintext_sha256) =
                encrypt_lcb2_bytes(&buf, store_id, gen_id, &gen_kek, blob_id).map_err(|e| {
                    BlobError::Internal(anyhow::anyhow!("LCB2 encryption failed: {e}"))
                })?;
            let ct_len = ct.len() as u64;
            if ct_len > self.options.provider_max_object_bytes {
                return Err(BlobError::PayloadTooLarge(
                    "Encrypted file exceeds S3 provider maximum object size.".to_string(),
                ));
            }

            let ct_bytes = Bytes::from(ct);
            let condition = if self.conditional_put_unsupported.load(Ordering::Relaxed) {
                PutCondition::None
            } else {
                PutCondition::IfNoneMatchStar
            };
            match self
                .client
                .put_object(
                    &key,
                    ct_bytes.clone(),
                    Some("application/octet-stream"),
                    condition.clone(),
                )
                .await
            {
                Ok(_) => {}
                Err(err)
                    if !matches!(condition, PutCondition::None) && err.is_not_implemented() =>
                {
                    if !self
                        .conditional_put_unsupported
                        .swap(true, Ordering::Relaxed)
                    {
                        tracing::warn!(
                            store = self.store_name.as_str(),
                            bucket = self.client.bucket(),
                            "S3 provider returned 501 NotImplemented for PutObject If-None-Match: *; \
                             switching single-shot UUIDv7 blob uploads to unconditional PutObject"
                        );
                    }
                    self.client
                        .put_object(
                            &key,
                            ct_bytes,
                            Some("application/octet-stream"),
                            PutCondition::None,
                        )
                        .await
                        .map_err(|e| {
                            BlobError::Internal(anyhow::anyhow!(
                                "S3 PutObject failed for {key}: {e}"
                            ))
                        })?;
                }
                Err(e) => {
                    return Err(BlobError::Internal(anyhow::anyhow!(
                        "S3 PutObject failed for {key}: {e}"
                    )));
                }
            }

            let sha256_hex = myctx_types::Sha256Hex::try_new(encode_hex_lower(&plaintext_sha256))
                .map_err(|e| {
                BlobError::Internal(anyhow::anyhow!("invalid computed sha256 hex: {e}"))
            })?;
            return Ok(BlobPutResult {
                blob_ref: BlobRef::StoreV1 {
                    store: self.store_name.clone(),
                    blob_id,
                },
                sha256_hex,
                size_bytes: plaintext_len,
                stored_size_bytes: Some(ct_len),
            });
        }

        self.put_multipart_streaming(reader, buf, max_bytes, blob_id, gen_id, gen_kek)
            .await
    }

    async fn put_multipart_streaming(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        mut pending: Vec<u8>,
        max_bytes: u64,
        blob_id: BlobId,
        gen_id: u32,
        gen_kek: Arc<GenerationKey>,
    ) -> Result<BlobPutResult, BlobError> {
        let store_id = self.runtime.store_id();
        let key = self.options.connection.blob_object_key(blob_id);
        let max_chunks = if max_bytes == 0 {
            1
        } else {
            ((max_bytes - 1) / LCB2_CHUNK_BYTES) + 1
        };
        let min_k_for_10k = max_chunks.div_ceil(10_000);
        let k = u64::from(self.options.chunks_per_part).max(min_k_for_10k);
        let k_provider_max = u64::from(self.options.provider_max_chunks_per_part);
        if k > k_provider_max {
            return Err(BlobError::PayloadTooLarge(format!(
                "Upload limit requires {k} chunks/part, exceeding provider limit {k_provider_max}."
            )));
        }
        let max_ct_for_limit = lcb2_ciphertext_len(max_bytes).ok_or_else(|| {
            BlobError::PayloadTooLarge("File exceeds LCB2 maximum plaintext size.".to_string())
        })?;
        if max_ct_for_limit > self.options.provider_max_object_bytes {
            return Err(BlobError::PayloadTooLarge(
                "Upload exceeds S3 provider maximum object size.".to_string(),
            ));
        }

        let part_ct_target =
            usize::try_from(k * LCB2_FULL_RECORD_BYTES).map_err(|_out_of_range| {
                BlobError::PayloadTooLarge(
                    "Configured multipart part size exceeds platform usize.".into(),
                )
            })?;

        let upload_id = self
            .client
            .create_multipart_upload(&key, Some("application/octet-stream"))
            .await
            .map_err(|e| {
                BlobError::Internal(anyhow::anyhow!("S3 CreateMultipartUpload failed: {e}"))
            })?;
        let mut abort_guard =
            MultipartAbortGuard::new(self.client.clone(), key.clone(), upload_id.clone());

        let result: Result<BlobPutResult, BlobError> = async {
            let mut encryptor =
                Lcb2StreamEncryptor::new(store_id, gen_id, gen_kek, blob_id, max_bytes)?;
            let mut part_ct = Vec::with_capacity(part_ct_target + LCB2_FULL_RECORD_BYTES as usize);
            let mut part_number = 1u32;
            let mut completed_parts: Vec<CompletedPart> = Vec::new();
            let mut read_scratch = vec![0u8; 64 * 1024];

            let mut combined = Cursor::new(std::mem::take(&mut pending)).chain(reader);
            loop {
                let n = combined
                    .read(&mut read_scratch)
                    .await
                    .map_err(BlobError::Io)?;
                if n == 0 {
                    break;
                }
                encryptor.push_plaintext(&read_scratch[..n], &mut part_ct)?;
                let ct_so_far =
                    lcb2_ciphertext_len(encryptor.plaintext_len()).ok_or_else(|| {
                        BlobError::PayloadTooLarge("File exceeds LCB2 maximum size.".to_string())
                    })?;
                if ct_so_far > self.options.provider_max_object_bytes {
                    return Err(BlobError::PayloadTooLarge(
                        "Encrypted file exceeds S3 provider maximum object size.".to_string(),
                    ));
                }
                while part_ct.len() >= part_ct_target {
                    if part_number >= 10_000 {
                        return Err(BlobError::PayloadTooLarge(
                            "Upload exceeds S3 10,000 multipart part limit.".to_string(),
                        ));
                    }
                    let rest = part_ct.split_off(part_ct_target);
                    let to_upload = std::mem::replace(&mut part_ct, rest);
                    let completed = self
                        .client
                        .upload_part(&key, &upload_id, part_number, Bytes::from(to_upload))
                        .await
                        .map_err(|e| {
                            BlobError::Internal(anyhow::anyhow!(
                                "S3 UploadPart {part_number} failed: {e}"
                            ))
                        })?;
                    completed_parts.push(completed);
                    part_number += 1;
                }
            }

            let summary = encryptor.finish(&mut part_ct)?;
            if summary.ciphertext_len > self.options.provider_max_object_bytes {
                return Err(BlobError::PayloadTooLarge(
                    "Encrypted file exceeds S3 provider maximum object size.".to_string(),
                ));
            }
            if part_ct.is_empty() {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "unexpected empty final multipart buffer"
                )));
            }

            let completed = self
                .client
                .upload_part(&key, &upload_id, part_number, Bytes::from(part_ct))
                .await
                .map_err(|e| {
                    BlobError::Internal(anyhow::anyhow!(
                        "S3 final UploadPart {part_number} failed: {e}"
                    ))
                })?;
            completed_parts.push(completed);

            self.client
                .complete_multipart_upload(&key, &upload_id, &completed_parts)
                .await
                .map_err(|e| {
                    BlobError::Internal(anyhow::anyhow!("S3 CompleteMultipartUpload failed: {e}"))
                })?;

            Ok(BlobPutResult {
                blob_ref: BlobRef::StoreV1 {
                    store: self.store_name.clone(),
                    blob_id,
                },
                sha256_hex: summary.plaintext_sha256_hex,
                size_bytes: summary.plaintext_len,
                stored_size_bytes: Some(summary.ciphertext_len),
            })
        }
        .await;

        match result {
            Ok(ok) => {
                abort_guard.disarm();
                Ok(ok)
            }
            Err(err) => {
                abort_guard.abort_now().await;
                Err(err)
            }
        }
    }
}

impl BlobStore for S3EncryptedBlobStore {
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        Box::pin(async move {
            let (gen_id, gen_kek) = resolve_write_gen_kek(
                &self.store_name,
                self.options.encryption.recipient_policy,
                &self.runtime,
                None,
            )?;
            self.put_with_resolved_gen(reader, max_bytes, gen_id, gen_kek)
                .await
        })
    }

    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        let blob_ref = blob_ref.clone();
        let expected_sha256 = expected_sha256.map(str::to_string);
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;

            // Single-trip fast path for small full-span GET (L_p <= upload_cutoff_bytes)
            if start == 0
                && let Some(exp_pt_len) = expected_external_size
                && exp_pt_len <= self.options.upload_cutoff_bytes
                && (end_inclusive.is_none()
                    || (exp_pt_len > 0 && end_inclusive == Some(exp_pt_len - 1)))
            {
                let key = self.options.connection.blob_object_key(blob_id);
                let max_ct = lcb2_ciphertext_len(self.options.upload_cutoff_bytes)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(usize::MAX);
                let resp = match self.client.get_object(&key, None, None).await {
                    Ok(r) => r,
                    Err(S3Error::NotFound { .. }) => {
                        return Err(BlobError::NotFound("Blob not found.".to_string()));
                    }
                    Err(err) => {
                        return Err(BlobError::Internal(anyhow::anyhow!(
                            "S3 single-trip GET failed for {key}: {err}"
                        )));
                    }
                };
                let ct = resp.into_bytes_bounded(max_ct).await.map_err(|e| {
                    BlobError::Internal(anyhow::anyhow!(
                        "S3 single-trip GET read failed for {key}: {e}"
                    ))
                })?;
                return decrypt_small_lcb2_to_range_stream(
                    &ct,
                    &self.runtime,
                    &self.store_name,
                    blob_id,
                    Some(exp_pt_len),
                    expected_sha256.as_deref(),
                );
            }

            let (footer, footer_etag, _total_ct_len, _lm) = self
                .fetch_authenticated_footer(
                    blob_id,
                    expected_external_size,
                    expected_sha256.as_deref(),
                )
                .await?;
            let plan = plan_lcb2_range(footer.header.plaintext_len, start, end_inclusive)
                .map_err(|e| BlobError::BadRequest(format!("Invalid byte range: {e}")))?;

            self.open_payload_stream_with_footer(
                blob_id,
                footer,
                footer_etag,
                plan,
                expected_sha256.as_deref(),
            )
            .await
        })
    }

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;
            match self.fetch_authenticated_footer(blob_id, None, None).await {
                Ok((footer, _etag, _ct_len, modified_at)) => Ok(Some(BlobMeta {
                    size_bytes: footer.header.plaintext_len,
                    modified_at,
                })),
                Err(BlobError::NotFound(_)) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;
            let key = self.options.connection.blob_object_key(blob_id);
            let exists = self
                .client
                .head_object(&key)
                .await
                .map_err(|e| BlobError::Internal(anyhow::anyhow!("S3 HeadObject failed: {e}")))?
                .is_some();
            if !exists {
                return Ok(false);
            }
            self.client
                .delete_object(&key)
                .await
                .map_err(|e| BlobError::Internal(anyhow::anyhow!("S3 DeleteObject failed: {e}")))?;
            Ok(true)
        })
    }
}

/// Least-privilege S3 GC handle implementing [`BlobStoreGc`] without requiring
/// `age` private decryption identities.
///
/// Used by offline `gc-blobs` so orphan sweeps need only S3 credentials + `context` DB role and
/// structurally NEVER list, read, or delete `<prefix>/keys/*`.
#[derive(Clone)]
pub struct S3EncryptedGcStore {
    store_name: StoreName,
    connection: S3Connection,
    client: S3Client,
}

impl std::fmt::Debug for S3EncryptedGcStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3EncryptedGcStore")
            .field("store_name", &self.store_name)
            .field("bucket", &self.connection.bucket)
            .field("prefix", &self.connection.prefix)
            .finish()
    }
}

impl S3EncryptedGcStore {
    /// Open an identity-free S3 GC handle using ONLY S3 credentials and config.
    pub fn open(
        store_name: StoreName,
        connection: S3Connection,
        credentials: &S3Credentials,
    ) -> Result<Self> {
        let client = S3Client::new(&connection, credentials).with_context(|| {
            format!("failed initializing S3 GC client for store {store_name:?}")
        })?;
        Ok(Self {
            store_name,
            connection,
            client,
        })
    }

    /// Construct a GC handle from an already-initialized [`S3Client`].
    pub fn from_client(store_name: StoreName, connection: S3Connection, client: S3Client) -> Self {
        Self {
            store_name,
            connection,
            client,
        }
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    /// Strict `<prefix>/blobs/` key prefix used for `BlobStoreGc::list_page`.
    pub fn blobs_list_prefix(&self) -> String {
        blobs_list_prefix_for(&self.connection)
    }

    /// `key`, if it is the key of a file of this store. Never a key of `<prefix>/keys/`.
    pub(crate) fn file_key<'a>(&self, key: &'a str) -> Result<&'a str, S3Error> {
        key.rsplit('/')
            .next()
            .and_then(|id| id.parse::<BlobId>().ok())
            .filter(|id| self.connection.blob_object_key(*id) == key)
            .map(|_own| key)
            .ok_or_else(|| S3Error::OtherKey {
                key: key.to_string(),
            })
    }

    pub(crate) fn s3_client(&self) -> &S3Client {
        &self.client
    }
}

fn blobs_list_prefix_for(connection: &S3Connection) -> String {
    let base = connection.prefix.join_key("blobs");
    format!("{base}/")
}

async fn s3_list_blobs_page(
    client: &S3Client,
    store_name: &StoreName,
    connection: &S3Connection,
    cursor: Option<&str>,
    limit: usize,
) -> Result<BlobListPage, BlobError> {
    // Strictly scoped to `<prefix>/blobs/` -- NEVER lists `<prefix>/keys/`!
    let blobs_prefix = blobs_list_prefix_for(connection);
    let page = client
        .list_objects_v2(&blobs_prefix, cursor, limit)
        .await
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("S3 ListObjectsV2 failed: {e}")))?;

    let mut entries = Vec::with_capacity(page.objects.len());
    page.objects.into_iter().for_each(|obj| {
        let Some(rel) = obj.key.strip_prefix(&blobs_prefix) else {
            return;
        };
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.len() != 3 {
            return;
        }
        let Ok(blob_id) = BlobId::parse_canonical(parts[2]) else {
            return;
        };
        let (expected_hh, expected_jj) = blob_id.shard_components();
        if parts[0] != expected_hh || parts[1] != expected_jj {
            return;
        }
        entries.push(BlobListEntry {
            blob_ref: BlobRef::StoreV1 {
                store: store_name.clone(),
                blob_id,
            },
            key: obj.key,
            size_bytes: obj.size,
            modified_at: obj.last_modified,
        });
    });

    Ok(BlobListPage {
        entries,
        next_cursor: page.next_continuation_token,
    })
}

async fn s3_delete_blobs_batch(
    client: &S3Client,
    store_name: &StoreName,
    connection: &S3Connection,
    blobs: &[BlobRef],
) -> Result<BlobDeleteBatchResult, BlobError> {
    let mut key_to_ref: HashMap<String, BlobRef> = HashMap::with_capacity(blobs.len());
    let mut keys: Vec<String> = Vec::with_capacity(blobs.len());
    blobs.iter().try_for_each(|b| {
        let blob_id = extract_encrypted_blob_id(store_name, b)?;
        let key = connection.blob_object_key(blob_id);
        if key_to_ref.insert(key.clone(), b.clone()).is_none() {
            keys.push(key);
        }
        Ok::<_, BlobError>(())
    })?;

    let mut out = BlobDeleteBatchResult::default();
    for chunk in keys.chunks(MAX_DELETE_OBJECTS_BATCH) {
        let res = client
            .delete_objects(chunk)
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("S3 DeleteObjects failed: {e}")))?;
        let mut accounted: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(res.deleted.len() + res.errors.len());
        res.deleted.into_iter().for_each(|del_key| {
            accounted.insert(del_key.clone());
            if let Some(bref) = key_to_ref.get(&del_key) {
                out.deleted.push(bref.clone());
            }
        });
        res.errors.into_iter().for_each(|err| {
            accounted.insert(err.key.clone());
            if let Some(bref) = key_to_ref.get(&err.key) {
                out.failed
                    .push((bref.clone(), format!("{}: {}", err.code, err.message)));
            }
        });
        chunk.iter().for_each(|req_key| {
            if !accounted.contains(req_key)
                && let Some(bref) = key_to_ref.get(req_key)
            {
                out.failed.push((
                    bref.clone(),
                    "key omitted from S3 DeleteObjects response".to_string(),
                ));
            }
        });
    }
    Ok(out)
}

impl BlobStoreGc for S3EncryptedGcStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let cursor = cursor.map(str::to_string);
        Box::pin(async move {
            s3_list_blobs_page(
                &self.client,
                &self.store_name,
                &self.connection,
                cursor.as_deref(),
                limit,
            )
            .await
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs: Vec<BlobRef> = blobs.iter().map(|b| b.blob_ref.clone()).collect();
        Box::pin(async move {
            s3_delete_blobs_batch(&self.client, &self.store_name, &self.connection, &blobs).await
        })
    }
}

impl BlobStoreGc for S3EncryptedBlobStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let cursor = cursor.map(str::to_string);
        Box::pin(async move {
            s3_list_blobs_page(
                &self.client,
                &self.store_name,
                &self.options.connection,
                cursor.as_deref(),
                limit,
            )
            .await
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs: Vec<BlobRef> = blobs.iter().map(|b| b.blob_ref.clone()).collect();
        Box::pin(async move {
            s3_delete_blobs_batch(
                &self.client,
                &self.store_name,
                &self.options.connection,
                &blobs,
            )
            .await
        })
    }
}
