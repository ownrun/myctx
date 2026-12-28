use std::collections::HashMap;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use myctx_config::{FilesConfig, S3Credentials, S3StoreConfig};
use myctx_types::blob::{
    BlobDeleteBatchResult, BlobError, BlobListEntry, BlobListPage, BlobMeta, BlobPutResult,
    BlobRef, BoxFuture, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    is_valid_sha256_hex, lcb2_ciphertext_len,
};
use myctx_types::{BlobId, StoreName};
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use zeroize::Zeroizing;

use crate::blob_store::{BlobRangeStream, BlobStore, BlobStoreGc, encode_hex_lower};
use crate::crypto::{
    AuthenticatedLcb2Footer, Lcb2RangePlan, StoreKeyRuntime, encrypt_lcb2_bytes, plan_lcb2_range,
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
use crate::s3::{CompletedPart, MAX_DELETE_OBJECTS_BATCH, PutCondition, S3Client, S3Error};

/// Application-encrypted (`age 0.13` PQ + `LCB2`) S3-compatible blob store.
#[derive(Clone)]
pub struct S3EncryptedBlobStore {
    store_name: StoreName,
    store_config: S3StoreConfig,
    client: S3Client,
    runtime: Arc<StoreKeyRuntime>,
    upload_cutoff_bytes: u64,
    chunks_per_part: u32,
    loaded_identity_count: usize,
    conditional_put_unsupported: Arc<AtomicBool>,
}

impl std::fmt::Debug for S3EncryptedBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3EncryptedBlobStore")
            .field("store_name", &self.store_name)
            .field("bucket", &self.store_config.bucket)
            .field("prefix", &self.store_config.prefix)
            .field("runtime", &self.runtime)
            .field("upload_cutoff_bytes", &self.upload_cutoff_bytes)
            .field("chunks_per_part", &self.chunks_per_part)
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
    /// in `store_config.encryption.generations`, then immediately drop & zeroize private identities.
    pub async fn open(
        store_name: StoreName,
        store_config: S3StoreConfig,
        files_config: &FilesConfig,
        credentials: &S3Credentials,
        identities_raw: &SecretString,
    ) -> Result<Self> {
        let client = S3Client::new(&store_config, credentials)
            .with_context(|| format!("failed initializing S3 client for store {store_name:?}"))?;
        let env_backend = S3KeyEnvelopeBackend::new(client.clone(), store_config.clone());
        let (runtime, loaded_identity_count) = open_runtime_from_envelope_backend(
            &store_name,
            &store_config.encryption,
            &env_backend,
            identities_raw,
        )
        .await?;
        let upload_cutoff_bytes = store_config.effective_upload_cutoff_bytes(files_config);
        let chunks_per_part = store_config.effective_chunks_per_part(files_config);

        Ok(Self {
            store_name,
            store_config,
            client,
            runtime,
            upload_cutoff_bytes,
            chunks_per_part,
            loaded_identity_count,
            conditional_put_unsupported: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn key_envelope_backend(&self) -> S3KeyEnvelopeBackend {
        S3KeyEnvelopeBackend::new(self.client.clone(), self.store_config.clone())
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn store_config(&self) -> &S3StoreConfig {
        &self.store_config
    }

    #[cfg(test)]
    pub(crate) fn set_recipient_policy(&mut self, policy: myctx_config::RecipientPolicy) {
        self.store_config.encryption.recipient_policy = policy;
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
        blobs_list_prefix_for(&self.store_config)
    }

    /// Construct a least-privilege [`S3EncryptedGcStore`] handle sharing this store's `S3Client`.
    pub fn gc_store(&self) -> S3EncryptedGcStore {
        S3EncryptedGcStore::from_client(
            self.store_name.clone(),
            self.store_config.clone(),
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

        let key = self.store_config.blob_object_key(blob_id);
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
        let key = self.store_config.blob_object_key(blob_id);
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
            self.store_config.encryption.recipient_policy,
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
        gen_kek: Zeroizing<[u8; 32]>,
    ) -> Result<BlobPutResult, BlobError> {
        let store_id = self.runtime.store_id();
        let blob_id = BlobId::now_v7();
        let cutoff_usize = usize::try_from(self.upload_cutoff_bytes).unwrap_or(usize::MAX);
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

        if hit_eof && (buf.len() as u64) <= self.upload_cutoff_bytes {
            let key = self.store_config.blob_object_key(blob_id);
            let plaintext_len = buf.len() as u64;
            let (ct, plaintext_sha256) =
                encrypt_lcb2_bytes(&buf, store_id, gen_id, &gen_kek, blob_id).map_err(|e| {
                    BlobError::Internal(anyhow::anyhow!("LCB2 encryption failed: {e}"))
                })?;
            let ct_len = ct.len() as u64;
            if ct_len > self.store_config.provider_max_object_bytes {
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

        self.put_multipart_streaming(reader, buf, max_bytes, blob_id, gen_id, &gen_kek)
            .await
    }

    async fn put_multipart_streaming(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        mut pending: Vec<u8>,
        max_bytes: u64,
        blob_id: BlobId,
        gen_id: u32,
        gen_kek: &[u8; 32],
    ) -> Result<BlobPutResult, BlobError> {
        let store_id = self.runtime.store_id();
        let key = self.store_config.blob_object_key(blob_id);
        let max_chunks = if max_bytes == 0 {
            1
        } else {
            ((max_bytes - 1) / LCB2_CHUNK_BYTES) + 1
        };
        let min_k_for_10k = max_chunks.div_ceil(10_000);
        let k = u64::from(self.chunks_per_part).max(min_k_for_10k);
        let k_provider_max = u64::from(self.store_config.provider_max_chunks_per_part());
        if k > k_provider_max {
            return Err(BlobError::PayloadTooLarge(format!(
                "Upload limit requires {k} chunks/part, exceeding provider limit {k_provider_max}."
            )));
        }
        let max_ct_for_limit = lcb2_ciphertext_len(max_bytes).ok_or_else(|| {
            BlobError::PayloadTooLarge("File exceeds LCB2 maximum plaintext size.".to_string())
        })?;
        if max_ct_for_limit > self.store_config.provider_max_object_bytes {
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
            let mut encryptor = Lcb2StreamEncryptor::new(
                store_id,
                gen_id,
                Zeroizing::new(*gen_kek),
                blob_id,
                max_bytes,
            )?;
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
                if ct_so_far > self.store_config.provider_max_object_bytes {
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
            if summary.ciphertext_len > self.store_config.provider_max_object_bytes {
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
                self.store_config.encryption.recipient_policy,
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
                && exp_pt_len <= self.upload_cutoff_bytes
                && (end_inclusive.is_none()
                    || (exp_pt_len > 0 && end_inclusive == Some(exp_pt_len - 1)))
            {
                let key = self.store_config.blob_object_key(blob_id);
                let max_ct = lcb2_ciphertext_len(self.upload_cutoff_bytes)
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
            let key = self.store_config.blob_object_key(blob_id);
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
    store_config: S3StoreConfig,
    client: S3Client,
}

impl std::fmt::Debug for S3EncryptedGcStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3EncryptedGcStore")
            .field("store_name", &self.store_name)
            .field("bucket", &self.store_config.bucket)
            .field("prefix", &self.store_config.prefix)
            .finish()
    }
}

impl S3EncryptedGcStore {
    /// Open an identity-free S3 GC handle using ONLY S3 credentials and config.
    pub fn open(
        store_name: StoreName,
        store_config: S3StoreConfig,
        credentials: &S3Credentials,
    ) -> Result<Self> {
        let client = S3Client::new(&store_config, credentials).with_context(|| {
            format!("failed initializing S3 GC client for store {store_name:?}")
        })?;
        Ok(Self {
            store_name,
            store_config,
            client,
        })
    }

    /// Construct a GC handle from an already-initialized [`S3Client`].
    pub fn from_client(
        store_name: StoreName,
        store_config: S3StoreConfig,
        client: S3Client,
    ) -> Self {
        Self {
            store_name,
            store_config,
            client,
        }
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn store_config(&self) -> &S3StoreConfig {
        &self.store_config
    }

    /// Strict `<prefix>/blobs/` key prefix used for `BlobStoreGc::list_page`.
    pub fn blobs_list_prefix(&self) -> String {
        blobs_list_prefix_for(&self.store_config)
    }
}

fn blobs_list_prefix_for(store_config: &S3StoreConfig) -> String {
    let base = store_config.prefix.join_key("blobs");
    format!("{base}/")
}

async fn s3_list_blobs_page(
    client: &S3Client,
    store_name: &StoreName,
    store_config: &S3StoreConfig,
    cursor: Option<&str>,
    limit: usize,
) -> Result<BlobListPage, BlobError> {
    // Strictly scoped to `<prefix>/blobs/` -- NEVER lists `<prefix>/keys/`!
    let blobs_prefix = blobs_list_prefix_for(store_config);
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
    store_config: &S3StoreConfig,
    blobs: &[BlobRef],
) -> Result<BlobDeleteBatchResult, BlobError> {
    let mut key_to_ref: HashMap<String, BlobRef> = HashMap::with_capacity(blobs.len());
    let mut keys: Vec<String> = Vec::with_capacity(blobs.len());
    blobs.iter().try_for_each(|b| {
        let blob_id = extract_encrypted_blob_id(store_name, b)?;
        let key = store_config.blob_object_key(blob_id);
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
                &self.store_config,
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
            s3_delete_blobs_batch(&self.client, &self.store_name, &self.store_config, &blobs).await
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
                &self.store_config,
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
            s3_delete_blobs_batch(&self.client, &self.store_name, &self.store_config, &blobs).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use myctx_config::{
        DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT, EncryptionMode,
        FilesConfig, GenerationConfig, RecipientPolicy, S3Credentials, S3SseMode, S3StoreConfig,
        StoreEncryptionConfig,
    };
    use myctx_keyfiles::AgeRecipient;
    use myctx_types::{S3Bucket, S3Prefix, S3Region, StoreId};
    use secrecy::ExposeSecret as _;

    use super::*;
    use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
    use crate::mock_s3::MockS3Server;
    use crate::test_helpers::TestS3Fixture;

    async fn setup_s3_store(
        upload_cutoff_bytes: u64,
        chunks_per_part: u32,
        min_mock_part_bytes: usize,
    ) -> Result<(MockS3Server, S3EncryptedBlobStore)> {
        let fx = TestS3Fixture::open_new(
            "myctx-blobs",
            "myb2",
            "prod",
            upload_cutoff_bytes,
            chunks_per_part,
            min_mock_part_bytes,
        )
        .await?;
        Ok((fx.mock, fx.store))
    }

    #[tokio::test]
    async fn s3_blob_store_small_single_shot_fast_path_range_stat_and_gc() -> Result<()> {
        let (mock, store) = setup_s3_store(8 * 1024 * 1024, 5, 5 * 1024 * 1024).await?;

        let payload = b"%PDF-1.7 encrypted S3 single-shot test payload 0123456789".to_vec();
        let put = store
            .put(Box::pin(Cursor::new(payload.clone())), 1024 * 1024)
            .await?;
        assert_eq!(put.size_bytes, payload.len() as u64);
        assert_eq!(
            put.stored_size_bytes,
            lcb2_ciphertext_len(payload.len() as u64)
        );
        let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
            anyhow::bail!("expected StoreV1 BlobRef");
        };

        // Single-trip fast path: exactly 1 S3 GET when expected_external_size <= cutoff
        mock.reset_request_count();
        let mut full = store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        assert_eq!(mock.request_count(), 1);
        let mut got = Vec::new();
        full.reader.read_to_end(&mut got).await?;
        assert_eq!(got, payload);

        // Interior range read (bytes 5..=14)
        let mut range = store
            .open_range(
                &put.blob_ref,
                5,
                Some(14),
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        assert_eq!(range.content_length, 10);
        let mut slice = Vec::new();
        range.reader.read_to_end(&mut slice).await?;
        assert_eq!(&slice, &payload[5..=14]);

        // Stat returns plaintext size
        let meta = store
            .stat(&put.blob_ref)
            .await?
            .context("blob stat must be Some")?;
        assert_eq!(meta.size_bytes, payload.len() as u64);

        // verify_blob headers-only (1 request) and full (exactly 2 requests: 1 footer + 1 payload, no redundant 2nd footer fetch)
        mock.reset_request_count();
        let hdr_rep = store
            .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
            .await?;
        assert!(!hdr_rep.full_payload_verified);
        assert_eq!(hdr_rep.gen_id, 1);
        assert_eq!(mock.request_count(), 1);

        mock.reset_request_count();
        let full_rep = store
            .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
            .await?;
        assert!(full_rep.full_payload_verified);
        assert_eq!(
            mock.request_count(),
            2,
            "verify_blob full must make exactly 2 GETs (footer + payload), never a redundant second footer fetch"
        );

        // list_page strictly scoped to blobs/ (never includes keys/gen-1.age!)
        let page = store.list_page(None, 100).await?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].blob_ref, put.blob_ref);
        assert!(page.next_cursor.is_none());

        // delete_batch deletes blob and never touches keys/gen-1.age
        let del = store.delete_batch(&page.entries).await?;
        assert_eq!(del.deleted, vec![put.blob_ref.clone()]);
        assert!(del.failed.is_empty());
        assert!(store.stat(&put.blob_ref).await?.is_none());
        assert!(
            mock.get_raw_object(&store.store_config().gen_key_object_key(1))
                .is_some(),
            "keys/gen-1.age MUST remain untouched"
        );
        Ok(())
    }

    #[tokio::test]
    async fn s3_blob_store_multipart_streaming_r2_compliance_and_tamper_detection() -> Result<()> {
        // Cutoff = 1 MiB, K = 5 chunks/part (5 * 1_048_616 = 5_243_080 B >= 5 MiB R2 floor!)
        let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;

        // 11 MiB + 37 B => Part 1 (5 MiB), Part 2 (5 MiB), Part 3 final (1 MiB + 37 B + 160 B footer)
        let size = 11 * 1024 * 1024 + 37;
        let payload: Vec<u8> = (0..size).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let put = store
            .put(Box::pin(Cursor::new(payload.clone())), 64 * 1024 * 1024)
            .await?;
        assert_eq!(put.size_bytes, size as u64);
        assert_eq!(put.stored_size_bytes, lcb2_ciphertext_len(size as u64));
        assert_eq!(mock.active_multipart_uploads(), 0);

        // Full streaming read (above cutoff -> 2 S3 calls: footer + payload)
        let mut full = store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        let mut out = Vec::new();
        full.reader.read_to_end(&mut out).await?;
        assert_eq!(out, payload);

        // Cross-chunk interior Range read across chunk 4 -> 5 boundary
        let boundary = 5 * 1_048_576u64;
        let mut cross = store
            .open_range(
                &put.blob_ref,
                boundary - 16,
                Some(boundary + 15),
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        let mut cross_bytes = Vec::new();
        cross.reader.read_to_end(&mut cross_bytes).await?;
        assert_eq!(
            &cross_bytes,
            &payload[(boundary - 16) as usize..=(boundary + 15) as usize]
        );

        // Tamper bit-flip in middle record -> full-span streaming read MUST error short of Content-Length
        let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
            anyhow::bail!("expected StoreV1");
        };
        let key = store.store_config().blob_object_key(*blob_id);
        mock.mutate_object_bytes(&key, false, |bytes| {
            bytes[2_000_000] ^= 0x40;
        });

        let mut tampered_stream = store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        let mut buf = Vec::new();
        let read_err = tampered_stream.reader.read_to_end(&mut buf).await;
        assert!(
            read_err.is_err(),
            "tampered record must fail streaming read"
        );
        assert!(
            (buf.len() as u64) < put.size_bytes,
            "must abort strictly short of Content-Length"
        );
        Ok(())
    }

    #[tokio::test]
    async fn s3_blob_store_aborts_multipart_on_oversized_stream_and_rejects_bad_commitment()
    -> Result<()> {
        let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;

        // Stream exceeds max_bytes AFTER crossing cutoff -> multipart created and MUST be aborted cleanly
        let big = vec![0x55u8; 3 * 1024 * 1024];
        let err = store
            .put(Box::pin(Cursor::new(big)), 2 * 1024 * 1024)
            .await
            .err()
            .context("oversized upload must fail")?;
        assert!(matches!(err, BlobError::PayloadTooLarge(_)));
        assert_eq!(mock.active_multipart_uploads(), 0);
        assert!(store.list_page(None, 100).await?.entries.is_empty());

        // Corrupt gen-1.age on S3 -> reopening fails closed on commitment verification
        let gen_key = store.store_config().gen_key_object_key(1);
        mock.mutate_object_bytes(&gen_key, true, |bytes| {
            if let Some(last) = bytes.last_mut() {
                *last ^= 0xFF;
            }
        });
        let pq_id = age::pq::Identity::generate();
        let creds = S3Credentials {
            access_key_id: SecretString::from("AKIA_TEST".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET_TEST".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };
        let reopen = S3EncryptedBlobStore::open(
            store.store_name().clone(),
            store.store_config().clone(),
            &FilesConfig::try_default()?,
            &creds,
            &SecretString::from(pq_id.to_string().expose_secret().to_string()),
        )
        .await;
        assert!(reopen.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn s3_blob_store_maps_footer_416_and_range_200_and_full_span_206_tamper_to_500()
    -> Result<()> {
        let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;

        // 2.2 MiB blob (above 1 MiB cutoff -> streaming footer + payload path)
        let size = 2 * 1024 * 1024 + 200_000;
        let payload: Vec<u8> = (0..size).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
        let put = store
            .put(Box::pin(Cursor::new(payload.clone())), 16 * 1024 * 1024)
            .await?;
        let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
            anyhow::bail!("expected StoreV1");
        };
        let key = store.store_config().blob_object_key(*blob_id);

        // 1. S3 returning 200 OK on Range GET -> 500 Internal integrity error
        mock.set_ignore_range_return_200(true);
        let err_200 = store
            .open_range(
                &put.blob_ref,
                0,
                Some(1023),
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await
            .err()
            .context("200 OK on Range GET must fail")?;
        assert!(matches!(err_200, BlobError::Internal(_)));
        mock.set_ignore_range_return_200(false);

        // 2. Full-span 206 Range (`0..=size-1`) verifies whole-object SHA-256 and aborts short
        //    of Content-Length if final record is corrupted!
        let saved_bytes = mock.get_raw_object(&key).context("stored blob missing")?;
        mock.mutate_object_bytes(&key, true, |bytes| {
            let idx = bytes.len() - 160 - 10;
            bytes[idx] ^= 0x01;
        });
        let mut full_206 = store
            .open_range(
                &put.blob_ref,
                0,
                Some(put.size_bytes - 1),
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        let mut partial = Vec::new();
        assert!(full_206.reader.read_to_end(&mut partial).await.is_err());
        assert!((partial.len() as u64) < put.size_bytes);

        // 3. Truncated S3 object causing 416 on footer fetch -> mapped to 500 Internal (never 416!)
        mock.put_raw_object(&key, saved_bytes[..100].to_vec());
        let err_trunc = store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await
            .err()
            .context("truncated S3 object must fail")?;
        assert!(matches!(err_trunc, BlobError::Internal(_)));
        Ok(())
    }

    #[tokio::test]
    async fn s3_blob_store_put_with_gen_targets_explicit_generation_and_rejects_invalid()
    -> Result<()> {
        let mock = MockS3Server::start("put-with-gen-bucket").await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env1, _kek1, commit1) = GenKekEnvelope::generate(store_id, 1)?;
        let (env2, _kek2, commit2) = GenKekEnvelope::generate(store_id, 2)?;
        mock.put_raw_object(
            "prod/keys/gen-1.age",
            encrypt_gen_kek_envelope(
                &env1,
                std::slice::from_ref(&recipient),
                RecipientPolicy::PqRequired,
            )?,
        );
        mock.put_raw_object(
            "prod/keys/gen-2.age",
            encrypt_gen_kek_envelope(
                &env2,
                std::slice::from_ref(&recipient),
                RecipientPolicy::PqRequired,
            )?,
        );

        let store_name = StoreName::try_new("myb2")?;
        let store_cfg = S3StoreConfig {
            endpoint: mock.endpoint().parse()?,
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new(mock.bucket())?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: true,
            upload_cutoff_bytes: Some(1024 * 1024),
            chunks_per_part: Some(5),
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse: S3SseMode::None,
            request_timeout: DEFAULT_S3_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_S3_CONNECT_TIMEOUT,
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                store_id: Some(store_id),
                recipient_policy: RecipientPolicy::PqRequired,
                active_gen: Some(1),
                min_next_gen: Some(3),
                generations: vec![
                    GenerationConfig {
                        id: 1,
                        commitment: commit1,
                    },
                    GenerationConfig {
                        id: 2,
                        commitment: commit2,
                    },
                ],
                recipients: vec![recipient],
            },
        };
        let creds = S3Credentials {
            access_key_id: SecretString::from("AKIA_TEST".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET_TEST".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };
        let ids_raw = SecretString::from(pq_id.to_string().expose_secret().to_string());
        let store = S3EncryptedBlobStore::open(
            store_name.clone(),
            store_cfg.clone(),
            &FilesConfig::try_default()?,
            &creds,
            &ids_raw,
        )
        .await?;

        // Even though active_gen == 1, put_with_gen(..., 2) encrypts under gen 2 with fresh BlobId.
        let payload = b"explicit generation 2 payload".to_vec();
        let put2 = store
            .put_with_gen(Box::pin(Cursor::new(payload.clone())), 1024 * 1024, 2)
            .await?;
        let BlobRef::StoreV1 {
            blob_id: blob_id_2, ..
        } = put2.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let rep = store
            .verify_blob(
                blob_id_2,
                Some(put2.size_bytes),
                Some(&put2.sha256_hex),
                false,
            )
            .await?;
        assert_eq!(rep.gen_id, 2);
        assert!(rep.full_payload_verified);

        // Missing generation fails closed.
        let missing_err = store
            .put_with_gen(Box::pin(Cursor::new(payload.clone())), 1024 * 1024, 99)
            .await
            .err()
            .context("unloaded target_gen_id must fail")?;
        assert!(matches!(missing_err, BlobError::BadRequest(_)));

        // LegacyReadOnly store rejects put_with_gen.
        let mut ro_cfg = store_cfg;
        ro_cfg.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly;
        let ro_store = S3EncryptedBlobStore::open(
            store_name,
            ro_cfg,
            &FilesConfig::try_default()?,
            &creds,
            &ids_raw,
        )
        .await?;
        let ro_err = ro_store
            .put_with_gen(Box::pin(Cursor::new(payload)), 1024 * 1024, 2)
            .await
            .err()
            .context("LegacyReadOnly store must reject put_with_gen")?;
        assert!(matches!(ro_err, BlobError::Forbidden(_)));
        Ok(())
    }

    #[tokio::test]
    async fn s3_runtime_open_succeeds_without_envelope_etag_while_cas_replace_requires_etag()
    -> Result<()> {
        use axum::Router;
        use axum::http::StatusCode;
        use axum::routing::get;

        use crate::encrypted_store::{EnvelopeVersion, KeyEnvelopeBackend as _};

        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;
        let env_ct_for_srv = env_ct.clone();

        // Minimal HTTP server returning 200 OK for `gen-1.age` WITHOUT an `ETag` header.
        let app = Router::new().route(
            "/noetag-bucket/prod/keys/gen-1.age",
            get(move || {
                let body = env_ct_for_srv.clone();
                async move { (StatusCode::OK, body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server_task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, app).await {
                tracing::error!("mock server failed: {err}");
            }
        });

        let store_name = StoreName::try_new("noetag")?;
        let store_cfg = S3StoreConfig {
            endpoint: format!("http://{addr}").parse()?,
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new("noetag-bucket")?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: true,
            upload_cutoff_bytes: Some(1024 * 1024),
            chunks_per_part: Some(5),
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse: S3SseMode::None,
            request_timeout: DEFAULT_S3_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_S3_CONNECT_TIMEOUT,
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                store_id: Some(store_id),
                recipient_policy: RecipientPolicy::PqRequired,
                active_gen: Some(1),
                min_next_gen: Some(2),
                generations: vec![GenerationConfig { id: 1, commitment }],
                recipients: vec![recipient],
            },
        };
        let creds = S3Credentials {
            access_key_id: SecretString::from("AKIA_NOETAG".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET_NOETAG".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };
        let ids_raw = SecretString::from(pq_id.to_string().expose_secret().to_string());

        // Runtime open MUST succeed even when GetObject omits ETag.
        let store = S3EncryptedBlobStore::open(
            store_name,
            store_cfg,
            &FilesConfig::try_default()?,
            &creds,
            &ids_raw,
        )
        .await?;

        let backend = store.key_envelope_backend();
        let loaded = backend.read_envelope(1).await?;
        assert_eq!(loaded.version, EnvelopeVersion::S3Etag(None));
        assert_eq!(loaded.version.as_str(), "");

        // Conditional CAS replacement MUST fail closed when ETag is missing.
        let cas_err = backend
            .replace_envelope_cas(1, &loaded.version, &env_ct)
            .await
            .err()
            .context("replace_envelope_cas must reject EnvelopeVersion::S3Etag(None)")?;
        assert!(
            cas_err.to_string().contains("S3Etag(Some(etag))"),
            "unexpected CAS error: {cas_err:#}"
        );

        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn single_shot_put_falls_back_on_501_and_caches_for_subsequent_puts() -> Result<()> {
        let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;
        mock.set_reject_conditional_put(true);

        // First small put hits 501 once, caches the fallback, and succeeds on immediate retry.
        let p1 = b"small B2 blob payload 1".to_vec();
        let before1 = mock.request_count();
        let res1 = store
            .put(Box::pin(Cursor::new(p1.clone())), 1024 * 1024)
            .await?;
        let reqs1 = mock.request_count() - before1;
        assert_eq!(
            reqs1, 2,
            "first put should try conditional once then retry unconditional"
        );

        // Second small put skips conditional PutObject completely (1 HTTP request, zero 501s).
        let p2 = b"small B2 blob payload 2".to_vec();
        let before2 = mock.request_count();
        let res2 = store
            .put(Box::pin(Cursor::new(p2.clone())), 1024 * 1024)
            .await?;
        let reqs2 = mock.request_count() - before2;
        assert_eq!(
            reqs2, 1,
            "subsequent puts should skip conditional PutObject"
        );

        // Both blobs decrypt and verify cleanly (GetObject Range + If-Match still enforced).
        for (res, expected) in [(&res1, &p1), (&res2, &p2)] {
            let BlobRef::StoreV1 { blob_id, .. } = res.blob_ref else {
                anyhow::bail!("expected StoreV1");
            };
            let report = store
                .verify_blob(blob_id, Some(res.size_bytes), Some(&res.sha256_hex), false)
                .await?;
            assert!(report.full_payload_verified);
            assert_eq!(report.plaintext_len, expected.len() as u64);
        }
        Ok(())
    }
}
