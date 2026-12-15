use std::collections::HashMap;
use std::io::{Cursor, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use bytes::Bytes;
use futures_util::stream;
use lifecontext_core::config::{FilesConfig, RecipientPolicy, S3Credentials, S3StoreConfig};
use lifecontext_core::error::AppError;
use lifecontext_core::types::{
    BlobDeleteBatchResult, BlobListEntry, BlobListPage, BlobMeta, BlobPutResult, BlobRangeStream,
    BlobRef, BlobStore, BlobStoreAdmin, BoxFuture, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES,
    LCB2_FULL_RECORD_BYTES, is_valid_sha256_hex, lcb2_ciphertext_len,
};
use lifecontext_core::validated::{BlobId, StoreId, StoreName};
use rand::Rng as _;
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio_util::io::StreamReader;
use zeroize::Zeroizing;

use crate::blob_store::encode_hex_lower;
use crate::crypto::{
    AuthenticatedLcb2Footer, Lcb2RangePlan, MAX_GEN_ENVELOPE_BYTES, ParsedIdentities,
    StoreKeyRuntime, build_record_aad, decrypt_gen_kek_envelope, decrypt_lcb2_bytes,
    decrypt_lcb2_record, derive_lcb2_stream_key, encrypt_lcb2_bytes, encrypt_lcb2_record,
    open_lcb2_footer, plan_lcb2_range, seal_lcb2_footer,
};
use crate::s3::{CompletedPart, MAX_DELETE_OBJECTS_BATCH, PutCondition, S3Client, S3Error};

/// Result of verifying an encrypted `LCB2` blob in S3 (`lifecontext-mcp verify-blobs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlobReport {
    pub blob_id: BlobId,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    pub plaintext_sha256_hex: String,
    pub full_payload_verified: bool,
}

/// Application-encrypted (`age 0.13` PQ + `LCB2`) S3-compatible blob store.
#[derive(Clone)]
pub struct S3BlobStore {
    store_name: StoreName,
    store_config: S3StoreConfig,
    client: S3Client,
    runtime: Arc<StoreKeyRuntime>,
    upload_cutoff_bytes: u64,
    chunks_per_part: u32,
    loaded_identity_count: usize,
    conditional_put_unsupported: Arc<AtomicBool>,
}

impl std::fmt::Debug for S3BlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3BlobStore")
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
/// `S3BlobStore::put` future is dropped/cancelled mid-transfer.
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
                    let _ = client.abort_multipart_upload(&key, &uid).await;
                });
            }
        }
    }
}

impl S3BlobStore {
    /// Open an encrypted S3 store: eagerly fetch, decrypt, and commitment-verify EVERY generation
    /// in `store_config.encryption.generations`, then immediately drop & zeroize private identities.
    pub async fn open(
        store_name: StoreName,
        store_config: S3StoreConfig,
        files_config: &FilesConfig,
        credentials: &S3Credentials,
        identities_raw: &SecretString,
    ) -> Result<Self> {
        let store_id = store_config.encryption.require_store_id()?;
        let active_gen = store_config.encryption.require_active_gen()?;
        if store_config.encryption.generations.is_empty() {
            bail!("encrypted S3 store {store_name:?} must configure at least one generation");
        }

        let allow_legacy_classical =
            store_config.encryption.recipient_policy == RecipientPolicy::LegacyReadOnly;
        let identities =
            ParsedIdentities::parse(identities_raw.expose_secret(), allow_legacy_classical)
                .with_context(|| {
                    format!("failed parsing age private identities for store {store_name:?}")
                })?;
        let loaded_identity_count = identities.len();

        let client = S3Client::new(&store_config, credentials)
            .with_context(|| format!("failed initializing S3 client for store {store_name:?}"))?;

        let mut gen_keks = HashMap::with_capacity(store_config.encryption.generations.len());
        for gen_cfg in &store_config.encryption.generations {
            let key = store_config.gen_key_object_key(gen_cfg.id);
            let resp = client.get_object(&key, None, None).await.with_context(|| {
                format!(
                    "failed fetching generation {} KEK envelope at s3://{}/{key} for store {store_name:?}",
                    gen_cfg.id, store_config.bucket
                )
            })?;
            let ct = resp
                .into_bytes_bounded(MAX_GEN_ENVELOPE_BYTES)
                .await
                .with_context(|| {
                    format!(
                        "failed reading generation {} KEK envelope {key} for store {store_name:?}",
                        gen_cfg.id
                    )
                })?;
            let kek = decrypt_gen_kek_envelope(
                &ct,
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

        let runtime = Arc::new(StoreKeyRuntime::new(store_id, active_gen, gen_keks)?);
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

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn store_config(&self) -> &S3StoreConfig {
        &self.store_config
    }

    pub fn s3_client(&self) -> &S3Client {
        &self.client
    }

    pub fn key_runtime(&self) -> &Arc<StoreKeyRuntime> {
        &self.runtime
    }

    pub fn loaded_identity_count(&self) -> usize {
        self.loaded_identity_count
    }

    /// Strict `<prefix>/blobs/` key prefix used for `BlobStoreAdmin::list_page`.
    pub fn blobs_list_prefix(&self) -> String {
        blobs_list_prefix_for(&self.store_config)
    }

    /// Construct a least-privilege [`S3AdminStore`] handle sharing this store's `S3Client`.
    pub fn admin_store(&self) -> S3AdminStore {
        S3AdminStore::from_client(
            self.store_name.clone(),
            self.store_config.clone(),
            self.client.clone(),
        )
    }

    /// Verify a single S3 blob's 160-byte EOF footer (and optionally every encrypted record +
    /// whole-object SHA-256) for `lifecontext-mcp verify-blobs`.
    pub async fn verify_blob(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
        headers_only: bool,
    ) -> Result<VerifiedBlobReport, AppError> {
        if headers_only {
            let (footer, _etag, total_ct_len, _lm) = self
                .fetch_authenticated_footer(blob_id, expected_external_size, expected_sha256)
                .await?;
            return Ok(VerifiedBlobReport {
                blob_id,
                store_id: footer.header.store_id,
                gen_id: footer.header.gen_id,
                plaintext_len: footer.header.plaintext_len,
                ciphertext_len: total_ct_len,
                plaintext_sha256_hex: footer.plaintext_sha256_hex(),
                full_payload_verified: false,
            });
        }

        let (footer, footer_etag, total_ct_len, _lm) = self
            .fetch_authenticated_footer(blob_id, expected_external_size, expected_sha256)
            .await?;
        let plan = plan_lcb2_range(footer.header.plaintext_len, 0, None)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("LCB2 plan error: {e}")))?;
        let mut stream = self
            .open_payload_stream_with_footer(blob_id, footer, footer_etag, plan, expected_sha256)
            .await?;

        let mut sink = [0u8; 64 * 1024];
        let mut total_read = 0u64;
        loop {
            let n = stream.reader.read(&mut sink).await.map_err(|e| {
                AppError::Internal(anyhow::anyhow!("LCB2 verify stream failed: {e}"))
            })?;
            if n == 0 {
                break;
            }
            total_read = total_read.saturating_add(n as u64);
        }
        if total_read != stream.total_size {
            return Err(AppError::Internal(anyhow::anyhow!(
                "LCB2 verify short read: got {total_read} bytes, expected {}",
                stream.total_size
            )));
        }

        // Re-fetch footer header metadata from authenticated stream fields
        let (footer_meta, _, _, _) = self
            .fetch_authenticated_footer(blob_id, Some(total_read), expected_sha256)
            .await?;
        Ok(VerifiedBlobReport {
            blob_id,
            store_id: footer_meta.header.store_id,
            gen_id: footer_meta.header.gen_id,
            plaintext_len: footer_meta.header.plaintext_len,
            ciphertext_len: total_ct_len,
            plaintext_sha256_hex: footer_meta.plaintext_sha256_hex(),
            full_payload_verified: true,
        })
    }

    fn extract_blob_id(&self, blob_ref: &BlobRef) -> Result<BlobId, AppError> {
        extract_blob_id_for(&self.store_name, blob_ref)
    }

    async fn fetch_authenticated_footer(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> Result<(AuthenticatedLcb2Footer, String, u64, SystemTime), AppError> {
        if let Some(sha) = expected_sha256
            && !is_valid_sha256_hex(sha)
        {
            return Err(AppError::Internal(anyhow::anyhow!(
                "invalid expected_sha256 format passed to S3BlobStore"
            )));
        }

        let key = self.store_config.blob_object_key(blob_id);
        let (range_header, expected_ct_len_opt) = match expected_external_size {
            Some(exp_pt_len) => {
                let exp_ct = lcb2_ciphertext_len(exp_pt_len).ok_or_else(|| {
                    AppError::Internal(anyhow::anyhow!(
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
                return Err(AppError::NotFound("Blob not found.".to_string()));
            }
            Err(err) => {
                // 416 / 412 / 200-on-Range / transport on footer -> 500 integrity error
                return Err(AppError::Internal(anyhow::anyhow!(
                    "S3 EOF footer fetch failed for {key}: {err}"
                )));
            }
        };

        let cr = resp.content_range.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "S3 EOF footer Range response missing Content-Range for {key}"
            ))
        })?;
        let total_ct_len = cr.total;
        if let Some(exp_ct) = expected_ct_len_opt
            && (total_ct_len != exp_ct
                || cr.start != exp_ct - LCB2_FOOTER_BYTES
                || cr.end_inclusive != exp_ct - 1)
        {
            return Err(AppError::Internal(anyhow::anyhow!(
                "S3 EOF footer Content-Range mismatch for {key}: got {cr:?}, expected total {exp_ct}"
            )));
        }
        if cr.end_inclusive - cr.start + 1 != LCB2_FOOTER_BYTES {
            return Err(AppError::Internal(anyhow::anyhow!(
                "S3 EOF footer Content-Range span != 160 for {key}: {cr:?}"
            )));
        }
        if let Some(cl) = resp.content_length
            && cl != LCB2_FOOTER_BYTES
        {
            return Err(AppError::Internal(anyhow::anyhow!(
                "S3 EOF footer Content-Length {cl} != 160 for {key}"
            )));
        }

        let footer_etag = resp.etag.clone().ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "S3 EOF footer response missing ETag for {key}"
            ))
        })?;
        let modified_at = resp.last_modified.unwrap_or_else(SystemTime::now);
        let footer_bytes = resp
            .into_bytes_bounded(LCB2_FOOTER_BYTES as usize)
            .await
            .map_err(|e| {
                AppError::Internal(anyhow::anyhow!(
                    "failed reading S3 EOF footer bytes for {key}: {e}"
                ))
            })?;
        if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
            return Err(AppError::Internal(anyhow::anyhow!(
                "S3 EOF footer truncated ({} bytes) for {key}",
                footer_bytes.len()
            )));
        }

        let footer = open_lcb2_footer(&footer_bytes, &self.runtime, blob_id).map_err(|e| {
            tracing::error!(store = %self.store_name, blob_id = %blob_id, error = %e, "LCB2 EOF footer authentication failed");
            AppError::Internal(anyhow::anyhow!("LCB2 EOF footer authentication failed: {e}"))
        })?;

        let computed_ct_len =
            lcb2_ciphertext_len(footer.header.plaintext_len).ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "LCB2 footer plaintext_len overflow for {key}"
                ))
            })?;
        if total_ct_len != computed_ct_len {
            tracing::error!(
                store = %self.store_name,
                blob_id = %blob_id,
                total_ct_len,
                computed_ct_len,
                "LCB2 ciphertext length bijection failed"
            );
            return Err(AppError::Internal(anyhow::anyhow!(
                "LCB2 object length {total_ct_len} does not match authenticated plaintext_len {} (expected {computed_ct_len})",
                footer.header.plaintext_len
            )));
        }
        if let Some(exp_pt_len) = expected_external_size
            && footer.header.plaintext_len != exp_pt_len
        {
            tracing::error!(
                store = %self.store_name,
                blob_id = %blob_id,
                footer_pt_len = footer.header.plaintext_len,
                expected_pt_len = exp_pt_len,
                "LCB2 footer plaintext_len mismatch against vault.files.external_size_bytes"
            );
            return Err(AppError::Internal(anyhow::anyhow!(
                "LCB2 plaintext_len mismatch"
            )));
        }
        if let Some(exp_sha) = expected_sha256
            && !footer.matches_sha256_hex(exp_sha)
        {
            tracing::error!(
                store = %self.store_name,
                blob_id = %blob_id,
                "LCB2 footer plaintext_sha256 mismatch against vault.files.checksum"
            );
            return Err(AppError::Internal(anyhow::anyhow!(
                "LCB2 plaintext_sha256 mismatch against expected checksum"
            )));
        }

        Ok((footer, footer_etag, total_ct_len, modified_at))
    }

    async fn open_payload_stream_with_footer(
        &self,
        blob_id: BlobId,
        footer: AuthenticatedLcb2Footer,
        footer_etag: String,
        plan: Lcb2RangePlan,
        expected_sha256: Option<&str>,
    ) -> Result<BlobRangeStream, AppError> {
        let key = self.store_config.blob_object_key(blob_id);
        let payload_range = format!("bytes={}-{}", plan.ct_start, plan.ct_end);
        let resp = match self
            .client
            .get_object(&key, Some(&payload_range), Some(&footer_etag))
            .await
        {
            Ok(r) => r,
            Err(S3Error::NotFound { .. }) => {
                return Err(AppError::NotFound("Blob not found.".to_string()));
            }
            Err(err) => {
                tracing::error!(
                    store = %self.store_name,
                    blob_id = %blob_id,
                    error = %err,
                    "S3 ETag-bound payload Range GET failed"
                );
                return Err(AppError::Internal(anyhow::anyhow!(
                    "S3 payload Range GET failed for {key}: {err}"
                )));
            }
        };

        let expected_payload_bytes = plan.expected_payload_bytes();
        let cr = resp.content_range.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "S3 payload Range GET missing Content-Range for {key}"
            ))
        })?;
        if cr.start != plan.ct_start
            || cr.end_inclusive != plan.ct_end
            || cr.total != plan.total_ct_len
        {
            return Err(AppError::Internal(anyhow::anyhow!(
                "S3 payload Content-Range mismatch for {key}: got {cr:?}, expected {}-{}/{}",
                plan.ct_start,
                plan.ct_end,
                plan.total_ct_len
            )));
        }
        if let Some(cl) = resp.content_length
            && cl != expected_payload_bytes
        {
            return Err(AppError::Internal(anyhow::anyhow!(
                "S3 payload Content-Length {cl} != expected {expected_payload_bytes} for {key}"
            )));
        }

        let stream_key = derive_lcb2_stream_key(&footer.per_blob_dek, blob_id);
        let store_id = footer.header.store_id;
        let gen_id = footer.header.gen_id;

        // 0-byte file: eagerly authenticate the 40-byte final record + empty SHA-256 before returning 200
        if plan.plaintext_len == 0 {
            let rec = resp
                .into_bytes_bounded(plan.last_rec_len)
                .await
                .map_err(|e| {
                    AppError::Internal(anyhow::anyhow!("failed reading 0-byte LCB2 record: {e}"))
                })?;
            if rec.len() != plan.last_rec_len {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "0-byte LCB2 record truncated"
                )));
            }
            let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
            let pt = decrypt_lcb2_record(&stream_key, &aad, &rec).map_err(|e| {
                AppError::Internal(anyhow::anyhow!("0-byte LCB2 record auth failed: {e}"))
            })?;
            if !pt.is_empty() {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "0-byte LCB2 record decrypted to non-empty plaintext"
                )));
            }
            let empty_sha: [u8; 32] = Sha256::digest([]).into();
            if !bool::from(empty_sha.ct_eq(&footer.plaintext_sha256)) {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "0-byte LCB2 footer SHA-256 mismatch"
                )));
            }
            if let Some(exp_sha) = expected_sha256 {
                let empty_hex = encode_hex_lower(&empty_sha);
                if !bool::from(empty_hex.as_bytes().ct_eq(exp_sha.as_bytes())) {
                    return Err(AppError::Internal(anyhow::anyhow!(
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
            upstream: resp.into_async_read(),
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
            let chunk_idx_u32 = u32::try_from(idx).map_err(|_| {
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

            // On last record of requested span, ensure upstream has exact byte count (no trailing junk)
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

            // Full-span SHA-256 verification: hold back the final plaintext record until
            // whole-object SHA-256 matches BOTH footer.plaintext_sha256 AND expected_sha256!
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
    ) -> Result<BlobPutResult, AppError> {
        if self.store_config.encryption.recipient_policy == RecipientPolicy::LegacyReadOnly {
            return Err(AppError::Forbidden(format!(
                "S3 store {:?} is legacy-read-only and cannot accept writes.",
                self.store_name
            )));
        }
        let Some(gen_kek_ref) = self.runtime.gen_kek(target_gen_id) else {
            return Err(AppError::BadRequest(format!(
                "Generation {target_gen_id} is not loaded in S3 store {:?}.",
                self.store_name
            )));
        };
        let gen_kek = Zeroizing::new(*gen_kek_ref);
        self.put_with_resolved_gen(reader, max_bytes, target_gen_id, gen_kek)
            .await
    }

    async fn put_with_resolved_gen(
        &self,
        mut reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        gen_id: u32,
        gen_kek: Zeroizing<[u8; 32]>,
    ) -> Result<BlobPutResult, AppError> {
        let store_id = self.runtime.store_id();
        let blob_id = BlobId::now_v7();
        let key = self.store_config.blob_object_key(blob_id);

        let cutoff_usize = usize::try_from(self.upload_cutoff_bytes).unwrap_or(usize::MAX);
        let mut buf = Vec::new();
        let mut scratch = vec![0u8; 64 * 1024];
        let mut hit_eof = false;

        while buf.len() <= cutoff_usize {
            let want = (cutoff_usize + 1 - buf.len()).min(scratch.len());
            let n = reader
                .read(&mut scratch[..want])
                .await
                .map_err(AppError::Io)?;
            if n == 0 {
                hit_eof = true;
                break;
            }
            let next_len = (buf.len() as u64).checked_add(n as u64).ok_or_else(|| {
                AppError::PayloadTooLarge("File exceeds maximum size.".to_string())
            })?;
            if next_len > max_bytes {
                return Err(AppError::PayloadTooLarge(format!(
                    "File exceeds maximum allowed size of {max_bytes} bytes."
                )));
            }
            buf.extend_from_slice(&scratch[..n]);
        }

        if hit_eof && (buf.len() as u64) <= self.upload_cutoff_bytes {
            let plaintext_len = buf.len() as u64;
            let (ct, plaintext_sha256) =
                encrypt_lcb2_bytes(&buf, store_id, gen_id, &gen_kek, blob_id).map_err(|e| {
                    AppError::Internal(anyhow::anyhow!("LCB2 encryption failed: {e}"))
                })?;
            let ct_len = ct.len() as u64;
            if ct_len > self.store_config.provider_max_object_bytes {
                return Err(AppError::PayloadTooLarge(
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
                            AppError::Internal(anyhow::anyhow!(
                                "S3 PutObject failed for {key}: {e}"
                            ))
                        })?;
                }
                Err(e) => {
                    return Err(AppError::Internal(anyhow::anyhow!(
                        "S3 PutObject failed for {key}: {e}"
                    )));
                }
            }

            return Ok(BlobPutResult {
                blob_ref: BlobRef::StoreV1 {
                    store: self.store_name.clone(),
                    blob_id,
                },
                sha256_hex: encode_hex_lower(&plaintext_sha256),
                size_bytes: plaintext_len,
                stored_size_bytes: Some(ct_len),
            });
        }

        self.put_multipart_streaming(reader, buf, max_bytes, blob_id, key, gen_id, &gen_kek)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn put_multipart_streaming(
        &self,
        mut reader: Pin<Box<dyn AsyncRead + Send>>,
        mut pending: Vec<u8>,
        max_bytes: u64,
        blob_id: BlobId,
        key: String,
        gen_id: u32,
        gen_kek: &[u8; 32],
    ) -> Result<BlobPutResult, AppError> {
        let store_id = self.runtime.store_id();
        let max_chunks = if max_bytes == 0 {
            1
        } else {
            ((max_bytes - 1) / LCB2_CHUNK_BYTES) + 1
        };
        let min_k_for_10k = max_chunks.div_ceil(10_000);
        let k = (self.chunks_per_part as u64).max(min_k_for_10k);
        let k_provider_max = self.store_config.provider_max_chunks_per_part() as u64;
        if k > k_provider_max {
            return Err(AppError::PayloadTooLarge(format!(
                "Upload limit requires {k} chunks/part, exceeding provider limit {k_provider_max}."
            )));
        }
        let max_ct_for_limit = lcb2_ciphertext_len(max_bytes).ok_or_else(|| {
            AppError::PayloadTooLarge("File exceeds LCB2 maximum plaintext size.".to_string())
        })?;
        if max_ct_for_limit > self.store_config.provider_max_object_bytes {
            return Err(AppError::PayloadTooLarge(
                "Upload exceeds S3 provider maximum object size.".to_string(),
            ));
        }

        let part_pt_bytes = usize::try_from(k * LCB2_CHUNK_BYTES).map_err(|_| {
            AppError::PayloadTooLarge(
                "Configured multipart part size exceeds platform usize.".into(),
            )
        })?;

        let mut per_blob_dek = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *per_blob_dek);
        let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id);

        let upload_id = self
            .client
            .create_multipart_upload(&key, Some("application/octet-stream"))
            .await
            .map_err(|e| {
                AppError::Internal(anyhow::anyhow!("S3 CreateMultipartUpload failed: {e}"))
            })?;
        let mut abort_guard =
            MultipartAbortGuard::new(self.client.clone(), key.clone(), upload_id.clone());

        let result: Result<BlobPutResult, AppError> = async {
            let mut total_pt_len = pending.len() as u64;
            let mut eof = false;
            let mut next_chunk_idx = 0u32;
            let mut part_number = 1u32;
            let mut hasher = Sha256::new();
            let mut completed_parts: Vec<CompletedPart> = Vec::new();
            let mut total_ct_len = 0u64;
            let mut read_scratch = vec![0u8; 64 * 1024];

            loop {
                // Fill pending up to `part_pt_bytes + 1` (1-byte lookahead proves whether another part follows)
                while !eof && pending.len() <= part_pt_bytes {
                    let want = (part_pt_bytes + 1 - pending.len()).min(read_scratch.len());
                    let n = reader
                        .read(&mut read_scratch[..want])
                        .await
                        .map_err(AppError::Io)?;
                    if n == 0 {
                        eof = true;
                        break;
                    }
                    total_pt_len = total_pt_len.checked_add(n as u64).ok_or_else(|| {
                        AppError::PayloadTooLarge("File exceeds maximum size.".to_string())
                    })?;
                    if total_pt_len > max_bytes {
                        return Err(AppError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {max_bytes} bytes."
                        )));
                    }
                    let ct_so_far = lcb2_ciphertext_len(total_pt_len).ok_or_else(|| {
                        AppError::PayloadTooLarge("File exceeds LCB2 maximum size.".to_string())
                    })?;
                    if ct_so_far > self.store_config.provider_max_object_bytes {
                        return Err(AppError::PayloadTooLarge(
                            "Encrypted file exceeds S3 provider maximum object size.".to_string(),
                        ));
                    }
                    pending.extend_from_slice(&read_scratch[..n]);
                }

                if pending.len() > part_pt_bytes {
                    // Non-final part: encrypt EXACT `K` full 1 MiB records (`K * 1_048_616` B)
                    if part_number >= 10_000 {
                        return Err(AppError::PayloadTooLarge(
                            "Upload exceeds S3 10,000 multipart part limit.".to_string(),
                        ));
                    }
                    let remainder = pending.split_off(part_pt_bytes);
                    let part_pt = std::mem::replace(&mut pending, remainder);

                    let expected_part_ct = (k * LCB2_FULL_RECORD_BYTES) as usize;
                    let mut part_ct = Vec::with_capacity(expected_part_ct);
                    for chunk_slice in part_pt.chunks(LCB2_CHUNK_BYTES as usize) {
                        hasher.update(chunk_slice);
                        let aad =
                            build_record_aad(store_id, gen_id, blob_id, next_chunk_idx, false);
                        let rec =
                            encrypt_lcb2_record(&stream_key, &aad, chunk_slice).map_err(|e| {
                                AppError::Internal(anyhow::anyhow!(
                                    "LCB2 record encryption failed: {e}"
                                ))
                            })?;
                        part_ct.extend_from_slice(&rec);
                        next_chunk_idx = next_chunk_idx.checked_add(1).ok_or_else(|| {
                            AppError::PayloadTooLarge("LCB2 chunk index overflow.".to_string())
                        })?;
                    }
                    debug_assert_eq!(part_ct.len(), expected_part_ct);
                    total_ct_len = total_ct_len.saturating_add(part_ct.len() as u64);

                    let completed = self
                        .client
                        .upload_part(&key, &upload_id, part_number, Bytes::from(part_ct))
                        .await
                        .map_err(|e| {
                            AppError::Internal(anyhow::anyhow!(
                                "S3 UploadPart {part_number} failed: {e}"
                            ))
                        })?;
                    completed_parts.push(completed);
                    part_number += 1;
                } else {
                    // Final part (`eof == true` and `1 <= pending.len() <= part_pt_bytes`)
                    if pending.is_empty() {
                        return Err(AppError::Internal(anyhow::anyhow!(
                            "unexpected empty final multipart buffer"
                        )));
                    }
                    let chunk_count = pending.len().div_ceil(LCB2_CHUNK_BYTES as usize);
                    let mut part_ct = Vec::with_capacity(
                        pending.len() + chunk_count * 40 + LCB2_FOOTER_BYTES as usize,
                    );
                    let mut chunks_iter = pending.chunks(LCB2_CHUNK_BYTES as usize).peekable();
                    while let Some(chunk_slice) = chunks_iter.next() {
                        let is_final = chunks_iter.peek().is_none();
                        hasher.update(chunk_slice);
                        let aad =
                            build_record_aad(store_id, gen_id, blob_id, next_chunk_idx, is_final);
                        let rec =
                            encrypt_lcb2_record(&stream_key, &aad, chunk_slice).map_err(|e| {
                                AppError::Internal(anyhow::anyhow!(
                                    "LCB2 final record encryption failed: {e}"
                                ))
                            })?;
                        part_ct.extend_from_slice(&rec);
                        if !is_final {
                            next_chunk_idx = next_chunk_idx.checked_add(1).ok_or_else(|| {
                                AppError::PayloadTooLarge("LCB2 chunk index overflow.".to_string())
                            })?;
                        }
                    }

                    let plaintext_sha256: [u8; 32] = hasher.finalize().into();
                    let footer = seal_lcb2_footer(
                        gen_kek,
                        store_id,
                        gen_id,
                        blob_id,
                        total_pt_len,
                        &per_blob_dek,
                        &plaintext_sha256,
                    )
                    .map_err(|e| {
                        AppError::Internal(anyhow::anyhow!("LCB2 EOF footer seal failed: {e}"))
                    })?;
                    part_ct.extend_from_slice(&footer);
                    total_ct_len = total_ct_len.saturating_add(part_ct.len() as u64);

                    if total_ct_len > self.store_config.provider_max_object_bytes {
                        return Err(AppError::PayloadTooLarge(
                            "Encrypted file exceeds S3 provider maximum object size.".to_string(),
                        ));
                    }

                    let completed = self
                        .client
                        .upload_part(&key, &upload_id, part_number, Bytes::from(part_ct))
                        .await
                        .map_err(|e| {
                            AppError::Internal(anyhow::anyhow!(
                                "S3 final UploadPart {part_number} failed: {e}"
                            ))
                        })?;
                    completed_parts.push(completed);

                    self.client
                        .complete_multipart_upload(&key, &upload_id, &completed_parts)
                        .await
                        .map_err(|e| {
                            AppError::Internal(anyhow::anyhow!(
                                "S3 CompleteMultipartUpload failed: {e}"
                            ))
                        })?;

                    return Ok(BlobPutResult {
                        blob_ref: BlobRef::StoreV1 {
                            store: self.store_name.clone(),
                            blob_id,
                        },
                        sha256_hex: encode_hex_lower(&plaintext_sha256),
                        size_bytes: total_pt_len,
                        stored_size_bytes: Some(total_ct_len),
                    });
                }
            }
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

impl BlobStore for S3BlobStore {
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, AppError>> {
        Box::pin(async move {
            if self.store_config.encryption.recipient_policy == RecipientPolicy::LegacyReadOnly {
                return Err(AppError::Forbidden(format!(
                    "S3 store {:?} is legacy-read-only and cannot accept writes.",
                    self.store_name
                )));
            }
            let (gen_id, gen_kek_ref) =
                self.runtime.active_gen_kek().map_err(AppError::Internal)?;
            let gen_kek = Zeroizing::new(*gen_kek_ref);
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
    ) -> BoxFuture<'_, Result<BlobRangeStream, AppError>> {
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
                        return Err(AppError::NotFound("Blob not found.".to_string()));
                    }
                    Err(err) => {
                        return Err(AppError::Internal(anyhow::anyhow!(
                            "S3 single-trip GET failed for {key}: {err}"
                        )));
                    }
                };
                let ct = resp.into_bytes_bounded(max_ct).await.map_err(|e| {
                    AppError::Internal(anyhow::anyhow!(
                        "S3 single-trip GET read failed for {key}: {e}"
                    ))
                })?;
                let (plaintext, footer) = decrypt_lcb2_bytes(
                    &ct,
                    &self.runtime,
                    blob_id,
                    Some(exp_pt_len),
                    expected_sha256.as_deref(),
                )
                .map_err(|e| {
                    tracing::error!(
                        store = %self.store_name,
                        blob_id = %blob_id,
                        error = %e,
                        "LCB2 small-object single-trip authentication failed"
                    );
                    AppError::Internal(anyhow::anyhow!("LCB2 authentication failed: {e}"))
                })?;

                let total_size = footer.header.plaintext_len;
                let end_out = if total_size == 0 { 0 } else { total_size - 1 };
                return Ok(BlobRangeStream {
                    reader: Box::pin(Cursor::new(plaintext)),
                    total_size,
                    start: 0,
                    end_inclusive: end_out,
                    content_length: total_size,
                });
            }

            let (footer, footer_etag, _total_ct_len, _lm) = self
                .fetch_authenticated_footer(
                    blob_id,
                    expected_external_size,
                    expected_sha256.as_deref(),
                )
                .await?;
            let plan = plan_lcb2_range(footer.header.plaintext_len, start, end_inclusive)
                .map_err(|e| AppError::BadRequest(format!("Invalid byte range: {e}")))?;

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

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, AppError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;
            match self.fetch_authenticated_footer(blob_id, None, None).await {
                Ok((footer, _etag, _ct_len, modified_at)) => Ok(Some(BlobMeta {
                    size_bytes: footer.header.plaintext_len,
                    modified_at,
                })),
                Err(AppError::NotFound(_)) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, AppError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;
            let key = self.store_config.blob_object_key(blob_id);
            let exists = self
                .client
                .head_object(&key)
                .await
                .map_err(|e| AppError::Internal(anyhow::anyhow!("S3 HeadObject failed: {e}")))?
                .is_some();
            if !exists {
                return Ok(false);
            }
            self.client
                .delete_object(&key)
                .await
                .map_err(|e| AppError::Internal(anyhow::anyhow!("S3 DeleteObject failed: {e}")))?;
            Ok(true)
        })
    }
}

/// Least-privilege S3 administrative handle implementing [`BlobStoreAdmin`] without requiring
/// `age` private decryption identities.
///
/// Used by offline `gc-blobs` so orphan sweeps need only S3 credentials + `context` DB role and
/// structurally NEVER list, read, or delete `<prefix>/keys/*`.
#[derive(Clone)]
pub struct S3AdminStore {
    store_name: StoreName,
    store_config: S3StoreConfig,
    client: S3Client,
}

impl std::fmt::Debug for S3AdminStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3AdminStore")
            .field("store_name", &self.store_name)
            .field("bucket", &self.store_config.bucket)
            .field("prefix", &self.store_config.prefix)
            .finish()
    }
}

impl S3AdminStore {
    /// Open an identity-free administrative S3 handle using ONLY S3 credentials and config.
    pub fn open(
        store_name: StoreName,
        store_config: S3StoreConfig,
        credentials: &S3Credentials,
    ) -> Result<Self> {
        let client = S3Client::new(&store_config, credentials).with_context(|| {
            format!("failed initializing S3 admin client for store {store_name:?}")
        })?;
        Ok(Self {
            store_name,
            store_config,
            client,
        })
    }

    /// Construct an administrative handle from an already-initialized [`S3Client`].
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

    /// Strict `<prefix>/blobs/` key prefix used for `BlobStoreAdmin::list_page`.
    pub fn blobs_list_prefix(&self) -> String {
        blobs_list_prefix_for(&self.store_config)
    }
}

fn blobs_list_prefix_for(store_config: &S3StoreConfig) -> String {
    let base = store_config.prefix.join_key("blobs");
    format!("{base}/")
}

fn extract_blob_id_for(store_name: &StoreName, blob_ref: &BlobRef) -> Result<BlobId, AppError> {
    match blob_ref {
        BlobRef::StoreV1 { store, blob_id } if store == store_name => Ok(*blob_id),
        BlobRef::StoreV1 { store, .. } => Err(AppError::BadRequest(format!(
            "Blob reference belongs to store {store:?}, not {store_name:?}."
        ))),
        BlobRef::LocalSha256(_) => Err(AppError::BadRequest(format!(
            "Local sha256 blob reference cannot be served by S3 store {store_name:?}."
        ))),
    }
}

async fn s3_list_blobs_page(
    client: &S3Client,
    store_name: &StoreName,
    store_config: &S3StoreConfig,
    cursor: Option<&str>,
    limit: usize,
) -> Result<BlobListPage, AppError> {
    // Strictly scoped to `<prefix>/blobs/` -- NEVER lists `<prefix>/keys/`!
    let blobs_prefix = blobs_list_prefix_for(store_config);
    let page = client
        .list_objects_v2(&blobs_prefix, cursor, limit)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("S3 ListObjectsV2 failed: {e}")))?;

    let mut entries = Vec::with_capacity(page.objects.len());
    for obj in page.objects {
        let Some(rel) = obj.key.strip_prefix(&blobs_prefix) else {
            continue;
        };
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.len() != 3 {
            continue;
        }
        let Ok(blob_id) = BlobId::parse_canonical(parts[2]) else {
            continue;
        };
        let bytes = blob_id.as_bytes();
        let expected_hh = format!("{:02x}", bytes[14]);
        let expected_jj = format!("{:02x}", bytes[15]);
        if parts[0] != expected_hh || parts[1] != expected_jj {
            continue;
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
    }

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
) -> Result<BlobDeleteBatchResult, AppError> {
    let mut key_to_ref: HashMap<String, BlobRef> = HashMap::with_capacity(blobs.len());
    let mut keys: Vec<String> = Vec::with_capacity(blobs.len());
    for b in blobs {
        let blob_id = extract_blob_id_for(store_name, b)?;
        let key = store_config.blob_object_key(blob_id);
        if key_to_ref.insert(key.clone(), b.clone()).is_none() {
            keys.push(key);
        }
    }

    let mut out = BlobDeleteBatchResult::default();
    for chunk in keys.chunks(MAX_DELETE_OBJECTS_BATCH) {
        let res = client
            .delete_objects(chunk)
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("S3 DeleteObjects failed: {e}")))?;
        let mut accounted: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(res.deleted.len() + res.errors.len());
        for del_key in res.deleted {
            accounted.insert(del_key.clone());
            if let Some(bref) = key_to_ref.get(&del_key) {
                out.deleted.push(bref.clone());
            }
        }
        for err in res.errors {
            accounted.insert(err.key.clone());
            if let Some(bref) = key_to_ref.get(&err.key) {
                out.failed
                    .push((bref.clone(), format!("{}: {}", err.code, err.message)));
            }
        }
        for req_key in chunk {
            if !accounted.contains(req_key)
                && let Some(bref) = key_to_ref.get(req_key)
            {
                out.failed.push((
                    bref.clone(),
                    "key omitted from S3 DeleteObjects response".to_string(),
                ));
            }
        }
    }
    Ok(out)
}

impl BlobStoreAdmin for S3AdminStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, AppError>> {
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
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, AppError>> {
        let blobs = blobs.to_vec();
        Box::pin(async move {
            s3_delete_blobs_batch(&self.client, &self.store_name, &self.store_config, &blobs).await
        })
    }
}

impl BlobStoreAdmin for S3BlobStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, AppError>> {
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
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, AppError>> {
        let blobs = blobs.to_vec();
        Box::pin(async move {
            s3_delete_blobs_batch(&self.client, &self.store_name, &self.store_config, &blobs).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use lifecontext_core::config::{
        DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
        FilesConfig, GenerationConfig, RecipientPolicy, S3Credentials, S3SseMode, S3StoreConfig,
        StoreEncryptionConfig,
    };
    use lifecontext_core::validated::{AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId};

    use super::*;
    use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
    use crate::mock_s3::MockS3Server;

    async fn setup_s3_store(
        upload_cutoff_bytes: u64,
        chunks_per_part: u32,
        min_mock_part_bytes: usize,
    ) -> Result<(MockS3Server, S3BlobStore)> {
        let mock =
            MockS3Server::start_with_min_part_bytes("lifecontext-blobs", min_mock_part_bytes)
                .await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;

        let store_name = StoreName::try_new("myb2")?;
        let store_cfg = S3StoreConfig {
            endpoint: mock.endpoint(),
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new(mock.bucket())?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: true,
            upload_cutoff_bytes: Some(upload_cutoff_bytes),
            chunks_per_part: Some(chunks_per_part),
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse: S3SseMode::None,
            request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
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
            access_key_id: SecretString::from("AKIA_TEST".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET_TEST".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };

        // Upload gen-1.age into mock S3 before opening store
        let gen_key = store_cfg.gen_key_object_key(1);
        mock.put_raw_object(&gen_key, env_ct);

        let files_cfg = FilesConfig::default();
        let identities_raw = SecretString::from(pq_id.to_string().expose_secret().to_string());
        let store =
            S3BlobStore::open(store_name, store_cfg, &files_cfg, &creds, &identities_raw).await?;
        Ok((mock, store))
    }

    #[tokio::test]
    async fn s3_blob_store_small_single_shot_fast_path_range_stat_and_admin() -> Result<()> {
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
            bail!("expected StoreV1 BlobRef");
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

        // verify_blob headers-only and full
        let hdr_rep = store
            .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
            .await?;
        assert!(!hdr_rep.full_payload_verified);
        assert_eq!(hdr_rep.gen_id, 1);
        let full_rep = store
            .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
            .await?;
        assert!(full_rep.full_payload_verified);

        // list_page strictly scoped to blobs/ (never includes keys/gen-1.age!)
        let page = store.list_page(None, 100).await?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].blob_ref, put.blob_ref);
        assert!(page.next_cursor.is_none());

        // delete_batch deletes blob and never touches keys/gen-1.age
        let del = store
            .delete_batch(std::slice::from_ref(&put.blob_ref))
            .await?;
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
            bail!("expected StoreV1");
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
        assert!(matches!(err, AppError::PayloadTooLarge(_)));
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
        let reopen = S3BlobStore::open(
            store.store_name().clone(),
            store.store_config().clone(),
            &FilesConfig::default(),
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
            bail!("expected StoreV1");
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
        assert!(matches!(err_200, AppError::Internal(_)));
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
        assert!(matches!(err_trunc, AppError::Internal(_)));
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
            endpoint: mock.endpoint(),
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
            request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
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
        let store = S3BlobStore::open(
            store_name.clone(),
            store_cfg.clone(),
            &FilesConfig::default(),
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
            bail!("expected StoreV1");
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
        assert!(matches!(missing_err, AppError::BadRequest(_)));

        // LegacyReadOnly store rejects put_with_gen.
        let mut ro_cfg = store_cfg;
        ro_cfg.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly;
        let ro_store = S3BlobStore::open(
            store_name,
            ro_cfg,
            &FilesConfig::default(),
            &creds,
            &ids_raw,
        )
        .await?;
        let ro_err = ro_store
            .put_with_gen(Box::pin(Cursor::new(payload)), 1024 * 1024, 2)
            .await
            .err()
            .context("LegacyReadOnly store must reject put_with_gen")?;
        assert!(matches!(ro_err, AppError::Forbidden(_)));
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
                bail!("expected StoreV1");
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
