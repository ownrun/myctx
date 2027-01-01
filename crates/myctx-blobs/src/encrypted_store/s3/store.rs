//! Encrypted files in S3.

use std::io::Cursor;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Context as _;
use bytes::Bytes;
use myctx_age_keys::AgeIdentities;
use myctx_file_encryption::{
    AuthenticatedLcb2Footer, EncryptedFileInfo, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    Lcb2Encryptor, Lcb2RangePlan, StoreKeys, VerifiedKey, build_lcb2_decrypt_stream,
    decrypt_lcb2_bytes, encrypt_lcb2_bytes, lcb2_ciphertext_len, open_lcb2_footer,
};
use myctx_s3::{ByteRange, ETag, MultipartObjectWriter, PutCondition, S3Client, S3Error};
use myctx_types::blob::{BlobError, BlobPutResult, BlobRef, BoxFuture};
use myctx_types::{BlobId, Sha256Hex, StoreName};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::blob_store::{BlobRangeStream, BlobStore, READ_BUFFER_BYTES, add_within_limit};
use crate::encrypted_store::key_files::{OpenStoreError, S3KeyFiles, open_store_keys};
use crate::encrypted_store::s3::gc::S3EncryptedGcStore;
use crate::options::{S3Credentials, S3StoreOptions};

/// Application-encrypted (`age 0.13` PQ + `LCB2`) S3-compatible blob store.
#[derive(Clone, Debug)]
pub struct S3EncryptedBlobStore {
    store_name: StoreName,
    options: S3StoreOptions,
    client: S3Client,
    keys: Arc<StoreKeys>,
}

impl S3EncryptedBlobStore {
    /// Open an encrypted S3 store: eagerly fetch, decrypt, and commitment-verify EVERY generation
    /// in `options.encryption.generations`, and do not keep the private keys.
    pub async fn open(
        store_name: StoreName,
        options: S3StoreOptions,
        credentials: &S3Credentials,
        identities: &AgeIdentities,
    ) -> Result<Self, OpenStoreError> {
        let client = S3Client::new(&options.location.connection, credentials)?;
        let key_files = S3KeyFiles::new(client.clone(), options.location.clone());
        let keys = open_store_keys(&options.encryption, &key_files, identities).await?;

        Ok(Self {
            store_name,
            options,
            client,
            keys,
        })
    }

    pub(crate) fn key_files(&self) -> S3KeyFiles {
        S3KeyFiles::new(self.client.clone(), self.options.location.clone())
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

    pub(crate) fn keys(&self) -> &Arc<StoreKeys> {
        &self.keys
    }

    /// For deleting files and unfinished uploads. It cannot read any file.
    pub fn gc_store(&self) -> S3EncryptedGcStore {
        S3EncryptedGcStore::from_client(
            self.store_name.clone(),
            self.options.location.clone(),
            self.client.clone(),
        )
    }

    /// Verify a single S3 blob's 160-byte EOF footer (and optionally every encrypted record +
    /// whole-object SHA-256) in a single pass without redundant footer re-fetches.
    pub async fn verify_blob(
        &self,
        blob_id: BlobId,
        expected_size: Option<u64>,
        expected_sha256: Option<&Sha256Hex>,
        footer_only: bool,
    ) -> Result<EncryptedFileInfo, BlobError> {
        let (footer, footer_etag) = self
            .fetch_authenticated_footer(blob_id, expected_size, expected_sha256)
            .await?;

        let info = footer
            .info()
            .with_context(|| self.failed_checking(blob_id))?;
        if !footer_only {
            let plan = footer
                .plan_range(0, None)
                .with_context(|| self.failed_checking(blob_id))?;
            let mut contents = self.open_contents(&footer, &footer_etag, plan).await?;
            // Reading to the end checks every record and the hash of the contents.
            tokio::io::copy(&mut contents, &mut tokio::io::sink())
                .await
                .with_context(|| self.failed_checking(blob_id))?;
        }
        Ok(info)
    }

    fn failed_checking(&self, blob_id: BlobId) -> String {
        format!(
            "failed checking blob {blob_id} of store {}",
            self.store_name
        )
    }

    async fn fetch_authenticated_footer(
        &self,
        blob_id: BlobId,
        expected_size: Option<u64>,
        expected_sha256: Option<&Sha256Hex>,
    ) -> Result<(AuthenticatedLcb2Footer, ETag), BlobError> {
        let key = self.options.location.blob_object_key(blob_id);
        let range = match expected_size {
            Some(size) => {
                let total = lcb2_ciphertext_len(size)
                    .with_context(|| format!("no encrypted file can have {size} bytes"))?;
                ByteRange::last_of(LCB2_FOOTER_BYTES, total)
            }
            None => ByteRange::Last(LCB2_FOOTER_BYTES),
        };

        let (resp, total_ct_len) = match self.client.get_range(&key, range, None).await {
            Ok(found) => found,
            Err(S3Error::NotFound { .. }) => {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            }
            Err(err) => {
                // 416 / 412 / 200-on-Range / transport on footer -> 500 integrity error
                return Err(BlobError::Internal(
                    anyhow::Error::from(err)
                        .context(format!("S3 EOF footer fetch failed for {key}")),
                ));
            }
        };

        let footer_etag = resp.etag.clone().ok_or_else(|| {
            BlobError::Internal(anyhow::anyhow!(
                "S3 EOF footer response missing ETag for {key}"
            ))
        })?;
        let footer_bytes = resp
            .into_bytes_bounded(LCB2_FOOTER_BYTES as usize)
            .await
            .with_context(|| format!("failed reading S3 EOF footer bytes for {key}"))?;

        let footer = open_lcb2_footer(
            &footer_bytes,
            &self.keys,
            blob_id,
            total_ct_len,
            expected_size,
            expected_sha256,
        )
        .with_context(|| self.failed_checking(blob_id))?;

        Ok((footer, footer_etag))
    }

    /// The decrypted bytes of `plan`, if the object is still the one whose footer was opened.
    async fn open_contents(
        &self,
        footer: &AuthenticatedLcb2Footer,
        footer_etag: &ETag,
        plan: Lcb2RangePlan,
    ) -> Result<Pin<Box<dyn AsyncRead + Send>>, BlobError> {
        let blob_id = footer.header().blob_id;
        let key = self.options.location.blob_object_key(blob_id);
        let range = ByteRange::Span {
            first: plan.ct_start,
            last: plan.ct_end,
            total: plan.total_ct_len,
        };
        let (resp, _) = match self.client.get_range(&key, range, Some(footer_etag)).await {
            Ok(found) => found,
            Err(S3Error::NotFound { .. }) => {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            }
            Err(err) => {
                return Err(BlobError::Internal(
                    anyhow::Error::from(err)
                        .context(format!("S3 payload Range GET failed for {key}")),
                ));
            }
        };

        Ok(
            build_lcb2_decrypt_stream(resp.into_async_read(), footer, plan)
                .await
                .with_context(|| self.failed_checking(blob_id))?,
        )
    }

    /// Encrypts the file with the active key. It gets a new ID and a key of its own.
    async fn encrypt_and_store(
        &self,
        mut reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> Result<BlobPutResult, BlobError> {
        let encryption_key = self
            .keys
            .key_for_writing(&self.store_name, self.options.encryption.recipient_policy)?;
        let blob_id = BlobId::now_v7();
        let cutoff_usize = usize::try_from(self.options.upload_cutoff_bytes).unwrap_or(usize::MAX);
        let mut buf = Vec::new();
        let mut scratch = vec![0u8; READ_BUFFER_BYTES];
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
            add_within_limit(buf.len() as u64, n, max_bytes)?;
            buf.extend_from_slice(&scratch[..n]);
        }

        if hit_eof && (buf.len() as u64) <= self.options.upload_cutoff_bytes {
            let key = self.options.location.blob_object_key(blob_id);
            let (ct, summary) = encrypt_lcb2_bytes(&buf, &encryption_key, blob_id)
                .context("LCB2 encryption failed")?;
            self.options.check_object_size(ct.len() as u64)?;

            // The key is new, so a repeated request can only replace the same bytes.
            self.client
                .put_object(&key, Bytes::from(ct), PutCondition::Always)
                .await
                .with_context(|| format!("S3 PutObject failed for {key}"))?;

            return Ok(BlobPutResult {
                blob_ref: BlobRef::StoreV1 {
                    store: self.store_name.clone(),
                    blob_id,
                },
                sha256_hex: summary.plaintext_sha256_hex,
                size_bytes: summary.plaintext_len,
            });
        }

        self.put_multipart_streaming(reader, buf, max_bytes, blob_id, encryption_key)
            .await
    }

    async fn put_multipart_streaming(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        pending: Vec<u8>,
        max_bytes: u64,
        blob_id: BlobId,
        encryption_key: VerifiedKey,
    ) -> Result<BlobPutResult, BlobError> {
        let key = self.options.location.blob_object_key(blob_id);
        let chunks_per_part = self.options.chunks_per_part_for(max_bytes)?;
        let part_ct_target = (u64::from(chunks_per_part) * LCB2_FULL_RECORD_BYTES) as usize;

        let part_bytes = NonZeroUsize::new(part_ct_target).context("a part without chunks")?;
        let mut parts = MultipartObjectWriter::start(self.client.clone(), key, part_bytes)
            .await
            .map_err(anyhow::Error::from)?;
        let encrypted = async {
            let mut encryptor = Lcb2Encryptor::new(encryption_key, blob_id)
                .context("cannot start an encrypted file")?;
            let mut size = 0;
            parts
                .buffer()
                .reserve(part_ct_target + LCB2_FULL_RECORD_BYTES as usize);
            let mut read_scratch = vec![0u8; READ_BUFFER_BYTES];

            let mut combined = Cursor::new(pending).chain(reader);
            loop {
                let n = combined
                    .read(&mut read_scratch)
                    .await
                    .map_err(BlobError::Io)?;
                if n == 0 {
                    break;
                }
                size = add_within_limit(size, n, max_bytes)?;
                encryptor
                    .push(&read_scratch[..n], parts.buffer())
                    .context("LCB2 record encryption failed")?;
                parts.send_full_parts().await.map_err(anyhow::Error::from)?;
            }
            let summary = encryptor
                .finish(parts.buffer())
                .context("sealing the end of the LCB2 file failed")?;
            Ok::<_, BlobError>(summary)
        }
        .await;

        let summary = match encrypted {
            Ok(summary) => summary,
            Err(err) => {
                parts.abort().await;
                return Err(err);
            }
        };
        parts.finish().await.map_err(anyhow::Error::from)?;
        Ok(BlobPutResult {
            blob_ref: BlobRef::StoreV1 {
                store: self.store_name.clone(),
                blob_id,
            },
            sha256_hex: summary.plaintext_sha256_hex,
            size_bytes: summary.plaintext_len,
        })
    }
}

impl BlobStore for S3EncryptedBlobStore {
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        Box::pin(self.encrypt_and_store(reader, max_bytes))
    }

    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_size: Option<u64>,
        expected_sha256: &Sha256Hex,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        let blob_ref = blob_ref.clone();
        let expected_sha256 = expected_sha256.clone();
        Box::pin(async move {
            let blob_id = blob_ref.blob_id_in(&self.store_name)?;

            // A small file is read whole with one request.
            if start == 0
                && let Some(exp_pt_len) = expected_size
                && exp_pt_len <= self.options.upload_cutoff_bytes
                && (end_inclusive.is_none()
                    || (exp_pt_len > 0 && end_inclusive == Some(exp_pt_len - 1)))
            {
                let key = self.options.location.blob_object_key(blob_id);
                let max_ct = lcb2_ciphertext_len(self.options.upload_cutoff_bytes)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(usize::MAX);
                let resp = match self.client.get_object(&key).await {
                    Ok(r) => r,
                    Err(S3Error::NotFound { .. }) => {
                        return Err(BlobError::NotFound("Blob not found.".to_string()));
                    }
                    Err(err) => {
                        return Err(BlobError::Internal(
                            anyhow::Error::from(err)
                                .context(format!("S3 single-trip GET failed for {key}")),
                        ));
                    }
                };
                let ct = resp
                    .into_bytes_bounded(max_ct)
                    .await
                    .with_context(|| format!("S3 single-trip GET read failed for {key}"))?;
                let contents = decrypt_lcb2_bytes(
                    &ct,
                    &self.keys,
                    blob_id,
                    Some(exp_pt_len),
                    Some(&expected_sha256),
                )
                .with_context(|| self.failed_checking(blob_id))?;
                return Ok(BlobRangeStream {
                    total_size: contents.len() as u64,
                    reader: Box::pin(Cursor::new(contents)),
                });
            }

            let (footer, footer_etag) = self
                .fetch_authenticated_footer(blob_id, expected_size, Some(&expected_sha256))
                .await?;
            let plan = footer
                .plan_range(start, end_inclusive)
                .map_err(|e| BlobError::BadRequest(format!("Invalid byte range: {e}")))?;

            Ok(BlobRangeStream {
                reader: self.open_contents(&footer, &footer_etag, plan).await?,
                total_size: footer.header().plaintext_len,
            })
        })
    }

    fn size(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = blob_ref.blob_id_in(&self.store_name)?;
            match self.fetch_authenticated_footer(blob_id, None, None).await {
                Ok((footer, ..)) => Ok(Some(footer.header().plaintext_len)),
                Err(BlobError::NotFound(_)) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = blob_ref.blob_id_in(&self.store_name)?;
            let key = self.options.location.blob_object_key(blob_id);
            let exists = self
                .client
                .head_object(&key)
                .await
                .context("S3 HeadObject failed")?
                .is_some();
            if !exists {
                return Ok(false);
            }
            self.client
                .delete_object(&key)
                .await
                .context("S3 DeleteObject failed")?;
            Ok(true)
        })
    }
}
