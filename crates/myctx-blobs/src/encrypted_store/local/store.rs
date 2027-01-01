//! Encrypted files in a folder.

use std::io::{Cursor, Read as _, Seek as _, SeekFrom};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Context as _;
use myctx_age_keys::AgeIdentities;
use myctx_file_encryption::{
    AuthenticatedLcb2Footer, EncryptedFileInfo, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    Lcb2Encryptor, Lcb2RangePlan, StoreKeys, build_lcb2_decrypt_stream, open_lcb2_footer,
};
use myctx_pinned_dir::{DirError, OtherModes, PinnedDir};
use myctx_types::blob::{BlobError, BlobPutResult, BlobRef, BoxFuture};
use myctx_types::{BlobId, Sha256Hex, StoreName};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};

use crate::blob_store::{BlobRangeStream, BlobStore, READ_BUFFER_BYTES, add_within_limit};
use crate::encrypted_store::key_files::{LocalKeyFiles, OpenStoreError, open_store_keys};
use crate::encrypted_store::local::gc::delete_local_encrypted_blob_sync;
use crate::encrypted_store::local::marker::{
    LocalStoreMarker, open_store_folder, open_verified_local_root, read_and_validate_marker,
};
use crate::local_folder::layout::LocalStoreError;
use crate::options::LocalEncryptedOptions;

/// Application-encrypted (`age 0.13` PQ + `LCB2`) local filesystem blob store.
#[derive(Clone, Debug)]
pub struct LocalEncryptedBlobStore {
    store_name: StoreName,
    options: LocalEncryptedOptions,
    root_dir: PinnedDir,
    blobs_dir: PinnedDir,
    tmp_dir: PinnedDir,
    keys_dir: PinnedDir,
    marker: LocalStoreMarker,
    keys: Arc<StoreKeys>,
}

impl LocalEncryptedBlobStore {
    /// Open an already-initialized encrypted local store (NEVER auto-initializes or sweeps `.tmp/`).
    ///
    /// - Fails closed before any mutation if `sha256` exists, if `<blob_dir>` is missing/symlink/
    ///   permissive, or if `.myctx-store` is missing or has a mismatched `store_id`.
    /// - Eagerly decrypts and constant-time commitment-verifies every generation in
    ///   `options.encryption.generations`, and does not keep the private keys.
    pub async fn open(
        store_name: StoreName,
        options: LocalEncryptedOptions,
        identities: &AgeIdentities,
    ) -> Result<Self, OpenStoreError> {
        let (root_dir, marker) = open_verified_local_root(
            &options.blob_dir,
            &store_name,
            options.encryption.store_id,
            false,
        )?;
        if marker.initial_store_name != store_name {
            tracing::warn!(
                store = %store_name,
                initial_store_name = %marker.initial_store_name,
                store_id = %marker.store_id,
                root = %root_dir.path().display(),
                "encrypted local store marker initial_store_name differs from configured store name \
                 (store_id matches; destructive gc-blobs will fail closed until names align)"
            );
        }
        let keys_dir = open_store_folder(&root_dir, &store_name, "keys")?;
        let blobs_dir = open_store_folder(&root_dir, &store_name, "blobs")?;
        let tmp_dir = open_store_folder(&root_dir, &store_name, ".tmp")?;

        let key_files = LocalKeyFiles::new(keys_dir.clone());
        let keys = open_store_keys(&options.encryption, &key_files, identities).await?;

        Ok(Self {
            store_name,
            options,
            root_dir,
            blobs_dir,
            tmp_dir,
            keys_dir,
            marker,
            keys,
        })
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn options(&self) -> &LocalEncryptedOptions {
        &self.options
    }

    pub(crate) fn root(&self) -> &Path {
        self.root_dir.path()
    }

    pub(crate) fn marker(&self) -> &LocalStoreMarker {
        &self.marker
    }

    pub(crate) fn key_files(&self) -> LocalKeyFiles {
        LocalKeyFiles::new(self.keys_dir.clone())
    }

    /// Mount-aware readiness check for `/readyz`: re-stats `<blob_dir>` to assert
    /// `(st_dev, st_ino)` matches the pinned boot descriptor and confirms `.myctx-store` is
    /// still readable with matching `store_id`.
    pub(crate) fn verify_health(&self) -> Result<(), LocalStoreError> {
        self.root_dir.refuse_replaced()?;
        let _ = read_and_validate_marker(
            &self.root_dir,
            self.marker.store_id,
            &self.store_name,
            false,
        )?;
        Ok(())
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
        let blob_name = blob_id.to_string();
        let part_name = format!("{blob_name}.part");

        let tmp_dir = self.tmp_dir.clone();
        let new_file = tokio::task::spawn_blocking(move || tmp_dir.create_new_file(part_name))
            .await
            .context("create staging file task failed")?
            .map_err(anyhow::Error::from)?;

        let mut async_file =
            tokio::fs::File::from_std(new_file.file().try_clone().map_err(BlobError::Io)?);
        let mut encryptor = Lcb2Encryptor::new(encryption_key, blob_id)
            .context("cannot start an encrypted file")?;
        let mut contents = vec![0u8; READ_BUFFER_BYTES];
        let mut records = Vec::with_capacity((LCB2_FULL_RECORD_BYTES + LCB2_FOOTER_BYTES) as usize);
        let mut size = 0;
        loop {
            let n = reader.read(&mut contents).await.map_err(BlobError::Io)?;
            if n == 0 {
                break;
            }
            size = add_within_limit(size, n, max_bytes)?;
            encryptor
                .push(&contents[..n], &mut records)
                .context("LCB2 record encryption failed")?;
            async_file
                .write_all(&records)
                .await
                .map_err(BlobError::Io)?;
            records.clear();
        }
        let summary = encryptor
            .finish(&mut records)
            .context("sealing the end of the LCB2 file failed")?;
        async_file
            .write_all(&records)
            .await
            .map_err(BlobError::Io)?;
        async_file.flush().await.map_err(BlobError::Io)?;
        // Waits until the last bytes are written.
        drop(async_file.into_std().await);

        let (hh, jj) = blob_id.shard_components();
        let blobs_dir = self.blobs_dir.clone();
        tokio::task::spawn_blocking(move || {
            let shard = blobs_dir
                .ensure_child_dir_0700(&hh)?
                .ensure_child_dir_0700(&jj)?;
            new_file.publish(&shard, &blob_name)
        })
        .await
        .context("publish blob task failed")?
        .with_context(|| format!("cannot save blob {blob_id} of store {}", self.store_name))?;

        Ok(BlobPutResult {
            blob_ref: BlobRef::StoreV1 {
                store: self.store_name.clone(),
                blob_id,
            },
            sha256_hex: summary.plaintext_sha256_hex,
            size_bytes: summary.plaintext_len,
        })
    }

    /// Open a single pinned file descriptor for `blobs/<hh>/<jj>/<uuidv7>`, read and authenticate
    /// its 160-byte EOF footer, and return the STILL-OPEN file descriptor alongside the footer.
    async fn open_pinned_blob_and_footer(
        &self,
        blob_id: BlobId,
        expected_size: Option<u64>,
        expected_sha256: Option<&Sha256Hex>,
    ) -> Result<(std::fs::File, AuthenticatedLcb2Footer), BlobError> {
        let blobs_dir = self.blobs_dir.clone();
        let keys = self.keys.clone();
        let store_name = self.store_name.clone();
        let expected_sha256 = expected_sha256.cloned();

        tokio::task::spawn_blocking(move || {
            let (hh, jj) = blob_id.shard_components();
            let Some(hh_dir) = blobs_dir
                .open_child_dir_optional(&hh, OtherModes::Refused)
                .map_err(anyhow::Error::from)?
            else {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            };
            let Some(jj_dir) = hh_dir
                .open_child_dir_optional(&jj, OtherModes::Refused)
                .map_err(anyhow::Error::from)?
            else {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            };

            let blob_name = blob_id.to_string();
            let (mut file, metadata) = match jj_dir.open_regular_file_readonly(&blob_name) {
                Ok(Some(found)) => found,
                Ok(None) => return Err(BlobError::NotFound("Blob not found.".to_string())),
                Err(DirError::NotRegularFile(_)) => {
                    return Err(BlobError::Forbidden(
                        "Invalid blob storage entry.".to_string(),
                    ));
                }
                Err(e) => {
                    return Err(anyhow::Error::from(e)
                        .context(format!("cannot open blob {blob_id} of store {store_name}"))
                        .into());
                }
            };

            let total_ct_len = metadata.len();
            if total_ct_len < LCB2_FOOTER_BYTES {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "local encrypted blob {blob_id} truncated ({total_ct_len} < {LCB2_FOOTER_BYTES} bytes)"
                )));
            }

            file.seek(SeekFrom::Start(total_ct_len - LCB2_FOOTER_BYTES))
                .map_err(BlobError::Io)?;
            let mut footer_bytes = [0u8; LCB2_FOOTER_BYTES as usize];
            file.read_exact(&mut footer_bytes).map_err(BlobError::Io)?;

            let footer = open_lcb2_footer(
                &footer_bytes,
                &keys,
                blob_id,
                total_ct_len,
                expected_size,
                expected_sha256.as_ref(),
            )
            .with_context(|| format!("failed checking blob {blob_id} of store {store_name}"))?;

            Ok((file, footer))
        })
        .await
        .context("open blob task failed")?
    }

    /// Verify a single local encrypted `LCB2` blob's 160-byte EOF footer (and optionally every
    /// encrypted record + whole-object SHA-256) using a single pinned file descriptor.
    pub async fn verify_blob(
        &self,
        blob_id: BlobId,
        expected_size: Option<u64>,
        expected_sha256: Option<&Sha256Hex>,
        footer_only: bool,
    ) -> Result<EncryptedFileInfo, BlobError> {
        let (std_file, footer) = self
            .open_pinned_blob_and_footer(blob_id, expected_size, expected_sha256)
            .await?;

        let info = footer
            .info()
            .with_context(|| self.failed_checking(blob_id))?;
        if !footer_only {
            let plan = footer
                .plan_range(0, None)
                .with_context(|| self.failed_checking(blob_id))?;
            let mut contents = self.open_contents(std_file, &footer, plan).await?;
            // Reading to the end checks every record and the hash of the contents.
            tokio::io::copy(&mut contents, &mut tokio::io::sink())
                .await
                .with_context(|| self.failed_checking(blob_id))?;
        }
        Ok(info)
    }

    /// The decrypted bytes of `plan`, from the file whose footer was opened.
    async fn open_contents(
        &self,
        file: std::fs::File,
        footer: &AuthenticatedLcb2Footer,
        plan: Lcb2RangePlan,
    ) -> Result<Pin<Box<dyn AsyncRead + Send>>, BlobError> {
        let mut file = tokio::fs::File::from_std(file);
        file.seek(SeekFrom::Start(plan.ct_start))
            .await
            .map_err(BlobError::Io)?;
        let records = Box::pin(file.take(plan.expected_payload_bytes()));
        Ok(build_lcb2_decrypt_stream(records, footer, plan)
            .await
            .with_context(|| self.failed_checking(footer.header().blob_id))?)
    }

    fn failed_checking(&self, blob_id: BlobId) -> String {
        format!(
            "failed checking blob {blob_id} of store {}",
            self.store_name
        )
    }
}

impl BlobStore for LocalEncryptedBlobStore {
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
            let (std_file, footer) = self
                .open_pinned_blob_and_footer(blob_id, expected_size, Some(&expected_sha256))
                .await?;

            let plan = footer
                .plan_range(start, end_inclusive)
                .map_err(|e| BlobError::BadRequest(format!("Invalid byte range: {e}")))?;

            let total_size = footer.header().plaintext_len;
            let mut reader = self.open_contents(std_file, &footer, plan).await?;
            // A small file is checked completely before the caller gets any of it.
            if plan.is_whole_file() && total_size <= self.options.max_bytes_in_memory {
                let mut contents = Vec::with_capacity(total_size as usize);
                reader
                    .read_to_end(&mut contents)
                    .await
                    .with_context(|| self.failed_checking(blob_id))?;
                reader = Box::pin(Cursor::new(contents));
            }
            Ok(BlobRangeStream { reader, total_size })
        })
    }

    fn size(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = blob_ref.blob_id_in(&self.store_name)?;
            match self.open_pinned_blob_and_footer(blob_id, None, None).await {
                Ok((_, footer)) => Ok(Some(footer.header().plaintext_len)),
                Err(BlobError::NotFound(_)) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = blob_ref.blob_id_in(&self.store_name)?;
            let blobs_dir = self.blobs_dir.clone();
            tokio::task::spawn_blocking(move || {
                delete_local_encrypted_blob_sync(&blobs_dir, blob_id)
            })
            .await
            .context("delete blob task failed")?
        })
    }
}
