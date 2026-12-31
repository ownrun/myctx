//! Lists and deletes encrypted files and unfinished uploads in S3, without the keys. The caller decides which.

use std::collections::HashMap;

use anyhow::Context as _;
use myctx_s3::{S3Client, S3Error};
use myctx_types::blob::{BlobError, BlobRef, BoxFuture};
use myctx_types::{BlobId, StoreName};

use crate::blob_store::BlobStoreGc;
use crate::blob_store::{BlobDeleteBatchResult, BlobListEntry, BlobListPage};
use crate::options::{S3Credentials, S3Location};

/// Why what is left of an upload was not deleted.
#[derive(Debug, thiserror::Error)]
pub enum UploadCleanupError {
    /// Nothing was sent to S3.
    #[error("S3 key {key} does not belong to a file of this store")]
    OtherObject { key: String },
    #[error(transparent)]
    S3(#[from] S3Error),
}

/// Lists and deletes files of a store in S3. It has no key of the store, and never touches the key files in
/// `<prefix>/keys/`.
#[derive(Clone, Debug)]
pub struct S3EncryptedGcStore {
    store_name: StoreName,
    location: S3Location,
    client: S3Client,
}

impl S3EncryptedGcStore {
    /// Needs no private key.
    pub fn open(
        store_name: StoreName,
        location: S3Location,
        credentials: &S3Credentials,
    ) -> Result<Self, S3Error> {
        let client = S3Client::new(&location.connection, credentials)?;
        Ok(Self {
            store_name,
            location,
            client,
        })
    }

    /// Construct a GC handle from an already-initialized [`S3Client`].
    pub(super) fn from_client(
        store_name: StoreName,
        location: S3Location,
        client: S3Client,
    ) -> Self {
        Self {
            store_name,
            location,
            client,
        }
    }

    /// The file that `key` belongs to. `None` for all other keys, such as those in `<prefix>/keys/`.
    fn blob_id_of_key(&self, key: &str) -> Option<BlobId> {
        let blob_id = BlobId::parse_canonical(key.rsplit('/').next()?).ok()?;
        (self.location.blob_object_key(blob_id) == key).then_some(blob_id)
    }

    /// `key`, if it is the key of a file of this store.
    fn own_object_key<'a>(&self, key: &'a str) -> Result<&'a str, UploadCleanupError> {
        self.blob_id_of_key(key)
            .map(|_own| key)
            .ok_or_else(|| UploadCleanupError::OtherObject {
                key: key.to_string(),
            })
    }
}

/// Cleaning up needs no key of the store. Both refuse an `s3_key` that is not of a file of this store.
impl S3EncryptedGcStore {
    /// Drop an unfinished upload and its parts. Succeeds if S3 no longer knows it.
    pub async fn abort_upload(
        &self,
        s3_key: &str,
        s3_upload_id: &str,
    ) -> Result<(), UploadCleanupError> {
        let key = self.own_object_key(s3_key)?;
        Ok(self
            .client
            .abort_multipart_upload(key, s3_upload_id)
            .await?)
    }

    /// Delete the object of an upload. The caller must know that nothing refers to it.
    pub async fn delete_uploaded_object(&self, s3_key: &str) -> Result<(), UploadCleanupError> {
        Ok(self
            .client
            .delete_object(self.own_object_key(s3_key)?)
            .await?)
    }
}

impl BlobStoreGc for S3EncryptedGcStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let cursor = cursor.map(str::to_string);
        Box::pin(async move {
            // Never lists `<prefix>/keys/`.
            let prefix = format!("{}/", self.location.prefix.join_key("blobs"));
            let page = self
                .client
                .list_objects_v2(&prefix, cursor.as_deref(), limit)
                .await
                .context("S3 ListObjectsV2 failed")?;
            let entries = page
                .objects
                .into_iter()
                .filter_map(|obj| {
                    Some(BlobListEntry {
                        blob_ref: BlobRef::StoreV1 {
                            store: self.store_name.clone(),
                            blob_id: self.blob_id_of_key(&obj.key)?,
                        },
                        key: obj.key,
                        size_bytes: obj.size,
                        modified_at: Some(obj.last_modified),
                    })
                })
                .collect();
            Ok(BlobListPage {
                entries,
                next_cursor: page.next_continuation_token,
            })
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs: Vec<BlobRef> = blobs.iter().map(|b| b.blob_ref.clone()).collect();
        Box::pin(async move {
            let mut key_to_ref: HashMap<String, BlobRef> = HashMap::with_capacity(blobs.len());
            let mut keys: Vec<String> = Vec::with_capacity(blobs.len());
            blobs.iter().try_for_each(|b| {
                let blob_id = b.blob_id_in(&self.store_name)?;
                let key = self.location.blob_object_key(blob_id);
                if key_to_ref.insert(key.clone(), b.clone()).is_none() {
                    keys.push(key);
                }
                Ok::<_, BlobError>(())
            })?;

            let mut out = BlobDeleteBatchResult::default();
            for chunk in keys.chunks(self.client.limits().max_deletions.get()) {
                let res = self
                    .client
                    .delete_objects(chunk)
                    .await
                    .context("S3 DeleteObjects failed")?;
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
        })
    }
}
