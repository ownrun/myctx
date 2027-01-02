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
    #[error(transparent)]
    Maintenance(#[from] anyhow::Error),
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
        self.remove(
            key,
            Some(s3_upload_id),
            self.client.abort_multipart_upload(key, s3_upload_id),
        )
        .await
    }

    pub async fn delete_uploaded_object(&self, key: &str) -> Result<(), UploadCleanupError> {
        self.remove(
            key,
            None,
            self.client.delete_object(self.own_object_key(key)?),
        )
        .await
    }

    async fn remove(
        &self,
        key: &str,
        upload: Option<&str>,
        send: impl Future<Output = Result<(), S3Error>>,
    ) -> Result<(), UploadCleanupError> {
        let req = crate::gc::Request::start(
            crate::gc::journal(),
            serde_json::json!({(key):{
                "upload_id":upload,
                "endpoint":self.location.connection.endpoint.as_str(),
                "bucket":self.location.connection.bucket.as_str()
            }}),
        )
        .await?;
        let answer = tokio::time::timeout(std::time::Duration::from_secs(90), send)
            .await
            .context("S3 removal timed out. Run myctx db maintenance status")?;
        if answer.is_ok() || answer.as_ref().is_err_and(refused) {
            req.finish(vec![key.to_owned()]).await?;
        }
        Ok(answer?)
    }
}

fn refused(error: &S3Error) -> bool {
    error.definitely_not_executed()
        || matches!(
            error,
            S3Error::Signing(_)
                | S3Error::WriteXml(_)
                | S3Error::PreconditionFailed { .. }
                | S3Error::HttpStatus {
                    status: 400..=499,
                    code: Some(_),
                    ..
                }
        )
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
                        stored_size_bytes: obj.size,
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
            let mut left: HashMap<String, BlobRef> = HashMap::with_capacity(blobs.len());
            let mut keys: Vec<String> = Vec::with_capacity(blobs.len());
            blobs.iter().try_for_each(|b| {
                let blob_id = b.blob_id_in(&self.store_name)?;
                let key = self.location.blob_object_key(blob_id);
                if left.insert(key.clone(), b.clone()).is_none() {
                    keys.push(key);
                }
                Ok::<_, BlobError>(())
            })?;

            let mut out = BlobDeleteBatchResult::default();
            for chunk in keys.chunks(self.location.connection.limits.max_deletions.get()) {
                let targets = chunk
                    .iter()
                    .map(|key| {
                        (
                            key.clone(),
                            serde_json::json!({
                                "uri":left.get(key).map(BlobRef::to_uri),
                                "endpoint":self.location.connection.endpoint.as_str(),
                                "bucket":self.location.connection.bucket.as_str()
                            }),
                        )
                    })
                    .collect();
                let request = crate::gc::Request::start(
                    crate::gc::journal(),
                    serde_json::Value::Object(targets),
                )
                .await?;
                let result = tokio::time::timeout(
                    std::time::Duration::from_secs(90),
                    self.client.delete_objects(chunk),
                )
                .await
                .context("S3 DeleteObjects timed out. Run myctx db maintenance status")?;
                if let Err(err) = &result
                    && refused(err)
                {
                    request.finish(chunk.to_vec()).await?;
                    return Err(anyhow::anyhow!("S3 DeleteObjects refused: {err}").into());
                }
                let answer = result.context("S3 DeleteObjects failed")?;
                let mut settled = Vec::new();
                chunk.iter().for_each(|key| {
                    let deleted = answer.deleted.contains(key);
                    let rejected = answer.errors.iter().find(|err| &err.key == key);
                    if deleted == rejected.is_some() {
                        return;
                    }
                    let Some(address) = left.remove(key) else {
                        return;
                    };
                    if let Some(err) = rejected {
                        out.failed
                            .push((address, format!("{}: {}", err.code, err.message)));
                    } else {
                        out.deleted.push(address);
                    }
                    settled.push(key.clone());
                });
                let missing = settled.len() != chunk.len();
                request.finish(settled).await?;
                if missing {
                    out.failed.extend(keys.iter().filter_map(|key| {
                        Some((
                            left.remove(key)?,
                            "key omitted from S3 DeleteObjects response".into(),
                        ))
                    }));
                    break;
                }
            }
            Ok(out)
        })
    }
}
