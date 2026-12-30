use std::pin::Pin;
use std::sync::Arc;

use myctx_age_keys::AgeIdentities;
use myctx_types::blob::{BlobError, BlobPutResult, BlobRef, BoxFuture};
use myctx_types::{BlobId, StoreId, StoreName};
use tokio::io::AsyncRead;

use crate::blob_store::{BlobRangeStream, BlobStore};
use crate::crypto::VerifiedBlobReport;
use crate::key_files::{KeyEnvelopeBackend as _, KeyStoreError, OpenStoreError};
use crate::local_encrypted_store::LocalEncryptedBlobStore;
use crate::options::{EncryptedStoreOptions, EncryptionOptions};
use crate::s3_encrypted_store::S3EncryptedBlobStore;

/// Unified handle over any application-encrypted (`LCB2` + `age 0.13` PQ) blob store backend.
#[derive(Clone, Debug)]
pub enum EncryptedStore {
    S3(Arc<S3EncryptedBlobStore>),
    Local(Arc<LocalEncryptedBlobStore>),
}

impl EncryptedStore {
    /// Open the store and all its generations. `identities` are not kept.
    pub async fn open(
        store_name: StoreName,
        options: EncryptedStoreOptions,
        identities: &AgeIdentities,
    ) -> Result<Self, OpenStoreError> {
        Ok(match options {
            EncryptedStoreOptions::Local(local) => Self::Local(Arc::new(
                LocalEncryptedBlobStore::open(store_name, *local, identities).await?,
            )),
            EncryptedStoreOptions::S3 { store, credentials } => Self::S3(Arc::new(
                S3EncryptedBlobStore::open(store_name, *store, &credentials, identities).await?,
            )),
        })
    }

    pub fn store_name(&self) -> &StoreName {
        match self {
            Self::S3(s) => s.store_name(),
            Self::Local(l) => l.store_name(),
        }
    }

    pub fn encryption(&self) -> &EncryptionOptions {
        match self {
            Self::S3(s) => &s.options().encryption,
            Self::Local(l) => &l.options().encryption,
        }
    }

    pub fn store_id(&self) -> StoreId {
        self.encryption().store_id
    }

    /// What is unusual about the keys and the name of this store, but does not stop it.
    pub async fn warnings(&self) -> Result<Vec<String>, KeyStoreError> {
        let (listed, location, marker) = match self {
            Self::S3(s) => (
                s.key_envelope_backend().list_generations().await?,
                "S3",
                None,
            ),
            Self::Local(l) => (
                l.key_envelope_backend().list_generations().await?,
                "keys/",
                Some(l.marker()),
            ),
        };
        let encryption = self.encryption();
        let min_next_gen = encryption.min_next_gen;
        let renamed = marker
            .filter(|marker| &marker.initial_store_name != self.store_name())
            .map(|marker| {
                format!(
                    "marker initial_store_name {:?} differs from configured store name {:?} \
                     (destructive gc-blobs will fail closed until names align)",
                    marker.initial_store_name,
                    self.store_name()
                )
            });
        let other_names = listed
            .non_canonical
            .iter()
            .map(|name| format!("non-canonical key filename {name:?} in {location}"));
        let unlisted = listed
            .canonical
            .iter()
            .filter(|id| encryption.generation(**id).is_none())
            .map(|id| format!("unlisted/retired gen-{id}.age present in {location}"));
        let too_new = listed
            .canonical
            .iter()
            .filter(|id| **id >= min_next_gen)
            .map(|id| {
                format!("gen-{id}.age in {location} has id >= min_next_gen ({min_next_gen})")
            });
        Ok(renamed
            .into_iter()
            .chain(other_names)
            .chain(unlisted)
            .chain(too_new)
            .collect())
    }

    /// Encrypt and write a stream explicitly under `target_gen_id`.
    pub async fn put_with_gen(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        target_gen_id: u32,
    ) -> Result<BlobPutResult, BlobError> {
        match self {
            Self::S3(s) => s.put_with_gen(reader, max_bytes, target_gen_id).await,
            Self::Local(l) => l.put_with_gen(reader, max_bytes, target_gen_id).await,
        }
    }

    /// Verify a single `LCB2` blob's 160-byte EOF footer (and optionally every encrypted record +
    /// whole-object SHA-256).
    pub async fn verify_blob(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
        headers_only: bool,
    ) -> Result<VerifiedBlobReport, BlobError> {
        match self {
            Self::S3(s) => {
                s.verify_blob(
                    blob_id,
                    expected_external_size,
                    expected_sha256,
                    headers_only,
                )
                .await
            }
            Self::Local(l) => {
                l.verify_blob(
                    blob_id,
                    expected_external_size,
                    expected_sha256,
                    headers_only,
                )
                .await
            }
        }
    }
}

impl BlobStore for EncryptedStore {
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        match self {
            Self::S3(s) => s.put(reader, max_bytes),
            Self::Local(l) => l.put(reader, max_bytes),
        }
    }

    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        match self {
            Self::S3(s) => s.open_range(
                blob_ref,
                start,
                end_inclusive,
                expected_external_size,
                expected_sha256,
            ),
            Self::Local(l) => l.open_range(
                blob_ref,
                start,
                end_inclusive,
                expected_external_size,
                expected_sha256,
            ),
        }
    }

    fn size(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>> {
        match self {
            Self::S3(s) => s.size(blob_ref),
            Self::Local(l) => l.size(blob_ref),
        }
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        match self {
            Self::S3(s) => s.delete(blob_ref),
            Self::Local(l) => l.delete(blob_ref),
        }
    }
}
