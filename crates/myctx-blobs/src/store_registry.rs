//! All stores of a server, by their names.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Context as _;
use myctx_age_keys::AgeIdentities;
use myctx_file_encryption::VerifiedBlobReport;
use myctx_types::blob::{BlobError, BlobPutResult, BlobRef, BoxFuture};
use myctx_types::{BlobId, Sha256Hex, StoreName};
use tokio::io::AsyncRead;

use crate::blob_store::{BlobRangeStream, BlobStore};
use crate::encrypted_store::EncryptedStore;
use crate::encrypted_store::key_files::OpenStoreError;
use crate::encrypted_store::multipart_uploads::MultipartUploadStore;
use crate::local_folder::overlap::{OverlapError, refuse_overlapping_stores};
use crate::local_plaintext_store::LocalPlaintextBlobStore;
use crate::options::{EncryptedStoreOptions, RecipientPolicy, StoreOptions};

/// Concrete backend entry managed by [`StoreRegistry`].
#[derive(Clone, Debug)]
enum ManagedStore {
    LocalPlaintext(Arc<LocalPlaintextBlobStore>),
    Encrypted(EncryptedStore),
}

impl ManagedStore {
    fn as_blob_store(&self) -> Arc<dyn BlobStore> {
        match self {
            Self::LocalPlaintext(s) => s.clone(),
            Self::Encrypted(EncryptedStore::Local(s)) => s.clone(),
            Self::Encrypted(EncryptedStore::S3(s)) => s.clone(),
        }
    }

    fn as_encrypted(&self) -> Option<&EncryptedStore> {
        match self {
            Self::LocalPlaintext(_) => None,
            Self::Encrypted(store) => Some(store),
        }
    }
}

/// Why the stores of the settings cannot be opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenRegistryError {
    #[error("failed opening store {name:?}")]
    Store {
        name: StoreName,
        source: Box<OpenStoreError>,
    },
    #[error("multiple LocalPlaintext stores are not supported")]
    TwoPlaintextStores,
    #[error(transparent)]
    Overlap(#[from] OverlapError),
    #[error("files.default_store {0:?} is not present in opened stores")]
    NoDefaultStore(StoreName),
}

async fn open_encrypted(
    name: &StoreName,
    store: EncryptedStoreOptions,
    identities: &AgeIdentities,
) -> Result<EncryptedStore, OpenRegistryError> {
    EncryptedStore::open(name.clone(), store, identities)
        .await
        .map_err(|source| OpenRegistryError::Store {
            name: name.clone(),
            source: Box::new(source),
        })
}

/// URI-routed multi-backend blob store registry supporting permanent coexistence of at most one
/// legacy plaintext `blob:sha256/<64-hex>` (`LocalPlaintext`) store plus `0..N` named
/// `store:<name>/v1/<uuidv7>` encrypted stores (`LocalEncrypted` and `S3Encrypted`).
#[derive(Clone, Debug)]
pub struct StoreRegistry {
    default_store: StoreName,
    plaintext_store: Option<StoreName>,
    stores: BTreeMap<StoreName, ManagedStore>,
}

impl StoreRegistry {
    /// Open all `stores`. The caller has checked that their settings do not overlap.
    ///
    /// - Checks again on the opened folders (`(st_dev, st_ino)` and all parents) that no local store
    ///   is inside another one.
    /// - Never initializes an encrypted store. It fails on a missing `.myctx-store` or another `store_id`.
    /// - Decrypts every generation of each encrypted store at once and checks it against its
    ///   commitment. The private `age` keys are dropped after that.
    pub async fn open(
        default_store: StoreName,
        stores: BTreeMap<StoreName, StoreOptions>,
    ) -> Result<Self, OpenRegistryError> {
        Self::open_inner(default_store, stores, |_| false).await
    }

    /// Like [`Self::open`] for `migrate-blobs`. A plaintext store is opened read-only on a `dry_run`,
    /// or when it is not the destination (`to_store`), so its folder is never changed.
    pub async fn open_for_migration(
        default_store: StoreName,
        stores: BTreeMap<StoreName, StoreOptions>,
        to_store: &StoreName,
        dry_run: bool,
    ) -> Result<Self, OpenRegistryError> {
        Self::open_inner(default_store, stores, |name| dry_run || name != to_store).await
    }

    /// Open only the encrypted stores, for `verify-blobs --all-stores`. A plaintext store is neither
    /// opened nor changed.
    pub async fn open_encrypted_stores(
        stores: BTreeMap<StoreName, StoreOptions>,
    ) -> Result<Vec<(StoreName, EncryptedStore)>, OpenRegistryError> {
        let mut out = Vec::new();
        let mut local_roots: Vec<(StoreName, PathBuf)> = Vec::new();
        for (name, options) in stores {
            match options {
                StoreOptions::LocalPlaintext { blob_dir } => local_roots.push((name, blob_dir)),
                StoreOptions::Encrypted { store, identities } => {
                    let opened = open_encrypted(&name, store, &identities).await?;
                    if let EncryptedStore::Local(ref local) = opened {
                        local_roots.push((name.clone(), local.root().to_path_buf()));
                    }
                    out.push((name, opened));
                }
            }
        }
        refuse_overlapping_stores(&local_roots)?;
        Ok(out)
    }

    async fn open_inner(
        default_store: StoreName,
        options: BTreeMap<StoreName, StoreOptions>,
        read_only: impl Fn(&StoreName) -> bool,
    ) -> Result<Self, OpenRegistryError> {
        let mut stores = BTreeMap::new();
        let mut plaintext_store = None;
        let mut local_roots: Vec<(StoreName, PathBuf)> = Vec::new();

        for (name, options) in options {
            match options {
                StoreOptions::LocalPlaintext { blob_dir } => {
                    if plaintext_store.is_some() {
                        return Err(OpenRegistryError::TwoPlaintextStores);
                    }
                    let local = if read_only(&name) {
                        LocalPlaintextBlobStore::open_readonly(blob_dir)
                    } else {
                        LocalPlaintextBlobStore::open(blob_dir)
                    }
                    .map_err(|err| OpenRegistryError::Store {
                        name: name.clone(),
                        source: Box::new(err.into()),
                    })?;
                    plaintext_store = Some(name.clone());
                    local_roots.push((name.clone(), local.root().to_path_buf()));
                    stores.insert(name, ManagedStore::LocalPlaintext(Arc::new(local)));
                }
                StoreOptions::Encrypted { store, identities } => {
                    let opened = open_encrypted(&name, store, &identities).await?;
                    if let EncryptedStore::Local(ref local) = opened {
                        local_roots.push((name.clone(), local.root().to_path_buf()));
                    }
                    stores.insert(name, ManagedStore::Encrypted(opened));
                }
            }
        }

        // Dirfd `(st_dev, st_ino)` overlap validation across all opened local stores.
        refuse_overlapping_stores(&local_roots)?;

        if !stores.contains_key(&default_store) {
            return Err(OpenRegistryError::NoDefaultStore(default_store));
        }

        Ok(Self {
            default_store,
            plaintext_store,
            stores,
        })
    }

    pub fn default_store_name(&self) -> &StoreName {
        &self.default_store
    }

    /// Look up any store by `StoreName` as a trait object.
    pub fn store(&self, name: &StoreName) -> Option<Arc<dyn BlobStore>> {
        self.stores.get(name).map(ManagedStore::as_blob_store)
    }

    /// Look up a named store for writing, rejecting missing stores and `legacy-read-only`
    /// encrypted stores (both `LocalEncrypted` and `S3Encrypted`).
    pub fn open_store_for_write(&self, name: &StoreName) -> Result<Arc<dyn BlobStore>, BlobError> {
        let Some(managed) = self.stores.get(name) else {
            return Err(BlobError::BadRequest(format!(
                "Blob store {name:?} is not registered on this server."
            )));
        };
        if let ManagedStore::LocalPlaintext(local) = managed
            && local.is_read_only()
        {
            return Err(BlobError::Forbidden(format!(
                "Unencrypted local store {name:?} was opened read-only and cannot accept writes."
            )));
        }
        if managed
            .as_encrypted()
            .is_some_and(|s| s.encryption().recipient_policy == RecipientPolicy::LegacyReadOnly)
        {
            return Err(BlobError::Forbidden(format!(
                "Encrypted store {name:?} has recipient_policy = \"legacy-read-only\" and cannot accept writes."
            )));
        }
        Ok(managed.as_blob_store())
    }

    /// Mount-aware readiness check across ALL registered local stores (`LocalPlaintext` and
    /// `LocalEncrypted`) for `/readyz`.
    ///
    /// Re-stats every local root to confirm `(st_dev, st_ino)` matches the pinned boot descriptor,
    /// and verifies `.myctx-store` readability + `store_id` on every `LocalEncrypted` store.
    /// Cheap and bounded; never decrypts keys or calls S3.
    pub fn verify_local_stores_health(&self) -> Result<(), BlobError> {
        self.stores.iter().try_for_each(|(name, managed)| {
            match managed {
                ManagedStore::LocalPlaintext(local) => {
                    local.verify_health().map_err(|err| {
                        BlobError::Internal(anyhow::Error::from(err).context(format!(
                            "unencrypted local store {name:?} health check failed"
                        )))
                    })?;
                }
                ManagedStore::Encrypted(EncryptedStore::Local(local_enc)) => {
                    local_enc.verify_health().map_err(|err| {
                        BlobError::Internal(anyhow::Error::from(err).context(format!(
                            "local encrypted store {name:?} health check failed"
                        )))
                    })?;
                }
                ManagedStore::Encrypted(EncryptedStore::S3(_)) => {}
            }
            Ok::<_, BlobError>(())
        })?;
        Ok(())
    }

    /// Stream plaintext bytes into an explicitly selected target store (bypassing `default_store`),
    /// enforcing write eligibility (rejects `legacy-read-only` encrypted stores).
    pub async fn put_to_store(
        &self,
        store: &StoreName,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> Result<BlobPutResult, BlobError> {
        let target = self.open_store_for_write(store)?;
        target.put(reader, max_bytes).await
    }

    /// For uploads in parts. Only a store in S3 has them.
    pub fn multipart_upload_store(&self, name: &StoreName) -> Option<MultipartUploadStore> {
        match self.stores.get(name) {
            Some(ManagedStore::Encrypted(EncryptedStore::S3(s3))) => {
                Some(MultipartUploadStore::new(s3.clone()))
            }
            _ => None,
        }
    }

    /// See [`EncryptedStore::verify_blob`]. It checks the whole file.
    pub async fn verify_blob(
        &self,
        store: &StoreName,
        blob_id: BlobId,
        expected_size: u64,
        expected_sha256: &Sha256Hex,
    ) -> Result<VerifiedBlobReport, BlobError> {
        let encrypted = self
            .stores
            .get(store)
            .and_then(ManagedStore::as_encrypted)
            .with_context(|| format!("no encrypted store {store:?} on this server"))?;
        encrypted
            .verify_blob(blob_id, Some(expected_size), Some(expected_sha256), false)
            .await
    }

    fn resolve_for_ref(&self, blob_ref: &BlobRef) -> Result<Arc<dyn BlobStore>, BlobError> {
        match blob_ref {
            BlobRef::LocalSha256(_) => {
                let Some(ref local_name) = self.plaintext_store else {
                    return Err(BlobError::Internal(anyhow::anyhow!(
                        "cannot access local blob:sha256 URI because no LocalPlaintext store is configured"
                    )));
                };
                self.store(local_name).ok_or_else(|| {
                    BlobError::Internal(anyhow::anyhow!("local store {local_name:?} missing"))
                })
            }
            BlobRef::StoreV1 { store, .. } => self.store(store).ok_or_else(|| {
                BlobError::Internal(anyhow::anyhow!(
                    "referenced blob store {store:?} is not configured on this server"
                ))
            }),
        }
    }

    fn resolve_default(&self) -> Result<Arc<dyn BlobStore>, BlobError> {
        self.store(&self.default_store).ok_or_else(|| {
            BlobError::Internal(anyhow::anyhow!(
                "default blob store {:?} is not registered",
                self.default_store
            ))
        })
    }
}

impl BlobStore for StoreRegistry {
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        Box::pin(async move {
            let target = self.resolve_default()?;
            target.put(reader, max_bytes).await
        })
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
            let target = self.resolve_for_ref(&blob_ref)?;
            target
                .open_range(
                    &blob_ref,
                    start,
                    end_inclusive,
                    expected_size,
                    &expected_sha256,
                )
                .await
        })
    }

    fn size(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let target = self.resolve_for_ref(&blob_ref)?;
            target.size(&blob_ref).await
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let target = self.resolve_for_ref(&blob_ref)?;
            target.delete(&blob_ref).await
        })
    }
}
