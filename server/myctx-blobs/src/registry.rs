use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use myctx_types::StoreName;
use myctx_types::blob::{BlobError, BlobMeta, BlobPutResult, BlobRef, BoxFuture};
use secrecy::SecretString;
use tokio::io::AsyncRead;

use crate::blob_store::{BlobRangeStream, BlobStore, BlobStoreGc, LocalPlaintextBlobStore};
use crate::encrypted_store::EncryptedStore;
use crate::local_encrypted_store::LocalEncryptedBlobStore;
use crate::options::{EncryptedStoreOptions, EncryptionOptions, RecipientPolicy, StoreOptions};
use crate::s3_store::S3EncryptedBlobStore;
use crate::safe_fs::validate_local_store_dirfd_overlaps;

/// Concrete backend entry managed by [`StoreRegistry`].
#[derive(Clone, Debug)]
enum ManagedStore {
    LocalPlaintext(Arc<LocalPlaintextBlobStore>),
    LocalEncrypted(Arc<LocalEncryptedBlobStore>),
    S3Encrypted(Arc<S3EncryptedBlobStore>),
}

impl ManagedStore {
    fn as_blob_store(&self) -> Arc<dyn BlobStore> {
        match self {
            Self::LocalPlaintext(s) => s.clone(),
            Self::LocalEncrypted(s) => s.clone(),
            Self::S3Encrypted(s) => s.clone(),
        }
    }

    fn as_gc(&self) -> Arc<dyn BlobStoreGc> {
        match self {
            Self::LocalPlaintext(s) => s.clone(),
            Self::LocalEncrypted(s) => s.clone(),
            Self::S3Encrypted(s) => s.clone(),
        }
    }

    fn as_encrypted(&self) -> Option<EncryptedStore> {
        match self {
            Self::LocalPlaintext(_) => None,
            Self::LocalEncrypted(s) => Some(EncryptedStore::Local(s.clone())),
            Self::S3Encrypted(s) => Some(EncryptedStore::S3(s.clone())),
        }
    }

    fn encryption(&self) -> Option<&EncryptionOptions> {
        match self {
            Self::LocalPlaintext(_) => None,
            Self::LocalEncrypted(s) => Some(&s.options().encryption),
            Self::S3Encrypted(s) => Some(&s.options().encryption),
        }
    }
}

impl From<EncryptedStore> for ManagedStore {
    fn from(store: EncryptedStore) -> Self {
        match store {
            EncryptedStore::Local(s) => Self::LocalEncrypted(s),
            EncryptedStore::S3(s) => Self::S3Encrypted(s),
        }
    }
}

async fn open_encrypted(
    name: &StoreName,
    store: EncryptedStoreOptions,
    identities: &SecretString,
) -> Result<EncryptedStore> {
    let kind = match store {
        EncryptedStoreOptions::Local(_) => "local encrypted",
        EncryptedStoreOptions::S3 { .. } => "S3",
    };
    EncryptedStore::open(name.clone(), store, identities)
        .await
        .with_context(|| format!("failed initializing {kind} store {name:?}"))
}

/// URI-routed multi-backend blob store registry supporting permanent coexistence of at most one
/// legacy plaintext `blob:sha256/<64-hex>` (`LocalPlaintext`) store plus `0..N` named
/// `store:<name>/v1/<uuidv7>` encrypted stores (`LocalEncrypted` and `S3Encrypted`).
#[derive(Clone, Debug)]
pub struct StoreRegistry {
    default_store: StoreName,
    legacy_cas_store_name: Option<StoreName>,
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
    ) -> Result<Self> {
        Self::open_inner(default_store, stores, |_| false).await
    }

    /// Like [`Self::open`] for `migrate-blobs`. A plaintext store is opened read-only on a `dry_run`,
    /// or when it is not the destination (`to_store`), so its folder is never changed.
    pub async fn open_for_migration(
        default_store: StoreName,
        stores: BTreeMap<StoreName, StoreOptions>,
        to_store: &StoreName,
        dry_run: bool,
    ) -> Result<Self> {
        Self::open_inner(default_store, stores, |name| dry_run || name != to_store).await
    }

    /// Open only the encrypted stores, for `verify-blobs --all-stores`. A plaintext store is neither
    /// opened nor changed.
    pub async fn open_encrypted_stores(
        stores: BTreeMap<StoreName, StoreOptions>,
    ) -> Result<Vec<(StoreName, EncryptedStore)>> {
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
        #[cfg(unix)]
        validate_local_store_dirfd_overlaps(&local_roots)?;
        Ok(out)
    }

    async fn open_inner(
        default_store: StoreName,
        options: BTreeMap<StoreName, StoreOptions>,
        cas_readonly_for: impl Fn(&StoreName) -> bool,
    ) -> Result<Self> {
        let mut stores = BTreeMap::new();
        let mut legacy_cas_store_name = None;
        let mut local_roots: Vec<(StoreName, PathBuf)> = Vec::new();

        for (name, options) in options {
            match options {
                StoreOptions::LocalPlaintext { blob_dir } => {
                    if legacy_cas_store_name.is_some() {
                        anyhow::bail!("multiple LocalPlaintext stores are not supported");
                    }
                    let local = if cas_readonly_for(&name) {
                        LocalPlaintextBlobStore::open_readonly(blob_dir.clone())
                    } else {
                        LocalPlaintextBlobStore::open(blob_dir.clone())
                    }
                    .with_context(|| {
                        format!(
                            "failed opening local CAS blob store {name:?} at {}",
                            blob_dir.display()
                        )
                    })?;
                    legacy_cas_store_name = Some(name.clone());
                    local_roots.push((name.clone(), local.root().to_path_buf()));
                    stores.insert(name, ManagedStore::LocalPlaintext(Arc::new(local)));
                }
                StoreOptions::Encrypted { store, identities } => {
                    let opened = open_encrypted(&name, store, &identities).await?;
                    if let EncryptedStore::Local(ref local) = opened {
                        local_roots.push((name.clone(), local.root().to_path_buf()));
                    }
                    stores.insert(name, opened.into());
                }
            }
        }

        // Stage 2 dirfd `(st_dev, st_ino)` overlap validation across all opened local stores.
        #[cfg(unix)]
        validate_local_store_dirfd_overlaps(&local_roots)?;

        if !stores.contains_key(&default_store) {
            anyhow::bail!("files.default_store {default_store:?} is not present in opened stores");
        }

        Ok(Self {
            default_store,
            legacy_cas_store_name,
            stores,
        })
    }

    /// Construct a `StoreRegistry` directly from already-opened `LocalPlaintext` and `S3Encrypted`
    /// stores (retained for compatibility with existing callers/tests).
    pub fn from_parts(
        default_store: StoreName,
        local: Option<(StoreName, Arc<LocalPlaintextBlobStore>)>,
        s3_stores: impl IntoIterator<Item = (StoreName, Arc<S3EncryptedBlobStore>)>,
    ) -> Result<Self> {
        Self::from_all_parts(default_store, local, std::iter::empty(), s3_stores)
    }

    /// Construct a `StoreRegistry` from all 3 store backend kinds (`LocalPlaintext`, `LocalEncrypted`,
    /// and `S3Encrypted`), running Stage 2 dirfd overlap checks across local roots.
    pub fn from_all_parts(
        default_store: StoreName,
        local_plaintext: Option<(StoreName, Arc<LocalPlaintextBlobStore>)>,
        local_encrypted_stores: impl IntoIterator<Item = (StoreName, Arc<LocalEncryptedBlobStore>)>,
        s3_stores: impl IntoIterator<Item = (StoreName, Arc<S3EncryptedBlobStore>)>,
    ) -> Result<Self> {
        let mut stores = BTreeMap::new();
        let mut legacy_cas_store_name = None;
        let mut local_roots: Vec<(StoreName, PathBuf)> = Vec::new();

        if let Some((name, local_store)) = local_plaintext {
            legacy_cas_store_name = Some(name.clone());
            local_roots.push((name.clone(), local_store.root().to_path_buf()));
            stores.insert(name, ManagedStore::LocalPlaintext(local_store));
        }
        local_encrypted_stores
            .into_iter()
            .try_for_each(|(name, enc)| {
                if stores.contains_key(&name) {
                    anyhow::bail!("duplicate store name {name:?} in StoreRegistry");
                }
                local_roots.push((name.clone(), enc.root().to_path_buf()));
                stores.insert(name, ManagedStore::LocalEncrypted(enc));
                anyhow::Ok(())
            })?;
        s3_stores.into_iter().try_for_each(|(name, s3)| {
            if stores.contains_key(&name) {
                anyhow::bail!("duplicate store name {name:?} in StoreRegistry");
            }
            stores.insert(name, ManagedStore::S3Encrypted(s3));
            anyhow::Ok(())
        })?;

        #[cfg(unix)]
        validate_local_store_dirfd_overlaps(&local_roots)?;

        if !stores.contains_key(&default_store) {
            anyhow::bail!("default_store {default_store:?} is not registered in StoreRegistry");
        }
        Ok(Self {
            default_store,
            legacy_cas_store_name,
            stores,
        })
    }

    pub fn default_store_name(&self) -> &StoreName {
        &self.default_store
    }

    /// Return all registered store names in deterministic order.
    pub fn store_names(&self) -> Vec<StoreName> {
        self.stores.keys().cloned().collect()
    }

    /// Return `true` when `name` is registered in this registry.
    pub fn contains_store(&self, name: &StoreName) -> bool {
        self.stores.contains_key(name)
    }

    /// Return `true` when `name` is registered as the legacy `LocalPlaintext` store
    /// (`blob:sha256/*`).
    pub fn uses_legacy_cas(&self, name: &StoreName) -> bool {
        matches!(self.stores.get(name), Some(ManagedStore::LocalPlaintext(_)))
    }

    /// Return `true` when `name` is backed by local disk (`LocalPlaintext` or `LocalEncrypted`).
    pub fn is_local(&self, name: &StoreName) -> bool {
        matches!(
            self.stores.get(name),
            Some(ManagedStore::LocalPlaintext(_) | ManagedStore::LocalEncrypted(_))
        )
    }

    /// Return `true` when `name` is registered as a `LocalEncrypted` store.
    pub fn is_local_encrypted(&self, name: &StoreName) -> bool {
        matches!(self.stores.get(name), Some(ManagedStore::LocalEncrypted(_)))
    }

    /// Return `true` when `name` is registered as an `S3Encrypted` store.
    pub fn is_s3(&self, name: &StoreName) -> bool {
        matches!(self.stores.get(name), Some(ManagedStore::S3Encrypted(_)))
    }

    /// Return `true` when `name` is an application-encrypted store (`LocalEncrypted` or `S3Encrypted`).
    pub fn is_encrypted(&self, name: &StoreName) -> bool {
        matches!(
            self.stores.get(name),
            Some(ManagedStore::LocalEncrypted(_) | ManagedStore::S3Encrypted(_))
        )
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
                "Local CAS store {name:?} was opened read-only and cannot accept writes."
            )));
        }
        if managed
            .encryption()
            .is_some_and(|e| e.recipient_policy == RecipientPolicy::LegacyReadOnly)
        {
            return Err(BlobError::Forbidden(format!(
                "Encrypted store {name:?} has recipient_policy = \"legacy-read-only\" and cannot accept writes."
            )));
        }
        Ok(managed.as_blob_store())
    }

    /// Mount-aware readiness check across ALL registered local stores (`LocalPlaintext` and
    /// `LocalEncrypted`) for `/readyz` (RFC 0008 Section 6.3).
    ///
    /// Re-stats every local root to confirm `(st_dev, st_ino)` matches the pinned boot descriptor,
    /// and verifies `.myctx-store` readability + `store_id` on every `LocalEncrypted` store.
    /// Cheap and bounded; never decrypts keys or calls S3.
    pub fn verify_local_stores_health(&self) -> Result<(), BlobError> {
        self.stores.iter().try_for_each(|(name, managed)| {
            match managed {
                ManagedStore::LocalPlaintext(local) => {
                    local.verify_health().map_err(|e| {
                        BlobError::Internal(anyhow::anyhow!(
                            "local CAS store {name:?} health check failed: {e:#}"
                        ))
                    })?;
                }
                ManagedStore::LocalEncrypted(local_enc) => {
                    local_enc.verify_health().map_err(|e| {
                        BlobError::Internal(anyhow::anyhow!(
                            "local encrypted store {name:?} health check failed: {e:#}"
                        ))
                    })?;
                }
                ManagedStore::S3Encrypted(_) => {}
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

    /// Return the single configured `LocalPlaintextBlobStore` (`LocalPlaintext`), if any.
    pub fn local_store(&self) -> Option<(&StoreName, Arc<LocalPlaintextBlobStore>)> {
        self.legacy_cas_store()
    }

    /// Explicit alias for [`Self::local_store`] returning the single `LocalPlaintext` store, if any.
    pub fn legacy_cas_store(&self) -> Option<(&StoreName, Arc<LocalPlaintextBlobStore>)> {
        let name = self.legacy_cas_store_name.as_ref()?;
        match self.stores.get(name) {
            Some(ManagedStore::LocalPlaintext(local)) => Some((name, local.clone())),
            _ => None,
        }
    }

    /// Look up a named `LocalEncryptedBlobStore`.
    pub fn local_encrypted_store(&self, name: &StoreName) -> Option<Arc<LocalEncryptedBlobStore>> {
        match self.stores.get(name) {
            Some(ManagedStore::LocalEncrypted(local_enc)) => Some(local_enc.clone()),
            _ => None,
        }
    }

    /// Iterate over all registered `LocalEncryptedBlobStore` instances in deterministic order.
    pub fn local_encrypted_stores(
        &self,
    ) -> impl Iterator<Item = (&StoreName, &Arc<LocalEncryptedBlobStore>)> {
        self.stores.iter().filter_map(|(name, store)| match store {
            ManagedStore::LocalEncrypted(local_enc) => Some((name, local_enc)),
            ManagedStore::LocalPlaintext(_) | ManagedStore::S3Encrypted(_) => None,
        })
    }

    /// Look up a named `S3EncryptedBlobStore`.
    pub fn s3_store(&self, name: &StoreName) -> Option<Arc<S3EncryptedBlobStore>> {
        match self.stores.get(name) {
            Some(ManagedStore::S3Encrypted(s3)) => Some(s3.clone()),
            _ => None,
        }
    }

    /// Iterate over all registered `S3EncryptedBlobStore` instances in deterministic order.
    pub fn s3_stores(&self) -> impl Iterator<Item = (&StoreName, &Arc<S3EncryptedBlobStore>)> {
        self.stores.iter().filter_map(|(name, store)| match store {
            ManagedStore::S3Encrypted(s3) => Some((name, s3)),
            ManagedStore::LocalPlaintext(_) | ManagedStore::LocalEncrypted(_) => None,
        })
    }

    /// Look up any encrypted store (`LocalEncrypted` or `S3Encrypted`) as an [`EncryptedStore`].
    pub fn encrypted_store(&self, name: &StoreName) -> Option<EncryptedStore> {
        self.stores.get(name).and_then(ManagedStore::as_encrypted)
    }

    /// Return all registered encrypted stores (`LocalEncrypted` and `S3Encrypted`) in deterministic order.
    pub fn encrypted_stores(&self) -> Vec<(StoreName, EncryptedStore)> {
        self.stores
            .iter()
            .filter_map(|(name, store)| store.as_encrypted().map(|enc| (name.clone(), enc)))
            .collect()
    }

    /// Look up the [`BlobStoreGc`] handle for any named store (for paginated GC / CLI).
    pub fn gc(&self, name: &StoreName) -> Option<Arc<dyn BlobStoreGc>> {
        self.stores.get(name).map(ManagedStore::as_gc)
    }

    fn resolve_for_ref(&self, blob_ref: &BlobRef) -> Result<Arc<dyn BlobStore>, BlobError> {
        match blob_ref {
            BlobRef::LocalSha256(_) => {
                let Some(ref local_name) = self.legacy_cas_store_name else {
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
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        let blob_ref = blob_ref.clone();
        let expected_sha256 = expected_sha256.map(str::to_string);
        Box::pin(async move {
            let target = self.resolve_for_ref(&blob_ref)?;
            target
                .open_range(
                    &blob_ref,
                    start,
                    end_inclusive,
                    expected_external_size,
                    expected_sha256.as_deref(),
                )
                .await
        })
    }

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let target = self.resolve_for_ref(&blob_ref)?;
            target.stat(&blob_ref).await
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

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tokio::io::AsyncReadExt as _;

    use super::*;
    use crate::test_helpers::{TestLocalEncFixture, TestS3Fixture, TestTempDir};

    #[tokio::test]
    async fn registry_routes_writes_to_default_s3_and_reads_coexisting_local_and_s3() -> Result<()>
    {
        let s3_fx = TestS3Fixture::open_new(
            "reg-bucket",
            "my_r2",
            "vault",
            8 * 1024 * 1024,
            5,
            5 * 1024 * 1024,
        )
        .await?;
        let local_dir = TestTempDir::uncreated("registry-local");

        let stores = BTreeMap::from([
            (
                StoreName::try_new("local")?,
                StoreOptions::LocalPlaintext {
                    blob_dir: local_dir.path().to_path_buf(),
                },
            ),
            (s3_fx.store_name.clone(), s3_fx.store_options()),
        ]);
        let registry = StoreRegistry::open(s3_fx.store_name.clone(), stores).await?;
        assert_eq!(registry.default_store_name(), &s3_fx.store_name);
        assert!(registry.s3_store(&s3_fx.store_name).is_some());

        // New write via registry goes to default_store ("my_r2")
        let s3_put = registry
            .put(Box::pin(Cursor::new(b"hello-s3-registry".to_vec())), 1024)
            .await?;
        assert_eq!(s3_put.blob_ref.store_name(), Some(&s3_fx.store_name));

        // Pre-existing local blob written directly to LocalPlaintextBlobStore is readable via registry!
        let (_, local_store) = registry
            .local_store()
            .context("local store must be registered")?;
        let local_put = local_store
            .put(Box::pin(Cursor::new(b"hello-local-legacy".to_vec())), 1024)
            .await?;
        assert!(matches!(local_put.blob_ref, BlobRef::LocalSha256(_)));

        // Read BOTH back through StoreRegistry
        let mut s3_stream = registry
            .open_range(
                &s3_put.blob_ref,
                0,
                None,
                Some(s3_put.size_bytes),
                Some(&s3_put.sha256_hex),
            )
            .await?;
        let mut s3_out = Vec::new();
        s3_stream.reader.read_to_end(&mut s3_out).await?;
        assert_eq!(s3_out, b"hello-s3-registry");

        let mut local_stream = registry
            .open_range(
                &local_put.blob_ref,
                0,
                None,
                Some(local_put.size_bytes),
                None,
            )
            .await?;
        let mut local_out = Vec::new();
        local_stream.reader.read_to_end(&mut local_out).await?;
        assert_eq!(local_out, b"hello-local-legacy");

        Ok(())
    }

    #[tokio::test]
    async fn registry_remote_only_never_opens_or_creates_local_blob_dir() -> Result<()> {
        let s3_fx = TestS3Fixture::open_default("remote-only", "myb2").await?;
        let stores = BTreeMap::from([(s3_fx.store_name.clone(), s3_fx.store_options())]);
        let registry = StoreRegistry::open(s3_fx.store_name.clone(), stores).await?;
        assert!(registry.local_store().is_none());
        assert!(registry.s3_store(&s3_fx.store_name).is_some());
        Ok(())
    }

    #[tokio::test]
    async fn registry_three_store_coexistence_and_mount_health() -> Result<()> {
        let s3_fx = TestS3Fixture::open_default("reg-3store", "my_s3").await?;
        let enc_fx =
            TestLocalEncFixture::open_new("reg3-enc", "local_enc", RecipientPolicy::PqRequired)
                .await?;
        let local_plaintext_dir = TestTempDir::uncreated("reg3-cas");
        let local_plaintext_name = StoreName::try_new("local")?;

        let stores = BTreeMap::from([
            (
                local_plaintext_name.clone(),
                StoreOptions::LocalPlaintext {
                    blob_dir: local_plaintext_dir.path().to_path_buf(),
                },
            ),
            (enc_fx.store_name.clone(), enc_fx.store_options()),
            (s3_fx.store_name.clone(), s3_fx.store_options()),
        ]);
        let registry = StoreRegistry::open(enc_fx.store_name.clone(), stores).await?;

        assert_eq!(registry.default_store_name(), &enc_fx.store_name);
        assert!(registry.uses_legacy_cas(&local_plaintext_name));
        assert!(!registry.uses_legacy_cas(&enc_fx.store_name));
        assert!(registry.is_local_encrypted(&enc_fx.store_name));
        assert!(registry.is_encrypted(&enc_fx.store_name));
        assert!(registry.is_encrypted(&s3_fx.store_name));
        assert!(registry.encrypted_store(&enc_fx.store_name).is_some());
        assert!(registry.encrypted_store(&s3_fx.store_name).is_some());

        // Default write goes to LocalEncrypted
        let enc_put = registry
            .put(Box::pin(Cursor::new(b"hello-local-enc".to_vec())), 1024)
            .await?;
        assert_eq!(enc_put.blob_ref.store_name(), Some(&enc_fx.store_name));

        // Explicit puts to LocalPlaintext and S3 also work and read back seamlessly
        let cas_put = registry
            .put_to_store(
                &local_plaintext_name,
                Box::pin(Cursor::new(b"hello-cas".to_vec())),
                1024,
            )
            .await?;
        let s3_put = registry
            .put_to_store(
                &s3_fx.store_name,
                Box::pin(Cursor::new(b"hello-s3".to_vec())),
                1024,
            )
            .await?;

        for (bref, expected) in [
            (&enc_put.blob_ref, b"hello-local-enc".as_slice()),
            (&cas_put.blob_ref, b"hello-cas".as_slice()),
            (&s3_put.blob_ref, b"hello-s3".as_slice()),
        ] {
            let mut s = registry.open_range(bref, 0, None, None, None).await?;
            let mut out = Vec::new();
            s.reader.read_to_end(&mut out).await?;
            assert_eq!(out, expected);
        }

        // Mount-aware readiness check passes for all local stores
        registry.verify_local_stores_health()?;

        Ok(())
    }
}
