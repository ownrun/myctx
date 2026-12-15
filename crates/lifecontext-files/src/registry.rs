use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use lifecontext_core::config::{Config, RecipientPolicy, StoreConfig};
use lifecontext_core::error::AppError;
use lifecontext_core::types::{
    BlobMeta, BlobPutResult, BlobRangeStream, BlobRef, BlobStore, BlobStoreAdmin, BoxFuture,
};
use lifecontext_core::validated::StoreName;
use tokio::io::AsyncRead;

use crate::blob_store::LocalFsBlobStore;
use crate::s3_store::S3BlobStore;

/// Concrete backend entry managed by [`StoreRegistry`].
#[derive(Clone, Debug)]
enum ManagedStore {
    Local(Arc<LocalFsBlobStore>),
    S3(Arc<S3BlobStore>),
}

impl ManagedStore {
    fn as_blob_store(&self) -> Arc<dyn BlobStore> {
        match self {
            Self::Local(s) => s.clone(),
            Self::S3(s) => s.clone(),
        }
    }

    fn as_admin(&self) -> Arc<dyn BlobStoreAdmin> {
        match self {
            Self::Local(s) => s.clone(),
            Self::S3(s) => s.clone(),
        }
    }
}

/// URI-routed multi-backend blob store registry supporting permanent coexistence of
/// `blob:sha256/<64-hex>` (local filesystem) and `1..N` named `store:<name>/v1/<uuidv7>` S3 stores.
#[derive(Clone, Debug)]
pub struct StoreRegistry {
    default_store: StoreName,
    local_store_name: Option<StoreName>,
    stores: BTreeMap<StoreName, ManagedStore>,
}

impl StoreRegistry {
    /// Open every configured store in `config.files.stores`.
    ///
    /// - Opens `LocalFsBlobStore` ONLY if a `type = "local"` store is configured (remote-only S3
    ///   deployments never create or touch a local `blob_dir`).
    /// - Eagerly fetches, decrypts, and verifies EVERY generation in each S3 store's `generations`
    ///   allowlist, dropping private `age` identities immediately afterward.
    pub async fn open_from_config(config: &Config) -> Result<Self> {
        let mut stores = BTreeMap::new();
        let mut local_store_name = None;

        for (name, store_cfg) in &config.files.stores {
            match store_cfg {
                StoreConfig::Local(local_cfg) => {
                    if local_store_name.is_some() {
                        bail!("multiple type = \"local\" stores are not supported");
                    }
                    let local =
                        LocalFsBlobStore::open(local_cfg.blob_dir.clone()).with_context(|| {
                            format!(
                                "failed opening local blob store {:?} at {}",
                                name,
                                local_cfg.blob_dir.display()
                            )
                        })?;
                    local_store_name = Some(name.clone());
                    stores.insert(name.clone(), ManagedStore::Local(Arc::new(local)));
                }
                StoreConfig::S3(s3_cfg) => {
                    let creds = config.secrets.s3_credentials(name).with_context(|| {
                        format!("missing S3 credentials for configured store {name:?}")
                    })?;
                    let identities = config.secrets.store_identities(name).with_context(|| {
                        format!("missing age private identities for configured store {name:?}")
                    })?;
                    let s3 = S3BlobStore::open(
                        name.clone(),
                        (**s3_cfg).clone(),
                        &config.files,
                        creds,
                        identities,
                    )
                    .await
                    .with_context(|| format!("failed initializing S3 store {name:?}"))?;
                    stores.insert(name.clone(), ManagedStore::S3(Arc::new(s3)));
                }
            }
        }

        if !stores.contains_key(&config.files.default_store) {
            bail!(
                "files.default_store {:?} is not present in opened stores",
                config.files.default_store
            );
        }

        Ok(Self {
            default_store: config.files.default_store.clone(),
            local_store_name,
            stores,
        })
    }

    /// Construct a `StoreRegistry` directly from already-opened stores (useful in tests and CLIs).
    pub fn from_parts(
        default_store: StoreName,
        local: Option<(StoreName, Arc<LocalFsBlobStore>)>,
        s3_stores: impl IntoIterator<Item = (StoreName, Arc<S3BlobStore>)>,
    ) -> Result<Self> {
        let mut stores = BTreeMap::new();
        let mut local_store_name = None;
        if let Some((name, local_store)) = local {
            local_store_name = Some(name.clone());
            stores.insert(name, ManagedStore::Local(local_store));
        }
        for (name, s3) in s3_stores {
            if stores.contains_key(&name) {
                bail!("duplicate store name {name:?} in StoreRegistry");
            }
            stores.insert(name, ManagedStore::S3(s3));
        }
        if !stores.contains_key(&default_store) {
            bail!("default_store {default_store:?} is not registered in StoreRegistry");
        }
        Ok(Self {
            default_store,
            local_store_name,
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

    /// Return `true` when `name` is registered as a `type = "local"` store.
    pub fn is_local(&self, name: &StoreName) -> bool {
        matches!(self.stores.get(name), Some(ManagedStore::Local(_)))
    }

    /// Return `true` when `name` is registered as a `type = "s3"` store.
    pub fn is_s3(&self, name: &StoreName) -> bool {
        matches!(self.stores.get(name), Some(ManagedStore::S3(_)))
    }

    /// Look up any store by `StoreName` as a trait object.
    pub fn store(&self, name: &StoreName) -> Option<Arc<dyn BlobStore>> {
        self.stores.get(name).map(ManagedStore::as_blob_store)
    }

    /// Look up a named store for writing, rejecting missing stores and `legacy-read-only` S3 stores.
    pub fn open_store_for_write(&self, name: &StoreName) -> Result<Arc<dyn BlobStore>, AppError> {
        match self.stores.get(name) {
            Some(ManagedStore::Local(local)) => Ok(local.clone()),
            Some(ManagedStore::S3(s3)) => {
                if s3.store_config().encryption.recipient_policy == RecipientPolicy::LegacyReadOnly
                {
                    return Err(AppError::Forbidden(format!(
                        "S3 store {name:?} has recipient_policy = \"legacy-read-only\" and cannot accept writes."
                    )));
                }
                Ok(s3.clone())
            }
            None => Err(AppError::BadRequest(format!(
                "Blob store {name:?} is not registered on this server."
            ))),
        }
    }

    /// Stream plaintext bytes into an explicitly selected target store (bypassing `default_store`),
    /// enforcing write eligibility (rejects `legacy-read-only` S3 stores).
    pub async fn put_to_store(
        &self,
        store: &StoreName,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> Result<BlobPutResult, AppError> {
        let target = self.open_store_for_write(store)?;
        target.put(reader, max_bytes).await
    }

    /// Return the single configured `LocalFsBlobStore`, if any.
    pub fn local_store(&self) -> Option<(&StoreName, Arc<LocalFsBlobStore>)> {
        let name = self.local_store_name.as_ref()?;
        match self.stores.get(name) {
            Some(ManagedStore::Local(local)) => Some((name, local.clone())),
            _ => None,
        }
    }

    /// Look up a named `S3BlobStore`.
    pub fn s3_store(&self, name: &StoreName) -> Option<Arc<S3BlobStore>> {
        match self.stores.get(name) {
            Some(ManagedStore::S3(s3)) => Some(s3.clone()),
            _ => None,
        }
    }

    /// Iterate over all registered `S3BlobStore` instances in deterministic order.
    pub fn s3_stores(&self) -> impl Iterator<Item = (&StoreName, &Arc<S3BlobStore>)> {
        self.stores.iter().filter_map(|(name, store)| match store {
            ManagedStore::S3(s3) => Some((name, s3)),
            ManagedStore::Local(_) => None,
        })
    }

    /// Look up the [`BlobStoreAdmin`] handle for any named store (for paginated GC / CLI).
    pub fn admin(&self, name: &StoreName) -> Option<Arc<dyn BlobStoreAdmin>> {
        self.stores.get(name).map(ManagedStore::as_admin)
    }

    fn resolve_for_ref(&self, blob_ref: &BlobRef) -> Result<Arc<dyn BlobStore>, AppError> {
        match blob_ref {
            BlobRef::LocalSha256(_) => {
                let Some(ref local_name) = self.local_store_name else {
                    return Err(AppError::Internal(anyhow::anyhow!(
                        "cannot access local blob:sha256 URI because no type = \"local\" store is configured"
                    )));
                };
                self.store(local_name).ok_or_else(|| {
                    AppError::Internal(anyhow::anyhow!("local store {local_name:?} missing"))
                })
            }
            BlobRef::StoreV1 { store, .. } => self.store(store).ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "referenced blob store {store:?} is not configured on this server"
                ))
            }),
        }
    }

    fn resolve_default(&self) -> Result<Arc<dyn BlobStore>, AppError> {
        self.store(&self.default_store).ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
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
    ) -> BoxFuture<'_, Result<BlobPutResult, AppError>> {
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
    ) -> BoxFuture<'_, Result<BlobRangeStream, AppError>> {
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

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, AppError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let target = self.resolve_for_ref(&blob_ref)?;
            target.stat(&blob_ref).await
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, AppError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let target = self.resolve_for_ref(&blob_ref)?;
            target.delete(&blob_ref).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Cursor;

    use age::secrecy::ExposeSecret as _;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use lifecontext_core::config::{RuntimeSecrets, S3Credentials, StoreSecrets};
    use lifecontext_core::validated::{AgeRecipient, StoreId};
    use secrecy::SecretString;
    use tokio::io::AsyncReadExt as _;
    use uuid::Uuid;

    use super::*;
    use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
    use crate::mock_s3::MockS3Server;

    fn test_ed25519_pem() -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

    #[tokio::test]
    async fn registry_routes_writes_to_default_s3_and_reads_coexisting_local_and_s3() -> Result<()>
    {
        let mock = MockS3Server::start("reg-bucket").await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            lifecontext_core::config::RecipientPolicy::PqRequired,
        )?;
        mock.put_raw_object("vault/keys/gen-1.age", env_ct);

        let local_dir =
            std::env::temp_dir().join(format!("lifecontext-registry-local-{}", Uuid::now_v7()));
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"

[files]
default_store = "my_r2"

[files.stores.local]
type = "local"
blob_dir = "{}"

[files.stores.my_r2]
type = "s3"
endpoint = "{}"
region = "auto"
bucket = "reg-bucket"
prefix = "vault"
path_style = true
allow_insecure_http = true

[files.stores.my_r2.encryption]
mode = "encrypted"
store_id = "{}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{}" }},
]
recipients = [
  "{}",
]
"#,
            local_dir.display(),
            mock.endpoint(),
            store_id,
            commitment,
            recipient
        );

        let s3_name = StoreName::try_new("my_r2")?;
        let mut store_secrets = HashMap::new();
        store_secrets.insert(
            s3_name.clone(),
            StoreSecrets {
                s3: Some(S3Credentials {
                    access_key_id: SecretString::from("AKIA_REG".to_string()),
                    access_key_id_path: None,
                    secret_access_key: SecretString::from("SECRET_REG".to_string()),
                    secret_access_key_path: None,
                    session_token: None,
                    session_token_path: None,
                }),
                identities: Some(SecretString::from(
                    pq_id.to_string().expose_secret().to_string(),
                )),
                identities_path: None,
            },
        );
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(test_ed25519_pem()),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: HashMap::new(),
            oidc_client_secret_paths: HashMap::new(),
            sources_key: None,
            sources_key_path: None,
            store_secrets,
        };
        let config = Config::from_toml_and_secrets(&toml, secrets)?;
        let registry = StoreRegistry::open_from_config(&config).await?;
        assert_eq!(registry.default_store_name(), &s3_name);
        assert!(registry.s3_store(&s3_name).is_some());

        // New write via registry goes to default_store ("my_r2")
        let s3_put = registry
            .put(Box::pin(Cursor::new(b"hello-s3-registry".to_vec())), 1024)
            .await?;
        assert_eq!(s3_put.blob_ref.store_name(), Some(&s3_name));

        // Pre-existing local blob written directly to LocalFsBlobStore is readable via registry!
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

        let _ = std::fs::remove_dir_all(&local_dir);
        Ok(())
    }

    #[tokio::test]
    async fn registry_remote_only_never_opens_or_creates_local_blob_dir() -> Result<()> {
        let mock = MockS3Server::start("remote-only").await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            lifecontext_core::config::RecipientPolicy::PqRequired,
        )?;
        mock.put_raw_object("keys/gen-1.age", env_ct);

        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"

[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{}"
region = "auto"
bucket = "remote-only"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{}" }},
]
recipients = [
  "{}",
]
"#,
            mock.endpoint(),
            store_id,
            commitment,
            recipient
        );

        let s3_name = StoreName::try_new("myb2")?;
        let mut store_secrets = HashMap::new();
        store_secrets.insert(
            s3_name.clone(),
            StoreSecrets {
                s3: Some(S3Credentials {
                    access_key_id: SecretString::from("AKIA_REMOTE".to_string()),
                    access_key_id_path: None,
                    secret_access_key: SecretString::from("SECRET_REMOTE".to_string()),
                    secret_access_key_path: None,
                    session_token: None,
                    session_token_path: None,
                }),
                identities: Some(SecretString::from(
                    pq_id.to_string().expose_secret().to_string(),
                )),
                identities_path: None,
            },
        );
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(test_ed25519_pem()),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: HashMap::new(),
            oidc_client_secret_paths: HashMap::new(),
            sources_key: None,
            sources_key_path: None,
            store_secrets,
        };
        let config = Config::from_toml_and_secrets(&toml, secrets)?;
        let registry = StoreRegistry::open_from_config(&config).await?;
        assert!(registry.local_store().is_none());
        assert!(registry.s3_store(&s3_name).is_some());
        Ok(())
    }
}
