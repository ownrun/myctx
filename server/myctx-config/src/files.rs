use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
use myctx_blobs::lcb2_ciphertext_len;
use myctx_blobs::options::MAX_STORE_RECIPIENTS;
use myctx_blobs::options::{
    S3AccessKeyId, S3Credentials, S3Limits, S3SecretAccessKey, S3SessionToken, max_chunks_per_part,
};
use myctx_types::{
    GenerationCommitment, GenerationId, S3Bucket, S3Prefix, S3Region, StoreId, StoreName,
};
use serde::Deserialize;
use url::Url;

use crate::defaults::{
    default_allow_inline_images, default_blob_dir, default_download_ttl, default_max_blob_bytes,
    default_max_capabilities, default_max_concurrent_transfers, default_max_direct_upload_bytes,
    default_max_inline_image_bytes, default_max_open_uploads_per_user,
    default_max_proxied_chunks_per_part, default_multipart_chunks_per_part,
    default_multipart_session_ttl, default_s3_provider_max_object_bytes,
    default_s3_provider_max_part_bytes, default_true, default_upload_cutoff_bytes,
    default_upload_ttl,
};
use crate::duration::{deserialize_duration, parse_config_duration};
use crate::limits::{
    BlobBytes, ChunksPerPart, ConcurrentTransfers, DirectUploadBytes, DownloadTtl,
    MultipartSessionTtl, OpenUploads, ProviderPartBytes, S3ConnectTimeout, S3RequestTimeout,
    UploadCutoff, unwrap_in_const,
};
use crate::secrets::SecretSetting;

/// Default store name synthesized when legacy `[files].blob_dir` is used without `[files.stores]`.
pub const DEFAULT_LOCAL_STORE_NAME: &str = "local";

/// Default single-shot S3 upload cutoff (`8 MiB`).
pub const DEFAULT_UPLOAD_CUTOFF_BYTES: UploadCutoff =
    unwrap_in_const(&UploadCutoff::try_new(8 * 1024 * 1024));

/// Default `LCB2` chunks per non-final multipart part (`16` -> `16_777_856 B` ciphertext/part).
pub const DEFAULT_MULTIPART_CHUNKS_PER_PART: ChunksPerPart =
    unwrap_in_const(&ChunksPerPart::try_new(16));

/// Default ceiling on proxied `LCB2` chunks per part (`64` -> `67_111_584 B`, safe under Cloudflare 100 MiB cap).
pub const DEFAULT_MAX_PROXIED_CHUNKS_PER_PART: ChunksPerPart =
    unwrap_in_const(&ChunksPerPart::try_new(64));

/// Default durable resumable multipart session lifetime (`24h`).
pub const DEFAULT_MULTIPART_SESSION_TTL: MultipartSessionTtl =
    unwrap_in_const(&MultipartSessionTtl::try_new(Duration::from_secs(86_400)));

/// Default maximum open resumable multipart upload sessions per user.
pub const DEFAULT_MAX_OPEN_UPLOADS_PER_USER: OpenUploads =
    unwrap_in_const(&OpenUploads::try_new(8));

/// Default R2-safe maximum S3 part size (`5 GiB - 5 MiB` = `5_363_466_240 B`, `K_provider_max = 5114`).
pub const DEFAULT_S3_PROVIDER_MAX_PART_BYTES: ProviderPartBytes = unwrap_in_const(
    &ProviderPartBytes::try_new(S3Limits::DEFAULT.max_part_bytes),
);

/// Default R2-safe maximum S3 object size (`5 TiB - 5 GiB` = `5_492_189_429_760 B`).
pub const DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES: u64 = S3Limits::DEFAULT.max_object_bytes;

/// Default per-request S3 HTTP timeout (`120s`).
pub const DEFAULT_S3_REQUEST_TIMEOUT: S3RequestTimeout =
    unwrap_in_const(&S3RequestTimeout::try_new(Duration::from_secs(120)));

/// Default S3 TCP/TLS connect timeout (`10s`).
pub const DEFAULT_S3_CONNECT_TIMEOUT: S3ConnectTimeout =
    unwrap_in_const(&S3ConnectTimeout::try_new(Duration::from_secs(10)));

/// Legacy plaintext content-addressed local filesystem blob store (`type = "local"` without `[encryption]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPlaintextConfig {
    pub blob_dir: PathBuf,
}

/// Application-encrypted local filesystem blob store (`type = "local"` with `[encryption]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEncryptedConfig {
    pub blob_dir: PathBuf,
    pub encryption: StoreEncryptionConfig,
}

/// Optional S3 server-side encryption header policy (`sse = "none"` or `"aes256"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum S3SseMode {
    #[default]
    None,
    Aes256,
}

/// Application encryption mode for an encrypted store (`"encrypted"` only; `"none"` remains reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncryptionMode {
    Encrypted,
}

/// Recipient cryptography policy for an encrypted store (hybrid PQ required by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecipientPolicy {
    #[default]
    PqRequired,
    LegacyReadOnly,
}

impl RecipientPolicy {
    /// Only an old store that is read and no longer written may still have classical keys.
    pub fn classical_keys(self) -> ClassicalKeys {
        match self {
            Self::LegacyReadOnly => ClassicalKeys::Allowed,
            Self::PqRequired => ClassicalKeys::Refused,
        }
    }
}

/// Single pinned generation entry in `[files.stores.<name>.encryption].generations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationConfig {
    pub id: GenerationId,
    pub commitment: GenerationCommitment,
}

/// Application-layer encryption settings for an encrypted blob store (`[files.stores.<name>.encryption]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreEncryptionConfig {
    pub mode: EncryptionMode,
    /// Immutable UUIDv7 cryptographic domain (`Some` in strict mode; optional in `keys init` bootstrap mode).
    pub store_id: Option<StoreId>,
    pub recipient_policy: RecipientPolicy,
    /// Pinned active write generation (`Some` in strict mode; optional in bootstrap mode).
    pub active_gen: Option<GenerationId>,
    /// Durable monotonic lower bound for next allocated generation (`Some` in strict mode; optional in bootstrap mode).
    pub min_next_gen: Option<u32>,
    /// The generations that are accepted, each with the commitment of its key.
    pub generations: Vec<GenerationConfig>,
    /// Public `age` recipients (`1..=16` entries; never mixed classical + PQ).
    pub recipients: Vec<AgeRecipient>,
}

impl StoreEncryptionConfig {
    /// Return the configured `store_id` or fail if absent (strict mode guarantees `Some`).
    pub fn require_store_id(&self) -> Result<StoreId> {
        self.store_id
            .context("encrypted store encryption.store_id is not configured")
    }

    /// Return the configured `active_gen` or fail if absent (strict mode guarantees `Some`).
    pub fn require_active_gen(&self) -> Result<GenerationId> {
        self.active_gen
            .context("encrypted store encryption.active_gen is not configured")
    }

    /// Return the configured `min_next_gen` or fail if absent (strict mode guarantees `Some`).
    pub fn require_min_next_gen(&self) -> Result<u32> {
        self.min_next_gen
            .context("encrypted store encryption.min_next_gen is not configured")
    }
}

/// Named S3-compatible remote blob store configuration (`[files.stores.<name>]` with `type = "s3"`).
#[derive(Debug, Clone)]
pub struct S3StoreConfig {
    /// Validated endpoint URL (canonicalized scheme/host/path without default port or trailing `/`).
    pub endpoint: Url,
    /// Nothing if they are encrypted and the command works without them, such as `backup-manifest`.
    pub credentials: Option<S3Credentials>,
    pub region: S3Region,
    pub bucket: S3Bucket,
    pub prefix: S3Prefix,
    pub path_style: bool,
    pub allow_insecure_http: bool,
    /// Optional per-store override for single-shot buffered `PutObject` cutoff (`1..=16 MiB`).
    pub upload_cutoff_bytes: Option<UploadCutoff>,
    /// Optional per-store override for `LCB2` chunks per non-final multipart part (`>= 5`).
    pub chunks_per_part: Option<ChunksPerPart>,
    pub provider_max_part_bytes: ProviderPartBytes,
    pub provider_max_object_bytes: u64,
    pub sse: S3SseMode,
    pub request_timeout: S3RequestTimeout,
    pub connect_timeout: S3ConnectTimeout,
    pub encryption: StoreEncryptionConfig,
}

impl S3StoreConfig {
    pub fn credentials(&self) -> Result<&S3Credentials> {
        self.credentials
            .as_ref()
            .context("the keys of this S3 store are encrypted, and nobody has opened them")
    }

    /// Canonicalized endpoint URL used for transport requests and namespace overlap checks.
    pub fn canonical_endpoint(&self) -> &str {
        self.endpoint.as_str().trim_end_matches('/')
    }

    /// Maximum `LCB2` 1 MiB records fitting in a single S3 multipart part (including 160 B footer).
    pub(crate) fn provider_max_chunks_per_part(&self) -> u32 {
        max_chunks_per_part(self.provider_max_part_bytes.into_inner())
    }

    /// Effective single-shot upload cutoff in bytes (store override or global `files.upload_cutoff_bytes`).
    pub(crate) fn effective_upload_cutoff_bytes(&self, files: &FilesConfig) -> u64 {
        self.upload_cutoff_bytes
            .unwrap_or(files.upload_cutoff_bytes)
            .into_inner()
    }

    /// Effective `LCB2` chunks per non-final multipart part (store override or global `files.multipart_chunks_per_part`).
    pub(crate) fn effective_chunks_per_part(&self, files: &FilesConfig) -> u32 {
        self.chunks_per_part
            .unwrap_or(files.multipart_chunks_per_part)
            .into_inner()
    }
}

/// Resolved named blob store backend (`LocalPlaintext`, `LocalEncrypted`, or `S3Encrypted`).
#[derive(Debug, Clone)]
pub enum StoreConfig {
    LocalPlaintext(LocalPlaintextConfig),
    LocalEncrypted(Box<LocalEncryptedConfig>),
    S3Encrypted(Box<S3StoreConfig>),
}

impl StoreConfig {
    /// Return the store's encryption configuration if this store is encrypted (`LocalEncrypted` or `S3Encrypted`).
    pub fn encryption(&self) -> Option<&StoreEncryptionConfig> {
        match self {
            Self::LocalPlaintext(_) => None,
            Self::LocalEncrypted(local) => Some(&local.encryption),
            Self::S3Encrypted(s3) => Some(&s3.encryption),
        }
    }

    /// Return the local filesystem root directory if this store is backed by local disk (`LocalPlaintext` or `LocalEncrypted`).
    pub fn local_root(&self) -> Option<&Path> {
        match self {
            Self::LocalPlaintext(local) => Some(local.blob_dir.as_path()),
            Self::LocalEncrypted(local) => Some(local.blob_dir.as_path()),
            Self::S3Encrypted(_) => None,
        }
    }

    /// Whether this is the store that keeps files unencrypted, with references `blob:sha256/*`.
    pub fn is_plaintext(&self) -> bool {
        matches!(self, Self::LocalPlaintext(_))
    }

    /// Return `true` iff this store accepts new writes (`false` when `recipient_policy == LegacyReadOnly`).
    pub fn is_writable(&self) -> bool {
        !self
            .encryption()
            .is_some_and(|e| e.recipient_policy == RecipientPolicy::LegacyReadOnly)
    }

    /// Return `true` iff this store supports resumable multipart uploads (`S3Encrypted` and writable in Phases 0-2).
    pub fn supports_resumable_uploads(&self) -> bool {
        matches!(self, Self::S3Encrypted(_)) && self.is_writable()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGenerationConfig {
    id: u32,
    commitment: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStoreEncryptionConfig {
    mode: EncryptionMode,
    #[serde(default)]
    store_id: Option<String>,
    #[serde(default)]
    recipient_policy: RecipientPolicy,
    #[serde(default)]
    active_gen: Option<u32>,
    #[serde(default)]
    min_next_gen: Option<u32>,
    #[serde(default)]
    generations: Vec<RawGenerationConfig>,
    #[serde(default)]
    recipients: Vec<String>,
}

/// The limits are checked later, with the name of the store. An error in here loses its line and
/// the name of the setting, because serde reads a table with a `type` twice.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawS3StoreConfig {
    endpoint: String,
    access_key_id: Option<SecretSetting>,
    secret_access_key: Option<SecretSetting>,
    session_token: Option<SecretSetting>,
    region: String,
    bucket: String,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default = "default_true")]
    path_style: bool,
    #[serde(default)]
    allow_insecure_http: bool,
    #[serde(default)]
    upload_cutoff_bytes: Option<u64>,
    #[serde(default)]
    chunks_per_part: Option<u32>,
    #[serde(default = "default_s3_provider_max_part_bytes")]
    provider_max_part_bytes: u64,
    #[serde(default = "default_s3_provider_max_object_bytes")]
    provider_max_object_bytes: u64,
    #[serde(default)]
    sse: S3SseMode,
    #[serde(default)]
    request_timeout: Option<String>,
    #[serde(default)]
    connect_timeout: Option<String>,
    encryption: RawStoreEncryptionConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawStoreConfig {
    Local {
        #[serde(default)]
        blob_dir: Option<PathBuf>,
        #[serde(default)]
        encryption: Option<RawStoreEncryptionConfig>,
    },
    S3(Box<RawS3StoreConfig>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFilesConfig {
    #[serde(default)]
    blob_dir: Option<PathBuf>,
    #[serde(default)]
    default_store: Option<String>,
    #[serde(default)]
    stores: Option<BTreeMap<String, RawStoreConfig>>,
    /// No longer used. Accepted so that an existing file still loads.
    #[serde(default)]
    inline_threshold_bytes: u64,
    #[serde(default = "default_max_blob_bytes")]
    max_blob_bytes: BlobBytes,
    #[serde(default = "default_max_direct_upload_bytes")]
    max_direct_upload_bytes: DirectUploadBytes,
    #[serde(default = "default_download_ttl")]
    download_ttl: DownloadTtl,
    #[serde(
        default = "default_upload_ttl",
        deserialize_with = "deserialize_duration"
    )]
    upload_ttl: Duration,
    #[serde(default = "default_max_inline_image_bytes")]
    max_inline_image_bytes: usize,
    #[serde(default = "default_max_concurrent_transfers")]
    max_concurrent_transfers: ConcurrentTransfers,
    #[serde(default = "default_allow_inline_images")]
    allow_inline_images: bool,
    #[serde(default = "default_max_capabilities")]
    max_capabilities: usize,
    #[serde(default = "default_upload_cutoff_bytes")]
    upload_cutoff_bytes: UploadCutoff,
    #[serde(default = "default_multipart_chunks_per_part")]
    multipart_chunks_per_part: ChunksPerPart,
    #[serde(default = "default_max_proxied_chunks_per_part")]
    max_proxied_chunks_per_part: ChunksPerPart,
    #[serde(default = "default_multipart_session_ttl")]
    multipart_session_ttl: MultipartSessionTtl,
    #[serde(default = "default_max_open_uploads_per_user")]
    max_open_uploads_per_user: OpenUploads,
    #[serde(default)]
    multipart_strict_mime_allowlist: bool,
}

impl RawFilesConfig {
    pub(crate) fn secrets(&mut self) -> Vec<&mut SecretSetting> {
        self.stores
            .iter_mut()
            .flat_map(BTreeMap::values_mut)
            .filter_map(|store| match store {
                RawStoreConfig::Local { .. } => None,
                RawStoreConfig::S3(s3) => Some([
                    &mut s3.access_key_id,
                    &mut s3.secret_access_key,
                    &mut s3.session_token,
                ]),
            })
            .flatten()
            .flatten()
            .collect()
    }
}

impl Default for RawFilesConfig {
    fn default() -> Self {
        Self {
            blob_dir: None,
            default_store: None,
            stores: None,
            inline_threshold_bytes: 0,
            max_blob_bytes: default_max_blob_bytes(),
            max_direct_upload_bytes: default_max_direct_upload_bytes(),
            download_ttl: default_download_ttl(),
            upload_ttl: default_upload_ttl(),
            max_inline_image_bytes: default_max_inline_image_bytes(),
            max_concurrent_transfers: default_max_concurrent_transfers(),
            allow_inline_images: default_allow_inline_images(),
            max_capabilities: default_max_capabilities(),
            upload_cutoff_bytes: default_upload_cutoff_bytes(),
            multipart_chunks_per_part: default_multipart_chunks_per_part(),
            max_proxied_chunks_per_part: default_max_proxied_chunks_per_part(),
            multipart_session_ttl: default_multipart_session_ttl(),
            max_open_uploads_per_user: default_max_open_uploads_per_user(),
            multipart_strict_mime_allowlist: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FilesConfig {
    /// Local filesystem blob directory when a `type = "local"` store is configured (backwards-compatible field).
    pub blob_dir: PathBuf,
    /// Target store name for all new uploads (defaults to `"local"` when omitted).
    pub default_store: StoreName,
    /// All configured named stores (`1..=N`), ordered deterministically by `StoreName`.
    pub stores: BTreeMap<StoreName, StoreConfig>,
    pub max_blob_bytes: BlobBytes,
    pub max_direct_upload_bytes: DirectUploadBytes,
    pub download_ttl: DownloadTtl,
    pub upload_ttl: Duration,
    pub max_inline_image_bytes: usize,
    pub max_concurrent_transfers: ConcurrentTransfers,
    pub allow_inline_images: bool,
    pub max_capabilities: usize,
    pub upload_cutoff_bytes: UploadCutoff,
    pub multipart_chunks_per_part: ChunksPerPart,
    pub max_proxied_chunks_per_part: ChunksPerPart,
    pub multipart_session_ttl: MultipartSessionTtl,
    pub max_open_uploads_per_user: OpenUploads,
    pub multipart_strict_mime_allowlist: bool,
}

impl FilesConfig {
    /// Return the single configured legacy `LocalPlaintext` store, if any.
    pub fn plaintext_store(&self) -> Option<(&StoreName, &LocalPlaintextConfig)> {
        self.stores.iter().find_map(|(name, cfg)| match cfg {
            StoreConfig::LocalPlaintext(local) => Some((name, local)),
            StoreConfig::LocalEncrypted(_) | StoreConfig::S3Encrypted(_) => None,
        })
    }

    /// Iterate all local filesystem stores (`LocalPlaintext` and `LocalEncrypted`) in deterministic order,
    /// yielding `(store_name, blob_dir, is_encrypted)`.
    pub fn local_stores(&self) -> impl Iterator<Item = (&StoreName, &Path, bool)> {
        self.stores.iter().filter_map(|(name, cfg)| match cfg {
            StoreConfig::LocalPlaintext(local) => Some((name, local.blob_dir.as_path(), false)),
            StoreConfig::LocalEncrypted(local) => Some((name, local.blob_dir.as_path(), true)),
            StoreConfig::S3Encrypted(_) => None,
        })
    }

    /// Look up any configured store by `StoreName`.
    pub fn store(&self, name: &StoreName) -> Option<&StoreConfig> {
        self.stores.get(name)
    }

    /// Look up the encryption configuration for any encrypted store (`LocalEncrypted` or `S3Encrypted`).
    pub fn encrypted_store(&self, name: &StoreName) -> Option<&StoreEncryptionConfig> {
        self.stores.get(name).and_then(StoreConfig::encryption)
    }

    /// All encrypted stores, sorted by name, and whether each may have classical keys.
    pub fn encrypted_stores(&self) -> BTreeMap<StoreName, ClassicalKeys> {
        self.stores
            .iter()
            .filter_map(|(name, store)| {
                let policy = store.encryption()?.recipient_policy;
                Some((name.clone(), policy.classical_keys()))
            })
            .collect()
    }

    /// Look up a configured `LocalEncrypted` store by `StoreName`.
    pub fn local_encrypted_store(&self, name: &StoreName) -> Option<&LocalEncryptedConfig> {
        match self.stores.get(name) {
            Some(StoreConfig::LocalEncrypted(local)) => Some(local.as_ref()),
            _ => None,
        }
    }

    /// Return all configured `LocalEncrypted` store names in deterministic order.
    pub fn local_encrypted_store_names(&self) -> Vec<StoreName> {
        self.stores
            .iter()
            .filter(|(_, cfg)| matches!(cfg, StoreConfig::LocalEncrypted(_)))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Look up a configured `S3Encrypted` store by `StoreName`.
    pub fn s3_store(&self, name: &StoreName) -> Option<&S3StoreConfig> {
        match self.stores.get(name) {
            Some(StoreConfig::S3Encrypted(s3)) => Some(s3.as_ref()),
            _ => None,
        }
    }

    /// Return the store configuration targeted by `default_store`.
    pub fn default_store_config(&self) -> Option<&StoreConfig> {
        self.stores.get(&self.default_store)
    }

    /// Validate that no configured stores share a `store_id` across `LocalEncrypted` + `S3Encrypted`,
    /// have overlapping S3 `(canonical_endpoint, bucket, prefix)` namespaces, or have equal/nested
    /// local `blob_dir` paths (Stage 1).
    pub fn validate_store_namespaces(&self) -> Result<()> {
        validate_store_namespaces(&self.stores)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesValidationMode {
    /// Strict startup validation (`serve`, `doctor`, `keys rewrap`): requires `store_id`,
    /// `active_gen`, `min_next_gen`, non-empty `generations`, credentials, and identities.
    Strict,
    /// Bootstrap mode (`keys --store <name> init`): permits `store_id`, `active_gen`,
    /// `min_next_gen`, and `generations` to be omitted before generation 1 is initialized.
    Bootstrap,
}

/// Bootstrap bundle loaded for `myctx keys --store <name> init` on an S3 store without requiring DB/OAuth secrets.
#[derive(Debug, Clone)]
pub struct S3StoreBootstrapConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub store: S3StoreConfig,
}

/// Strictly validated S3 store bundle loaded for S3-only CLI commands (`keys drain-uploads`, etc.)
/// without requiring DB or OAuth secrets.
#[derive(Debug, Clone)]
pub struct S3StoreCliConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub store: S3StoreConfig,
    pub identities: Option<AgeIdentities>,
}

/// Backend-specific target for an encrypted-store CLI operation (`LocalEncrypted` or `S3Encrypted`).
#[derive(Debug, Clone)]
pub enum EncryptedStoreCliTarget {
    Local(Box<LocalEncryptedConfig>),
    S3(Box<S3StoreConfig>),
}

impl EncryptedStoreCliTarget {
    /// Return the encryption configuration for this target store.
    pub fn encryption(&self) -> &StoreEncryptionConfig {
        match self {
            Self::Local(local) => &local.encryption,
            Self::S3(store) => &store.encryption,
        }
    }

    /// Extract the S3 store config, failing if the target is a local store.
    pub fn into_s3(self, store_name: &StoreName) -> Result<S3StoreConfig> {
        match self {
            Self::S3(store) => Ok(*store),
            Self::Local(_) => {
                anyhow::bail!(
                    "store {store_name:?} is not configured as type = \"s3\" in [files.stores]"
                )
            }
        }
    }
}

/// Bootstrap bundle for `myctx keys --store <name> init` / `inspect` on any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`) without requiring DB, OAuth, or `age` identity secrets.
#[derive(Debug, Clone)]
pub struct EncryptedStoreBootstrapConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub target: EncryptedStoreCliTarget,
}

/// Strictly validated bundle for encrypted-store CLI commands (`keys rewrap`, `keys rotate-gen`,
/// `verify-blobs --store`, `recover-blob --store`) on either `LocalEncrypted` or `S3Encrypted`
/// without requiring DB or OAuth secrets.
#[derive(Debug, Clone)]
pub struct EncryptedStoreCliConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub target: EncryptedStoreCliTarget,
    pub identities: Option<AgeIdentities>,
}

/// Bootstrap bundle for `myctx local-qualify --store <name>` on any local store
/// (`LocalPlaintext` or `LocalEncrypted`) without requiring DB, OAuth, S3, or `age` identity secrets.
#[derive(Debug, Clone)]
pub struct LocalStoreQualifyConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub blob_dir: PathBuf,
    pub is_encrypted: bool,
}

fn canonicalize_s3_endpoint(raw: &str, allow_insecure_http: bool, label: &str) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{label}.endpoint must not be empty");
    }
    let parsed = Url::parse(trimmed).with_context(|| format!("invalid {label}.endpoint URL"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            anyhow::bail!(
                "{label}.endpoint uses insecure http://; set allow_insecure_http = true ONLY for private LAN/loopback deployments"
            );
        }
        other => {
            anyhow::bail!(
                "{label}.endpoint must use https:// (or http:// with allow_insecure_http = true), got {other:?}"
            );
        }
    }
    let Some(host) = parsed.host_str() else {
        anyhow::bail!("{label}.endpoint is missing host");
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        anyhow::bail!("{label}.endpoint must not contain userinfo, query, or fragment");
    }
    let scheme = parsed.scheme();
    let path = parsed.path().trim_end_matches('/');
    let authority = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    let canonical = if path.is_empty() {
        authority
    } else {
        format!("{authority}{path}")
    };
    Url::parse(&canonical).with_context(|| format!("invalid {label}.endpoint URL"))
}

fn prefixes_overlap(a: &S3Prefix, b: &S3Prefix) -> bool {
    let a = a.as_str();
    let b = b.as_str();
    if a.is_empty() || b.is_empty() || a == b {
        return true;
    }
    (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/'))
        || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut has_root = false;
    path.components().for_each(|comp| match comp {
        Component::Prefix(p) => out.push(p.as_os_str()),
        Component::RootDir => {
            has_root = true;
            out.push(comp.as_os_str());
        }
        Component::CurDir => {}
        Component::ParentDir => {
            let last_is_normal = matches!(out.components().next_back(), Some(Component::Normal(_)));
            if last_is_normal {
                out.pop();
            } else if !has_root {
                out.push(comp.as_os_str());
            }
        }
        Component::Normal(seg) => out.push(seg),
    });
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Resolve a local `blob_dir` for Stage 1 namespace overlap validation:
/// canonicalize directly if it exists; otherwise normalize lexical components (`.`, `..`, trailing
/// slashes), canonicalize the deepest existing ancestor, and re-append the remaining tail.
fn resolve_local_path_for_overlap(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let normalized = normalize_lexical_path(&anchored);
    normalized
        .ancestors()
        .find_map(|ancestor| {
            let mut resolved = fs::canonicalize(ancestor).ok()?;
            resolved.extend(normalized.strip_prefix(ancestor).ok()?);
            Some(resolved)
        })
        .unwrap_or(normalized)
}

fn path_components_equal(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    match (a, b) {
        (Component::Normal(sa), Component::Normal(sb)) => match (sa.to_str(), sb.to_str()) {
            (Some(ta), Some(tb)) => ta.to_lowercase() == tb.to_lowercase(),
            _ => sa == sb,
        },
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            match (pa.as_os_str().to_str(), pb.as_os_str().to_str()) {
                (Some(ta), Some(tb)) => ta.to_lowercase() == tb.to_lowercase(),
                _ => pa == pb,
            }
        }
        _ => a == b,
    }
}

pub fn local_paths_overlap_with_case(a: &Path, b: &Path, case_insensitive: bool) -> bool {
    let a_comps: Vec<Component<'_>> = a.components().collect();
    let b_comps: Vec<Component<'_>> = b.components().collect();
    if a_comps.is_empty() || b_comps.is_empty() {
        return false;
    }
    let min_len = a_comps.len().min(b_comps.len());
    a_comps[..min_len]
        .iter()
        .zip(&b_comps[..min_len])
        .all(|(ca, cb)| path_components_equal(*ca, *cb, case_insensitive))
}

fn local_paths_overlap(a: &Path, b: &Path) -> bool {
    let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
    local_paths_overlap_with_case(a, b, case_insensitive)
}

fn validate_store_namespaces(stores: &BTreeMap<StoreName, StoreConfig>) -> Result<()> {
    // 1. Global store_id uniqueness across ALL encrypted stores (LocalEncrypted + S3Encrypted).
    let mut seen_store_ids: HashMap<StoreId, &StoreName> = HashMap::new();
    let mut s3_entries: Vec<(&StoreName, &S3StoreConfig, String)> = Vec::new();
    let mut local_entries: Vec<(&StoreName, &Path, PathBuf)> = Vec::new();

    stores.iter().try_for_each(|(name, cfg)| {
        if let Some(enc) = cfg.encryption()
            && let Some(store_id) = enc.store_id
            && let Some(prev) = seen_store_ids.insert(store_id, name)
        {
            anyhow::bail!(
                "duplicate encryption.store_id ({store_id}) shared by stores {prev:?} and {name:?}"
            );
        }

        match cfg {
            StoreConfig::S3Encrypted(s3) => {
                let label = format!("files.stores.{name}");
                let canonical = canonicalize_s3_endpoint(
                    s3.canonical_endpoint(),
                    s3.allow_insecure_http,
                    &label,
                )?;
                s3_entries.push((
                    name,
                    s3.as_ref(),
                    canonical.as_str().trim_end_matches('/').to_string(),
                ));
            }
            StoreConfig::LocalPlaintext(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, local.blob_dir.as_path(), resolved));
            }
            StoreConfig::LocalEncrypted(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, local.blob_dir.as_path(), resolved));
            }
        }
        anyhow::Ok(())
    })?;

    // 2. S3 physical namespace overlap check on (canonical_endpoint, bucket, prefix).
    s3_entries.iter().enumerate().try_for_each(|(idx, (name_a, s3_a, endpoint_a))| {
        s3_entries[idx + 1..].iter().try_for_each(|(name_b, s3_b, endpoint_b)| {
            if endpoint_a == endpoint_b
                && s3_a.bucket == s3_b.bucket
                && prefixes_overlap(&s3_a.prefix, &s3_b.prefix)
            {
                anyhow::bail!(
                    "S3 stores {name_a:?} (prefix {:?}) and {name_b:?} (prefix {:?}) have overlapping physical namespaces on endpoint {} bucket {}",
                    s3_a.prefix.as_str(),
                    s3_b.prefix.as_str(),
                    endpoint_a,
                    s3_a.bucket
                );
            }
            anyhow::Ok(())
        })
    })?;

    // 3. Stage 1 local directory overlap check across all LocalPlaintext and LocalEncrypted stores.
    local_entries.iter().enumerate().try_for_each(|(idx, (name_a, raw_a, resolved_a))| {
        local_entries[idx + 1..].iter().try_for_each(|(name_b, raw_b, resolved_b)| {
            if local_paths_overlap(resolved_a, resolved_b) {
                anyhow::bail!(
                    "local stores {name_a:?} ({}) and {name_b:?} ({}) have equal or nested blob_dir paths (resolved: {} and {})",
                    raw_a.display(),
                    raw_b.display(),
                    resolved_a.display(),
                    resolved_b.display(),
                );
            }
            anyhow::Ok(())
        })
    })?;

    Ok(())
}

fn validate_store_encryption(
    raw: RawStoreEncryptionConfig,
    label: &str,
    mode: FilesValidationMode,
) -> Result<StoreEncryptionConfig> {
    if raw.recipients.is_empty() {
        anyhow::bail!(
            "{label}.encryption.recipients must configure 1..={MAX_STORE_RECIPIENTS} age public recipients"
        );
    }
    if raw.recipients.len() > MAX_STORE_RECIPIENTS {
        anyhow::bail!(
            "{label}.encryption.recipients exceeds maximum of {MAX_STORE_RECIPIENTS} (got {})",
            raw.recipients.len()
        );
    }

    let mut recipients = Vec::with_capacity(raw.recipients.len());
    let mut seen_recipients = HashSet::with_capacity(raw.recipients.len());
    let mut has_pq = false;
    let mut has_classical = false;
    (1..)
        .zip(raw.recipients)
        .try_for_each(|(entry, raw_recipient)| {
            let parsed = AgeRecipient::try_new(&raw_recipient)
                .with_context(|| format!("invalid {label}.encryption.recipients, entry {entry}"))?;
            if !seen_recipients.insert(parsed.as_str().to_string()) {
                anyhow::bail!(
                    "{label}.encryption.recipients, entry {entry}, repeats an earlier one"
                );
            }
            if parsed.is_post_quantum() {
                has_pq = true;
            } else {
                has_classical = true;
            }
            recipients.push(parsed);
            anyhow::Ok(())
        })?;

    if has_pq && has_classical {
        anyhow::bail!(
            "{label}.encryption.recipients must not mix post-quantum (age1pq1...) and classical (age1...) recipients"
        );
    }
    if raw.recipient_policy == RecipientPolicy::PqRequired && has_classical {
        anyhow::bail!(
            "{label}.encryption.recipients contains a classical age1... recipient, which is forbidden under recipient_policy = \"pq-required\""
        );
    }

    let store_id =
        match raw.store_id {
            Some(raw_id) => {
                let trimmed = raw_id.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(StoreId::parse(trimmed).with_context(|| {
                        format!("invalid {label}.encryption.store_id: {trimmed:?}")
                    })?)
                }
            }
            None => None,
        };

    let mut generations = Vec::with_capacity(raw.generations.len());
    let mut seen_gen_ids = HashSet::with_capacity(raw.generations.len());
    let mut max_gen_id: Option<u32> = None;
    raw.generations.into_iter().try_for_each(|g| {
        let id = GenerationId::try_from(g.id).ok().with_context(|| {
            format!("{label}.encryption.generations[].id must be at least 1, not 0")
        })?;
        if !seen_gen_ids.insert(id) {
            anyhow::bail!(
                "duplicate generation id {} in {label}.encryption.generations",
                g.id
            );
        }
        let commitment = GenerationCommitment::try_new(&g.commitment).with_context(|| {
            format!(
                "invalid commitment for generation {} in {label}.encryption.generations",
                g.id
            )
        })?;
        max_gen_id = Some(max_gen_id.map_or(g.id, |m| m.max(g.id)));
        generations.push(GenerationConfig { id, commitment });
        anyhow::Ok(())
    })?;

    let active_gen = raw
        .active_gen
        .map(|entered| {
            GenerationId::try_from(entered)
                .ok()
                .with_context(|| format!("{label}.encryption.active_gen must be at least 1, not 0"))
        })
        .transpose()?;
    if let Some(active_gen) = active_gen
        && !generations.is_empty()
        && !seen_gen_ids.contains(&active_gen)
    {
        anyhow::bail!(
            "{label}.encryption.active_gen ({active_gen}) is not present in {label}.encryption.generations"
        );
    }

    if let (Some(min_next), Some(max_id)) = (raw.min_next_gen, max_gen_id)
        && min_next <= max_id
    {
        anyhow::bail!(
            "{label}.encryption.min_next_gen ({min_next}) must be strictly greater than max generation id ({max_id})"
        );
    }

    if mode == FilesValidationMode::Strict {
        if store_id.is_none() {
            anyhow::bail!(
                "missing {label}.encryption.store_id (run `myctx keys --store <name> init` first)"
            );
        }
        if generations.is_empty() {
            anyhow::bail!(
                "{label}.encryption.generations must contain at least one pinned generation"
            );
        }
        if active_gen.is_none() {
            anyhow::bail!("missing {label}.encryption.active_gen");
        }
        if raw.min_next_gen.is_none() {
            anyhow::bail!("missing {label}.encryption.min_next_gen");
        }
    }

    Ok(StoreEncryptionConfig {
        mode: raw.mode,
        store_id,
        recipient_policy: raw.recipient_policy,
        active_gen,
        min_next_gen: raw.min_next_gen,
        generations,
        recipients,
    })
}

pub fn resolve_raw_files(raw: RawFilesConfig, mode: FilesValidationMode) -> Result<FilesConfig> {
    let max_blob_bytes = raw.max_blob_bytes.into_inner();
    let max_direct_upload_bytes = raw.max_direct_upload_bytes.into_inner();
    if (max_direct_upload_bytes as u64) > max_blob_bytes {
        anyhow::bail!(
            "files.max_direct_upload_bytes ({max_direct_upload_bytes}) must be <= files.max_blob_bytes ({max_blob_bytes})"
        );
    }
    let max_proxied_chunks_per_part = raw.max_proxied_chunks_per_part.into_inner();
    let multipart_chunks_per_part = raw.multipart_chunks_per_part.into_inner();
    if max_proxied_chunks_per_part < multipart_chunks_per_part {
        anyhow::bail!(
            "files.max_proxied_chunks_per_part ({max_proxied_chunks_per_part}) must be >= files.multipart_chunks_per_part ({multipart_chunks_per_part})"
        );
    }

    let mut stores: BTreeMap<StoreName, StoreConfig> = BTreeMap::new();
    let mut local_plaintext_blob_dir: Option<PathBuf> = None;

    match raw.stores {
        None => {
            let local_name = StoreName::try_new(DEFAULT_LOCAL_STORE_NAME)
                .context("internal error: invalid default local store name")?;
            let blob_dir = raw.blob_dir.unwrap_or_else(default_blob_dir);
            if blob_dir.as_os_str().is_empty() {
                anyhow::bail!("files.blob_dir must not be empty");
            }
            local_plaintext_blob_dir = Some(blob_dir.clone());
            stores.insert(
                local_name,
                StoreConfig::LocalPlaintext(LocalPlaintextConfig { blob_dir }),
            );
        }
        Some(raw_stores) => {
            if raw.blob_dir.is_some() {
                anyhow::bail!(
                    "conflicting files configuration: move [files].blob_dir into [files.stores.local] when [files.stores] is configured"
                );
            }
            if raw_stores.is_empty() {
                anyhow::bail!("[files.stores] must configure at least one store");
            }
            let mut local_plaintext_count = 0usize;
            raw_stores.into_iter().try_for_each(|(raw_name, raw_store)| {
                let name = StoreName::try_new(&raw_name)
                    .with_context(|| format!("invalid store name in [files.stores.{raw_name}]"))?;
                if stores.contains_key(&name) {
                    anyhow::bail!("duplicate store name after normalization: [files.stores.{name}]");
                }
                let label = format!("files.stores.{name}");
                match raw_store {
                    RawStoreConfig::Local {
                        blob_dir,
                        encryption: None,
                    } => {
                        local_plaintext_count += 1;
                        if local_plaintext_count > 1 {
                            anyhow::bail!(
                                "at most one plaintext local store (type = \"local\" without [encryption]) may be configured in [files.stores]"
                            );
                        }
                        let blob_dir = blob_dir.unwrap_or_else(default_blob_dir);
                        if blob_dir.as_os_str().is_empty() {
                            anyhow::bail!("{label}.blob_dir must not be empty");
                        }
                        local_plaintext_blob_dir = Some(blob_dir.clone());
                        stores.insert(name, StoreConfig::LocalPlaintext(LocalPlaintextConfig { blob_dir }));
                    }
                    RawStoreConfig::Local {
                        blob_dir,
                        encryption: Some(raw_encryption),
                    } => {
                        let Some(blob_dir) = blob_dir else {
                            anyhow::bail!("{label}.blob_dir is required for encrypted local stores");
                        };
                        if blob_dir.as_os_str().is_empty() {
                            anyhow::bail!("{label}.blob_dir must not be empty");
                        }
                        if !blob_dir.is_absolute() {
                            anyhow::bail!(
                                "{label}.blob_dir ({}) must be an absolute path for encrypted local stores",
                                blob_dir.display()
                            );
                        }
                        let encryption = validate_store_encryption(raw_encryption, &label, mode)?;
                        if lcb2_ciphertext_len(max_blob_bytes).is_none() {
                            anyhow::bail!(
                                "files.max_blob_bytes ({max_blob_bytes}) exceeds LCB2 maximum representable plaintext size"
                            );
                        }
                        stores.insert(
                            name,
                            StoreConfig::LocalEncrypted(Box::new(LocalEncryptedConfig {
                                blob_dir,
                                encryption,
                            })),
                        );
                    }
                    RawStoreConfig::S3(raw_s3) => {
                        let RawS3StoreConfig {
                            endpoint,
                            access_key_id,
                            secret_access_key,
                            session_token,
                            region,
                            bucket,
                            prefix,
                            path_style,
                            allow_insecure_http,
                            upload_cutoff_bytes,
                            chunks_per_part,
                            provider_max_part_bytes,
                            provider_max_object_bytes,
                            sse,
                            request_timeout,
                            connect_timeout,
                            encryption,
                        } = *raw_s3;
                        let canonical_endpoint =
                            canonicalize_s3_endpoint(&endpoint, allow_insecure_http, &label)?;
                        let region = S3Region::try_new(&region)
                            .with_context(|| format!("invalid {label}.region: {region:?}"))?;
                        let bucket = S3Bucket::try_new(&bucket)
                            .with_context(|| format!("invalid {label}.bucket: {bucket:?}"))?;
                        let prefix = match prefix {
                            Some(p) => S3Prefix::try_new(&p)
                                .with_context(|| format!("invalid {label}.prefix: {p:?}"))?,
                            None => S3Prefix::default(),
                        };
                        let invalid = |setting: &str| format!("invalid {label}.{setting}");
                        let secret = |setting: &str, entered: Option<SecretSetting>| {
                            entered
                                .map(SecretSetting::into_text)
                                .transpose()
                                .with_context(|| invalid(setting))
                        };
                        let needed = |setting: &str, entered| {
                            secret(setting, entered)?
                                .with_context(|| format!("{label}.{setting} is missing"))
                        };
                        let closed = [&access_key_id, &secret_access_key, &session_token]
                            .into_iter()
                            .any(|secret| matches!(secret, Some(SecretSetting::Closed)));
                        let open_credentials = || {
                            anyhow::Ok(S3Credentials {
                            access_key_id: S3AccessKeyId::new(needed(
                                "access_key_id",
                                access_key_id,
                            )?),
                            secret_access_key: S3SecretAccessKey::new(needed(
                                "secret_access_key",
                                secret_access_key,
                            )?),
                            session_token: secret("session_token", session_token)?
                                .map(S3SessionToken::new),
                            })
                        };
                        let credentials = if closed { None } else { Some(open_credentials()?) };
                        let request_timeout = request_timeout
                            .map_or(Ok(DEFAULT_S3_REQUEST_TIMEOUT), |entered| -> Result<_> {
                                Ok(S3RequestTimeout::try_new(parse_config_duration(&entered)?)?)
                            })
                            .with_context(|| invalid("request_timeout"))?;
                        let connect_timeout = connect_timeout
                            .map_or(Ok(DEFAULT_S3_CONNECT_TIMEOUT), |entered| -> Result<_> {
                                Ok(S3ConnectTimeout::try_new(parse_config_duration(&entered)?)?)
                            })
                            .with_context(|| invalid("connect_timeout"))?;
                        let upload_cutoff_bytes = upload_cutoff_bytes
                            .map(UploadCutoff::try_new)
                            .transpose()
                            .with_context(|| invalid("upload_cutoff_bytes"))?;
                        let provider_max_part_bytes =
                            ProviderPartBytes::try_new(provider_max_part_bytes)
                                .with_context(|| invalid("provider_max_part_bytes"))?;
                        let chunks_per_part = chunks_per_part
                            .map(ChunksPerPart::try_new)
                            .transpose()
                            .with_context(|| invalid("chunks_per_part"))?;

                        let encryption = validate_store_encryption(encryption, &label, mode)?;
                        let s3 = S3StoreConfig {
                            endpoint: canonical_endpoint,
                            credentials,
                            region,
                            bucket,
                            prefix,
                            path_style,
                            allow_insecure_http,
                            upload_cutoff_bytes,
                            chunks_per_part,
                            provider_max_part_bytes,
                            provider_max_object_bytes,
                            sse,
                            request_timeout,
                            connect_timeout,
                            encryption,
                        };

                        let k_provider_max = s3.provider_max_chunks_per_part();
                        if max_proxied_chunks_per_part > k_provider_max {
                            anyhow::bail!(
                                "files.max_proxied_chunks_per_part ({max_proxied_chunks_per_part}) exceeds {label} provider ceiling ({k_provider_max})"
                            );
                        }
                        // The provider takes at least that many, as checked above.
                        if let Some(k) = chunks_per_part.map(ChunksPerPart::into_inner)
                            && k > max_proxied_chunks_per_part
                        {
                            anyhow::bail!(
                                "{label}.chunks_per_part ({k}) must be <= files.max_proxied_chunks_per_part ({max_proxied_chunks_per_part})"
                            );
                        }

                        let Some(max_ct_len) = lcb2_ciphertext_len(max_blob_bytes) else {
                            anyhow::bail!(
                                "files.max_blob_bytes ({max_blob_bytes}) exceeds LCB2 maximum representable plaintext size"
                            );
                        };
                        if max_ct_len > s3.provider_max_object_bytes {
                            anyhow::bail!(
                                "LCB2 ciphertext size for files.max_blob_bytes ({max_ct_len} B) exceeds {label}.provider_max_object_bytes ({} B)",
                                s3.provider_max_object_bytes
                            );
                        }

                        stores.insert(name, StoreConfig::S3Encrypted(Box::new(s3)));
                    }
                }
                anyhow::Ok(())
            })?;
        }
    }

    // Enforce global store_id uniqueness, non-overlapping S3 namespaces, and Stage 1 local path overlap.
    validate_store_namespaces(&stores)?;

    let default_store = match raw.default_store {
        Some(raw_default) => {
            let parsed = StoreName::try_new(&raw_default)
                .with_context(|| format!("invalid files.default_store: {raw_default:?}"))?;
            if !stores.contains_key(&parsed) {
                anyhow::bail!("files.default_store {parsed:?} is not configured in [files.stores]");
            }
            parsed
        }
        None => {
            let local_name = StoreName::try_new(DEFAULT_LOCAL_STORE_NAME)
                .context("internal error: invalid default local store name")?;
            if stores.contains_key(&local_name) {
                local_name
            } else {
                anyhow::bail!(
                    "files.default_store is required when [files.stores] does not configure a \"local\" store"
                );
            }
        }
    };

    if let Some(default_cfg) = stores.get(&default_store)
        && !default_cfg.is_writable()
    {
        anyhow::bail!(
            "files.default_store {default_store:?} has recipient_policy = \"legacy-read-only\" and cannot act as an active write store"
        );
    }

    let compat_blob_dir = local_plaintext_blob_dir
        .or_else(|| {
            stores
                .get(&default_store)
                .and_then(StoreConfig::local_root)
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(default_blob_dir);

    if raw.inline_threshold_bytes > 0 {
        tracing::warn!(
            "files.inline_threshold_bytes is ignored: every upload goes to the default store"
        );
    }

    Ok(FilesConfig {
        blob_dir: compat_blob_dir,
        default_store,
        stores,
        max_blob_bytes: raw.max_blob_bytes,
        max_direct_upload_bytes: raw.max_direct_upload_bytes,
        download_ttl: raw.download_ttl,
        upload_ttl: raw.upload_ttl,
        max_inline_image_bytes: raw.max_inline_image_bytes,
        max_concurrent_transfers: raw.max_concurrent_transfers,
        allow_inline_images: raw.allow_inline_images,
        max_capabilities: raw.max_capabilities,
        upload_cutoff_bytes: raw.upload_cutoff_bytes,
        multipart_chunks_per_part: raw.multipart_chunks_per_part,
        max_proxied_chunks_per_part: raw.max_proxied_chunks_per_part,
        multipart_session_ttl: raw.multipart_session_ttl,
        max_open_uploads_per_user: raw.max_open_uploads_per_user,
        multipart_strict_mime_allowlist: raw.multipart_strict_mime_allowlist,
    })
}

#[cfg(test)]
mod tests {
    use myctx_test_basics::test_pq_age_recipient;

    use super::*;

    #[test]
    fn a_wrong_public_key_is_named_by_its_place_and_not_shown() -> Result<()> {
        let public = test_pq_age_recipient(7)?;
        [
            ("AGE-SECRET-KEY-PQ-1DEMO", "private age key"),
            ("age1pq1demo", "not a valid public age key"),
            (public.as_str(), "repeats an earlier one"),
        ]
        .into_iter()
        .try_for_each(|(second, expected)| {
            let raw = toml::from_str(&format!(
                "mode = \"encrypted\"\nrecipients = [\"{public}\", \"{second}\"]"
            ))?;
            let error = validate_store_encryption(raw, "demo", FilesValidationMode::Strict)
                .err()
                .context("a wrong public key was accepted")?;
            let error = format!("{error:#}");
            assert!(
                error.contains("demo.encryption.recipients, entry 2"),
                "{error}"
            );
            assert!(
                error.contains(expected) && !error.contains(second),
                "{error}"
            );
            anyhow::Ok(())
        })
    }
}
