use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
use myctx_blobs::options::{
    MAX_STORE_RECIPIENTS, PinnedGeneration, S3AccessKeyId, S3Credentials, S3Limits,
    S3SecretAccessKey, S3SessionToken, max_chunks_per_part,
};
use myctx_blobs::{LCB2_MAX_PLAINTEXT_BYTES, lcb2_ciphertext_len};
use myctx_types::{
    GenerationCommitment, GenerationId, S3Bucket, S3Prefix, S3Region, StoreId, StoreName,
};
use nutype::nutype;
use serde::{Deserialize, Deserializer};
use url::Url;

use crate::defaults::{
    default_allow_inline_images, default_blob_dir, default_download_ttl, default_max_blob_bytes,
    default_max_capabilities, default_max_concurrent_transfers, default_max_direct_upload_bytes,
    default_max_inline_image_bytes, default_max_open_uploads_per_user,
    default_max_proxied_chunks_per_part, default_multipart_chunks_per_part,
    default_multipart_session_ttl, default_upload_cutoff_bytes, default_upload_ttl,
};
use crate::entered::{
    AddressRefused, no_login, no_query_or_fragment, none_if_empty, url, web_address,
    without_slashes_at_the_end,
};
use crate::limits::{
    BlobBytes, ChunksPerPart, ConcurrentTransfers, DirectUploadBytes, DownloadTtl,
    MultipartSessionTtl, NumberOutsideLimit, OpenLinks, OpenUploads, ProviderPartBytes,
    S3ConnectTimeout, S3RequestTimeout, UploadCutoff, UploadTtl, unwrap_in_const,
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

/// The setting `mode` is required, so that a later version can add another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EncryptionMode {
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

/// Application-layer encryption settings for an encrypted blob store (`[files.stores.<name>.encryption]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreEncryptionConfig {
    /// Immutable UUIDv7 cryptographic domain (`Some` in strict mode; optional in `keys init` bootstrap mode).
    pub store_id: Option<StoreId>,
    pub recipient_policy: RecipientPolicy,
    /// Pinned active write generation (`Some` in strict mode; optional in bootstrap mode).
    pub active_gen: Option<GenerationId>,
    /// Durable monotonic lower bound for next allocated generation (`Some` in strict mode; optional in bootstrap mode).
    pub min_next_gen: Option<u32>,
    /// The generations that are accepted, each with the commitment of its key.
    pub generations: Vec<PinnedGeneration>,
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
    pub credentials: S3Credentials,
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
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGenerationConfig {
    #[serde(deserialize_with = "generation_id")]
    id: GenerationId,
    commitment: GenerationCommitment,
}

/// Let GenerationId check the number, but report the limit in the same words as other settings.
fn generation_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<GenerationId, D::Error> {
    let entered = u32::deserialize(deserializer)?;
    GenerationId::try_from(entered).map_err(|_zero| {
        serde::de::Error::custom(NumberOutsideLimit::TooSmall {
            min: GenerationId::FIRST.get().into(),
            entered: entered.into(),
        })
    })
}

fn active_generation<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<GenerationId>, D::Error> {
    generation_id(deserializer).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStoreEncryptionConfig {
    mode: EncryptionMode,
    #[serde(default, deserialize_with = "none_if_empty")]
    store_id: Option<StoreId>,
    #[serde(default)]
    recipient_policy: RecipientPolicy,
    #[serde(default, deserialize_with = "active_generation")]
    active_gen: Option<GenerationId>,
    #[serde(default)]
    min_next_gen: Option<u32>,
    #[serde(default)]
    generations: Vec<RawGenerationConfig>,
    #[serde(default)]
    recipients: Vec<AgeRecipient>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoreKind {
    Local,
    S3,
}

/// A folder. It can be relative, except for an encrypted store.
#[nutype(
    validate(with = some_folder, error = NoFolder),
    derive(Debug, Clone, Deserialize)
)]
struct BlobDir(PathBuf);

#[derive(Debug, thiserror::Error)]
#[error("must be the path of a folder.")]
struct NoFolder;

fn some_folder(path: &Path) -> Result<(), NoFolder> {
    if path.as_os_str().is_empty() {
        Err(NoFolder)
    } else {
        Ok(())
    }
}

/// Without the slashes at the end, so that two stores in the same place are equal.
#[nutype(
    sanitize(with = without_slashes_at_the_end),
    validate(with = an_endpoint, error = AddressRefused),
    derive(Debug, Clone, AsRef, Deserialize)
)]
struct S3Endpoint(#[serde(deserialize_with = "url")] Url);

fn an_endpoint(url: &Url) -> Result<(), AddressRefused> {
    web_address(url)?;
    no_login(url)?;
    no_query_or_fragment(url)
}

/// A store as it stands in the file, with the settings of both kinds. An enum with a tag would make `serde` read the
/// table twice, and an error would lose its line and the name of the setting. Everybody else gets a [`StoreConfig`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStoreConfig {
    #[serde(rename = "type")]
    kind: StoreKind,
    encryption: Option<RawStoreEncryptionConfig>,
    blob_dir: Option<BlobDir>,
    endpoint: Option<S3Endpoint>,
    access_key_id: Option<SecretSetting>,
    secret_access_key: Option<SecretSetting>,
    session_token: Option<SecretSetting>,
    region: Option<S3Region>,
    bucket: Option<S3Bucket>,
    prefix: Option<S3Prefix>,
    path_style: Option<bool>,
    allow_insecure_http: Option<bool>,
    upload_cutoff_bytes: Option<UploadCutoff>,
    chunks_per_part: Option<ChunksPerPart>,
    provider_max_part_bytes: Option<ProviderPartBytes>,
    provider_max_object_bytes: Option<u64>,
    sse: Option<S3SseMode>,
    request_timeout: Option<S3RequestTimeout>,
    connect_timeout: Option<S3ConnectTimeout>,
}

impl RawStoreConfig {
    fn refuse_settings_of_the_other_kind(&self, label: &str) -> Result<()> {
        let of_s3 = [
            ("endpoint", self.endpoint.is_some()),
            ("access_key_id", self.access_key_id.is_some()),
            ("secret_access_key", self.secret_access_key.is_some()),
            ("session_token", self.session_token.is_some()),
            ("region", self.region.is_some()),
            ("bucket", self.bucket.is_some()),
            ("prefix", self.prefix.is_some()),
            ("path_style", self.path_style.is_some()),
            ("allow_insecure_http", self.allow_insecure_http.is_some()),
            ("upload_cutoff_bytes", self.upload_cutoff_bytes.is_some()),
            ("chunks_per_part", self.chunks_per_part.is_some()),
            (
                "provider_max_part_bytes",
                self.provider_max_part_bytes.is_some(),
            ),
            (
                "provider_max_object_bytes",
                self.provider_max_object_bytes.is_some(),
            ),
            ("sse", self.sse.is_some()),
            ("request_timeout", self.request_timeout.is_some()),
            ("connect_timeout", self.connect_timeout.is_some()),
        ];
        let of_local = [("blob_dir", self.blob_dir.is_some())];
        let (others, kind, other) = match self.kind {
            StoreKind::Local => (of_s3.as_slice(), "local", "s3"),
            StoreKind::S3 => (of_local.as_slice(), "s3", "local"),
        };
        others
            .iter()
            .filter(|(_, is_set)| *is_set)
            .try_for_each(|(setting, _)| {
                anyhow::bail!("{label}.{setting} is only for a store with type = \"{other}\", and this one has type = \"{kind}\"")
            })
    }
}

/// Compare store names after StoreName has trimmed whitespace and folded case.
fn stores_by_name<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<StoreName, RawStoreConfig>>, D::Error> {
    crate::entered::by_name(
        deserializer,
        "a table of stores",
        "two stores have the same name after trimming whitespace and ignoring case",
    )
    .map(Some)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFilesConfig {
    #[serde(default)]
    blob_dir: Option<BlobDir>,
    #[serde(default)]
    default_store: Option<StoreName>,
    #[serde(default, deserialize_with = "stores_by_name")]
    stores: Option<BTreeMap<StoreName, RawStoreConfig>>,
    /// No longer used. Accepted so that an existing file still loads.
    #[serde(default)]
    inline_threshold_bytes: u64,
    #[serde(default = "default_max_blob_bytes")]
    max_blob_bytes: BlobBytes,
    #[serde(default = "default_max_direct_upload_bytes")]
    max_direct_upload_bytes: DirectUploadBytes,
    #[serde(default = "default_download_ttl")]
    download_ttl: DownloadTtl,
    #[serde(default = "default_upload_ttl")]
    upload_ttl: UploadTtl,
    #[serde(default = "default_max_inline_image_bytes")]
    max_inline_image_bytes: usize,
    #[serde(default = "default_max_concurrent_transfers")]
    max_concurrent_transfers: ConcurrentTransfers,
    #[serde(default = "default_allow_inline_images")]
    allow_inline_images: bool,
    #[serde(default = "default_max_capabilities")]
    max_capabilities: OpenLinks,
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
    pub(crate) fn has_secret(&self) -> bool {
        self.stores.iter().flat_map(BTreeMap::values).any(|store| {
            store.access_key_id.is_some()
                || store.secret_access_key.is_some()
                || store.session_token.is_some()
        })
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
    /// Target store name for all new uploads (defaults to `"local"` when omitted).
    pub default_store: StoreName,
    /// All configured named stores (`1..=N`), ordered deterministically by `StoreName`.
    pub stores: BTreeMap<StoreName, StoreConfig>,
    pub max_blob_bytes: BlobBytes,
    pub max_direct_upload_bytes: DirectUploadBytes,
    pub download_ttl: DownloadTtl,
    pub upload_ttl: UploadTtl,
    pub max_inline_image_bytes: usize,
    pub max_concurrent_transfers: ConcurrentTransfers,
    pub allow_inline_images: bool,
    pub max_capabilities: OpenLinks,
    pub upload_cutoff_bytes: UploadCutoff,
    pub multipart_chunks_per_part: ChunksPerPart,
    pub max_proxied_chunks_per_part: ChunksPerPart,
    pub multipart_session_ttl: MultipartSessionTtl,
    pub max_open_uploads_per_user: OpenUploads,
    pub multipart_strict_mime_allowlist: bool,
}

impl FilesConfig {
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

    /// Look up a configured `S3Encrypted` store by `StoreName`.
    pub fn s3_store(&self, name: &StoreName) -> Option<&S3StoreConfig> {
        match self.stores.get(name) {
            Some(StoreConfig::S3Encrypted(s3)) => Some(s3.as_ref()),
            _ => None,
        }
    }

    /// Validate that no configured stores share a `store_id` across `LocalEncrypted` + `S3Encrypted`,
    /// have overlapping S3 `(canonical_endpoint, bucket, prefix)` namespaces, or have equal/nested
    /// local `blob_dir` paths.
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
    pub blob_dir: PathBuf,
    pub is_encrypted: bool,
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

/// Resolve a local `blob_dir` to see if it overlaps with another one:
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
    let mut s3_entries: Vec<(&StoreName, &S3StoreConfig, &str)> = Vec::new();
    let mut local_entries: Vec<(&StoreName, PathBuf)> = Vec::new();

    stores.iter().try_for_each(|(name, cfg)| {
        if let Some(enc) = cfg.encryption()
            && let Some(store_id) = enc.store_id
            && let Some(prev) = seen_store_ids.insert(store_id, name)
        {
            anyhow::bail!("duplicate encryption.store_id shared by stores {prev:?} and {name:?}");
        }

        match cfg {
            StoreConfig::S3Encrypted(s3) => {
                s3_entries.push((name, s3.as_ref(), s3.canonical_endpoint()));
            }
            StoreConfig::LocalPlaintext(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, resolved));
            }
            StoreConfig::LocalEncrypted(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, resolved));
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
                anyhow::bail!("the S3 stores {name_a:?} and {name_b:?} have the same endpoint and bucket, and equal or nested prefixes");
            }
            anyhow::Ok(())
        })
    })?;

    // 3. Local directory overlap check across all LocalPlaintext and LocalEncrypted stores.
    local_entries.iter().enumerate().try_for_each(|(idx, (name_a, resolved_a))| {
        local_entries[idx + 1..].iter().try_for_each(|(name_b, resolved_b)| {
            if local_paths_overlap(resolved_a, resolved_b) {
                anyhow::bail!("the local stores {name_a:?} and {name_b:?} have equal or nested blob_dir paths, after following symlinks");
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

    let mut seen_recipients = HashSet::with_capacity(raw.recipients.len());
    (1..)
        .zip(&raw.recipients)
        .try_for_each(|(entry, recipient)| {
            anyhow::ensure!(
                seen_recipients.insert(recipient.as_str()),
                "{label}.encryption.recipients, entry {entry}, repeats an earlier one"
            );
            Ok(())
        })?;
    let has_pq = raw.recipients.iter().any(AgeRecipient::is_post_quantum);
    let has_classical = !raw.recipients.iter().all(AgeRecipient::is_post_quantum);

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

    let mut generations = Vec::with_capacity(raw.generations.len());
    let mut seen_gen_ids = HashSet::with_capacity(raw.generations.len());
    let mut max_gen_id: Option<u32> = None;
    raw.generations.into_iter().try_for_each(|g| {
        if !seen_gen_ids.insert(g.id) {
            anyhow::bail!(
                "duplicate generation id {} in {label}.encryption.generations",
                g.id
            );
        }
        max_gen_id = max_gen_id.max(Some(g.id.get()));
        generations.push(PinnedGeneration {
            id: g.id,
            commitment: g.commitment,
        });
        anyhow::Ok(())
    })?;

    if let Some(active_gen) = raw.active_gen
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
        if raw.store_id.is_none() {
            anyhow::bail!(
                "missing {label}.encryption.store_id (run `myctx keys --store <name> init` first)"
            );
        }
        if generations.is_empty() {
            anyhow::bail!(
                "{label}.encryption.generations must contain at least one pinned generation"
            );
        }
        if raw.active_gen.is_none() {
            anyhow::bail!("missing {label}.encryption.active_gen");
        }
        if raw.min_next_gen.is_none() {
            anyhow::bail!("missing {label}.encryption.min_next_gen");
        }
    }

    // There is only one mode, so nobody has to know it.
    let EncryptionMode::Encrypted = raw.mode;
    Ok(StoreEncryptionConfig {
        store_id: raw.store_id,
        recipient_policy: raw.recipient_policy,
        active_gen: raw.active_gen,
        min_next_gen: raw.min_next_gen,
        generations,
        recipients: raw.recipients,
    })
}

/// How many bytes the largest file that the settings allow has in an encrypted store.
fn largest_encrypted_file(max_blob_bytes: u64) -> Result<u64> {
    lcb2_ciphertext_len(max_blob_bytes).with_context(|| {
        format!("files.max_blob_bytes must be at most {LCB2_MAX_PLAINTEXT_BYTES} for an encrypted store, not {max_blob_bytes}")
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

    match raw.stores {
        None => {
            let local_name = StoreName::try_new(DEFAULT_LOCAL_STORE_NAME)
                .context("internal error: invalid default local store name")?;
            let blob_dir = raw
                .blob_dir
                .map_or_else(default_blob_dir, BlobDir::into_inner);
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
            raw_stores.into_iter().try_for_each(|(name, raw_store)| {
                let label = format!("files.stores.{name}");
                raw_store.refuse_settings_of_the_other_kind(&label)?;
                let blob_dir = raw_store.blob_dir.map(BlobDir::into_inner);
                match (raw_store.kind, raw_store.encryption) {
                    (StoreKind::Local, None) => {
                        local_plaintext_count += 1;
                        if local_plaintext_count > 1 {
                            anyhow::bail!(
                                "at most one plaintext local store (type = \"local\" without [encryption]) may be configured in [files.stores]"
                            );
                        }
                        let blob_dir = blob_dir.unwrap_or_else(default_blob_dir);
                        stores.insert(name, StoreConfig::LocalPlaintext(LocalPlaintextConfig { blob_dir }));
                    }
                    (StoreKind::Local, Some(raw_encryption)) => {
                        let Some(blob_dir) = blob_dir else {
                            anyhow::bail!("{label}.blob_dir is required for encrypted local stores");
                        };
                        if !blob_dir.is_absolute() {
                            anyhow::bail!(
                                "{label}.blob_dir must be an absolute path for encrypted local stores"
                            );
                        }
                        let encryption = validate_store_encryption(raw_encryption, &label, mode)?;
                        largest_encrypted_file(max_blob_bytes)?;
                        stores.insert(
                            name,
                            StoreConfig::LocalEncrypted(Box::new(LocalEncryptedConfig {
                                blob_dir,
                                encryption,
                            })),
                        );
                    }
                    (StoreKind::S3, encryption) => {
                        let missing = |setting: &str| format!("{label}.{setting} is missing");
                        let secret = |setting: &str, entered: Option<SecretSetting>| {
                            entered
                                .map(SecretSetting::into_text)
                                .transpose()
                                .with_context(|| format!("invalid {label}.{setting}"))
                        };
                        let needed = |setting: &str, entered| {
                            secret(setting, entered)?.with_context(|| missing(setting))
                        };
                        let endpoint = raw_store
                            .endpoint
                            .with_context(|| missing("endpoint"))?
                            .into_inner();
                        let allow_insecure_http = raw_store.allow_insecure_http.unwrap_or(false);
                        anyhow::ensure!(
                            endpoint.scheme() == "https" || allow_insecure_http,
                            "{label}.endpoint must use https://. Set allow_insecure_http = true only for a server in your own network"
                        );
                        let credentials = S3Credentials {
                            access_key_id: S3AccessKeyId::new(needed(
                                "access_key_id",
                                raw_store.access_key_id,
                            )?),
                            secret_access_key: S3SecretAccessKey::new(needed(
                                "secret_access_key",
                                raw_store.secret_access_key,
                            )?),
                            session_token: secret("session_token", raw_store.session_token)?
                                .map(S3SessionToken::new),
                        };
                        let encryption = encryption.with_context(|| missing("encryption"))?;
                        let s3 = S3StoreConfig {
                            endpoint,
                            credentials,
                            region: raw_store.region.with_context(|| missing("region"))?,
                            bucket: raw_store.bucket.with_context(|| missing("bucket"))?,
                            prefix: raw_store.prefix.unwrap_or_default(),
                            path_style: raw_store.path_style.unwrap_or(true),
                            allow_insecure_http,
                            upload_cutoff_bytes: raw_store.upload_cutoff_bytes,
                            chunks_per_part: raw_store.chunks_per_part,
                            provider_max_part_bytes: raw_store
                                .provider_max_part_bytes
                                .unwrap_or(DEFAULT_S3_PROVIDER_MAX_PART_BYTES),
                            provider_max_object_bytes: raw_store
                                .provider_max_object_bytes
                                .unwrap_or(DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES),
                            sse: raw_store.sse.unwrap_or_default(),
                            request_timeout: raw_store
                                .request_timeout
                                .unwrap_or(DEFAULT_S3_REQUEST_TIMEOUT),
                            connect_timeout: raw_store
                                .connect_timeout
                                .unwrap_or(DEFAULT_S3_CONNECT_TIMEOUT),
                            encryption: validate_store_encryption(encryption, &label, mode)?,
                        };

                        let k_provider_max = s3.provider_max_chunks_per_part();
                        if max_proxied_chunks_per_part > k_provider_max {
                            anyhow::bail!(
                                "files.max_proxied_chunks_per_part ({max_proxied_chunks_per_part}) exceeds {label} provider ceiling ({k_provider_max})"
                            );
                        }
                        // The provider takes at least that many, as checked above.
                        if let Some(k) = s3.chunks_per_part.map(ChunksPerPart::into_inner)
                            && k > max_proxied_chunks_per_part
                        {
                            anyhow::bail!(
                                "{label}.chunks_per_part ({k}) must be <= files.max_proxied_chunks_per_part ({max_proxied_chunks_per_part})"
                            );
                        }

                        let max_ct_len = largest_encrypted_file(max_blob_bytes)?;
                        if max_ct_len > s3.provider_max_object_bytes {
                            anyhow::bail!(
                                "a file of files.max_blob_bytes ({max_blob_bytes}) has {max_ct_len} bytes once it is encrypted, but {label}.provider_max_object_bytes allows at most {}",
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

    // No two stores may have the same store_id, overlapping S3 prefixes or overlapping local folders.
    validate_store_namespaces(&stores)?;

    let default_store = match raw.default_store {
        Some(name) => {
            anyhow::ensure!(
                stores.contains_key(&name),
                "files.default_store is not the name of a store in [files.stores]"
            );
            name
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

    if raw.inline_threshold_bytes > 0 {
        tracing::warn!(
            "files.inline_threshold_bytes is ignored: every upload goes to the default store"
        );
    }

    Ok(FilesConfig {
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
    use crate::fixtures::{
        base_toml, local_enc_store_block, refused_without_the_secret, s3_store_block,
        store_test_secrets, wrap_files_toml,
    };
    use crate::{Config, RuntimeSecrets, parse_toml};

    #[test]
    fn a_wrong_public_key_is_named_by_its_place_and_not_shown() -> Result<()> {
        let public = test_pq_age_recipient(7)?;
        [
            ("AGE-SECRET-KEY-PQ-1DEMO", "private age key"),
            ("age1pq1demo", "not a valid public age key"),
        ]
        .into_iter()
        .try_for_each(|(second, expected)| {
            let error = crate::parse_toml::<RawStoreEncryptionConfig>(&format!(
                "mode = \"encrypted\"\nrecipients = [\"{public}\",\n  \"{second}\"]"
            ))
            .err()
            .context("a wrong public key was accepted")?;
            let error = format!("{error:#}");
            assert!(
                error.contains("line 3, column 3: recipients, entry 2"),
                "{error}"
            );
            assert!(
                error.contains(expected) && !error.contains(second),
                "{error}"
            );
            anyhow::Ok(())
        })
    }

    #[test]
    fn a_public_key_cannot_be_listed_twice() -> Result<()> {
        let public = test_pq_age_recipient(7)?;
        let raw = crate::parse_toml(&format!(
            "mode = \"encrypted\"\nrecipients = [\"{public}\", \"{public}\"]"
        ))?;
        let error = validate_store_encryption(raw, "demo", FilesValidationMode::Strict)
            .err()
            .context("a repeated key was accepted")?;
        let shown = format!("{error:#}");
        assert!(
            shown.contains("recipients, entry 2, repeats an earlier one"),
            "{shown}"
        );
        assert!(!shown.contains(&public), "{shown}");
        Ok(())
    }

    #[test]
    fn legacy_blob_dir_synthesizes_local_store_and_rejects_conflicts() -> anyhow::Result<()> {
        let cfg = Config::from_toml_and_secrets(
            &base_toml(
                r#"
[files]
blob_dir = "/tmp/myctx-cfg-test-blobs"
"#,
            ),
            RuntimeSecrets::default(),
        )?;
        assert_eq!(cfg.files.default_store.as_str(), "local");
        assert_eq!(cfg.files.stores.len(), 1);
        let Some(StoreConfig::LocalPlaintext(local_cfg)) =
            cfg.files.store(&StoreName::try_new("local")?)
        else {
            anyhow::bail!("the unencrypted store must exist");
        };
        assert_eq!(
            local_cfg.blob_dir,
            PathBuf::from("/tmp/myctx-cfg-test-blobs")
        );

        // Reject mixing legacy top-level blob_dir with [files.stores]
        let conflicting = base_toml(
            r#"
[files]
blob_dir = "/tmp/old"
[files.stores.local]
type = "local"
blob_dir = "/tmp/new"
"#,
        );
        assert!(
            Config::from_toml_and_secrets(&conflicting, RuntimeSecrets::default())
                .err()
                .is_some_and(|e| e.to_string().contains("conflicting files configuration"))
        );

        // Reject more than one `type = "local"` store
        let two_locals = base_toml(
            r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/a"
[files.stores.local2]
type = "local"
blob_dir = "/tmp/b"
"#,
        );
        assert!(
            Config::from_toml_and_secrets(&two_locals, RuntimeSecrets::default())
                .err()
                .is_some_and(|e| e.to_string().contains("at most one plaintext local store"))
        );
        Ok(())
    }

    #[test]
    fn multi_store_s3_config_parses_canonicalizes_and_computes_keys() -> anyhow::Result<()> {
        let pq1 = myctx_test_basics::test_pq_age_recipient(1)?;
        let pq2 = myctx_test_basics::test_pq_age_recipient(2)?;
        let id1 = StoreId::now_v7().to_string();
        let id2 = StoreId::now_v7().to_string();
        let toml = base_toml(&format!(
            r#"
[files]
default_store = "myb2"
max_blob_bytes = 5368709120
upload_cutoff_bytes = 8388608
multipart_chunks_per_part = 16
max_proxied_chunks_per_part = 64

[files.stores.local]
type = "local"
blob_dir = "/var/lib/myctx/blobs"
{}
{}
"#,
            s3_store_block(
                "myb2",
                "https://S3.US-West-004.BackblazeB2.com:443/",
                "myctx-blobs",
                "/prod/",
                &id1,
                &pq1,
            ),
            s3_store_block(
                "my_r2",
                "https://s3.example.com/objects///",
                "myctx-blobs",
                "prod2",
                &id2,
                &pq2,
            ),
        ));

        let cfg = Config::from_toml_and_secrets(&toml, store_test_secrets(&["myb2", "my_r2"])?)?;
        assert_eq!(cfg.files.default_store.as_str(), "myb2");
        assert_eq!(cfg.files.stores.len(), 3);
        let other = cfg
            .files
            .s3_store(&StoreName::try_new("my_r2")?)
            .context("my_r2 store")?;
        assert_eq!(other.endpoint.as_str(), "https://s3.example.com/objects");
        let myb2_name = StoreName::try_new("myb2")?;
        let myb2 = cfg.files.s3_store(&myb2_name).context("myb2 store")?;
        assert_eq!(
            myb2.canonical_endpoint(),
            "https://s3.us-west-004.backblazeb2.com"
        );
        assert_eq!(myb2.prefix.as_str(), "prod");
        assert_eq!(myb2.provider_max_chunks_per_part(), 5114);
        assert_eq!(myb2.effective_upload_cutoff_bytes(&cfg.files), 8_388_608);
        assert_eq!(myb2.effective_chunks_per_part(&cfg.files), 16);

        // AWS 5 GiB part cap -> 5119 chunks/part
        let mut aws = myb2.clone();
        aws.provider_max_part_bytes = ProviderPartBytes::try_new(5 * 1024 * 1024 * 1024)?;
        assert_eq!(aws.provider_max_chunks_per_part(), 5119);
        aws.provider_max_part_bytes = ProviderPartBytes::try_new(u64::MAX)?;
        assert_eq!(aws.provider_max_chunks_per_part(), u32::MAX);
        Ok(())
    }

    #[test]
    fn stage1_namespace_overlap_and_global_store_id_uniqueness() -> anyhow::Result<()> {
        let pq = myctx_test_basics::test_pq_age_recipient(71)?;
        let id_a = StoreId::now_v7().to_string();
        let id_b = StoreId::now_v7().to_string();

        let two_local_toml = |dir_a: &str, id1: &str, dir_b: &str, id2: &str| {
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"enc_a\"\n{}\n{}",
                local_enc_store_block("enc_a", dir_a, id1, &pq, "pq-required"),
                local_enc_store_block("enc_b", dir_b, id2, &pq, "pq-required"),
            ))
        };

        // 1. Duplicate store_id across LocalEncrypted + S3Encrypted rejected
        let dup_cross = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
            local_enc_store_block("local_enc", "/tmp/lc-dup-local", &id_a, &pq, "pq-required"),
            s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_a, &pq),
        ));
        let secrets = store_test_secrets(&["local_enc", "myb2"])?;
        assert!(
            Config::from_toml_and_secrets(&dup_cross, secrets)
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
        );

        // 2. Duplicate store_id across two LocalEncrypted stores rejected
        let dup_local = two_local_toml("/tmp/lc-dup-a", &id_a, "/tmp/lc-dup-b", &id_a);
        assert!(
            Config::from_toml_and_secrets(&dup_local, store_test_secrets(&["enc_a", "enc_b"])?)
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
        );

        // 3. Lexical normalization: equal, trailing slash, .., and nested paths rejected; sibling allowed
        [
            ("/tmp/lc-ov-same", "/tmp/lc-ov-same/", false),
            ("/tmp/lc-ov-dot/./x/../y", "/tmp/lc-ov-dot/y", false),
            ("/tmp/lc-ov-parent", "/tmp/lc-ov-parent/child", false),
            ("/tmp/lc-ov-parent/child", "/tmp/lc-ov-parent", false),
            ("/tmp/lc-ov-sib", "/tmp/lc-ov-sib2", true),
        ]
        .into_iter()
        .try_for_each(|(dir_a, dir_b, allowed)| {
            let toml = two_local_toml(dir_a, &id_a, dir_b, &id_b);
            let res =
                Config::from_toml_and_secrets(&toml, store_test_secrets(&["enc_a", "enc_b"])?);
            assert_eq!(
                res.is_ok(),
                allowed,
                "unexpected overlap result for ({dir_a}, {dir_b}): {res:?}"
            );
            anyhow::Ok(())
        })?;

        let same = two_local_toml("/tmp/DEMO", &id_a, "/tmp/DEMO/child", &id_b);
        let same = Config::from_toml_and_secrets(&same, store_test_secrets(&["enc_a", "enc_b"])?);
        refused_without_the_secret(same, "equal or nested blob_dir")?;

        // 4. LocalPlaintext + LocalEncrypted overlap rejected (equal & nested)
        let cas_overlap = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n\
         [files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-cas-root\"\n{}",
            local_enc_store_block(
                "local_enc",
                "/tmp/lc-cas-root/encrypted",
                &id_a,
                &pq,
                "pq-required"
            ),
        ));
        assert!(
            Config::from_toml_and_secrets(&cas_overlap, store_test_secrets(&["local_enc"])?)
                .err()
                .is_some_and(|e| e.to_string().contains("equal or nested blob_dir"))
        );

        // 5. Deepest-existing-ancestor canonicalization through a symlinked parent detects overlap
        //    even when the leaf store directories do NOT exist yet (pre-`keys init`).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let base = tempfile::Builder::new()
                .prefix("lc-stage1-sym-")
                .tempdir()?;
            let real_parent = base.path().join("real");
            let link_parent = base.path().join("link");
            fs::create_dir_all(&real_parent)?;
            symlink(&real_parent, &link_parent)?;

            let path_a = real_parent.join("not-created-yet");
            let path_b = link_parent.join("not-created-yet").join("nested");
            let toml = two_local_toml(
                &path_a.display().to_string(),
                &id_a,
                &path_b.display().to_string(),
                &id_b,
            );
            let res =
                Config::from_toml_and_secrets(&toml, store_test_secrets(&["enc_a", "enc_b"])?);
            assert!(
                res.err()
                    .is_some_and(|e| e.to_string().contains("equal or nested blob_dir")),
                "symlinked ancestor overlap must be caught pre-init"
            );
        }

        // 6. Case sensitivity helper check
        assert!(local_paths_overlap_with_case(
            Path::new("/Var/Lib/Blobs"),
            Path::new("/var/lib/blobs/sub"),
            true
        ));
        assert!(!local_paths_overlap_with_case(
            Path::new("/Var/Lib/Blobs"),
            Path::new("/var/lib/blobs/sub"),
            false
        ));

        Ok(())
    }

    #[test]
    fn download_links_last_at_most_an_hour() {
        let resolve = |snippet: &str| {
            let raw = parse_toml::<RawFilesConfig>(snippet)?;
            resolve_raw_files(raw, FilesValidationMode::Strict)
        };
        assert!(resolve("download_ttl = \"1h\"").is_ok());
        assert!(resolve("download_ttl = \"PT3600S\"").is_ok());
        assert!(resolve("download_ttl = \"1h 1s\"").is_err());
        assert!(resolve("download_ttl = \"0s\"").is_err());
        assert!(resolve("download_ttl = \"500ms\"").is_err());
        assert!(resolve("download_ttl_secs = 3600").is_err());
    }
}
