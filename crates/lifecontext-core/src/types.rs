use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::Rng as _;
use serde::{Deserialize, Deserializer, Serialize};
use tokio::io::AsyncRead;
use uuid::Uuid;

use crate::config::DbRole;
use crate::error::AppError;
use crate::validated::{
    BlobId, EffectiveScopes, Sha256Hex, StoreBlobUri, StoreName, UserId, Username,
};

/// Convenience boxed future alias for object-safe async traits across `db`, `files`, `oauth`, and `mcp`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Authenticated caller extracted from a verified external-AS Bearer JWT on `/mcp`.
#[derive(Debug, Clone)]
pub struct AuthUser {
    /// Immutable user UUID (`context.users.id`), bound as `lifecontext.user_id` GUC.
    pub user_id: UserId,
    /// Immutable external OIDC subject (`sub`).
    pub subject: String,
    /// Canonical external OIDC issuer URL (`iss`, without trailing slash).
    pub issuer: String,
    /// Current live username (`context.users.username`, synced on verification).
    pub db_role: DbRole,
    pub client_id: String,
    pub actor: String,
    /// Validated effective capability scopes (enforcing the write-requires-read lattice).
    pub scopes: EffectiveScopes,
    /// Optional JWT `jti` bound to `lifecontext.credential_id`.
    pub credential_id: Option<String>,
}

impl AuthUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }
}

/// Durable sliding Web Console BFF session stored in `mcp.web_sessions`.
#[derive(Debug, Clone)]
pub struct WebSessionRecord {
    pub id: Uuid,
    pub user_id: UserId,
    pub identity_issuer: String,
    pub identity_subject: String,
    pub upstream_sid: Option<String>,
    pub csrf_secret: [u8; 32],
    pub authenticated_at: DateTime<Utc>,
    pub eligibility_checked_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub user_agent: String,
    pub created_at: DateTime<Utc>,
}

/// Purpose of a durable OIDC browser transaction in `mcp.auth_transactions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthTransactionPurpose {
    Login,
    Invite,
    Link,
    Reauth,
}

impl AuthTransactionPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Invite => "invite",
            Self::Link => "link",
            Self::Reauth => "reauth",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "login" => Some(Self::Login),
            "invite" => Some(Self::Invite),
            "link" => Some(Self::Link),
            "reauth" => Some(Self::Reauth),
            _ => None,
        }
    }
}

/// Durable OIDC PKCE / invite / link / reauth transaction stored in `mcp.auth_transactions`.
#[derive(Debug, Clone)]
pub struct AuthTransactionRecord {
    pub id: Uuid,
    pub purpose: AuthTransactionPurpose,
    pub provider_id: String,
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
    pub invite_token_hash: Option<[u8; 32]>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Parameters for creating a new durable row in `mcp.auth_transactions`.
#[derive(Debug, Clone)]
pub struct NewAuthTransaction {
    pub id: Uuid,
    pub tx_hash: [u8; 32],
    pub purpose: AuthTransactionPurpose,
    pub provider_id: String,
    pub state_hash: [u8; 32],
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
    pub invite_token_hash: Option<[u8; 32]>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub expires_at: DateTime<Utc>,
}

/// Linked OIDC identity metadata stored in `mcp.user_identities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentityRecord {
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

/// Always-on authentication & account lifecycle audit actions (`mcp.auth_audit_log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthAuditAction {
    SessionLogin,
    SessionLogout,
    SessionRevoked,
    SessionRevokedAll,
    BackchannelLogout,
    IdentityLinked,
    IdentityUnlinked,
    InviteRedeemed,
    UserProvisioned,
}

impl AuthAuditAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionLogin => "session.login",
            Self::SessionLogout => "session.logout",
            Self::SessionRevoked => "session.revoked",
            Self::SessionRevokedAll => "session.revoked_all",
            Self::BackchannelLogout => "session.backchannel_logout",
            Self::IdentityLinked => "identity.linked",
            Self::IdentityUnlinked => "identity.unlinked",
            Self::InviteRedeemed => "invite.redeemed",
            Self::UserProvisioned => "user.provisioned",
        }
    }
}

/// Persisted row from always-on `mcp.auth_audit_log`.
#[derive(Debug, Clone)]
pub struct AuthAuditRow {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub user_id: Option<UserId>,
    pub action: String,
    pub actor: String,
    pub provider_id: Option<String>,
    pub session_id: Option<Uuid>,
    pub details: serde_json::Value,
}

/// Storage backend classification for a `vault.files` attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStorageKind {
    Blob,
    Inline,
    External,
}

/// Safe metadata summary for a file attached to a `context.items` row (never contains raw bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLinkInfo {
    pub id: Uuid,
    pub item_id: Uuid,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub storage: FileStorageKind,
    pub size_bytes: Option<u64>,
    pub checksum: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// Activation state for a short-lived download capability (`/f/<tok>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadState {
    /// Minted and awaiting human `POST /f/<tok>` confirmation.
    Pending,
    /// Bound to a 128-bit browser cookie nonce (`lc_dl`).
    Activated { browser_nonce: String },
}

/// Short-lived download capability bound to a specific file, user UUID, and scopes (`/f/<tok>`).
#[derive(Debug, Clone)]
pub struct DownloadCap {
    pub file_id: Uuid,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub issued_at: DateTime<Utc>,
    pub state: DownloadState,
    pub expires_at: DateTime<Utc>,
}

/// 2-phase upload lock state preventing double-tap races while bounding retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    Idle { failed_attempts: u8 },
    InFlight { failed_attempts: u8 },
    Consumed,
}

/// Whether an upload link attaches a new file or replaces an existing attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadTarget {
    AttachNew,
    ReplaceExisting { file_id: Uuid },
}

impl UploadTarget {
    pub fn replace_file_id(self) -> Option<Uuid> {
        match self {
            Self::AttachNew => None,
            Self::ReplaceExisting { file_id } => Some(file_id),
        }
    }
}

/// Parameters required to mint a new short-lived upload capability (`/u/<tok>`).
#[derive(Debug, Clone)]
pub struct MintUploadRequest {
    pub item_id: Uuid,
    pub item_title: String,
    pub space: String,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub description: String,
    pub target: UploadTarget,
    pub reason: String,
}

/// Active upload capability stored in memory (`/u/<tok>`).
#[derive(Debug, Clone)]
pub struct UploadCap {
    pub item_id: Uuid,
    pub item_title: String,
    pub space: String,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub issued_at: DateTime<Utc>,
    pub description: String,
    pub target: UploadTarget,
    pub reason: String,
    pub state: UploadState,
    pub expires_at: DateTime<Utc>,
}

/// Bounded in-memory CSPRNG capability store for `/f/<tok>` and `/u/<tok>`.
pub trait CapabilityStore: Send + Sync {
    /// Mint a 256-bit base64url download token (`15m` default TTL) carrying caller scopes.
    fn mint_download(
        &self,
        file_id: Uuid,
        user_id: UserId,
        db_role: DbRole,
        actor: String,
        scopes: EffectiveScopes,
    ) -> Result<(String, DateTime<Utc>), AppError>;

    /// Look up an unexpired download capability.
    fn get_download(&self, token: &str) -> Option<DownloadCap>;

    /// Bind a random browser cookie nonce (`lc_dl`) upon human `POST /f/<tok>` confirmation.
    fn activate_download(&self, token: &str, nonce: String) -> Result<DownloadCap, AppError>;

    /// Mint a 256-bit base64url upload token (`10m` default TTL, enforcing per-user 10/min rate limit).
    fn mint_upload(&self, req: MintUploadRequest) -> Result<(String, DateTime<Utc>), AppError>;

    /// Look up an unexpired upload capability (for rendering `GET /u/<tok>`).
    fn get_upload(&self, token: &str) -> Option<UploadCap>;

    /// Atomically transition `Idle -> InFlight` on `POST /u/<tok>`, `PUT /u/<tok>/raw`,
    /// or `POST /u/<tok>/multipart/init` to reserve the single-use upload capability.
    fn try_begin_upload(&self, token: &str) -> Result<UploadCap, AppError>;

    /// Revert `InFlight -> Idle` (bounded retry budget) if single-shot validation fails
    /// (`413`/`415`), a stream drops mid-flight, or `POST /u/<tok>/multipart/init` fails
    /// before transitioning `mcp.blob_uploads` to `open`.
    fn revert_upload(&self, token: &str);

    /// Mark `InFlight -> Consumed` after a single-shot PostgreSQL transaction commits or
    /// after `POST /u/<tok>/multipart/init` durably transitions `mcp.blob_uploads` to `open`.
    fn complete_upload(&self, token: &str);
}

/// Fixed plaintext chunk size for `LCB2` v2 encrypted records (`2^20` = 1 MiB).
pub const LCB2_CHUNK_BYTES: u64 = 1_048_576;

/// Per-record AEAD overhead for `LCB2` v2 (`24` B nonce + `16` B Poly1305 tag).
pub const LCB2_RECORD_OVERHEAD_BYTES: u64 = 40;

/// Full encrypted record byte length for `LCB2` v2 (`LCB2_CHUNK_BYTES + LCB2_RECORD_OVERHEAD_BYTES`).
pub const LCB2_FULL_RECORD_BYTES: u64 = LCB2_CHUNK_BYTES + LCB2_RECORD_OVERHEAD_BYTES;

/// Fixed authenticated EOF footer length for `LCB2` v2 (`160` bytes).
pub const LCB2_FOOTER_BYTES: u64 = 160;

/// Maximum number of `LCB2` records (`u32::MAX`, `chunk_idx` in `0..num_chunks`).
pub const LCB2_MAX_CHUNKS: u64 = u32::MAX as u64;

/// Maximum plaintext byte length representable in `LCB2` v2 (`(2^32 - 1) * 1 MiB`).
pub const LCB2_MAX_PLAINTEXT_BYTES: u64 = LCB2_MAX_CHUNKS * LCB2_CHUNK_BYTES;

/// Compute exact total `LCB2` v2 ciphertext object length `L_c` for a plaintext byte length `L_p`.
/// Returns `None` if `plaintext_len` exceeds `LCB2_MAX_PLAINTEXT_BYTES` or overflows `u64`.
pub fn lcb2_ciphertext_len(plaintext_len: u64) -> Option<u64> {
    if plaintext_len == 0 {
        return Some(LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES);
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return None;
    }
    let num_chunks = ((plaintext_len - 1) / LCB2_CHUNK_BYTES) + 1;
    plaintext_len
        .checked_add(num_chunks.checked_mul(LCB2_RECORD_OVERHEAD_BYTES)?)?
        .checked_add(LCB2_FOOTER_BYTES)
}

/// Typed reference to a server-managed blob across local filesystem and named remote stores.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlobRef {
    /// Legacy/local content-addressed blob: `blob:sha256/<64-lowercase-hex>`.
    LocalSha256(Sha256Hex),
    /// Named remote store blob (v1 URI; payload format LCB2): `store:<name>/v1/<uuidv7>`.
    StoreV1 { store: StoreName, blob_id: BlobId },
}

impl BlobRef {
    /// Parse a managed blob URI (`blob:sha256/<64-hex>` or `store:<name>/v1/<uuidv7>`).
    pub fn parse(uri: &str) -> Option<Self> {
        if let Some(hex) = parse_blob_sha256_uri(uri) {
            let sha = Sha256Hex::try_new(hex).ok()?;
            return Some(Self::LocalSha256(sha));
        }
        if let Ok(parsed) = StoreBlobUri::parse(uri) {
            return Some(Self::StoreV1 {
                store: parsed.store_name().clone(),
                blob_id: parsed.blob_id(),
            });
        }
        None
    }

    /// Alias for [`BlobRef::parse`] matching RFC 0006 naming.
    pub fn parse_uri(uri: &str) -> Option<Self> {
        Self::parse(uri)
    }

    /// Format into the canonical `vault.files.external_uri` representation.
    pub fn to_uri(&self) -> String {
        self.to_string()
    }

    /// Return the named store for `StoreV1` references, or `None` for legacy `LocalSha256`.
    pub fn store_name(&self) -> Option<&StoreName> {
        match self {
            Self::LocalSha256(_) => None,
            Self::StoreV1 { store, .. } => Some(store),
        }
    }
}

impl fmt::Display for BlobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalSha256(hex) => write!(f, "blob:sha256/{hex}"),
            Self::StoreV1 { store, blob_id } => write!(f, "store:{store}/v1/{blob_id}"),
        }
    }
}

impl FromStr for BlobRef {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            AppError::BadRequest(
                "Invalid managed blob URI (expected blob:sha256/<64-hex> or store:<name>/v1/<uuidv7>)."
                    .to_string(),
            )
        })
    }
}

impl Serialize for BlobRef {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BlobRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| serde::de::Error::custom("invalid managed blob URI"))
    }
}

/// Returns `true` when `uri` is a server-managed blob URI (`blob:sha256/...` or `store:.../v1/...`).
pub fn is_managed_blob_uri(uri: &str) -> bool {
    BlobRef::parse(uri).is_some()
}

/// Result of writing a blob to the active default store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobPutResult {
    pub blob_ref: BlobRef,
    pub sha256_hex: String,
    /// Plaintext byte length `L_p` (persisted into `vault.files.external_size_bytes`).
    pub size_bytes: u64,
    /// Backend stored/ciphertext byte size when tracked (e.g. `L_c` for `LCB2` S3 objects,
    /// or `None` for local filesystem blobs).
    pub stored_size_bytes: Option<u64>,
}

/// Metadata for a stored blob.
#[derive(Debug, Clone)]
pub struct BlobMeta {
    pub size_bytes: u64,
    pub modified_at: SystemTime,
}

/// Legacy local filesystem blob entry (retained for local helper compatibility).
#[derive(Debug, Clone)]
pub struct BlobEntry {
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub modified_at: SystemTime,
}

/// Single entry returned by paginated [`BlobStoreAdmin::list_page`] enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobListEntry {
    pub blob_ref: BlobRef,
    /// Backend-specific object key (e.g. `<prefix>/blobs/hh/jj/<uuidv7>` or `sha256/hh/jj/<hex>`).
    pub key: String,
    pub size_bytes: u64,
    pub modified_at: SystemTime,
}

/// Single page returned by [`BlobStoreAdmin::list_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobListPage {
    pub entries: Vec<BlobListEntry>,
    /// Opaque continuation token for the next `list_page` call, or `None` when complete.
    pub next_cursor: Option<String>,
}

/// Batch deletion report returned by [`BlobStoreAdmin::delete_batch`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlobDeleteBatchResult {
    pub deleted: Vec<BlobRef>,
    pub failed: Vec<(BlobRef, String)>,
}

/// Opened byte range stream over a server-managed blob.
pub struct BlobRangeStream {
    pub reader: Pin<Box<dyn AsyncRead + Send>>,
    pub total_size: u64,
    pub start: u64,
    pub end_inclusive: u64,
    pub content_length: u64,
}

/// Server-owned blob storage interface supporting local `blob:sha256/*` and named `store:<name>/v1/*` backends.
pub trait BlobStore: Send + Sync {
    /// Stream plaintext bytes into the target store (for `StoreRegistry`, writes to `default_store`).
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, AppError>>;

    /// Open a managed blob for full or HTTP `Range` streaming.
    ///
    /// `expected_external_size` (plaintext `L_p` from `vault.files.external_size_bytes`) and
    /// `expected_sha256` (`vault.files.checksum`) allow encrypted S3 stores to target the exact
    /// 160-byte EOF footer offset and authenticate plaintext length and SHA-256 digest.
    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, AppError>>;

    /// Open a full-span verified stream (`0..EOF`) authenticating the complete plaintext against
    /// `expected_external_size` and `expected_sha256`.
    fn open_verified_full(
        &self,
        blob_ref: &BlobRef,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, AppError>> {
        self.open_range(blob_ref, 0, None, expected_external_size, expected_sha256)
    }

    /// Stat a single blob without reading its payload (returns `None` if absent).
    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, AppError>>;

    /// Delete an unreferenced blob (used exclusively by offline CLI / GC, NEVER on active files).
    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, AppError>>;
}

/// Administrative / GC paginated blob enumeration and batched cleanup interface (offline CLI only).
pub trait BlobStoreAdmin: Send + Sync {
    /// Enumerate one page of blobs (never buffers unbounded key lists in memory).
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, AppError>>;

    /// Delete a batch of unreferenced blobs and report deleted vs failed references.
    fn delete_batch(
        &self,
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, AppError>>;
}

/// Maximum character length for full-text search queries across MCP and Console APIs.
pub const MAX_QUERY_CHARS: usize = 500;

/// Generate a 256-bit OS CSPRNG opaque token encoded as 43-char URL-safe unpadded base64.
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strictly validate and extract the 64 lowercase hex digest from `blob:sha256/<64-hex>`.
pub fn parse_blob_sha256_uri(uri: &str) -> Option<&str> {
    let hex = uri.strip_prefix("blob:sha256/")?;
    if is_valid_sha256_hex(hex) {
        Some(hex)
    } else {
        None
    }
}

/// Check that `hex` is exactly 64 lowercase ASCII hex digits `[0-9a-f]`.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    Sha256Hex::try_new(hex).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case::valid_lowercase_hex(format!("blob:sha256/{}", "a".repeat(64)), Some("a".repeat(64)))]
    #[case::valid_digits_and_hex(
        format!("blob:sha256/{}", "0123456789abcdef".repeat(4)),
        Some("0123456789abcdef".repeat(4))
    )]
    #[case::rejects_uppercase(format!("blob:sha256/{}", "A".repeat(64)), None)]
    #[case::rejects_short_63(format!("blob:sha256/{}", "a".repeat(63)), None)]
    #[case::rejects_long_65(format!("blob:sha256/{}", "a".repeat(65)), None)]
    #[case::rejects_non_hex(format!("blob:sha256/{}g", "a".repeat(63)), None)]
    #[case::rejects_traversal("blob:sha256/../../etc/passwd".to_string(), None)]
    #[case::rejects_other_scheme("paperless:doc/142".to_string(), None)]
    #[case::rejects_short_literal("blob:sha256/abc".to_string(), None)]
    fn blob_uri_parser_cases(#[case] uri: String, #[case] expected: Option<String>) {
        assert_eq!(parse_blob_sha256_uri(&uri), expected.as_deref());
    }

    #[test]
    fn blob_ref_parses_local_and_store_v1_and_rejects_external() -> anyhow::Result<()> {
        let sha_hex = "0123456789abcdef".repeat(4);
        let local_uri = format!("blob:sha256/{sha_hex}");
        let local_ref =
            BlobRef::parse(&local_uri).ok_or_else(|| anyhow::anyhow!("local URI must parse"))?;
        assert_eq!(local_ref.to_uri(), local_uri);
        assert_eq!(local_ref.store_name(), None);
        assert!(is_managed_blob_uri(&local_uri));

        let bid = BlobId::now_v7();
        let store_uri = format!("store:my_r2/v1/{bid}");
        let store_ref = BlobRef::parse_uri(&store_uri)
            .ok_or_else(|| anyhow::anyhow!("store URI must parse"))?;
        assert_eq!(store_ref.to_uri(), store_uri);
        assert_eq!(store_ref.store_name().map(StoreName::as_str), Some("my_r2"));
        assert!(is_managed_blob_uri(&store_uri));

        // Serde roundtrip
        let json = serde_json::to_string(&store_ref)?;
        assert_eq!(serde_json::from_str::<BlobRef>(&json)?, store_ref);

        // External/malformed URIs are NOT managed blobs
        for bad in [
            "paperless:doc/42",
            "immich:asset/123",
            "https://example.com/file.pdf",
            "store:My_R2/v1/01950a1b-0000-7000-8000-000000000001",
            "store:my-r2/v1/01950a1b-0000-7000-8000-000000000001",
            "store:my_r2/v1/550e8400-e29b-41d4-a716-446655440000",
            "blob:sha256/../../etc/passwd",
        ] {
            assert_eq!(BlobRef::parse(bad), None, "must reject {bad}");
            assert!(!is_managed_blob_uri(bad));
        }
        Ok(())
    }

    #[rstest]
    #[case::empty(0, Some(200))]
    #[case::one_byte(1, Some(201))]
    #[case::exact_1mib(1_048_576, Some(1_048_776))]
    #[case::one_mib_plus_one(1_048_577, Some(1_048_817))]
    #[case::two_point_five_mb(2_500_000, Some(2_500_280))]
    #[case::ten_mib(10_485_760, Some(10_486_320))]
    #[case::max_plaintext(LCB2_MAX_PLAINTEXT_BYTES, Some(LCB2_MAX_PLAINTEXT_BYTES + LCB2_MAX_CHUNKS * 40 + 160))]
    #[case::above_max_plaintext(LCB2_MAX_PLAINTEXT_BYTES + 1, None)]
    fn lcb2_ciphertext_len_matches_rfc_vectors(#[case] pt: u64, #[case] expected: Option<u64>) {
        assert_eq!(lcb2_ciphertext_len(pt), expected);
    }
}
