use std::future::Future;
use std::pin::Pin;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use uuid::Uuid;

use crate::config::DbRole;
use crate::error::AppError;
use crate::validated::{Sha256Hex, UserId, Username};

/// Convenience boxed future alias for object-safe async traits across `db`, `files`, `oauth`, and `mcp`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Authenticated caller extracted from the verified Ed25519 Bearer JWT on `/mcp`.
#[derive(Debug, Clone)]
pub struct AuthUser {
    /// Immutable user UUID (`context.users.id`), bound as `lifecontext.user_id` GUC.
    pub user_id: UserId,
    pub rauthy_sub: String,
    /// Current live username (`context.users.username`, synced on verification).
    pub db_role: DbRole,
    pub client_id: String,
    pub actor: String,
    pub scope: String,
}

impl AuthUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }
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

/// Short-lived download capability bound to a specific file and user UUID (`/f/<tok>`).
#[derive(Debug, Clone)]
pub struct DownloadCap {
    pub file_id: Uuid,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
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
    pub description: String,
    pub target: UploadTarget,
    pub reason: String,
    pub state: UploadState,
    pub expires_at: DateTime<Utc>,
}

/// Bounded in-memory CSPRNG capability store for `/f/<tok>` and `/u/<tok>`.
pub trait CapabilityStore: Send + Sync {
    /// Mint a 256-bit base64url download token (`15m` default TTL).
    fn mint_download(
        &self,
        file_id: Uuid,
        user_id: UserId,
        db_role: DbRole,
        actor: String,
    ) -> Result<(String, DateTime<Utc>), AppError>;

    /// Look up an unexpired download capability.
    fn get_download(&self, token: &str) -> Option<DownloadCap>;

    /// Bind a random browser cookie nonce (`lc_dl`) upon human `POST /f/<tok>` confirmation.
    fn activate_download(&self, token: &str, nonce: String) -> Result<DownloadCap, AppError>;

    /// Mint a 256-bit base64url upload token (`10m` default TTL, enforcing per-user 10/min rate limit).
    fn mint_upload(&self, req: MintUploadRequest) -> Result<(String, DateTime<Utc>), AppError>;

    /// Look up an unexpired upload capability (for rendering `GET /u/<tok>`).
    fn get_upload(&self, token: &str) -> Option<UploadCap>;

    /// Atomically transition `Idle -> InFlight` on `POST /u/<tok>`.
    fn try_begin_upload(&self, token: &str) -> Result<UploadCap, AppError>;

    /// Revert `InFlight -> Idle` if validation fails (`413`/`415`) or stream drops mid-flight.
    fn revert_upload(&self, token: &str);

    /// Mark `InFlight -> Consumed` after PostgreSQL transaction commits.
    fn complete_upload(&self, token: &str);
}

/// Result of writing a content-addressed blob to `blob_dir`.
#[derive(Debug, Clone)]
pub struct BlobPutResult {
    pub sha256_hex: String,
    pub size_bytes: u64,
}

/// Metadata for a stored blob on disk.
#[derive(Debug, Clone)]
pub struct BlobMeta {
    pub size_bytes: u64,
    pub modified_at: SystemTime,
}

/// Entry enumerated during offline `gc-blobs` scans.
#[derive(Debug, Clone)]
pub struct BlobEntry {
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub modified_at: SystemTime,
}

/// Opened byte range stream over a content-addressed blob (`O_NOFOLLOW`).
pub struct BlobRangeStream {
    pub reader: Pin<Box<dyn AsyncRead + Send>>,
    pub total_size: u64,
    pub start: u64,
    pub end_inclusive: u64,
    pub content_length: u64,
}

/// Server-owned content-addressed blob storage interface (`blob:sha256/<64-hex>`).
pub trait BlobStore: Send + Sync {
    /// Stream bytes to `.tmp/`, hash SHA-256, `fsync`, and atomically publish under `sha256/<hh>/<jj>/<hex>`.
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, AppError>>;

    /// Open a validated 64-hex blob with `O_NOFOLLOW` for full or HTTP `Range` streaming.
    fn open_range(
        &self,
        sha256_hex: &str,
        start: u64,
        end_inclusive: Option<u64>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, AppError>>;

    /// Stat a single blob without reading bytes (returns `None` if absent).
    fn stat(&self, sha256_hex: &str) -> BoxFuture<'_, Result<Option<BlobMeta>, AppError>>;

    /// Enumerate all finalized blobs in `sha256/` (used exclusively by offline `gc-blobs`).
    fn list_all(&self) -> BoxFuture<'_, Result<Vec<BlobEntry>, AppError>>;

    /// Delete an unreferenced blob (used exclusively by offline `gc-blobs`, NEVER in request paths).
    fn delete(&self, sha256_hex: &str) -> BoxFuture<'_, Result<bool, AppError>>;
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
}
