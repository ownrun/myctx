use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
pub use myctx_types::blob::{
    BlobDeleteBatchResult, BlobEntry, BlobError, BlobListEntry, BlobListPage, BlobMeta,
    BlobPutResult, BlobRef, BoxFuture, FileStorageKind, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES,
    LCB2_FULL_RECORD_BYTES, LCB2_MAX_CHUNKS, LCB2_MAX_PLAINTEXT_BYTES, LCB2_RECORD_OVERHEAD_BYTES,
    is_managed_blob_uri, is_valid_sha256_hex, lcb2_ciphertext_len, parse_blob_sha256_uri,
};
pub use myctx_types::search::{AgentClientIdentity, SearchMatch, SecretFileRef};
pub use myctx_types::{
    AclRole, CircleAccess, DocumentLinkDirection, DocumentSortOrder, EmailImportStatus,
    EnumParseError, FileKind, ImapTlsMode, ImportEmailStatus, MultipartUploadStatus, OriginFilter,
    PreviewKind, ProviderRegistrationMode, RelatedDocumentKind, SourceKind, SourceStatusFilter,
    StoreKind, SyncMode,
};
use rand::Rng as _;
use serde::{Deserialize, Serialize};

use crate::config::DbRole;
use crate::validated::{
    ApprovalUuid, AuditReason, AuthTxUuid, DocumentUuid, EffectiveScopes, FileUuid, OidcProviderId,
    OidcSubject, SessionUuid, ShortDescription, StoredOidcIssuer, UserId, Username,
};

/// Authenticated caller extracted from a verified external-AS Bearer JWT on `/mcp`.
#[derive(Debug, Clone)]
pub struct AuthUser {
    /// Immutable user UUID (`context.users.id`), bound as `myctx.user_id` GUC.
    pub user_id: UserId,
    /// Immutable external OIDC subject (`sub`).
    pub subject: OidcSubject,
    /// Canonical external OIDC issuer URL (`iss`, without trailing slash).
    pub issuer: StoredOidcIssuer,
    /// Current live username (`context.users.username`, synced on verification).
    pub db_role: DbRole,
    pub client_id: String,
    /// Verified identity and optional token binding exclusively for secret approval transactions.
    pub secret_client: Option<secrecy::SecretString>,
    pub actor: String,
    /// Validated effective capability scopes (enforcing the write-requires-read lattice).
    pub scopes: EffectiveScopes,
    /// Optional JWT `jti` bound to `myctx.credential_id`.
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
    pub id: SessionUuid,
    pub user_id: UserId,
    pub identity_issuer: StoredOidcIssuer,
    pub identity_subject: OidcSubject,
    pub upstream_sid: Option<String>,
    pub csrf_secret: [u8; 32],
    pub authenticated_at: Timestamp,
    pub eligibility_checked_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub user_agent: String,
    pub created_at: Timestamp,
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
    pub id: AuthTxUuid,
    pub purpose: AuthTransactionPurpose,
    pub provider_id: OidcProviderId,
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
    pub invite_token_hash: Option<[u8; 32]>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub consumed_at: Option<Timestamp>,
}

/// Parameters for creating a new durable row in `mcp.auth_transactions`.
#[derive(Debug, Clone)]
pub struct NewAuthTransaction {
    pub id: AuthTxUuid,
    pub tx_hash: [u8; 32],
    pub purpose: AuthTransactionPurpose,
    pub provider_id: OidcProviderId,
    pub state_hash: [u8; 32],
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
    pub invite_token_hash: Option<[u8; 32]>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub expires_at: Timestamp,
}

/// Linked OIDC identity metadata stored in `mcp.user_identities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentityRecord {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub email: String,
    pub email_verified: bool,
    pub created_at: Timestamp,
    pub last_login_at: Option<Timestamp>,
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
    pub occurred_at: Timestamp,
    pub user_id: Option<UserId>,
    pub action: String,
    pub actor: String,
    pub provider_id: Option<String>,
    pub session_id: Option<SessionUuid>,
    pub details: serde_json::Value,
}

/// Safe metadata summary for a file attached to a `context.documents` row (never contains raw bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLinkInfo {
    pub id: FileUuid,
    pub document_id: DocumentUuid,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub storage: FileStorageKind,
    pub size_bytes: Option<u64>,
    pub checksum: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    pub created_by: String,
    pub created_at: Timestamp,
}

/// Stored with the link. Never expose the grant or sign-in binding in a URL.
#[derive(Debug, Clone)]
pub struct ApprovedDownload {
    pub grant: ApprovalUuid,
    pub client: secrecy::SecretString,
}

/// Short-lived download capability bound to a specific file, user UUID, and scopes
/// (`/f/raw` and `/f/<tok>/secret`).
#[derive(Debug, Clone)]
pub struct DownloadCap {
    pub approval: Option<ApprovedDownload>,
    pub file_id: FileUuid,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
}

/// 2-phase upload lock state preventing double-tap races while bounding retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    Idle { failed_attempts: u8 },
    InFlight { failed_attempts: u8 },
    Consumed,
    Multipart,
    Exhausted,
}

/// Whether an upload link attaches a new file or replaces an existing attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UploadTarget {
    AttachNew,
    ReplaceExisting { file_id: FileUuid },
}

impl UploadTarget {
    pub fn replace_file_id(self) -> Option<FileUuid> {
        match self {
            Self::AttachNew => None,
            Self::ReplaceExisting { file_id } => Some(file_id),
        }
    }
}

/// Parameters required to mint a new short-lived upload capability (`/u/<tok>`).
#[derive(Debug, Clone)]
pub struct MintUploadRequest {
    pub document_id: DocumentUuid,
    pub document_title: String,
    pub space: String,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub description: String,
    pub target: UploadTarget,
    pub reason: String,
}

/// Active upload capability stored in PostgreSQL (`/u/<tok>`).
#[derive(Debug, Clone)]
pub struct UploadCap {
    pub document_id: DocumentUuid,
    pub document_title: String,
    pub space: String,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub issued_at: Timestamp,
    pub description: ShortDescription,
    pub target: UploadTarget,
    pub reason: Option<AuditReason>,
    pub state: UploadState,
    pub expires_at: Timestamp,
}

impl UploadCap {
    /// The gateway chooses a default only when the link was minted without a reason.
    pub fn reason_or(&self, default: &'static str) -> String {
        self.reason
            .as_ref()
            .map_or(default, AuditReason::as_str)
            .to_owned()
    }
}

/// Maximum character length for full-text search queries across MCP and Console APIs.
pub const MAX_QUERY_CHARS: usize = 500;

/// Generate a 256-bit OS CSPRNG opaque token encoded as 43-char URL-safe unpadded base64.
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Shared file page format for local extraction and imported OCR.
pub const FILE_EXTRACTOR_VERSION: i32 = 1;
/// Unpaginated fallback, retired by the first real PDF page in PostgreSQL.
pub const IMPORTED_OCR_VERSION: i32 = 2;
