use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
pub use myctx_types::blob::{
    BlobDeleteBatchResult, BlobEntry, BlobError, BlobListEntry, BlobListPage, BlobMeta,
    BlobPutResult, BlobRef, BoxFuture, FileStorageKind, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES,
    LCB2_FULL_RECORD_BYTES, LCB2_MAX_CHUNKS, LCB2_MAX_PLAINTEXT_BYTES, LCB2_RECORD_OVERHEAD_BYTES,
    is_managed_blob_uri, is_valid_sha256_hex, lcb2_ciphertext_len, parse_blob_sha256_uri,
};
pub use myctx_types::{
    AclRole, AgentClientIdentity, ApprovalAction, ApprovalDecision, CircleAccess,
    DocumentLinkDirection, DocumentSortOrder, EmailImportStatus, FileKind, ImapTlsMode,
    ImportEmailStatus, ListingMode, MultipartUploadStatus, OriginFilter, PreviewKind,
    ProviderRegistrationMode, RelatedDocumentKind, SearchMatch, SecretFileRef, SourceKind,
    SourceStatusFilter, StoreKind, SyncMode,
};
use myctx_types::{
    AuditAction, EffectiveScopes, OidcSubject, SessionUuid, StoredOidcIssuer, UserId, Username,
};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use strum::{EnumString, IntoStaticStr};
use subtle::ConstantTimeEq as _;

use crate::config::DbRole;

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

/// What a quota limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoStaticStr, EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum QuotaResource {
    Documents,
    ContentBytes,
    FileBytes,
    EmbeddingBytes,
}

/// Persisted row from always-on `mcp.auth_audit_log`.
#[derive(Debug, Clone)]
pub struct AuthAuditRow {
    pub id: i64,
    pub occurred_at: Timestamp,
    pub user_id: Option<UserId>,
    pub action: AuditAction,
    pub actor: String,
    pub provider_id: Option<String>,
    pub session_id: Option<SessionUuid>,
    pub details: serde_json::Value,
}

/// Maximum character length for full-text search queries across MCP and Console APIs.
pub const MAX_QUERY_CHARS: usize = 500;

/// Generate a 256-bit OS CSPRNG opaque token encoded as 43-char URL-safe unpadded base64.
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 of a random token. The database keeps this and never the token.
#[derive(Debug, Clone, Copy, sqlx::Type)]
#[sqlx(transparent)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    pub fn of(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }
}

/// Takes the same time for every wrong hash.
impl PartialEq for TokenHash {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for TokenHash {}

/// Shared file page format for local extraction and imported OCR.
pub const FILE_EXTRACTOR_VERSION: i32 = 1;
/// Unpaginated fallback, retired by the first real PDF page in PostgreSQL.
pub const IMPORTED_OCR_VERSION: i32 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hashes_are_equal_only_for_the_same_token() {
        let stored = TokenHash([
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]);
        assert_eq!(TokenHash::of("abc"), stored);
        assert_ne!(TokenHash::of("abd"), stored);
    }
}
