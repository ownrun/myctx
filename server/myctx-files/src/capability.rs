use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use myctx_core::config::{DbRole, FilesConfig};
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
pub use myctx_core::types::generate_random_token as generate_token_256;
use myctx_core::validated::{
    AgentId, ApprovalUuid, AuditReason, AuthScope, DocumentUuid, EffectiveScopes, FileUuid,
    ShortDescription, UserId,
};
use rand::Rng;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction, postgres::PgRow, types::Json};
use uuid::Uuid;

use crate::hash_capability_token;

pub fn generate_nonce_128() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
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
pub enum UploadLinkTarget {
    AttachNew,
    ReplaceExisting { file_id: FileUuid },
}

impl UploadLinkTarget {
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
    pub target: UploadLinkTarget,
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
    pub target: UploadLinkTarget,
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

#[derive(Serialize, Deserialize)]
struct Identity {
    role: DbRole,
    actor: String,
    scopes: String,
    agent: Option<AgentId>,
}

impl Identity {
    // Persist only permissions the link can use. In particular, never put
    // the internal console scope in an externally redeemable link.
    fn new(role: DbRole, actor: String, scopes: &EffectiveScopes, allowed: &[AuthScope]) -> Self {
        let granted = allowed
            .iter()
            .copied()
            .filter(|scope| scopes.has(*scope))
            .map(AuthScope::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            role,
            actor,
            scopes: granted,
            agent: scopes.agent_id().cloned(),
        }
    }

    fn scopes(&self) -> Result<EffectiveScopes, AppError> {
        Ok(EffectiveScopes::from_external_scope_str(&self.scopes)?.with_agent(self.agent.clone()))
    }
}

#[derive(Serialize, Deserialize)]
struct Download {
    identity: Identity,
    // Verified connection metadata, never the access token or the secret itself.
    approval: Option<(ApprovalUuid, String)>,
}

#[derive(Serialize, Deserialize)]
struct Upload {
    identity: Identity,
    document_title: String,
    space: String,
    description: ShortDescription,
    target: UploadLinkTarget,
    reason: Option<AuditReason>,
}

/// A borrowed gateway to the shared database. No link state lives in the process.
pub struct FileLinks<'a> {
    pool: &'a PgPool,
    config: &'a FilesConfig,
}

impl<'a> FileLinks<'a> {
    #[expect(
        clippy::disallowed_methods,
        reason = "upload and download links live in mcp.*"
    )]
    pub fn new(pools: &'a DbPools, config: &'a FilesConfig) -> Self {
        Self {
            pool: pools.main_pool(),
            config,
        }
    }

    async fn issue<T: Serialize + Sync>(
        &self,
        uid: UserId,
        kind: &str,
        target: Uuid,
        payload: T,
        lifetime: Duration,
    ) -> Result<(String, Timestamp), AppError> {
        let token = generate_token_256();
        let lifetime_secs = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
        let expiry: Option<jiff_sqlx::Timestamp> =
            sqlx::query_scalar("SELECT mcp.issue_file_link($1,$2,$3,$4,$5,$6,$7)")
                .bind(hash_capability_token(&token).as_slice())
                .bind(uid.as_uuid())
                .bind(kind)
                .bind(target)
                .bind(Json(payload))
                .bind(lifetime_secs)
                .bind(self.config.max_capabilities as i64)
                .fetch_one(self.pool)
                .await?;
        Ok((
            token,
            expiry
                .ok_or_else(|| {
                    AppError::TooManyRequests(
                        "File link limit reached. Please retry shortly.".into(),
                    )
                })?
                .to_jiff(),
        ))
    }

    pub async fn mint_download(
        &self,
        file_id: FileUuid,
        user_id: UserId,
        role: DbRole,
        actor: String,
        scopes: EffectiveScopes,
        approval: Option<ApprovedDownload>,
    ) -> Result<(String, Timestamp), AppError> {
        let (kind, allowed): (&str, &[AuthScope]) = if approval.is_some() {
            ("secret", &[AuthScope::ContextRead, AuthScope::VaultRead])
        } else {
            ("download", &[AuthScope::VaultRead])
        };
        let payload = Download {
            identity: Identity::new(role, actor, &scopes, allowed),
            approval: approval.map(|a| (a.grant, a.client.expose_secret().to_owned())),
        };
        self.issue(
            user_id,
            kind,
            file_id.as_uuid(),
            payload,
            self.config.download_ttl,
        )
        .await
    }

    pub async fn mint_upload(
        &self,
        req: MintUploadRequest,
    ) -> Result<(String, Timestamp), AppError> {
        let payload = Upload {
            identity: Identity::new(
                req.db_role,
                req.actor,
                &req.scopes,
                &[AuthScope::VaultRead, AuthScope::VaultWrite],
            ),
            document_title: req.document_title,
            space: req.space,
            description: ShortDescription::try_new(req.description)?,
            target: req.target,
            reason: AuditReason::try_optional(Some(&req.reason))?,
        };
        self.issue(
            req.user_id,
            "upload",
            req.document_id.as_uuid(),
            payload,
            self.config.upload_ttl,
        )
        .await
    }

    async fn lookup(&self, token: &str, kind: &str) -> Result<Option<PgRow>, AppError> {
        if token.len() != 43
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Ok(None);
        }
        Ok(sqlx::query("SELECT * FROM mcp.file_link($1,$2)")
            .bind(hash_capability_token(token).as_slice())
            .bind(kind)
            .fetch_optional(self.pool)
            .await?)
    }

    pub async fn get_download(&self, token: &str) -> Result<Option<DownloadCap>, AppError> {
        self.download(token, "download").await
    }

    pub(crate) async fn secret_download(
        &self,
        token: &str,
    ) -> Result<Option<DownloadCap>, AppError> {
        self.download(token, "secret").await
    }

    async fn download(&self, token: &str, kind: &str) -> Result<Option<DownloadCap>, AppError> {
        let Some(row) = self.lookup(token, kind).await? else {
            return Ok(None);
        };
        let Json(Download { identity, approval }) = row.try_get("payload")?;
        Ok(Some(DownloadCap {
            scopes: identity.scopes()?,
            db_role: identity.role,
            actor: identity.actor,
            user_id: UserId::from_non_nil(row.try_get("owner_id")?)?,
            file_id: FileUuid::from_non_nil(row.try_get("target_id")?)?,
            issued_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("issued_at")?
                .to_jiff(),
            expires_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("expires_at")?
                .to_jiff(),
            approval: approval.map(|(grant, client)| ApprovedDownload {
                grant,
                client: client.into(),
            }),
        }))
    }

    pub async fn get_upload(&self, token: &str) -> Result<Option<UploadCap>, AppError> {
        let Some(row) = self.lookup(token, "upload").await? else {
            return Ok(None);
        };
        let Json(payload): Json<Upload> = row.try_get("payload")?;
        let failed_attempts = row.try_get::<i16, _>("failures")? as u8;
        Ok(Some(UploadCap {
            scopes: payload.identity.scopes()?,
            db_role: payload.identity.role,
            actor: payload.identity.actor,
            user_id: UserId::from_non_nil(row.try_get("owner_id")?)?,
            document_id: DocumentUuid::from_non_nil(row.try_get("target_id")?)?,
            document_title: payload.document_title,
            space: payload.space,
            description: payload.description,
            reason: payload.reason,
            target: payload.target,
            issued_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("issued_at")?
                .to_jiff(),
            expires_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("expires_at")?
                .to_jiff(),
            state: match row.try_get::<Option<&str>, _>("outcome")? {
                Some("published") => UploadState::Consumed,
                Some("multipart") => UploadState::Multipart,
                Some("exhausted") => UploadState::Exhausted,
                Some(_) => {
                    return Err(AppError::Internal(anyhow::anyhow!(
                        "Unknown upload outcome"
                    )));
                }
                None if row.try_get("busy")? => UploadState::InFlight { failed_attempts },
                None => UploadState::Idle { failed_attempts },
            },
        }))
    }
}

pub(crate) async fn spend(
    tx: &mut Transaction<'_, Postgres>,
    target: Uuid,
    attempt: Option<Uuid>,
    secret: Option<[u8; 32]>,
) -> Result<(), AppError> {
    let spent: Option<bool> = sqlx::query_scalar("SELECT context.spend_file_link($1,$2,$3)")
        .bind(target)
        .bind(attempt)
        .bind(secret.as_ref().map(|h| h.as_slice()))
        .fetch_one(&mut **tx)
        .await?;
    if spent != Some(true) {
        return Err(AppError::NotFound("File link unavailable.".into()));
    }
    Ok(())
}
