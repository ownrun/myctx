use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use myctx_core::config::{DbRole, FilesConfig};
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
pub use myctx_core::types::generate_random_token as generate_token_256;
use myctx_core::types::{
    ApprovedDownload, DownloadCap, DownloadState, MintUploadRequest, UploadCap, UploadState,
    UploadTarget,
};
use myctx_core::validated::{AuditReason, AuthScope, EffectiveScopes, ShortDescription, UserId};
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

#[derive(Serialize, Deserialize)]
struct Identity {
    role: DbRole,
    actor: String,
    scopes: String,
    agent: Option<String>,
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
            agent: scopes.agent_id().map(str::to_owned),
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
    approval: Option<(Uuid, String)>,
}

#[derive(Serialize, Deserialize)]
struct Upload {
    identity: Identity,
    document_title: String,
    space: String,
    description: ShortDescription,
    target: UploadTarget,
    reason: Option<AuditReason>,
}

/// A borrowed gateway to the shared database. No link state lives in the process.
pub struct FileLinks<'a> {
    pool: &'a PgPool,
    config: &'a FilesConfig,
}

impl<'a> FileLinks<'a> {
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
        lifetime: u64,
    ) -> Result<(String, DateTime<Utc>), AppError> {
        let token = generate_token_256();
        let expiry: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT mcp.issue_file_link($1,$2,$3,$4,$5,$6,$7)")
                .bind(hash_capability_token(&token).as_slice())
                .bind(uid.as_uuid())
                .bind(kind)
                .bind(target)
                .bind(Json(payload))
                .bind(lifetime as i64)
                .bind(self.config.max_capabilities as i64)
                .fetch_one(self.pool)
                .await?;
        Ok((
            token,
            expiry.ok_or_else(|| {
                AppError::TooManyRequests("File link limit reached. Please retry shortly.".into())
            })?,
        ))
    }

    pub async fn mint_download(
        &self,
        file_id: Uuid,
        user_id: UserId,
        role: DbRole,
        actor: String,
        scopes: EffectiveScopes,
        approval: Option<ApprovedDownload>,
    ) -> Result<(String, DateTime<Utc>), AppError> {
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
            file_id,
            payload,
            self.config.download_ttl_secs,
        )
        .await
    }

    pub async fn mint_upload(
        &self,
        req: MintUploadRequest,
    ) -> Result<(String, DateTime<Utc>), AppError> {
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
            req.document_id,
            payload,
            self.config.upload_ttl_secs,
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
            file_id: row.try_get("target_id")?,
            issued_at: row.try_get("issued_at")?,
            expires_at: row.try_get("expires_at")?,
            approval: approval.map(|(grant, client)| ApprovedDownload {
                grant,
                client: client.into(),
            }),
            state: match row.try_get("activation")? {
                Some(nonce_digest) => DownloadState::Activated { nonce_digest },
                None => DownloadState::Pending,
            },
        }))
    }

    pub async fn activate_download(
        &self,
        token: &str,
        nonce: &str,
    ) -> Result<Option<DownloadCap>, AppError> {
        let Some(mut cap) = self.get_download(token).await? else {
            return Ok(None);
        };
        let digest = hash_capability_token(nonce);
        let updated: Option<bool> = sqlx::query_scalar("SELECT mcp.activate_download($1,$2)")
            .bind(hash_capability_token(token).as_slice())
            .bind(digest.as_slice())
            .fetch_one(self.pool)
            .await?;
        if updated != Some(true) {
            return Ok(None);
        }
        cap.state = DownloadState::Activated {
            nonce_digest: digest.to_vec(),
        };
        Ok(Some(cap))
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
            document_id: row.try_get("target_id")?,
            document_title: payload.document_title,
            space: payload.space,
            description: payload.description,
            reason: payload.reason,
            target: payload.target,
            issued_at: row.try_get("issued_at")?,
            expires_at: row.try_get("expires_at")?,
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
