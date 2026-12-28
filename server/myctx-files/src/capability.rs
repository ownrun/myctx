use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use myctx_config::{DbRole, FilesConfig};
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
use myctx_core::{Keys, RowEntityUuid, RowValidated};
use myctx_types::{
    AgentId, AuditReason, AuthScope, EffectiveScopes, FileLinkKind, RecordUuid, SealedValue,
    ShortDescription, TokenHash, UploadOutcome, UserId, VersionUuid,
};
use rand::Rng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction, postgres::PgRow, types::Json};
use uuid::Uuid;

use crate::upload::UploadPlace;

fn generate_token_256() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A short-lived link to one version of a file (`/f/raw`).
#[derive(Debug, Clone)]
pub struct DownloadCap {
    pub file_id: VersionUuid,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    /// The app that asked. An approval can hold for this sign-in only.
    pub client: Option<SecretString>,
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

/// What a new upload link (`/u/<tok>`) lets its holder do.
#[derive(Debug, Clone)]
pub struct MintUploadRequest {
    pub place: UploadPlace,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub client: Option<SecretString>,
    pub description: ShortDescription,
    pub reason: Option<AuditReason>,
}

/// Active upload capability stored in PostgreSQL (`/u/<tok>`).
#[derive(Debug, Clone)]
pub struct UploadCap {
    pub place: UploadPlace,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub client: Option<SecretString>,
    pub issued_at: Timestamp,
    pub description: ShortDescription,
    pub reason: Option<AuditReason>,
    pub state: UploadState,
    pub expires_at: Timestamp,
}

/// What the link is for, as PostgreSQL compares it: the replaced version, the document or nothing.
pub(crate) fn link_target(place: &UploadPlace) -> Option<Uuid> {
    match place {
        UploadPlace::New { attach_to, .. } => attach_to.map(RecordUuid::into_uuid),
        UploadPlace::Replace { version } => Some(version.into_uuid()),
    }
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
    // Verified connection metadata, never the access token.
    client: Option<String>,
}

impl Identity {
    // Persist only permissions the link can use. In particular, never put
    // the internal console scope in an externally redeemable link.
    fn new(
        role: DbRole,
        actor: String,
        scopes: &EffectiveScopes,
        client: Option<&SecretString>,
        allowed: &[AuthScope],
    ) -> Self {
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
            client: client.map(|c| c.expose_secret().to_owned()),
        }
    }

    fn scopes(&self) -> Result<EffectiveScopes, AppError> {
        Ok(EffectiveScopes::from_external_scope_str(&self.scopes)?.with_agent(self.agent.clone()))
    }
}

#[derive(Serialize, Deserialize)]
struct SealedDescription {
    /// Stands for the file, which has no ID yet.
    id: VersionUuid,
    value: String,
}

impl SealedDescription {
    fn open(&self, keys: &Keys) -> Result<ShortDescription, AppError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.value)
            .map_err(|err| AppError::Internal(err.into()))?;
        let sealed = SealedValue::try_new(bytes).map_err(|err| AppError::Internal(err.into()))?;
        Ok(ShortDescription::try_new(
            keys.open_upload(self.id, &sealed)?,
        )?)
    }
}

#[derive(Serialize, Deserialize)]
struct Upload {
    identity: Identity,
    place: UploadPlace,
    #[serde(default)]
    description: ShortDescription,
    /// The description for a sensitive file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<SealedDescription>,
    reason: Option<AuditReason>,
}

/// A borrowed gateway to the shared database. No link state lives in the process.
pub struct FileLinks<'a> {
    pool: &'a PgPool,
    config: &'a FilesConfig,
    keys: &'a Keys,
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
            keys: pools.keys(),
        }
    }

    async fn issue<T: Serialize + Sync>(
        &self,
        uid: UserId,
        kind: FileLinkKind,
        target: Option<Uuid>,
        payload: T,
        lifetime: Duration,
    ) -> Result<(String, Timestamp), AppError> {
        let token = generate_token_256();
        let lifetime_secs = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
        let expiry: Option<jiff_sqlx::Timestamp> =
            sqlx::query_scalar("SELECT mcp.issue_file_link($1,$2,$3,$4,$5,$6,$7)")
                .bind(TokenHash::of(&token).to_bytes())
                .bind(uid.as_uuid())
                .bind(<&str>::from(kind))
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
        file_id: VersionUuid,
        user_id: UserId,
        role: DbRole,
        actor: String,
        scopes: EffectiveScopes,
        client: Option<&SecretString>,
    ) -> Result<(String, Timestamp), AppError> {
        self.issue(
            user_id,
            FileLinkKind::Download,
            Some(file_id.into_uuid()),
            Identity::new(role, actor, &scopes, client, &[AuthScope::VaultRead]),
            self.config.download_ttl,
        )
        .await
    }

    pub async fn mint_upload(
        &self,
        req: MintUploadRequest,
    ) -> Result<(String, Timestamp), AppError> {
        // Attaching also changes the document.
        let allowed: &[AuthScope] = if req.place.attach_to().is_some() {
            &[
                AuthScope::ContextRead,
                AuthScope::ContextWrite,
                AuthScope::VaultRead,
                AuthScope::VaultWrite,
            ]
        } else {
            // The page of the link names people only if the caller could see them.
            &[
                AuthScope::ContextRead,
                AuthScope::VaultRead,
                AuthScope::VaultWrite,
            ]
        };
        let target = link_target(&req.place);
        let id = VersionUuid::now_v7();
        let (description, sealed) = req
            .place
            .store_description(req.description, id, self.keys)?;
        let payload = Upload {
            identity: Identity::new(
                req.db_role,
                req.actor,
                &req.scopes,
                req.client.as_ref(),
                allowed,
            ),
            place: req.place,
            description,
            sealed: sealed.map(|sealed| SealedDescription {
                id,
                value: URL_SAFE_NO_PAD.encode(sealed.as_bytes()),
            }),
            reason: req.reason,
        };
        self.issue(
            req.user_id,
            FileLinkKind::Upload,
            target,
            payload,
            self.config.upload_ttl,
        )
        .await
    }

    async fn lookup(&self, token: &str, kind: FileLinkKind) -> Result<Option<PgRow>, AppError> {
        if token.len() != 43
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Ok(None);
        }
        Ok(sqlx::query("SELECT * FROM mcp.file_link($1,$2)")
            .bind(TokenHash::of(token).to_bytes())
            .bind(<&str>::from(kind))
            .fetch_optional(self.pool)
            .await?)
    }

    pub async fn get_download(&self, token: &str) -> Result<Option<DownloadCap>, AppError> {
        let Some(row) = self.lookup(token, FileLinkKind::Download).await? else {
            return Ok(None);
        };
        let Json(identity): Json<Identity> = row.try_get("payload")?;
        Ok(Some(DownloadCap {
            scopes: identity.scopes()?,
            db_role: identity.role,
            actor: identity.actor,
            user_id: row.entity_uuid("owner_id")?,
            file_id: row.entity_uuid("target_id")?,
            issued_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("issued_at")?
                .to_jiff(),
            expires_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("expires_at")?
                .to_jiff(),
            client: identity.client.map(Into::into),
        }))
    }

    pub async fn get_upload(&self, token: &str) -> Result<Option<UploadCap>, AppError> {
        let Some(row) = self.lookup(token, FileLinkKind::Upload).await? else {
            return Ok(None);
        };
        let Json(payload): Json<Upload> = row.try_get("payload")?;
        let description = match payload.sealed {
            Some(sealed) => sealed.open(self.keys)?,
            None => payload.description,
        };
        let failed_attempts = row.try_get::<i16, _>("failures")? as u8;
        Ok(Some(UploadCap {
            scopes: payload.identity.scopes()?,
            db_role: payload.identity.role,
            actor: payload.identity.actor,
            user_id: row.entity_uuid("owner_id")?,
            client: payload.identity.client.map(Into::into),
            place: payload.place,
            description,
            reason: payload.reason,
            issued_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("issued_at")?
                .to_jiff(),
            expires_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("expires_at")?
                .to_jiff(),
            state: match row.opt_validated("outcome")? {
                Some(UploadOutcome::Published) => UploadState::Consumed,
                Some(UploadOutcome::Multipart) => UploadState::Multipart,
                Some(UploadOutcome::Exhausted) => UploadState::Exhausted,
                None if row.try_get("busy")? => UploadState::InFlight { failed_attempts },
                None => UploadState::Idle { failed_attempts },
            },
        }))
    }
}

/// Use up an upload link, in the transaction that saves the file.
pub(crate) async fn spend(
    tx: &mut Transaction<'_, Postgres>,
    target: Option<Uuid>,
    attempt: Uuid,
) -> Result<(), AppError> {
    let spent: Option<bool> = sqlx::query_scalar("SELECT context.spend_file_link($1, $2)")
        .bind(target)
        .bind(attempt)
        .fetch_one(&mut **tx)
        .await?;
    if spent != Some(true) {
        return Err(AppError::NotFound("File link unavailable.".into()));
    }
    Ok(())
}
