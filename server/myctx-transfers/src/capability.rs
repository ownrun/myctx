use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use myctx_caller::{Caller, SecretClient, ServiceError};
use myctx_database::db::DbPools;
use myctx_database::from_sqlx;
use myctx_database::records::files::place::UploadPlace;
use myctx_database::records::texts::StoredText;
use myctx_database::tx::UserTx;
use myctx_database::{RowEntityUuid, RowValidated};
use myctx_sealing::Keys;
use myctx_secret::SecretText;
use myctx_types::{
    AgentId, AuditReason, AuthScope, DbRole, EffectiveScopes, FileLinkKind, RecordText, RecordUuid,
    TokenHash, UploadOutcome, UserId, VersionUuid,
};
use nutype::nutype;
use serde::{Deserialize, Serialize};
use sqlx::{Row, postgres::PgRow, types::Json};
use uuid::Uuid;

use crate::options::FileOptions;

/// What a program sends to get one version of a file. Any text can be one, only [`FileLinks::get_download`] knows if
/// it is real.
#[nutype(derive(Debug, AsRef))]
pub struct DownloadToken(SecretText);

/// The part of an upload link that lets its holder upload. Any text can be one, only [`FileLinks::get_upload`] knows
/// if it is real.
#[nutype(derive(Debug, AsRef, Deserialize))]
pub struct UploadToken(SecretText);

impl UploadToken {
    pub(crate) fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

/// A short-lived link to one version of a file (`/f/raw`).
#[derive(Debug, Clone)]
pub struct DownloadCap {
    pub file_id: VersionUuid,
    pub caller: Caller,
    pub db_role: DbRole,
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
    pub caller: Caller,
    pub db_role: DbRole,
    pub description: RecordText,
    pub reason: Option<AuditReason>,
}

/// Active upload capability stored in PostgreSQL (`/u/<tok>`).
#[derive(Debug, Clone)]
pub struct UploadCap {
    pub place: UploadPlace,
    pub caller: Caller,
    pub db_role: DbRole,
    pub issued_at: Timestamp,
    pub description: RecordText,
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
    fn new(role: DbRole, caller: &Caller, allowed: &[AuthScope]) -> Self {
        let scopes = caller.scopes();
        let granted = allowed
            .iter()
            .copied()
            .filter(|scope| scopes.has(*scope))
            .map(AuthScope::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            role,
            actor: caller.actor().to_owned(),
            scopes: granted,
            agent: scopes.agent_id().cloned(),
            client: caller
                .secret_client()
                .map(|c| c.as_ref().expose().to_owned()),
        }
    }

    /// The link acts for the person who made it, or for their assistant.
    #[expect(clippy::disallowed_methods, reason = "the link holds who asks")]
    fn into_caller(self, owner: UserId) -> Result<Caller, ServiceError> {
        let scopes = EffectiveScopes::from_external_scope_str(&self.scopes)?.with_agent(self.agent);
        Ok(Caller::new(owner, scopes, self.actor)
            .with_secret_client(self.client.map(|client| SecretClient::new(client.into()))))
    }
}

/// The encrypted description of a sensitive file, as the JSON of an upload link keeps it.
#[derive(Serialize, Deserialize)]
struct LinkDescription {
    /// Stands for the file, which has no ID yet.
    id: VersionUuid,
    /// The encrypted text in Base64.
    value: String,
}

impl LinkDescription {
    fn open(self, keys: &Keys) -> Result<RecordText, ServiceError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(self.value)
            .map_err(|err| ServiceError::Internal(err.into()))?;
        StoredText::sealed(bytes)?.open(|sealed| keys.open_upload(self.id, sealed))
    }
}

#[derive(Serialize, Deserialize)]
struct Upload {
    identity: Identity,
    place: UploadPlace,
    #[serde(default, serialize_with = "myctx_secret::expose_in_json")]
    description: RecordText,
    /// The description for a sensitive file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<LinkDescription>,
    reason: Option<AuditReason>,
}

/// A borrowed gateway to the shared database. No link state lives in the process.
pub struct FileLinks<'a> {
    pools: &'a DbPools,
    keys: &'a Keys,
    options: &'a FileOptions,
}

impl<'a> FileLinks<'a> {
    pub fn new(pools: &'a DbPools, keys: &'a Keys, options: &'a FileOptions) -> Self {
        Self {
            pools,
            keys,
            options,
        }
    }

    /// Remove old links, and old drafts of connected services.
    pub async fn prune(&self) -> sqlx::Result<()> {
        sqlx::query("SELECT mcp.prune_links()")
            .execute(self.pools.system())
            .await?;
        Ok(())
    }

    async fn issue<T: Serialize + Sync>(
        &self,
        uid: UserId,
        kind: FileLinkKind,
        target: Option<Uuid>,
        payload: T,
        lifetime: Duration,
    ) -> Result<(SecretText, Timestamp), ServiceError> {
        let token = SecretText::generate();
        let lifetime_secs = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
        let expiry: Option<jiff_sqlx::Timestamp> =
            sqlx::query_scalar("SELECT mcp.issue_file_link($1,$2,$3,$4,$5,$6,$7)")
                .bind(TokenHash::of(token.expose()).to_bytes())
                .bind(uid.as_uuid())
                .bind(<&str>::from(kind))
                .bind(target)
                .bind(Json(payload))
                .bind(lifetime_secs)
                .bind(self.options.max_capabilities as i64)
                .fetch_one(self.pools.system())
                .await
                .map_err(from_sqlx)?;
        Ok((
            token,
            expiry
                .ok_or_else(|| {
                    ServiceError::LimitReached(
                        "File link limit reached. Please retry shortly.".into(),
                    )
                })?
                .to_jiff(),
        ))
    }

    pub async fn mint_download(
        &self,
        file_id: VersionUuid,
        role: DbRole,
        caller: &Caller,
    ) -> Result<(DownloadToken, Timestamp), ServiceError> {
        let (token, expires_at) = self
            .issue(
                caller.user_id(),
                FileLinkKind::Download,
                Some(file_id.into_uuid()),
                Identity::new(role, caller, &[AuthScope::VaultRead]),
                self.options.download_ttl,
            )
            .await?;
        Ok((DownloadToken::new(token), expires_at))
    }

    pub async fn mint_upload(
        &self,
        req: MintUploadRequest,
    ) -> Result<(UploadToken, Timestamp), ServiceError> {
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
        let stored = req
            .place
            .store_description(req.description, id, self.keys)?;
        let (description, sealed) = match stored {
            StoredText::Readable(description) => (description, None),
            StoredText::Sealed(sealed) => {
                let value = URL_SAFE_NO_PAD.encode(sealed.as_bytes());
                (RecordText::default(), Some(LinkDescription { id, value }))
            }
        };
        let payload = Upload {
            identity: Identity::new(req.db_role, &req.caller, allowed),
            place: req.place,
            description,
            sealed,
            reason: req.reason,
        };
        let (token, expires_at) = self
            .issue(
                req.caller.user_id(),
                FileLinkKind::Upload,
                target,
                payload,
                self.options.upload_ttl,
            )
            .await?;
        Ok((UploadToken::new(token), expires_at))
    }

    async fn lookup(
        &self,
        token: &SecretText,
        kind: FileLinkKind,
    ) -> Result<Option<PgRow>, ServiceError> {
        let token = token.expose();
        if token.len() != 43
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Ok(None);
        }
        sqlx::query("SELECT * FROM mcp.file_link($1,$2)")
            .bind(TokenHash::of(token).to_bytes())
            .bind(<&str>::from(kind))
            .fetch_optional(self.pools.system())
            .await
            .map_err(from_sqlx)
    }

    pub async fn get_download(
        &self,
        token: &DownloadToken,
    ) -> Result<Option<DownloadCap>, ServiceError> {
        let Some(row) = self.lookup(token.as_ref(), FileLinkKind::Download).await? else {
            return Ok(None);
        };
        let Json(identity): Json<Identity> = row.try_get("payload").map_err(from_sqlx)?;
        Ok(Some(DownloadCap {
            db_role: identity.role.clone(),
            caller: identity.into_caller(row.entity_uuid("owner_id")?)?,
            file_id: row.entity_uuid("target_id")?,
            issued_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("issued_at")
                .map_err(from_sqlx)?
                .to_jiff(),
            expires_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("expires_at")
                .map_err(from_sqlx)?
                .to_jiff(),
        }))
    }

    pub async fn get_upload(&self, token: &UploadToken) -> Result<Option<UploadCap>, ServiceError> {
        let Some(row) = self.lookup(token.as_ref(), FileLinkKind::Upload).await? else {
            return Ok(None);
        };
        let Json(payload): Json<Upload> = row.try_get("payload").map_err(from_sqlx)?;
        let description = match payload.sealed {
            Some(sealed) => sealed.open(self.keys)?,
            None => payload.description,
        };
        let failed_attempts = row.try_get::<i16, _>("failures").map_err(from_sqlx)? as u8;
        Ok(Some(UploadCap {
            db_role: payload.identity.role.clone(),
            caller: payload.identity.into_caller(row.entity_uuid("owner_id")?)?,
            place: payload.place,
            description,
            reason: payload.reason,
            issued_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("issued_at")
                .map_err(from_sqlx)?
                .to_jiff(),
            expires_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("expires_at")
                .map_err(from_sqlx)?
                .to_jiff(),
            state: match row.opt_validated("outcome")? {
                Some(UploadOutcome::Published) => UploadState::Consumed,
                Some(UploadOutcome::Multipart) => UploadState::Multipart,
                Some(UploadOutcome::Exhausted) => UploadState::Exhausted,
                None if row.try_get("busy").map_err(from_sqlx)? => {
                    UploadState::InFlight { failed_attempts }
                }
                None => UploadState::Idle { failed_attempts },
            },
        }))
    }
}

/// Use up an upload link, in the transaction that saves the file.
pub(crate) async fn spend(
    tx: &mut UserTx,
    target: Option<Uuid>,
    attempt: Uuid,
) -> Result<(), ServiceError> {
    let spent: Option<bool> = sqlx::query_scalar("SELECT context.spend_file_link($1, $2)")
        .bind(target)
        .bind(attempt)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if spent != Some(true) {
        return Err(ServiceError::NotFound("File link unavailable.".into()));
    }
    Ok(())
}
