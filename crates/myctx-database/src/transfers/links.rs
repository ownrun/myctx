//! Links to download one file or to upload one. Until a link expires, its token is the permission.
use std::time::Duration;

use jiff::Timestamp;
use myctx_types::{UploadUuid, UserId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::Row;
use sqlx::types::Json;
use strum::{EnumString, IntoStaticStr};
use uuid::Uuid;

use crate::db::DbPools;
use crate::tx::{SystemTx, UserTx};
use crate::{RowEntityUuid, RowTimestamp, RowValidated, ServiceError, TokenHash, from_sqlx};

/// What a link lets its holder do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
pub enum FileLinkKind {
    Download,
    Upload,
}

/// How an upload link was used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString)]
#[strum(serialize_all = "lowercase")]
pub enum UploadOutcome {
    Published,
    Multipart,
    Exhausted,
}

/// A link that somebody gets.
pub struct NewLink<T> {
    pub token: TokenHash,
    pub owner: UserId,
    pub kind: FileLinkKind,
    /// The file or document that the link is for, if there is one. For an upload, PostgreSQL compares it with
    /// [`link_target`] when the file is saved.
    ///
    /// [`link_target`]: crate::records::files::place::UploadPlace::link_target
    pub target: Option<Uuid>,
    /// What the workflow wants back with the link.
    pub payload: T,
    pub lifetime: Duration,
}

/// Save a link, and say when it expires. `None` if its owner made too many in a short time. If `max_open` links are open
/// already, an upload link is refused too, and a download link takes the place of the oldest one of its owner.
pub async fn issue_link<T: Serialize + Sync>(
    pools: &DbPools,
    link: NewLink<T>,
    max_open: usize,
) -> Result<Option<Timestamp>, ServiceError> {
    let lifetime_secs = i64::try_from(link.lifetime.as_secs()).unwrap_or(i64::MAX);
    let expires_at: Option<jiff_sqlx::Timestamp> =
        sqlx::query_scalar("SELECT mcp.issue_file_link($1,$2,$3,$4,$5,$6,$7)")
            .bind(link.token.to_bytes())
            .bind(link.owner.as_uuid())
            .bind(<&str>::from(link.kind))
            .bind(link.target)
            .bind(Json(link.payload))
            .bind(lifetime_secs)
            .bind(max_open as i64)
            .fetch_one(pools.system())
            .await
            .map_err(from_sqlx)?;
    Ok(expires_at.map(jiff_sqlx::Timestamp::to_jiff))
}

/// A link that still works, or that is used up but not expired.
pub struct Link<T> {
    pub owner: UserId,
    pub target: Option<Uuid>,
    pub payload: T,
    pub expires_at: Timestamp,
    pub failed_attempts: u8,
    /// Whether an upload through it is running.
    pub is_busy: bool,
    /// How it was used up.
    pub outcome: Option<UploadOutcome>,
}

/// `None` also if the account of its owner is disabled, or if it is older than the last time that the owner signed out
/// everywhere.
pub async fn find_link<T: DeserializeOwned>(
    pools: &DbPools,
    token: TokenHash,
    kind: FileLinkKind,
) -> Result<Option<Link<T>>, ServiceError> {
    let Some(row) = sqlx::query(
        "SELECT owner_id, target_id, payload, expires_at, failures, busy, outcome
         FROM mcp.file_link($1,$2)",
    )
    .bind(token.to_bytes())
    .bind(<&str>::from(kind))
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    else {
        return Ok(None);
    };
    let Json(payload) = row.try_get("payload").map_err(from_sqlx)?;
    Ok(Some(Link {
        owner: row.entity_uuid("owner_id")?,
        target: row.get("target_id"),
        payload,
        expires_at: row.timestamp("expires_at"),
        failed_attempts: row.get::<i16, _>("failures") as u8,
        is_busy: row.get("busy"),
        outcome: row.opt_validated("outcome")?,
    }))
}

/// The right of one request to upload through a link. It ends after a minute without [`renew_attempt`].
#[derive(Debug, Clone, Copy)]
pub struct LinkAttempt(Uuid);

/// `None` if another request uploads through the link now, or if it is used up or expired.
pub async fn claim_link(
    pools: &DbPools,
    token: TokenHash,
) -> Result<Option<LinkAttempt>, ServiceError> {
    let attempt: Option<Uuid> = sqlx::query_scalar("SELECT mcp.claim_upload($1)")
        .bind(token.to_bytes())
        .fetch_one(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(attempt.map(LinkAttempt))
}

/// Whether the attempt goes on. It does not if it has ended or published its file.
pub async fn renew_attempt(
    pools: &DbPools,
    LinkAttempt(attempt): LinkAttempt,
) -> Result<bool, ServiceError> {
    let renewed: Option<bool> = sqlx::query_scalar("SELECT mcp.renew_upload($1)")
        .bind(attempt)
        .fetch_one(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(renewed == Some(true))
}

/// End an attempt without a file, so that the next one can start. A link takes only a few that `count_failure`.
pub async fn release_attempt(
    pools: &DbPools,
    LinkAttempt(attempt): LinkAttempt,
    count_failure: bool,
) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.release_upload($1,$2)")
        .bind(attempt)
        .bind(count_failure)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Use up an upload link, in the transaction that saves the file.
pub(super) async fn spend_link(
    tx: &mut UserTx,
    target: Option<Uuid>,
    LinkAttempt(attempt): LinkAttempt,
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

/// Use up an upload link, in the transaction that opens an upload in parts. `false` if the attempt has ended.
pub(super) async fn spend_multipart_link(
    tx: &mut SystemTx,
    token: TokenHash,
    LinkAttempt(attempt): LinkAttempt,
    upload: UploadUuid,
) -> Result<bool, ServiceError> {
    let spent: Option<bool> = sqlx::query_scalar("SELECT mcp.spend_multipart_link($1,$2,$3)")
        .bind(token.to_bytes())
        .bind(attempt)
        .bind(upload.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(spent == Some(true))
}

/// Remove old links.
pub async fn prune_links(pools: &DbPools) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.prune_links()")
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}
