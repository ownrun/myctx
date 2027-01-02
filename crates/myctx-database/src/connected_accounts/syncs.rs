//! When the sync looks into a connected account again, how far it came, and who syncs it now.

use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_types::{ConnectedAccountUuid, SyncPart, UserId};
use serde_json::Value;
use sqlx::Row as _;
use uuid::Uuid;

use crate::db::DbPools;
use crate::{Caller, Database, RowEntityUuid as _, RowTimestamp as _, ServiceError, from_sqlx};

const REFUSED_LOGIN: &str =
    "The mail server refused the login. Change it in Settings to resume automatic sync.";
const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(21_600);

/// A connected account as somebody has read it. A new claim of the sync and each change, except of what assistants may
/// do, give it another revision. Then nothing can be saved for the one that was read: no mail, place or result of a sync,
/// and no list or sign-in of a password manager.
#[derive(Debug, Clone, Copy)]
pub struct AccountRevision {
    pub id: ConnectedAccountUuid,
    pub updated_at: Timestamp,
}

/// An enabled connected account of an enabled person.
#[derive(Debug, Clone, Copy)]
pub struct SyncTarget {
    pub connected_account_id: ConnectedAccountUuid,
    pub owner_user_id: UserId,
}

/// Refuse an assistant that may not add itself what a sync adds. The sync has the rights of the person.
pub async fn check_may_sync(
    Database { pools, .. }: &Database,
    caller: &Caller,
    files: bool,
) -> Result<(), ServiceError> {
    sqlx::query(
        "SELECT context.check_may_add(kind, context.acting_user(), kind = 'file')
         FROM unnest('{document,file}'::text[]) kind WHERE kind = 'document' OR $1",
    )
    .bind(files)
    .execute(&mut *pools.begin_read_tx(caller).await?)
    .await
    .map_err(from_sqlx)?;
    Ok(())
}

/// Connected accounts of all people, the longest overdue first.
pub async fn list_connected_accounts_to_sync(
    pools: &DbPools,
) -> Result<Vec<SyncTarget>, ServiceError> {
    let rows = sqlx::query(
        "SELECT connected_account_id, owner_user_id FROM ingest.connected_accounts_to_sync()",
    )
    .fetch_all(pools.system())
    .await
    .map_err(from_sqlx)?;
    rows.into_iter()
        .map(|row| {
            Ok(SyncTarget {
                connected_account_id: row.entity_uuid("connected_account_id")?,
                owner_user_id: row.entity_uuid("owner_user_id")?,
            })
        })
        .collect()
}

/// Names one claim, for [`release_sync`].
#[derive(Debug)]
pub struct SyncTicket(Uuid);

/// The right to sync one connected account, which nobody else has at the same time. [`release_sync`] gives it back.
#[derive(Debug)]
pub struct ClaimedAccount {
    pub ticket: SyncTicket,
    /// Right after the claim.
    pub account: AccountRevision,
    pub owner_user_id: UserId,
}

/// Without `account`, the next one whose turn it is. `None` if somebody else has it, or if nothing is due. The claim runs
/// out after `time`.
pub async fn claim_sync(
    pools: &DbPools,
    account: Option<ConnectedAccountUuid>,
    time: Duration,
) -> Result<Option<ClaimedAccount>, ServiceError> {
    sqlx::query(
        "SELECT ticket, connected_account_id, owner_user_id, revision FROM ingest.claim_sync($1, $2)",
    )
    .bind(seconds(time)?)
    .bind(account.map(|id| id.as_uuid()))
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    .map(|row| {
        Ok(ClaimedAccount {
            ticket: SyncTicket(row.get("ticket")),
            account: AccountRevision {
                id: row.entity_uuid("connected_account_id")?,
                updated_at: row.timestamp("revision"),
            },
            owner_user_id: row.entity_uuid("owner_user_id")?,
        })
    })
    .transpose()
}

/// With `again_in`, the next turn of the connected account is only after that time.
pub async fn release_sync(
    pools: &DbPools,
    ticket: &SyncTicket,
    again_in: Option<Duration>,
) -> Result<(), ServiceError> {
    sqlx::query("SELECT ingest.release_sync($1, $2)")
        .bind(ticket.0)
        .bind(again_in.map(seconds).transpose()?)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

fn seconds(time: Duration) -> Result<i32, ServiceError> {
    i32::try_from(time.as_secs()).map_err(|err| ServiceError::Internal(err.into()))
}

/// How far the sync came in one part of a connected account. Only its system reads the place.
pub async fn get_place(
    pools: &DbPools,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
    part: &SyncPart,
) -> Result<Option<Value>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let place = sqlx::query_scalar(
        "SELECT place FROM ingest.sync_places WHERE connected_account_id = $1 AND part = $2",
    )
    .bind(connected_account_id.as_uuid())
    .bind(part.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(place)
}

/// Serialize against connected account edits, including resets that delete all places. A new claim changes the revision
/// too, so a worker that lost its claim saves nothing.
pub async fn save_place(
    pools: &DbPools,
    caller: &Caller,
    account: AccountRevision,
    part: &SyncPart,
    previous: Option<&Value>,
    place: &Value,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let current = sqlx::query(
        "SELECT 1 FROM ingest.connected_accounts WHERE id=$1 AND enabled AND updated_at=$2 FOR UPDATE",
    )
    .bind(account.id.as_uuid())
    .bind(account.updated_at.to_sqlx())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    require_current_connected_account(current.is_some())?;
    let saved = if let Some(previous) = previous {
        sqlx::query(
            "UPDATE ingest.sync_places SET place = $3, updated_at = now()
             WHERE connected_account_id = $1 AND part = $2 AND place = $4",
        )
        .bind(account.id.as_uuid())
        .bind(part.as_str())
        .bind(place)
        .bind(previous)
        .execute(&mut *tx)
        .await
    } else {
        sqlx::query(
            "INSERT INTO ingest.sync_places (connected_account_id, part, place) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(account.id.as_uuid())
        .bind(part.as_str())
        .bind(place)
        .execute(&mut *tx)
        .await
    }
    .map_err(from_sqlx)?;
    require_current_connected_account(saved.rows_affected() == 1)?;
    tx.commit().await
}

/// Compute exponential retry backoff after a failed sync attempt:
/// `base_poll * 2^(min(consecutive_errors, 6))`, capped at 6 hours (`21_600` seconds).
fn compute_error_backoff(base_poll: Duration, consecutive_errors: i16) -> Duration {
    let base = base_poll.clamp(Duration::from_secs(60), Duration::from_secs(86_400));
    let shift = u32::try_from(consecutive_errors.max(0)).unwrap_or(0).min(6);
    base.saturating_mul(1u32 << shift).min(MAX_ERROR_BACKOFF)
}

pub async fn record_sync_success(
    pools: &DbPools,
    caller: &Caller,
    account: AccountRevision,
    sync_every: Duration,
    imported_count: u32,
) -> Result<(), ServiceError> {
    let interval_secs = sync_every
        .clamp(Duration::from_secs(60), Duration::from_secs(86_400))
        .as_secs() as f64;
    let mut tx = pools.begin_write_tx(caller).await?;
    let updated = sqlx::query(
        "UPDATE ingest.connected_accounts
         SET last_sync_at = now(),
             last_success_at = now(),
             next_sync_at = CASE WHEN NOT login_refused THEN now() + make_interval(secs => $3) END,
             last_sync_count = $2,
             consecutive_errors = 0,
             last_error = CASE WHEN login_refused THEN $5 END,
             updated_at = now()
         WHERE id = $1 AND enabled AND updated_at=$4",
    )
    .bind(account.id.as_uuid())
    .bind(i32::try_from(imported_count).unwrap_or(i32::MAX))
    .bind(interval_secs)
    .bind(account.updated_at.to_sqlx())
    .bind(REFUSED_LOGIN)
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    require_current_connected_account(updated.rows_affected() == 1)
}

/// A refused login stops the worker until the person changes it. Other failures only delay the next try.
#[derive(Clone, Copy)]
pub enum SyncFailure<'a> {
    LoginRefused,
    Retry(&'a str),
}

impl SyncFailure<'_> {
    pub fn message(&self) -> &str {
        match self {
            Self::LoginRefused => REFUSED_LOGIN,
            Self::Retry(message) => message,
        }
    }
}

pub async fn record_sync_error(
    pools: &DbPools,
    caller: &Caller,
    account: AccountRevision,
    sync_every: Duration,
    consecutive_errors: i16,
    failure: SyncFailure<'_>,
) -> Result<(), ServiceError> {
    let bounded: String = failure.message().chars().take(500).collect();
    let backoff_secs = compute_error_backoff(sync_every, consecutive_errors).as_secs() as f64;
    let mut tx = pools.begin_write_tx(caller).await?;
    let updated = sqlx::query(
        "UPDATE ingest.connected_accounts
         SET last_sync_at = now(),
             login_refused = login_refused OR $5,
             next_sync_at = CASE WHEN NOT (login_refused OR $5) THEN now() + make_interval(secs => $3) END,
             consecutive_errors = LEAST(32767, consecutive_errors + 1)::smallint,
             last_error = CASE WHEN login_refused AND NOT $5
                               THEN left($6::text || ' Last try: ' || $2::text, 500) ELSE $2 END,
             updated_at = now()
         WHERE id = $1 AND enabled AND updated_at=$4",
    )
    .bind(account.id.as_uuid())
    .bind(bounded)
    .bind(backoff_secs)
    .bind(account.updated_at.to_sqlx())
    .bind(matches!(failure, SyncFailure::LoginRefused))
    .bind(REFUSED_LOGIN)
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    require_current_connected_account(updated.rows_affected() == 1)
}

fn require_current_connected_account(current: bool) -> Result<(), ServiceError> {
    if current {
        Ok(())
    } else {
        Err(ServiceError::Conflict(
            "The connected account changed during sync. Reload it.".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rstest::rstest]
    // 300s base poll interval doubles up to 2^6 = 64x (19200s <= 21600s)
    #[case::base300_err0(300, 0, 300)]
    #[case::base300_err1(300, 1, 600)]
    #[case::base300_err2(300, 2, 1_200)]
    #[case::base300_err3(300, 3, 2_400)]
    #[case::base300_err4(300, 4, 4_800)]
    #[case::base300_err5(300, 5, 9_600)]
    #[case::base300_err6(300, 6, 19_200)]
    #[case::base300_err10(300, 10, 19_200)]
    #[case::base300_err_max(300, i16::MAX, 19_200)]
    // 600s base hits the 6h (21_600s) cap at 6 consecutive errors
    #[case::base600_err5(600, 5, 19_200)]
    #[case::base600_err6_capped(600, 6, MAX_ERROR_BACKOFF.as_secs())]
    #[case::base600_err50_capped(600, 50, MAX_ERROR_BACKOFF.as_secs())]
    // Clamps low base (< 60s), defensive negative counts, and high base
    #[case::low_base_clamped(10, 0, 60)]
    #[case::negative_errors_clamped(300, -5, 300)]
    #[case::high_base_capped(86_400, 0, MAX_ERROR_BACKOFF.as_secs())]
    fn compute_error_backoff_cases(
        #[case] base_secs: u64,
        #[case] consecutive_errors: i16,
        #[case] expected: u64,
    ) {
        assert_eq!(
            compute_error_backoff(Duration::from_secs(base_secs), consecutive_errors),
            Duration::from_secs(expected)
        );
    }
}
