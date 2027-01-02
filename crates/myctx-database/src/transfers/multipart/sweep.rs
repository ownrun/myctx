//! What the sweeper does with uploads in parts that nobody goes on with.
use myctx_types::UploadUuid;
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::ServiceError;
use crate::db::DbPools;
use crate::from_sqlx;
use crate::transfers::multipart::{UploadSession, session_select_sql};

/// End uploads that were reserved 15 minutes ago and never opened. Returns how many.
pub async fn abort_stale_reservations(pools: &DbPools) -> Result<u64, ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    let changed = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'aborted',
             encrypted_dek = NULL,
             updated_at = now()
         WHERE status = 'initializing'
           AND updated_at < now() - interval '15 minutes'",
    )
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?
    .rows_affected();
    tx.commit().await?;
    Ok(changed)
}

/// Ask for the cancelling of open uploads that have expired. Returns how many.
pub async fn expire_open_sessions(pools: &DbPools) -> Result<u64, ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    let changed = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'abort_requested',
             in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE status = 'open'
           AND expires_at < now()",
    )
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?
    .rows_affected();
    tx.commit().await?;
    Ok(changed)
}

/// Delete uploads that ended 7 days ago. Returns how many.
pub async fn prune_ended_sessions(pools: &DbPools) -> Result<u64, ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    let changed = sqlx::query(
        "DELETE FROM mcp.blob_uploads
         WHERE status IN ('published', 'aborted')
           AND updated_at < now() - interval '7 days'",
    )
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?
    .rows_affected();
    tx.commit().await?;
    Ok(changed)
}

/// Uploads that have been `completing` for 15 minutes, the oldest first. One that cannot be read is logged and goes to the
/// end of the line.
pub async fn find_stale_completing(
    pools: &DbPools,
    limit: i64,
) -> Result<Vec<UploadSession>, ServiceError> {
    read_sessions(
        pools,
        sqlx::query(session_select_sql!(
            "WHERE status = 'completing'
               AND updated_at < now() - interval '15 minutes'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(pools.system())
        .await,
    )
    .await
}

/// Uploads whose object is stored but not published, after 15 minutes or once they have expired. One that cannot be read
/// is logged and goes to the end of the line.
pub async fn find_stale_committed(
    pools: &DbPools,
    limit: i64,
) -> Result<Vec<UploadSession>, ServiceError> {
    read_sessions(
        pools,
        sqlx::query(session_select_sql!(
            "WHERE status = 'object_committed'
               AND (expires_at < now() OR updated_at < now() - interval '15 minutes')
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(pools.system())
        .await,
    )
    .await
}

/// Uploads that the store still has to cancel. One that cannot be read is logged and goes to the end of the line.
pub async fn find_abort_requested(
    pools: &DbPools,
    limit: i64,
) -> Result<Vec<UploadSession>, ServiceError> {
    read_sessions(
        pools,
        sqlx::query(session_select_sql!(
            "WHERE status = 'abort_requested'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(pools.system())
        .await,
    )
    .await
}

/// One that cannot be read does not stop the others. It goes to the end of the line, so that the next pass takes others.
async fn read_sessions(
    pools: &DbPools,
    rows: sqlx::Result<Vec<PgRow>>,
) -> Result<Vec<UploadSession>, ServiceError> {
    let mut unreadable: Vec<Uuid> = Vec::new();
    let sessions = rows
        .map_err(from_sqlx)?
        .iter()
        .filter_map(|row| match UploadSession::from_row(row) {
            Ok(session) => Some(session),
            Err(err) => {
                let upload_id = row.get("id");
                tracing::error!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "the sweeper skips an upload that it cannot read");
                unreadable.push(upload_id);
                None
            }
        })
        .collect();
    // Not the time of now, which would say that somebody works on it. A newer server that can read it may have claimed it
    // meanwhile, and keeps it.
    if !unreadable.is_empty() {
        let mut tx = pools.begin_system_tx().await?;
        if let Err(err) = sqlx::query(
            "UPDATE mcp.blob_uploads SET updated_at = now() - interval '15 minutes'
             WHERE id = ANY($1) AND updated_at < now() - interval '15 minutes'",
        )
        .bind(&unreadable)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)
        {
            // Somebody else may hold one of them. The next pass finds them again, and the others go on now.
            tracing::warn!(
                uploads = unreadable.len(),
                error = %format!("{:#}", anyhow::Error::from(err)),
                "the sweeper cannot put unreadable uploads at the end of the line"
            );
        } else {
            tx.commit().await?;
        }
    }
    Ok(sessions)
}

/// Claim an upload of [`find_stale_completing`], so that no other sweeper or request completes it at the same time.
/// `false` if somebody was faster.
pub async fn claim_stale_completing(
    pools: &DbPools,
    upload_id: UploadUuid,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    let claimed = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET updated_at = now()
         WHERE id = $1
           AND status = 'completing'
           AND updated_at < now() - interval '15 minutes'",
    )
    .bind(upload_id.as_uuid())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(claimed.rows_affected() > 0)
}

/// Ask for the cancelling of a `completing` upload if it has expired. `false` if it was not changed.
pub async fn expire_completing_session(
    pools: &DbPools,
    upload_id: UploadUuid,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    let expired = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'abort_requested',
             updated_at = now()
         WHERE id = $1 AND status = 'completing' AND expires_at < now()",
    )
    .bind(upload_id.as_uuid())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(expired.rows_affected() > 0)
}

/// Put an upload at the end of [`find_abort_requested`], in case it cannot be cancelled now.
pub async fn postpone_abort(pools: &DbPools, upload_id: UploadUuid) -> Result<(), ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    sqlx::query(
        "UPDATE mcp.blob_uploads SET updated_at = now() WHERE id = $1 AND status = 'abort_requested'",
    )
    .bind(upload_id.as_uuid())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(())
}
