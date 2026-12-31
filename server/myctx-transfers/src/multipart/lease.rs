use myctx_transactions::db::DbPools;
use myctx_types::UploadUuid;
use uuid::Uuid;

/// The right of one request to send the next part. It ends by itself after five minutes without
/// [`Self::extend`]. The epoch keeps a request that lost it from changing anything.
///
/// Dropping it gives it back in the background, for example when the client disconnects.
pub(super) struct PartLease {
    pools: DbPools,
    upload_id: UploadUuid,
    pub(super) attempt_id: Uuid,
    pub(super) epoch: i64,
    active: bool,
}

impl PartLease {
    pub(super) fn new(pools: DbPools, upload_id: UploadUuid, attempt_id: Uuid, epoch: i64) -> Self {
        Self {
            pools,
            upload_id,
            attempt_id,
            epoch,
            active: true,
        }
    }

    /// Returns `false` if the lease was lost.
    pub(super) async fn extend(&self) -> Result<bool, sqlx::Error> {
        let extended = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET in_flight_until = now() + interval '5 minutes',
                 updated_at = now()
             WHERE id = $1
               AND status = 'open'
               AND in_flight_attempt_id = $2
               AND in_flight_lease_epoch = $3
               AND in_flight_until > now()",
        )
        .bind(self.upload_id.as_uuid())
        .bind(self.attempt_id)
        .bind(self.epoch)
        .execute(self.pools.system())
        .await?;
        Ok(extended.rows_affected() > 0)
    }

    /// Give it back now, so that the client can send the part again at once.
    pub(super) async fn release(mut self) {
        release(&self.pools, self.upload_id, self.attempt_id, self.epoch).await;
        self.active = false;
    }

    /// The row no longer has the lease.
    pub(super) fn forget(mut self) {
        self.active = false;
    }
}

impl Drop for PartLease {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let pools = self.pools.clone();
        let (upload_id, attempt_id, epoch) = (self.upload_id, self.attempt_id, self.epoch);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { release(&pools, upload_id, attempt_id, epoch).await });
        }
    }
}

async fn release(pools: &DbPools, upload_id: UploadUuid, attempt_id: Uuid, epoch: i64) {
    if let Err(err) = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE id = $1
           AND status = 'open'
           AND in_flight_attempt_id = $2
           AND in_flight_lease_epoch = $3",
    )
    .bind(upload_id.as_uuid())
    .bind(attempt_id)
    .bind(epoch)
    .execute(pools.system())
    .await
    {
        tracing::warn!(%upload_id, error = %err, "failed releasing fenced multipart upload lease");
    }
}
