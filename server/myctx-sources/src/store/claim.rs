#![expect(
    clippy::disallowed_methods,
    reason = "a claim is taken before the server acts for a person"
)]

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_types::SourceUuid;
use uuid::Uuid;

use super::types::SourceRecord;

/// The right to sync one source. Only one server has it at a time, and it expires if that server
/// stops. See `ingest.claim_sync`.
pub struct SyncClaim {
    pools: DbPools,
    ticket: Uuid,
    held: bool,
}

/// Allows saving the results of a sync that started with this revision of the source.
#[derive(Debug, Clone, Copy)]
pub struct SyncTicket {
    ticket: Uuid,
    pub(super) source_id: SourceUuid,
    revision: Timestamp,
}

impl SyncClaim {
    /// `None` if the source is being synced already.
    pub async fn take(pools: &DbPools, source: SourceUuid) -> Result<Option<Self>, AppError> {
        let ticket: Option<Uuid> = sqlx::query_scalar("SELECT ingest.claim_sync($1)")
            .bind(source.as_uuid())
            .fetch_one(pools.main_pool())
            .await?;
        Ok(ticket.map(|ticket| Self {
            pools: pools.clone(),
            ticket,
            held: true,
        }))
    }

    pub fn ticket(&self, source: &SourceRecord) -> SyncTicket {
        SyncTicket {
            ticket: self.ticket,
            source_id: source.id,
            revision: source.updated_at,
        }
    }

    pub async fn release(mut self) {
        release(&self.pools, self.ticket).await;
        self.held = false;
    }
}

impl Drop for SyncClaim {
    /// Someone closed the page or the sync panicked. Without this, the source stays busy until the
    /// claim expires.
    fn drop(&mut self) {
        if self.held
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let (pools, ticket) = (self.pools.clone(), self.ticket);
            runtime.spawn(async move { release(&pools, ticket).await });
        }
    }
}

impl SyncTicket {
    /// Call it first in each transaction that saves a result. It fails if the claim expired, or if
    /// the source changed.
    pub async fn renew_in_tx(
        self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<(), AppError> {
        let held: bool = sqlx::query_scalar("SELECT ingest.renew_sync($1, $2)")
            .bind(self.ticket)
            .bind(self.revision.to_sqlx())
            .fetch_one(&mut **tx)
            .await?;
        if held {
            Ok(())
        } else {
            Err(AppError::Conflict(
                "Mailbox changed during sync. Reload the source.".into(),
            ))
        }
    }

    pub async fn renew(self, pools: &DbPools, ctx: &TxContext) -> Result<(), AppError> {
        let mut tx = pools.begin_user_tx(ctx).await?;
        self.renew_in_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn release(pools: &DbPools, ticket: Uuid) {
    if let Err(error) = sqlx::query("SELECT ingest.release_sync($1)")
        .bind(ticket)
        .execute(pools.main_pool())
        .await
    {
        tracing::warn!(%error, "could not release a source sync, its claim will expire");
    }
}
