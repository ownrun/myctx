use std::time::Duration;

use myctx_caller::ServiceError;
use myctx_transactions::db::DbPools;
use myctx_transactions::{RowEntityUuid as _, from_sqlx};
use myctx_types::{ConnectedAccountUuid, UserId};
use sqlx::Row as _;
use uuid::Uuid;

use super::scheduler::SYNC_TIMEOUT;

/// So that a claim only runs out if its worker stopped.
const CLAIM_TIME: Duration = Duration::from_secs(SYNC_TIMEOUT.as_secs() + 60);

/// The right to sync one connected account, which nobody else has at the same time. It keeps no connection.
pub(super) struct SyncClaim {
    pools: DbPools,
    /// `None` once it is given back.
    ticket: Option<Uuid>,
    pub(super) account: ConnectedAccountUuid,
    pub(super) owner: UserId,
}

impl SyncClaim {
    /// Without `account`, the next one whose turn it is. `None` if somebody else has it, or if nothing is due.
    pub(super) async fn take(
        pools: &DbPools,
        account: Option<ConnectedAccountUuid>,
    ) -> Result<Option<Self>, ServiceError> {
        let seconds = i32::try_from(CLAIM_TIME.as_secs())
            .map_err(|err| ServiceError::Internal(err.into()))?;
        sqlx::query(
            "SELECT ticket, connected_account_id, owner_user_id FROM ingest.claim_sync($1, $2)",
        )
        .bind(seconds)
        .bind(account.map(|id| id.as_uuid()))
        .fetch_optional(pools.system())
        .await
        .map_err(from_sqlx)?
        .map(|row| {
            Ok(Self {
                pools: pools.clone(),
                ticket: Some(row.get("ticket")),
                account: row.entity_uuid("connected_account_id")?,
                owner: row.entity_uuid("owner_user_id")?,
            })
        })
        .transpose()
    }

    /// Give it back before the caller goes on, so that the next one can start at once.
    pub(super) async fn release(mut self) {
        if let Some(ticket) = self.ticket.take() {
            release(&self.pools, ticket).await;
        }
    }

    /// Nobody syncs this connected account until the claim runs out.
    pub(super) fn leave(mut self) {
        self.ticket = None;
    }
}

impl Drop for SyncClaim {
    /// Somebody closed the page during a sync.
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let pools = self.pools.clone();
            runtime.spawn(async move { release(&pools, ticket).await });
        }
    }
}

async fn release(pools: &DbPools, ticket: Uuid) {
    if let Err(error) = sqlx::query("SELECT ingest.release_sync($1)")
        .bind(ticket)
        .execute(pools.system())
        .await
    {
        tracing::warn!(%error, "could not release the claim of a sync, so it will run out");
    }
}
