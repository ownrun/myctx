use std::time::Duration;

use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_connector_api::FIND_NEW_TIMEOUT;
use myctx_transactions::db::DbPools;
use myctx_transactions::{RowEntityUuid as _, RowTimestamp as _, from_sqlx};
use myctx_types::{ConnectedAccountUuid, UserId};
use sqlx::Row as _;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;
use uuid::Uuid;

/// Longer than a connector has for one part, so that what it found until then still gets saved.
pub(super) const SYNC_TIMEOUT: Duration = Duration::from_secs(FIND_NEW_TIMEOUT.as_secs() + 120);
/// So that a claim only runs out if its process ended without giving it back.
const CLAIM_TIME: Duration = Duration::from_secs(SYNC_TIMEOUT.as_secs() + 60);
/// The next try for a connected account that cannot be loaded. Changing it makes it due at once.
const TRY_AGAIN: Duration = Duration::from_secs(300);

/// Knows the claims of this process, so that it can give all of them back before it ends.
#[derive(Clone)]
pub(super) struct SyncClaims {
    pools: DbPools,
    open: TaskTracker,
}

/// The right to sync one connected account, which nobody else has at the same time. It keeps no connection.
pub(super) struct SyncClaim {
    claims: SyncClaims,
    /// `None` once it is given back.
    ticket: Option<Uuid>,
    pub(super) account: ConnectedAccountUuid,
    pub(super) owner: UserId,
    /// Of the connected account, right after the claim.
    pub(super) revision: Timestamp,
    _open: TaskTrackerToken,
}

impl SyncClaims {
    pub(super) fn new(pools: DbPools) -> Self {
        Self {
            pools,
            open: TaskTracker::new(),
        }
    }

    /// Without `account`, the next one whose turn it is. `None` if somebody else has it, or if nothing is due.
    pub(super) async fn take(
        &self,
        account: Option<ConnectedAccountUuid>,
    ) -> Result<Option<SyncClaim>, ServiceError> {
        let claims = self.clone();
        // A task of its own, because PostgreSQL can save the claim while the caller is dropped.
        let taking = self
            .open
            .spawn(async move { claims.take_now(account).await });
        taking
            .await
            .map_err(|err| ServiceError::Internal(err.into()))?
    }

    async fn take_now(
        self,
        account: Option<ConnectedAccountUuid>,
    ) -> Result<Option<SyncClaim>, ServiceError> {
        let seconds = seconds(CLAIM_TIME)?;
        let row = sqlx::query(
            "SELECT ticket, connected_account_id, owner_user_id, revision FROM ingest.claim_sync($1, $2)",
        )
        .bind(seconds)
        .bind(account.map(|id| id.as_uuid()))
        .fetch_optional(self.pools.system())
        .await
        .map_err(from_sqlx)?;
        row.map(|row| {
            Ok(SyncClaim {
                ticket: Some(row.get("ticket")),
                account: row.entity_uuid("connected_account_id")?,
                owner: row.entity_uuid("owner_user_id")?,
                revision: row.timestamp("revision"),
                _open: self.open.token(),
                claims: self,
            })
        })
        .transpose()
    }

    /// Wait until the claims of dropped syncs are given back.
    pub(super) async fn all_given_back(&self) {
        self.open.close();
        if tokio::time::timeout(Duration::from_secs(10), self.open.wait())
            .await
            .is_err()
        {
            tracing::warn!("some claims of syncs are not given back, so they will run out");
        }
    }

    async fn give_back(&self, ticket: Uuid, again_in: Option<Duration>) {
        let released = async {
            sqlx::query("SELECT ingest.release_sync($1, $2)")
                .bind(ticket)
                .bind(again_in.map(seconds).transpose()?)
                .execute(self.pools.system())
                .await
                .map_err(from_sqlx)
        };
        if let Err(error) = released.await {
            tracing::warn!(%error, "could not release the claim of a sync, so it will run out");
        }
    }
}

fn seconds(time: Duration) -> Result<i32, ServiceError> {
    i32::try_from(time.as_secs()).map_err(|err| ServiceError::Internal(err.into()))
}

impl SyncClaim {
    /// Give it back before the caller goes on, so that the next one can start at once.
    pub(super) async fn release(self) {
        self.release_until(None).await;
    }

    /// The worker leaves the connected account alone for a while. Its owner can still ask for a sync.
    pub(super) async fn release_for_later(self) {
        self.release_until(Some(TRY_AGAIN)).await;
    }

    async fn release_until(mut self, again_in: Option<Duration>) {
        if let Some(ticket) = self.ticket {
            self.claims.give_back(ticket, again_in).await;
            // Only now, so that `drop` does it if the caller goes away meanwhile.
            self.ticket = None;
        }
    }
}

impl Drop for SyncClaim {
    /// Somebody closed the page during a sync, or the server stops.
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let claims = self.claims.clone();
            let giving_back = async move { claims.give_back(ticket, None).await };
            self.claims.open.spawn_on(giving_back, &runtime);
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use myctx_schema_tests::isolated;

    use super::*;

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn workers_that_look_at_once_get_different_accounts() -> anyhow::Result<()> {
        isolated(async |db| {
            db.prepare().await?;
            sqlx::query(
                "INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
                 SELECT $1, name, 'imap', '{}', '\\x02' || decode(repeat('00', 48), 'hex')
                 FROM unnest(ARRAY['Home', 'Work']) AS name",
            )
            .bind(db.create_user("alice").await?)
            .execute(&db.admin)
            .await?;
            let time = Duration::from_secs(10);
            let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), time, time);
            let claims = SyncClaims::new(pools);

            // Another worker is about to commit its claim. Nobody waits for it.
            let mut other = db.admin.begin().await?;
            let first: Uuid =
                sqlx::query_scalar("SELECT connected_account_id FROM ingest.claim_sync(60)")
                    .fetch_one(&mut *other)
                    .await?;
            let looks = async { anyhow::Ok((claims.take(None).await?, claims.take(None).await?)) };
            let (second, third) = tokio::time::timeout(Duration::from_secs(5), looks)
                .await
                .context("waited for another worker")??;
            let second = second.context("the other account is free")?;
            assert_ne!(second.account.as_uuid(), first);
            assert!(third.is_none());
            other.rollback().await?;
            drop(second);
            claims.all_given_back().await;

            // Another one saves its claim after this one looked.
            let mut other = db.admin.begin().await?;
            sqlx::query(
                "INSERT INTO ingest.sync_claims VALUES ($1, uuidv7(), now() + interval '1 minute')",
            )
            .bind(first)
            .execute(&mut *other)
            .await?;
            let (taken, saved) = tokio::join!(
                claims.take(Some(ConnectedAccountUuid::from_non_nil(first)?)),
                async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    other.commit().await
                }
            );
            saved?;
            assert!(taken?.is_none(), "took a claim that is still good");
            Ok(())
        })
        .await
    }
}
