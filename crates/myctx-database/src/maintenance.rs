//! One maintenance operation per database. No connection stays checked out during storage I/O.
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_types::{BlobId, BlobRef, StoreId, StoreName};
use nutype::nutype;
use serde_json::{Value, json};
use sqlx::{Executor as _, PgConnection, PgPool, Row as _};
use uuid::Uuid;

use crate::RowEntityUuid;
use crate::tx::SystemTx;

#[derive(Clone)]
pub struct Maintenance(PgPool);

/// The worker can recognize the same outstanding deletion without seeing its ID or targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, serde::Deserialize)]
#[error("Unresolved deletion. Run myctx db maintenance status and reconcile")]
pub struct UnresolvedDeletion {
    requested: jiff::Timestamp,
}

#[nutype(validate(not_empty), derive(Clone, Debug, FromStr))]
pub struct MaintenanceTarget(String);

#[nutype(validate(not_empty), derive(Clone, Debug, FromStr))]
pub struct MaintenanceEvidence(String);

#[derive(Clone, Copy, PartialEq, Eq, strum::AsRefStr)]
#[strum(serialize_all = "lowercase")]
pub enum MaintenanceOperation {
    Daily,
    Full,
    Partial,
    Expiry,
    Drain,
    Move,
    Rotate,
    Verify,
    Backup,
}

pub use MaintenanceOperation as Operation;

// The ticket follows only the future doing this operation. Child tasks do not inherit it.
// A write uses the same connection for checking the ticket and changing the data.
tokio::task_local! {
    static CLAIM: (Maintenance, Uuid);
}
const STEP: &str = "SELECT mcp.maintenance_step($1, $2, $3)";

fn ticket() -> Result<Uuid> {
    CLAIM
        .try_with(|(_, id)| *id)
        .context("maintenance requires a live claim")
}

pub async fn lock(conn: &mut PgConnection) -> Result<()> {
    sqlx::query(STEP)
        .bind("check")
        .bind(ticket()?)
        .bind(json!({}))
        .execute(conn)
        .await?;
    Ok(())
}

pub(crate) async fn lock_if_claimed(conn: &mut PgConnection) -> sqlx::Result<()> {
    if let Ok(id) = ticket() {
        sqlx::query(STEP)
            .bind("check")
            .bind(id)
            .bind(json!({}))
            .execute(conn)
            .await?;
    }
    Ok(())
}

pub async fn check() -> Result<()> {
    let db = CLAIM.try_with(|(db, _)| db.clone())?;
    db.step("check", Some(ticket()?), json!({})).await?;
    Ok(())
}

/// Carried into blocking filesystem tasks which cannot inherit a Tokio task local.
#[derive(Clone)]
pub struct Requests(Maintenance, Uuid);
impl Requests {
    pub fn current() -> Result<Self> {
        Ok(CLAIM.try_with(|(db, id)| Self(db.clone(), *id))?)
    }
    pub async fn dispatch(&self, targets: Value) -> Result<Uuid> {
        let result = self.0.step("dispatch", Some(self.1), targets).await?;
        Ok(serde_json::from_value(result["id"].clone())?)
    }
    pub async fn acknowledge(&self, id: Uuid, keys: &[String]) -> Result<()> {
        self.0
            .step("ack", Some(self.1), json!({"id":id,"keys":keys}))
            .await?;
        Ok(())
    }
}

impl Maintenance {
    pub fn new(pool: PgPool) -> Self {
        Self(pool)
    }

    async fn step(&self, action: &str, id: Option<Uuid>, args: Value) -> Result<Value> {
        let future = sqlx::query_scalar(STEP)
            .bind(action)
            .bind(id)
            .bind(args)
            .fetch_one(&self.0);
        Ok(tokio::time::timeout(Duration::from_secs(45), future).await??)
    }

    // A purge, refresh or reference scan holds the claim row and renews it
    // inside that transaction. Retry only lock contention, never a stale ticket.
    async fn renew(&self, id: Uuid) -> Result<()> {
        let retry = async {
            loop {
                match self.step("renew", Some(id), json!({})).await {
                    Ok(_) => return Ok(()),
                    Err(err)
                        if err
                            .downcast_ref::<sqlx::Error>()
                            .and_then(sqlx::Error::as_database_error)
                            .and_then(|e| e.code())
                            .as_deref()
                            == Some("55P03") =>
                    {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(360), retry).await?
    }

    pub async fn status(&self) -> Result<Value> {
        self.step("status", None, json!({})).await
    }

    /// A busy worker defers. A manual caller must hear which job prevented it.
    pub async fn run<T>(&self, op: Operation, work: impl Future<Output = Result<T>>) -> Result<T> {
        self.try_run(op, work)
            .await?
            .context("maintenance deferred")
    }

    pub async fn try_run<T>(
        &self,
        op: Operation,
        work: impl Future<Output = Result<T>>,
    ) -> Result<Option<T>> {
        let answer = self
            .step("claim", None, json!({"operation":op.as_ref()}))
            .await?;
        if let Some(reason) = answer["busy"].as_str() {
            if answer["blocked"] == true {
                return Err(serde_json::from_value::<UnresolvedDeletion>(answer)?.into());
            }
            if matches!(op, Operation::Daily | Operation::Expiry) {
                return Ok(None);
            }
            anyhow::bail!("maintenance blocked by {reason}");
        }
        let id: Uuid = serde_json::from_value(answer["ticket"].clone())?;
        let renew = async {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                self.renew(id).await.context("maintenance renewal failed")?;
            }
        };
        let result = tokio::select! {
            value = CLAIM.scope((self.clone(),id),work) => value,
            failed = renew => failed,
        };
        let ended = self
            .step("finish", Some(id), json!({"success":result.is_ok()}))
            .await;
        if let Ok(state) = &ended
            && state["blocked"] == true
        {
            let error = serde_json::from_value::<UnresolvedDeletion>(state.clone())?;
            if op != Operation::Daily {
                tracing::error!("{error}");
            }
            return Err(error.into());
        }
        if let Err(err) = &ended {
            tracing::error!(error=%err, "maintenance did not finish. Run myctx db maintenance status");
        }
        let value = result?;
        ended?;
        Ok(Some(value))
    }

    pub async fn overdue(&self) -> Result<(i64, i64, i64, i64)> {
        let mut tx = self.begin().await?;
        let counts = sqlx::query_as("SELECT * FROM mcp.overdue()")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(counts)
    }

    pub async fn purge(&self) -> Result<(i32, i32)> {
        let mut tx = self.begin().await?;
        let result = sqlx::query_as("SELECT * FROM mcp.purge_due($1)")
            .bind(ticket()?)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result)
    }

    async fn begin(&self) -> Result<SystemTx> {
        let mut tx = SystemTx::new(self.0.begin().await?);
        tx.execute("SET LOCAL statement_timeout = '5min'; SET LOCAL lock_timeout = '15s'")
            .await?;
        Ok(tx)
    }

    pub async fn refresh(&self) -> Result<()> {
        for samples in [false, true] {
            if samples {
                check().await?;
                // A detached connection never returns its longer timeouts to the service.
                let mut conn = self.0.acquire().await?.detach();
                conn.execute("SET statement_timeout = '20min'; SET lock_timeout = '15s'; SET client_min_messages = error").await?;
                conn.execute("VACUUM (ANALYZE)").await?;
                drop(conn);
                check().await?;
            }
            let mut tx = self.begin().await?;
            sqlx::query("SELECT mcp.refresh_search($1,$2)")
                .bind(ticket()?)
                .bind(samples)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        Ok(())
    }

    pub async fn copies(
        &self,
        stores: &BTreeMap<StoreName, Option<StoreId>>,
        dry: bool,
    ) -> Result<HashSet<BlobRef>> {
        // Retry only the database snapshot. No store request has been made yet.
        for attempt in 0..3 {
            let result = self.snapshot(stores, dry).await;
            if attempt < 2
                && result
                    .as_ref()
                    .err()
                    .and_then(|e| e.downcast_ref::<sqlx::Error>())
                    .and_then(sqlx::Error::as_database_error)
                    .and_then(|e| e.code())
                    .as_deref()
                    == Some("40001")
            {
                continue;
            }
            return result;
        }
        anyhow::bail!("could not take a maintenance snapshot")
    }

    async fn snapshot(
        &self,
        stores: &BTreeMap<StoreName, Option<StoreId>>,
        dry: bool,
    ) -> Result<HashSet<BlobRef>> {
        let mut tx = self.begin().await?;
        tx.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .await?;
        let id = if dry { None } else { Some(ticket()?) };
        let rows = sqlx::query("SELECT * FROM mcp.live_copies($1)")
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
        let refs = rows.into_iter().map(|row| -> Result<_> {
            if let Some(uri) = row.try_get::<Option<String>, _>("uri")? {
                let address = BlobRef::parse_uri(&uri)
                    .context("malformed store:* uri in context.blobs")?;
                match &address {
                    BlobRef::StoreV1 { store, .. } => anyhow::ensure!(
                        matches!(stores.get(store), Some(Some(_))),
                        "encrypted store {store} not configured in [files.stores]"
                    ),
                    BlobRef::LocalSha256(_) => anyhow::ensure!(
                        stores.values().any(Option::is_none),
                        "local plaintext store not configured"
                    ),
                }
                return Ok(address);
            }
            let store = StoreName::parse_strict(row.try_get("store_name")?)?;
            let store_id: StoreId = row.entity_uuid("store_id")?;
            let blob_id: BlobId = row.entity_uuid("blob_id")?;
            anyhow::ensure!(
                stores.get(&store) == Some(&Some(store_id)),
                "non-terminal upload in {store} with store_id {store_id} does not match configured store_id"
            );
            Ok(BlobRef::StoreV1 { store, blob_id })
        }).collect::<Result<HashSet<_>>>()?;
        tx.commit().await?;
        Ok(refs)
    }
}

#[cfg(test)]
mod tests {
    use myctx_test_database::{isolated, until_blocked};
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn dry_run_uses_maintenance_timeouts_only_for_the_count() -> Result<()> {
        isolated(async |db| {
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&db.prepare().await?)
                .await?;
            // Observe both limits inside the query without making the test wait for a timeout.
            db.admin
                .execute(
                    "CREATE OR REPLACE FUNCTION mcp.overdue()
                     RETURNS TABLE (records bigint, versions bigint, contents bigint, bytes bigint)
                     LANGUAGE sql STABLE AS $$
                       SELECT extract(epoch FROM current_setting('statement_timeout')::interval)::bigint,
                              extract(epoch FROM current_setting('lock_timeout')::interval)::bigint,
                              0::bigint, 0::bigint
                     $$",
                )
                .await?;
            let db = Maintenance::new(pool);
            assert_eq!(db.overdue().await?, (300, 15, 0, 0));
            let limits: (String, String) = sqlx::query_as(
                "SELECT current_setting('statement_timeout'), current_setting('lock_timeout')",
            )
            .fetch_one(&db.0)
            .await?;
            assert_eq!(limits, ("10s".into(), "2s".into()));
            db.0.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn another_worker_defers_and_a_restart_observes_the_retry() -> Result<()> {
        isolated(async |db| {
            let url = db.prepare().await?;
            let first = Maintenance::new(PgPool::connect(&url).await?);
            let second = Maintenance::new(PgPool::connect(&url).await?);
            let failed: Result<()> = first
                .run(Operation::Daily, async {
                    assert_eq!(
                        second.try_run(Operation::Daily, async { Ok(()) }).await?,
                        None
                    );
                    assert_eq!(
                        second.try_run(Operation::Expiry, async { Ok(()) }).await?,
                        None
                    );
                    assert!(second.run(Operation::Full, async { Ok(()) }).await.is_err());
                    anyhow::bail!("incomplete pass");
                })
                .await;
            assert!(failed.is_err());
            first.0.close().await;
            assert!(
                second
                    .try_run(Operation::Daily, async { Ok(()) })
                    .await?
                    .is_none()
            );
            let before = second.status().await?;
            second.run(Operation::Partial, async { Ok(()) }).await?;
            assert_eq!(before["daily_due"], second.status().await?["daily_due"]);
            second.run(Operation::Full, async { Ok(()) }).await?;
            assert!(second.status().await?["last_success"].is_string());
            second.0.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn a_backup_waits_for_a_poll_of_an_idle_schedule() -> Result<()> {
        isolated(async |db| {
            let runtime = Maintenance::new(PgPool::connect(&db.prepare().await?).await?);
            let owner = Maintenance::new(PgPool::connect(&db.owner_url).await?);
            runtime.run(Operation::Full, async { Ok(()) }).await?;
            let mut poll = runtime.begin().await?;
            let answer: Value = sqlx::query_scalar(
                r#"SELECT mcp.maintenance_step('claim', NULL, '{"operation":"daily"}')"#,
            )
            .fetch_one(&mut *poll)
            .await?;
            assert_eq!(answer["busy"], "not due");
            let mut backup = std::pin::pin!(owner.run(Operation::Backup, async { Ok(()) }));
            tokio::select! {
                result = &mut backup => anyhow::bail!("backup returned during the poll: {result:?}"),
                blocked = until_blocked(&db.admin) => blocked?,
            }
            poll.commit().await?;
            backup.await?;
            runtime.0.close().await;
            owner.0.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn a_long_cleanup_stays_active_while_its_extension_is_uncommitted() -> Result<()> {
        isolated(async |db| {
            let runtime = Maintenance::new(PgPool::connect(&db.prepare().await?).await?);
            runtime
                .step("claim", None, json!({"operation":"daily"}))
                .await?;
            // Simulate the committed and uncommitted versions without waiting two minutes.
            db.admin
                .execute(
                    "UPDATE mcp.maintenance SET expires = clock_timestamp() - interval '1 second'",
                )
                .await?;
            let mut tx = db.admin.begin().await?;
            tx.execute(
                "UPDATE mcp.maintenance SET expires = clock_timestamp() + interval '4 minutes'",
            )
            .await?;
            let status = runtime.status().await?;
            assert_eq!(status["active"], true);
            assert_eq!(
                runtime.try_run(Operation::Expiry, async { Ok(()) }).await?,
                None
            );
            tx.rollback().await?;
            let expired = runtime.status().await?;
            assert_eq!(expired["active"], false);
            assert_eq!(expired["daily_due"], status["daily_due"]);
            runtime.0.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn status_and_competing_claims_return_while_renewal_waits() -> Result<()> {
        isolated(async |db| {
            let runtime = Maintenance::new(PgPool::connect(&db.prepare().await?).await?);
            runtime
                .run(Operation::Full, async {
                    let mut tx = runtime.begin().await?;
                    lock(&mut tx).await?;
                    let status = runtime.status().await?;
                    assert_eq!(status["operation"], "full");
                    assert_eq!(status["active"], true);
                    assert!(status.get("ticket").is_none());
                    for op in [Operation::Daily, Operation::Expiry] {
                        assert_eq!(runtime.try_run(op, async { Ok(()) }).await?, None);
                    }
                    let conflict = runtime.run(Operation::Partial, async { Ok(()) }).await;
                    assert!(conflict.is_err_and(|err| err.to_string().contains("blocked by full")));
                    let refused = runtime
                        .run(Operation::Backup, async { Ok(()) })
                        .await
                        .err()
                        .context("runtime claimed a backup")?
                        .downcast::<sqlx::Error>()?;
                    assert_eq!(
                        refused
                            .as_database_error()
                            .and_then(|e| e.code())
                            .as_deref(),
                        Some("42501")
                    );
                    let release = async {
                        until_blocked(&db.admin).await?;
                        // The runtime lock timeout is two seconds.
                        tokio::time::sleep(Duration::from_millis(2200)).await;
                        tx.commit().await?;
                        anyhow::Ok(())
                    };
                    let (renewed, released) = tokio::join!(runtime.renew(ticket()?), release);
                    released?;
                    renewed
                })
                .await?;
            runtime.0.close().await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn a_waiter_checks_its_ticket_after_the_lock_and_a_late_reply_only_settles_its_target()
    -> Result<()> {
        isolated(async |db| {
            let runtime = Maintenance::new(PgPool::connect(&db.prepare().await?).await?);
            let owner = Maintenance::new(PgPool::connect(&db.owner_url).await?);
            let id = runtime
                .step("claim", None, json!({"operation":"expiry"}))
                .await?;
            let log = Requests(
                runtime.clone(),
                serde_json::from_value(id["ticket"].clone())?,
            );
            let request = log.dispatch(json!({"one":{},"two":{}})).await?;
            let mut tx = db.admin.begin().await?;
            tx.execute("SELECT FROM mcp.maintenance FOR UPDATE").await?;
            let renew = runtime.step("renew", Some(log.1), json!({}));
            let expire = async {
                until_blocked(&db.admin).await?;
                tx.execute(
                    "UPDATE mcp.maintenance SET expires=clock_timestamp() - interval '1 second'",
                )
                .await?;
                tx.commit().await
            };
            let (renew, expired) = tokio::join!(renew, expire);
            expired?;
            assert!(renew.is_err());
            let mut resolving = db.admin.begin().await?;
            resolving
                .execute("SELECT FROM mcp.maintenance FOR UPDATE")
                .await?;
            let blocked = runtime
                .try_run(Operation::Daily, async { Ok(()) })
                .await
                .err()
                .context("daily clean-up missed the unresolved deletion")?
                .downcast::<UnresolvedDeletion>()?;
            resolving.rollback().await?;
            let status = runtime.status().await?;
            assert_eq!(
                blocked.requested,
                serde_json::from_value::<jiff::Timestamp>(status["requested"].clone())?
            );
            assert!(
                owner
                    .run(Operation::Backup, async { Ok(()) })
                    .await
                    .is_err()
            );
            assert!(
                log.acknowledge(Uuid::now_v7(), &["one".into()])
                    .await
                    .is_err()
            );
            log.acknowledge(request, &["one".into()]).await?;
            assert_eq!(owner.status().await?["targets"], json!({"two":{}}));
            assert!(log.dispatch(json!({"third":{}})).await.is_err());
            log.acknowledge(request, &["two".into()]).await?;
            owner.run(Operation::Backup, async { Ok(()) }).await?;
            runtime.0.close().await;
            owner.0.close().await;
            Ok(())
        })
        .await
    }
}
