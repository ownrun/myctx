//! The worker and manual commands use the same sequence and scheduling rules.
use std::time::SystemTime;

use anyhow::{Context, Result};
use myctx_blobs::gc::{OpenedGc, PreparedGcStore};
use myctx_blobs::{SweepStats, TmpSweepStats, sweep_unused};
use myctx_database::maintenance::{self, Maintenance, Operation};
use myctx_types::{StoreId, StoreKind, StoreName};
use serde::Serialize;
use tokio::sync::watch;

pub fn accumulate_store_gc_totals(
    totals: &mut SweepStats,
    stats: &SweepStats,
    tmp_orphans: Option<TmpSweepStats>,
) {
    totals.add(stats);
    if let Some(tmp) = tmp_orphans {
        totals.failed = totals.failed.saturating_add(tmp.failed);
    }
}

/// Per-store orphan garbage collection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreGcReport {
    pub store: StoreName,
    pub store_type: StoreKind,
    pub dry_run: bool,
    #[serde(flatten)]
    /// `failed` is one more if the store could not be cleaned completely.
    pub stats: SweepStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tmp_orphans: Option<TmpSweepStats>,
}

/// Aggregate report across all swept stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcBlobsReport {
    pub dry_run: bool,
    pub grace_period_secs: u64,
    pub stores: Vec<StoreGcReport>,
    pub totals: SweepStats,
}

#[derive(Debug, Default)]
pub struct Report {
    pub trash: Option<(i64, i64, i64, i64)>,
    pub contents: Option<GcBlobsReport>,
}

/// The claim must finish as failed. The command can still show what the pass did.
#[derive(Debug, thiserror::Error)]
#[error("clean-up incomplete")]
pub struct IncompleteSweep {
    pub report: Report,
    #[source]
    pub cause: anyhow::Error,
}

fn running(stop: Option<&watch::Receiver<bool>>) -> Result<()> {
    anyhow::ensure!(
        !stop.is_some_and(|s| *s.borrow()),
        "clean-up interrupted by shutdown"
    );
    Ok(())
}

pub async fn clean(
    db: &Maintenance,
    op: Operation,
    trash: bool,
    dry: bool,
    stop: Option<&watch::Receiver<bool>>,
    open: impl FnOnce() -> Result<Option<OpenedGc>>,
) -> Result<Option<Report>> {
    let pass = async {
        running(stop)?;
        let stores = open()?;
        let mut report = Report::default();
        let mut refreshed = Ok(());
        if trash {
            if dry {
                report.trash = Some(db.overdue().await?);
            } else {
                let (mut records, mut versions) = (0i64, 0i64);
                loop {
                    running(stop)?;
                    let (r, v) = db.purge().await?;
                    records += i64::from(r);
                    versions += i64::from(v);
                    if r == 0 && v == 0 {
                        break;
                    }
                }
                report.trash = Some((records, versions, 0, 0));
                running(stop)?;
                refreshed = db.refresh().await;
                if let Err(err) = &refreshed {
                    tracing::error!(error=%err,"could not refresh the database");
                }
            }
        }
        // A failed refresh still permits collecting files. Keep the counts of each finished step.
        let result = async {
            if let Some(plan) = stores {
                running(stop)?;
                let files = contents(db, plan, stop).await?;
                let failed = files.totals.failed;
                report.contents = Some(files);
                anyhow::ensure!(
                    op == Operation::Partial || failed == 0,
                    "gc-blobs could not delete everything (totals.failed={failed})"
                );
            }
            refreshed?;
            running(stop)
        }
        .await;
        match result {
            Ok(()) => Ok(report),
            Err(cause) if report.trash.is_none() && report.contents.is_none() => Err(cause),
            Err(cause) => Err(IncompleteSweep { report, cause }.into()),
        }
    };
    if dry {
        pass.await.map(Some)
    } else {
        db.try_run(op, pass).await
    }
}

async fn contents(
    db: &Maintenance,
    plan: OpenedGc,
    stop: Option<&watch::Receiver<bool>>,
) -> Result<GcBlobsReport> {
    let OpenedGc {
        ids,
        dry_run,
        effective_grace,
        stores,
    } = plan;
    let cutoff_now = SystemTime::now();
    let referenced = db.copies(&ids, dry_run).await?;
    // 4. Sweep unreferenced blobs (and `.tmp/*.part` orphans on `LocalEncrypted`).
    let mut store_reports = Vec::with_capacity(stores.len());
    let mut totals = SweepStats::default();

    for (store_name, gc_store) in stores {
        let store_type = gc_store.store_type();
        running(stop)?;
        if !dry_run {
            maintenance::check().await?;
        }
        // Outside of what can fail, so that the report also has what was deleted before.
        let mut stats = SweepStats::default();
        let mut tmp_orphans = None;
        let sweep = async {
            sweep_unused(
                gc_store.as_gc(),
                &referenced,
                effective_grace,
                cutoff_now,
                dry_run,
                &mut stats,
            )
            .await?;
            if let PreparedGcStore::LocalEncrypted(local_enc) = &gc_store {
                tmp_orphans = Some(
                    local_enc
                        .sweep_tmp_orphans(effective_grace, cutoff_now, dry_run)
                        .await
                        .context("cannot clean .tmp")?,
                );
            }
            anyhow::Ok(())
        };
        let swept = if dry_run {
            sweep.await
        } else {
            recorded(
                &store_name,
                ids.get(&store_name).copied().flatten(),
                stop,
                sweep,
            )
            .await?
        };
        if let Err(error) = swept {
            stats.failed += 1;
            tracing::error!(
                store = %store_name,
                error = %format_args!("{error:#}"),
                "gc-blobs could not clean this store completely and goes on with the others"
            );
        }

        tracing::info!(
            store = %store_name,
            store_type = %store_type,
            dry_run = dry_run,
            grace_period_secs = effective_grace.as_secs(),
            scanned = stats.scanned,
            referenced = stats.referenced,
            skipped_grace = stats.skipped_grace,
            eligible = stats.eligible,
            would_delete = stats.would_delete,
            would_free_bytes = stats.would_free_bytes,
            deleted = stats.deleted,
            freed_bytes = stats.freed_bytes,
            failed = stats.failed,
            tmp_deleted = tmp_orphans.map_or(0, |t| t.deleted),
            tmp_would_delete = tmp_orphans.map_or(0, |t| t.would_delete),
            tmp_failed = tmp_orphans.map_or(0, |t| t.failed),
            "gc-blobs store sweep ended"
        );

        accumulate_store_gc_totals(&mut totals, &stats, tmp_orphans);
        store_reports.push(StoreGcReport {
            store: store_name,
            store_type,
            dry_run,
            stats,
            tmp_orphans,
        });
    }

    Ok(GcBlobsReport {
        dry_run,
        grace_period_secs: effective_grace.as_secs(),
        stores: store_reports,
        totals,
    })
}

struct Log {
    requests: maintenance::Requests,
    store: StoreName,
    store_id: Option<StoreId>,
    stop: Option<watch::Receiver<bool>>,
    deadline: watch::Sender<Option<tokio::time::Instant>>,
}

impl myctx_blobs::gc::Journal for Log {
    fn start(
        &self,
        mut targets: serde_json::Value,
    ) -> futures_util::future::BoxFuture<'_, Result<uuid::Uuid>> {
        Box::pin(async move {
            running(self.stop.as_ref())?;
            targets
                .as_object_mut()
                .context("expected removal targets")?
                .values_mut()
                .for_each(|detail| {
                    detail["store"] = serde_json::json!(self.store);
                    detail["store_id"] = serde_json::json!(self.store_id);
                });
            anyhow::ensure!(!self.deadline.is_closed(), "maintenance has stopped");
            let id = self.requests.dispatch(targets).await?;
            self.deadline
                .send(Some(
                    tokio::time::Instant::now() + std::time::Duration::from_secs(90),
                ))
                .context("maintenance stopped before dispatch")?;
            Ok(id)
        })
    }
    fn finish(
        &self,
        id: uuid::Uuid,
        keys: Vec<String>,
    ) -> futures_util::future::BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.deadline.send_replace(None);
            self.requests.acknowledge(id, &keys).await
        })
    }
}

pub async fn recorded<T>(
    store: &StoreName,
    store_id: Option<StoreId>,
    stop: Option<&watch::Receiver<bool>>,
    work: impl Future<Output = T>,
) -> Result<T> {
    // Blocking filesystem calls can outlive their caller. Bound the wait for each
    // dispatch and keep the pending record if the storage task is still running.
    let (deadline, mut pending) = watch::channel(None);
    let log = std::sync::Arc::new(Log {
        requests: maintenance::Requests::current()?,
        store: store.clone(),
        store_id,
        stop: stop.cloned(),
        deadline,
    });
    let watchdog = async {
        loop {
            let end = *pending.borrow_and_update();
            if let Some(end) = end {
                tokio::select! {
                    _=pending.changed()=>{},
                    ()=tokio::time::sleep_until(end)=>break,
                }
            } else {
                let _closed = pending.changed().await;
            }
        }
    };
    tokio::select! {
        result=myctx_blobs::gc::recorded(log.clone(),Box::pin(work))=>Ok(result),
        ()=watchdog=>anyhow::bail!("removal timed out. Run myctx db maintenance status"),
    }
}
