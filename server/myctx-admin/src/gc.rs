//! `myctx gc` and its second step alone, `myctx gc-blobs`. [`trash`](crate::trash) and [`blobs`](crate::blobs) do the
//! work.

use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, ValueEnum};
use myctx_config::Config;
use myctx_types::StoreName;

use crate::blobs::gc::{GcBlobsOptions, GcBlobsReport, run_gc_blobs_with_options};
use crate::database::{DatabaseUrlArg, connect_same_version, resolve_owner_database_url};
use crate::trash::{empty_trash, overdue};

#[derive(Args)]
pub struct GcArgs {
    /// Run one of the two steps, where no service reaches both the database as owner and the stores
    #[arg(long, value_enum)]
    only: Option<GcStep>,
    /// Keep running and repeat it every day. After a failure, try again in an hour
    #[arg(long, conflicts_with_all = ["dry_run", "allow_short_grace"])]
    daily: bool,
    #[command(flatten)]
    contents: GcBlobsArgs,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum GcStep {
    /// Remove overdue records from the database. Needs no store or configuration
    Trash,
    /// Delete stored contents that nothing uses, as `gc-blobs` does
    Contents,
}

#[derive(Args)]
pub struct GcBlobsArgs {
    /// Sweep only this configured store name (mutually exclusive with `--all-stores`; defaults to all stores)
    #[arg(long, conflicts_with = "all_stores")]
    store: Option<String>,
    /// Sweep all configured local and S3 stores (default when neither flag is supplied)
    #[arg(long, conflicts_with = "store")]
    all_stores: bool,
    /// Minimum orphan age in hours before deletion (defaults to `max(24h, files.multipart_session_ttl)`)
    #[arg(long)]
    grace_hours: Option<u64>,
    /// Explicitly permit `--grace-hours` below `max(24h, files.multipart_session_ttl)` ONLY after quiescing live uploads, `migrate-blobs`, and `rotate-gen`
    #[arg(long)]
    allow_short_grace: bool,
    /// Report eligible orphan counts and bytes without deleting anything
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    db: DatabaseUrlArg,
}

pub async fn cmd_gc(args: &GcArgs, stop: impl Future<Output = ()> + Send + 'static) -> Result<()> {
    if !args.daily {
        return collect_garbage(args).await;
    }
    repeat_daily(async || collect_garbage(args).await, stop).await
}

/// A pass always ends before the program does. In the middle of one, a file can be away from its place.
async fn repeat_daily(
    pass: impl AsyncFn() -> Result<()>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    // It listens during a pass too, or the signal would end the program at once.
    let mut stop = tokio::spawn(stop);
    loop {
        let hours = match pass().await {
            Ok(()) => 24,
            Err(error) => {
                tracing::error!(error = %format_args!("{error:#}"), "gc failed, trying again in an hour");
                1
            }
        };
        tokio::select! {
            stopped = &mut stop => return stopped.context("cannot wait for the signal to stop"),
            () = tokio::time::sleep(Duration::from_secs(hours * 3600)) => {}
        }
    }
}

/// The trash goes first, because its files still use their contents. If that fails, the contents wait.
async fn collect_garbage(args: &GcArgs) -> Result<()> {
    if args.only != Some(GcStep::Contents) {
        let url = resolve_owner_database_url(args.contents.db.database_url.as_deref())?;
        let pool = connect_same_version(&url).await?;
        let report = if args.contents.dry_run {
            overdue(&pool).await.map(|due| {
                format!(
                    "Would remove from the trash: {} records and {} earlier versions of others. Nothing else uses {} of their stored contents ({} bytes).",
                    due.records, due.versions, due.contents, due.bytes
                )
            })
        } else {
            empty_trash(&pool).await.map(|removed| {
                format!(
                    "Removed from the trash: {} records and {} earlier versions of others.",
                    removed.records, removed.versions
                )
            })
        };
        pool.close().await;
        println!("{}", report?);
    }
    if args.only != Some(GcStep::Trash) {
        cmd_gc_blobs(&args.contents).await?;
    }
    Ok(())
}

pub async fn cmd_gc_blobs(args: &GcBlobsArgs) -> Result<()> {
    let url = resolve_owner_database_url(args.db.database_url.as_deref())?;
    let store_filter = match args.store {
        Some(ref raw) => Some(
            StoreName::parse_strict(raw)
                .map_err(|e| anyhow::anyhow!("invalid --store {raw:?}: {e}"))?,
        ),
        None => None,
    };
    let grace_period = match args.grace_hours {
        Some(hours) => {
            let secs = hours
                .checked_mul(3600)
                .context("--grace-hours value overflows u64 seconds")?;
            Some(Duration::from_secs(secs))
        }
        None => None,
    };

    connect_same_version(&url).await?.close().await;
    // Identity-free least-privilege config load: zero age identities required.
    let config = Config::load_for_blobs_cli(&url, false, store_filter.as_ref())?;
    let opts = GcBlobsOptions {
        all_stores: store_filter.is_none(),
        store: store_filter,
        grace_period,
        allow_short_grace: args.allow_short_grace,
        dry_run: args.dry_run,
    };
    let report = run_gc_blobs_with_options(&config, &url, opts).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if gc_blobs_report_has_failures(&report) {
        let tmp_failed: u64 = report
            .stores
            .iter()
            .filter_map(|s| s.tmp_orphans.as_ref().map(|t| t.failed))
            .fold(0u64, u64::saturating_add);
        anyhow::bail!(
            "gc-blobs reported failed deletion(s) across {} store(s) (totals.failed={}, tmp_orphans.failed={tmp_failed})",
            report.stores.len(),
            report.totals.failed
        );
    }
    Ok(())
}

fn gc_blobs_report_has_failures(report: &GcBlobsReport) -> bool {
    report.totals.failed > 0
        || report
            .stores
            .iter()
            .any(|s| s.tmp_orphans.as_ref().is_some_and(|t| t.failed > 0))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use myctx_blobs::TmpSweepStats;
    use tokio::sync::Notify;

    use super::*;
    use crate::blobs::gc::{GcStats, StoreGcReport};

    /// A signal in the middle of a pass must not cut it off.
    #[tokio::test]
    async fn gc_finishes_its_pass_before_it_stops() -> anyhow::Result<()> {
        let started = Arc::new(Notify::new());
        let finished = std::sync::atomic::AtomicU8::new(0);
        let pass = async || {
            started.notify_one();
            tokio::time::sleep(Duration::from_millis(100)).await;
            finished.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        };
        repeat_daily(pass, started.clone().notified_owned()).await?;
        assert_eq!(finished.into_inner(), 1);
        Ok(())
    }

    #[test]
    fn gc_blobs_report_has_failures_detects_tmp_orphan_failures() -> anyhow::Result<()> {
        let clean = GcBlobsReport {
            dry_run: false,
            grace_period_secs: 86400,
            stores: vec![StoreGcReport {
                store: StoreName::parse_strict("local_enc")?,
                store_type: myctx_types::StoreKind::LocalEncrypted,
                dry_run: false,
                scanned: 2,
                referenced: 2,
                skipped_grace: 0,
                eligible: 0,
                would_delete: 0,
                would_free_bytes: 0,
                deleted: 0,
                freed_bytes: 0,
                failed: 0,
                tmp_orphans: Some(TmpSweepStats {
                    scanned: 1,
                    skipped_grace: 0,
                    eligible: 1,
                    would_delete: 0,
                    would_free_bytes: 0,
                    deleted: 1,
                    freed_bytes: 16,
                    failed: 0,
                }),
            }],
            totals: GcStats::default(),
        };
        assert!(!gc_blobs_report_has_failures(&clean));

        let mut tmp_failed_only = clean.clone();
        tmp_failed_only.stores[0].tmp_orphans = Some(TmpSweepStats {
            scanned: 1,
            skipped_grace: 0,
            eligible: 1,
            would_delete: 0,
            would_free_bytes: 0,
            deleted: 0,
            freed_bytes: 0,
            failed: 1,
        });
        assert!(gc_blobs_report_has_failures(&tmp_failed_only));

        let mut blob_failed = clean;
        blob_failed.totals.failed = 1;
        assert!(gc_blobs_report_has_failures(&blob_failed));
        Ok(())
    }
}
