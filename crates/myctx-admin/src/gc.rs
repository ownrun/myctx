//! `myctx gc` and its second step alone, `myctx gc-blobs`.

use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, ValueEnum};
use myctx_blobs::gc::OpenedGc;
use myctx_config::Config;
use myctx_config::gc::GcBlobsOptions;
use myctx_database::{
    maintenance::{Maintenance, Operation},
    options::{DatabaseLogin, DatabaseUrl},
};
use myctx_transfers::gc::{IncompleteSweep, Report, clean};
use myctx_types::StoreName;

#[derive(Args)]
pub struct GcArgs {
    /// Run one of the two steps, where no service reaches both the database and the stores
    #[arg(long, value_enum)]
    only: Option<GcStep>,
    #[arg(long, hide = true, conflicts_with_all=["dry_run","allow_short_grace"])]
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
}

pub async fn cmd_gc(args: &GcArgs) -> Result<()> {
    anyhow::ensure!(
        !args.daily,
        "gc --daily has retired. Use myctx worker or serve --with-worker and [worker] clean_up = true"
    );
    let (url, contents) = read_settings(args).await?;
    let full =
        args.only.is_none() && args.contents.store.is_none() && args.contents.grace_hours.is_none();
    let pass = manual(
        &url,
        contents,
        args.only != Some(GcStep::Contents),
        full,
        args.contents.dry_run,
    )
    .await;
    // An unconfirmed deletion requires reconciliation and has no settled report.
    let (report, outcome) = match pass {
        Ok(report) => (report, Ok(())),
        Err(err) => {
            let failed = err.downcast::<IncompleteSweep>()?;
            (failed.report, Err(failed.cause))
        }
    };
    if let Some((r, v, c, b)) = report.trash {
        if args.contents.dry_run {
            println!(
                "Would remove from the trash: {r} records and {v} earlier versions of others. Nothing else uses {c} of their stored contents ({b} bytes)."
            );
        } else {
            println!("Removed from the trash: {r} records and {v} earlier versions of others.");
        }
    }
    if let Some(files) = report.contents {
        show(&files)?;
    }
    outcome
}

pub async fn cmd_gc_blobs(args: &GcBlobsArgs) -> Result<()> {
    let (url, plan) = open_stores(args).await?;
    let report = manual(&url, Some(plan), false, false, args.dry_run).await?;
    show(&report.contents.context("missing file report")?)
}

fn show(files: &myctx_transfers::gc::GcBlobsReport) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(files)?);
    anyhow::ensure!(
        files.totals.failed == 0,
        "gc-blobs could not delete everything (totals.failed={})",
        files.totals.failed
    );
    Ok(())
}

pub(crate) async fn manual(
    url: &DatabaseUrl,
    plan: Option<OpenedGc>,
    trash: bool,
    full: bool,
    dry: bool,
) -> Result<Report> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(|conn, _| Box::pin(DatabaseLogin::Runtime.check(conn)))
        .connect(url.as_ref().expose())
        .await
        .map_err(|_secret| anyhow::anyhow!("cannot connect as myctx_runtime for clean-up"))?;
    myctx_schema::check_version(&pool).await?;
    let db = Maintenance::new(pool.clone());
    let result = clean(
        &db,
        if full {
            Operation::Full
        } else {
            Operation::Partial
        },
        trash,
        dry,
        None,
        || Ok(plan),
    )
    .await;
    pool.close().await;
    result?.context("clean-up deferred")
}

/// What a pass needs, the stores only for the second step. This comes before the first step, so that nothing is deleted
/// if a setting is wrong.
async fn read_settings(args: &GcArgs) -> Result<(DatabaseUrl, Option<OpenedGc>)> {
    let GcBlobsArgs {
        store,
        all_stores,
        grace_hours,
        allow_short_grace,
        ..
    } = &args.contents;
    anyhow::ensure!(
        args.only != Some(GcStep::Trash)
            || (store.is_none() && !all_stores && grace_hours.is_none() && !allow_short_grace),
        "--store, --all-stores, --grace-hours and --allow-short-grace are for the stored contents, so they cannot be used with --only trash"
    );
    if args.only == Some(GcStep::Trash) {
        let url = myctx_config::database_url_override(DatabaseUrl::try_new)?
            .context("set MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE for myctx_runtime")?;
        Ok((url, None))
    } else {
        let (url, plan) = open_stores(&args.contents).await?;
        Ok((url, Some(plan)))
    }
}

async fn open_stores(args: &GcBlobsArgs) -> Result<(DatabaseUrl, OpenedGc)> {
    let store = args
        .store
        .as_ref()
        .map(|raw| {
            StoreName::parse_strict(raw)
                .map_err(|e| anyhow::anyhow!("invalid --store {raw:?}: {e}"))
        })
        .transpose()?;
    let grace_period = args
        .grace_hours
        .map(|hours| {
            hours
                .checked_mul(3600)
                .map(Duration::from_secs)
                .context("--grace-hours value overflows u64 seconds")
        })
        .transpose()?;
    // Identity-free least-privilege config load: zero age identities required.
    let config = Config::load_for_blobs_cli(false)?;
    let configured = DatabaseUrl::try_new(
        config
            .server
            .db_url
            .clone()
            .context("server.db_url is required to check the database for these stores")?,
    )
    .map_err(|_secret| anyhow::anyhow!("invalid server.db_url"))?;
    let url = if let Some(url) = myctx_config::database_url_override(DatabaseUrl::try_new)? {
        url.check_destination(&configured, DatabaseLogin::Runtime)
            .await?;
        url
    } else {
        configured
    };
    let options = GcBlobsOptions {
        all_stores: store.is_none(),
        store,
        grace_period,
        allow_short_grace: args.allow_short_grace,
        dry_run: args.dry_run,
    };
    Ok((url, myctx_config::gc::open(&config.files, options)?))
}
