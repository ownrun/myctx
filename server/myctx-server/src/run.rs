use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_age_keys::AgeIdentities;
use myctx_config::search::search_options;
use myctx_config::stores;
use myctx_config::{Config, KeyUser};
use myctx_connector_host::{ConnectedAccountSyncEngine, ConnectedAccountsHandle};
use myctx_database::auth::users::EnabledUser;
use myctx_database::db::DbPools;
use myctx_database::options::PoolOptions;
use myctx_database::{Database, connected_accounts};
use myctx_identity::OAuthState;
use myctx_sealing::Keys;
use myctx_search::options::EmbeddingMode;
use myctx_transfers::{FileTransfers, FilesState};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

use crate::app::{ServerComponents, build_app};
use crate::connectors::connectors;
use crate::doctor::format_zero_users_hint;
use crate::options::pool_options;
use crate::options::{file_options, oauth_options, sync_options};
use crate::self_check::boot_self_check;
use crate::unlock::load_settings;

// Only repeat read-only initialization. Never replay a migration or serve
// requests until the normal runtime privilege checks have succeeded.
async fn wait_for_database<T, F>(limit: Duration, mut check: impl FnMut() -> F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    if limit.is_zero() {
        return check().await;
    }
    let mut last_error: Option<anyhow::Error> = None;
    let attempt = async {
        loop {
            match check().await {
                Ok(value) => return value,
                Err(error) => {
                    let text = format!("{error:#}");
                    if last_error
                        .as_ref()
                        .is_none_or(|last| format!("{last:#}") != text)
                    {
                        tracing::warn!(error = %text, "database not ready; retrying");
                    }
                    last_error = Some(error);
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    };
    tokio::time::timeout(limit, attempt)
        .await
        .map_err(|elapsed| last_error.unwrap_or_else(|| elapsed.into()))
        .context("timed out waiting for database startup")
}

pub(crate) struct ConnectedDatabase {
    pub pools: DbPools,
    pub keys: Keys,
    pub enabled_users: Vec<EnabledUser>,
}

/// `main_key` opens the data key.
pub(crate) async fn connect_database(
    options: &PoolOptions,
    main_key: Option<&AgeIdentities>,
) -> Result<ConnectedDatabase> {
    let pools = DbPools::connect(options).await?;
    let keys = myctx_schema::check_and_open_keys(options.url.as_ref(), main_key).await?;
    let enabled_users = boot_self_check(&pools).await?;
    Ok(ConnectedDatabase {
        pools,
        keys,
        enabled_users,
    })
}

/// What the server and the worker both need.
struct Runtime {
    config: Arc<Config>,
    database: Database,
    pools: DbPools,
    keys: Keys,
    enabled_users: Vec<EnabledUser>,
    oauth: Arc<OAuthState>,
    files: Arc<FilesState>,
    sync: Option<Arc<ConnectedAccountSyncEngine>>,
}

impl Runtime {
    async fn start(mut config: Config, wait_for_db: Duration) -> Result<Self> {
        config.verify_runtime_prereqs()?;
        // Before the wait, because a wrong setting does not become right.
        let options = pool_options(&config)?;
        let main_key = config.secrets.main_key.as_ref();
        let ConnectedDatabase {
            pools,
            keys,
            enabled_users,
        } = wait_for_database(wait_for_db, || connect_database(&options, main_key)).await?;

        let store_registry = Arc::new(stores::open_registry(&config).await?);
        // Drop and zeroize all private age keys immediately after eager boot validation.
        config.secrets.drop_private_keys();
        if keys.id().is_none() {
            tracing::warn!(
                "the database has no key, so sensitive records and new connected services are refused. `myctx db migrate` makes one"
            );
        } else if !keys.has_restore_key() {
            tracing::warn!(
                "there is no restore key, so nothing can become sensitive. Make one with `myctx db key new`, set its public part as MYCTX_RESTORE_RECIPIENT and run `myctx db migrate`"
            );
        }
        let config = Arc::new(config);
        let oauth = Arc::new(OAuthState::new(oauth_options(&config), pools.clone())?);
        let database = Database::new(pools.clone(), keys.clone(), config.server.trash_days);
        let files = Arc::new(FilesState::with_registry(
            Arc::new(file_options(&config)),
            database.clone(),
            pools.clone(),
            keys.clone(),
            store_registry,
        ));
        let sync = if config.connectors.are_on(keys.id().is_some()) {
            Some(Arc::new(ConnectedAccountSyncEngine::new(
                sync_options(&config),
                database.clone(),
                pools.clone(),
                keys.clone(),
                files.transfers.store().clone(),
                connectors(),
            )))
        } else {
            None
        };
        Ok(Self {
            config,
            database,
            pools,
            keys,
            enabled_users,
            oauth,
            files,
            sync,
        })
    }

    /// Start all work that no request waits for.
    fn spawn_jobs(&self, shutdown: &watch::Receiver<bool>) -> Result<JoinSet<()>> {
        let Self { config, pools, .. } = self;
        let search = search_options(config);
        let embeddings_on = search.mode != EmbeddingMode::Off;
        let poll_interval = config.worker.poll_interval.into_inner();
        let mut jobs = JoinSet::new();
        let extractor = myctx_search::text::Extractor {
            embeddings: embeddings_on,
        };
        jobs.spawn(extractor.run(
            pools.clone(),
            self.files.transfers.store().clone(),
            poll_interval,
            shutdown.clone(),
        ));
        if embeddings_on {
            jobs.spawn(myctx_search::embeddings::run_indexer(
                search,
                pools.clone(),
                poll_interval,
                shutdown.clone(),
            ));
        }
        jobs.spawn(run_prune_loop(
            self.oauth.clone(),
            self.files.transfers.clone(),
            pools.clone(),
            Duration::from_secs(60),
            shutdown.clone(),
        ));
        jobs.spawn(
            self.files
                .transfers
                .clone()
                .run_background_sweeper(Duration::from_secs(3600), shutdown.clone()),
        );
        if let Some(sync) = &self.sync {
            jobs.spawn(
                sync.clone()
                    .run_background_loop(poll_interval, shutdown.clone()),
            );
        }
        Ok(jobs)
    }
}

/// Wait for the signal to stop. The jobs only return after a shutdown. If one stops before, that is an error, so
/// that the service restarts.
async fn until_stopped(stop: impl Future<Output = ()>, jobs: &mut JoinSet<()>) -> Result<()> {
    tokio::select! {
        () = stop => Ok(()),
        Some(result) = jobs.join_next() => Err(match result {
            Err(error) => anyhow::Error::new(error).context("a background job failed"),
            Ok(()) => anyhow::anyhow!("a background job stopped"),
        }),
    }
}

/// Nothing if somebody stops the program while it waits for the key.
async fn settings_or_stop(user: KeyUser, stop: impl Future<Output = ()>) -> Result<Option<Config>> {
    tokio::select! {
        config = load_settings(user) => config.map(Some),
        () = stop => Ok(None),
    }
}

/// Let the jobs finish what they are doing.
async fn finish_jobs(mut jobs: JoinSet<()>) {
    while let Some(result) = jobs.join_next().await {
        if let Err(error) = result {
            tracing::error!(%error, "background job failed");
        }
    }
}

/// Run the background jobs until `stop`. While the database is not ready, try again for `wait_for_db`.
pub async fn worker(wait_for_db: Duration, stop: impl Future<Output = ()>) -> Result<()> {
    let mut stop = pin!(stop);
    let Some(config) = settings_or_stop(KeyUser::Worker, stop.as_mut()).await? else {
        return Ok(());
    };
    let runtime = Runtime::start(config, wait_for_db).await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut jobs = runtime.spawn_jobs(&shutdown_rx)?;
    tracing::info!(jobs = jobs.len(), "myctx worker started");
    let outcome = until_stopped(stop, &mut jobs).await;
    shutdown_tx.send_replace(true);
    finish_jobs(jobs).await;
    runtime.pools.close().await;
    outcome
}

/// Answer requests until `stop`. With `with_worker`, run the jobs of [`worker`] too. While the database is not ready,
/// try again for `wait_for_db`.
pub async fn serve(
    wait_for_db: Duration,
    with_worker: bool,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let mut stop = pin!(stop);
    let Some(config) = settings_or_stop(KeyUser::Server, stop.as_mut()).await? else {
        return Ok(());
    };
    let runtime = Runtime::start(config, wait_for_db).await?;
    runtime
        .oauth
        .discover_all_oidc_providers()
        .await
        .into_iter()
        .for_each(|(provider_id, issuer, res)| {
            if let Err(err) = res {
                tracing::warn!(
                    provider_id = %provider_id,
                    error = format!("{err:#}"),
                    issuer = %issuer,
                    "OIDC Discovery unavailable at startup; will retry when someone signs in"
                );
            }
        });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut jobs = if with_worker {
        runtime.spawn_jobs(&shutdown_rx)?
    } else {
        tracing::info!(
            "background jobs do not run in this process. Run `myctx worker` as well, or start with --with-worker"
        );
        JoinSet::new()
    };
    let Runtime {
        config,
        database,
        pools,
        keys,
        enabled_users,
        oauth,
        files,
        sync,
    } = runtime;

    let connectors_enabled = sync.is_some();
    let app = build_app(ServerComponents {
        config: config.clone(),
        database,
        pools: pools.clone(),
        keys,
        oauth,
        files,
        connected_accounts: sync.clone().map(|sync| ConnectedAccountsHandle { sync }),
    })?;

    let bind_addr = config.server.bind_addr;
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;

    if enabled_users.is_empty() {
        tracing::info!(hint = %format_zero_users_hint(&config), "starting with zero registered users");
    }

    tracing::info!(
        bind_addr = %bind_addr,
        public_base_url = %config.server.public_base_url_trimmed(),
        external_as_issuer = %config.auth.external_as.issuer,
        enabled_users = enabled_users.len(),
        connectors_enabled,
        "myctx listening"
    );

    let drain = Arc::new(Notify::new());
    let server = axum::serve(listener, app).with_graceful_shutdown(drain.clone().notified_owned());
    let (served, outcome) = tokio::join!(server.into_future(), async {
        let outcome = until_stopped(stop, &mut jobs).await;
        drain.notify_one();
        outcome
    });

    shutdown_tx.send_replace(true);
    finish_jobs(jobs).await;
    if let Some(sync) = sync {
        sync.give_back_claims().await;
    }

    tracing::info!("draining database pools");
    pools.close().await;
    served.context("HTTP server exited with error")?;
    outcome
}

async fn run_prune_loop(
    oauth: Arc<OAuthState>,
    transfers: Arc<FileTransfers>,
    pools: DbPools,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                if let Err(err) = transfers.links().prune().await {
                    tracing::warn!(error = %err, "failed to prune expired links");
                }
                if let Err(err) = connected_accounts::prune_expired(&pools).await {
                    tracing::warn!(error = %err, "failed to prune expired setup links and requests to a phone");
                }
                match oauth.run_prune_expired_auth_rows().await {
                    Ok(counts) if counts.total() > 0 => {
                        tracing::info!(
                            web_sessions = counts.web_sessions,
                            auth_transactions = counts.auth_transactions,
                            logout_token_jtis = counts.logout_token_jtis,
                            "pruned expired auth rows"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "expired auth row prune completed with errors"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_job_that_stops_ends_the_server() -> anyhow::Result<()> {
        let mut jobs = JoinSet::new();
        let quiet = until_stopped(std::future::pending(), &mut jobs);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), quiet)
                .await
                .is_err(),
            "a server without jobs must keep running"
        );
        until_stopped(std::future::ready(()), &mut jobs).await?;
        jobs.spawn(async {});
        let stopped = until_stopped(std::future::pending(), &mut jobs).await;
        assert!(stopped.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn database_wait_is_explicit_and_bounded() -> Result<()> {
        use std::cell::Cell;

        let attempts = Cell::new(0);
        let connect = || {
            let attempt = attempts.get() + 1;
            attempts.set(attempt);
            std::future::ready(if attempt == 1 {
                Err(anyhow::anyhow!("not ready"))
            } else {
                Ok(())
            })
        };
        assert!(wait_for_database(Duration::ZERO, connect).await.is_err());
        assert_eq!(attempts.get(), 1);
        attempts.set(0);
        wait_for_database(Duration::from_secs(30), connect).await?;
        assert_eq!(attempts.get(), 2);
        Ok(())
    }
}
