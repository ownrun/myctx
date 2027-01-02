use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_age_keys::AgeIdentities;
use myctx_config::search::search_options;
use myctx_config::stores;
use myctx_config::{Config, StartupSettings};
use myctx_connector_host::{ConnectedAccountSyncEngine, ConnectedAccountsHandle};
use myctx_database::auth::users::EnabledUser;
use myctx_database::db::DbPools;
use myctx_database::maintenance::UnresolvedDeletion;
use myctx_database::options::{DatabaseLogin, DatabaseUrl, DestinationMismatch, PoolOptions};
use myctx_database::{Database, connected_accounts};
use myctx_identity::OAuthState;
use myctx_sealing::Keys;
use myctx_search::options::EmbeddingMode;
use myctx_transfers::{FileStore, FileTransfers};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

use crate::app::{ServerComponents, build_app};
use crate::connectors::connectors;
use crate::doctor::format_zero_users_hint;
use crate::options::pool_options;
use crate::options::{file_options, oauth_options, sync_options};
use crate::self_check::boot_self_check;
use crate::unlock::{self, ListenerGuard};

// An explicit time limit bounds normal startup. After a remote unlock, keep the
// opened settings while PostgreSQL is unreachable. Any other failure stops startup.
async fn wait_for_database<T, F>(limit: Option<Duration>, mut check: impl FnMut() -> F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    if limit == Some(Duration::ZERO) {
        return check().await;
    }
    let mut last_error: Option<anyhow::Error> = None;
    let attempt = async {
        loop {
            match check().await {
                Ok(value) => return Ok(value),
                Err(error)
                    if error.is::<DestinationMismatch>()
                        || (limit.is_none()
                            && !error.is::<myctx_database::db::DatabaseUnreachable>()
                            && !error.is::<myctx_schema::DatabaseUnreachable>()) =>
                {
                    return Err(error);
                }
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
    let Some(limit) = limit else {
        return attempt.await;
    };
    tokio::time::timeout(limit, attempt)
        .await
        .map_err(|elapsed| last_error.unwrap_or_else(|| elapsed.into()))
        .context("timed out waiting for database startup")?
}

pub(crate) struct ConnectedDatabase {
    pub pools: DbPools,
    pub keys: Keys,
    pub enabled_users: Vec<EnabledUser>,
}

/// `main_key` opens the data key.
pub(crate) async fn connect_database(
    mut options: PoolOptions,
    main_key: Option<&AgeIdentities>,
    wait: impl Into<Option<Duration>>,
) -> Result<ConnectedDatabase> {
    // Read the override once. A retry must never switch to a different address.
    let address = myctx_config::database_url_override(DatabaseUrl::try_new)?;
    let source = if address.is_some() {
        "MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE"
    } else {
        "server.db_url"
    };
    let configured = address.map(|url| std::mem::replace(&mut options.url, url));
    wait_for_database(wait.into(), || async {
        if let Some(original) = &configured {
            options
                .url
                .check_destination(original, DatabaseLogin::Runtime)
                .await
                .context(
                    "checking MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE against server.db_url",
                )?;
        }
        open_database(&options, main_key, source).await
    })
    .await
}

async fn open_database(
    options: &PoolOptions,
    main_key: Option<&AgeIdentities>,
    source: &str,
) -> Result<ConnectedDatabase> {
    let pools = DbPools::connect(options)
        .await
        .with_context(|| format!("connecting as myctx_runtime with {source}"))?;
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
    store: FileStore,
    transfers: Arc<FileTransfers>,
    sync: Option<Arc<ConnectedAccountSyncEngine>>,
}

// Keep checking every minute so that reconciliation takes effect promptly.
fn repeated_deletion(last: &mut Option<UnresolvedDeletion>, error: &anyhow::Error) -> bool {
    let Some(&blocked) = error.downcast_ref::<UnresolvedDeletion>() else {
        return false;
    };
    last.replace(blocked) == Some(blocked)
}

impl Runtime {
    async fn start(wait_for_db: Option<Duration>, mut config: Config) -> Result<Self> {
        crate::options::check_runtime_settings(&config)?;
        // Before the wait, because a wrong setting does not become right.
        let options = pool_options(&config)?;
        let main_key = config.secrets.main_key.as_ref();
        let ConnectedDatabase {
            pools,
            keys,
            enabled_users,
        } = connect_database(options, main_key, wait_for_db).await?;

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
        let store = FileStore::new(store_registry.clone());
        let transfers = Arc::new(FileTransfers::with_registry(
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
                store.clone(),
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
            store,
            transfers,
            sync,
        })
    }

    /// Start all work that no request waits for.
    fn spawn_jobs(&self, shutdown: &watch::Receiver<bool>) -> JoinSet<()> {
        let Self { config, pools, .. } = self;
        let search = search_options(config);
        let embeddings_on = search.mode != EmbeddingMode::Off;
        let poll_interval = config.worker.poll_interval.into_inner();
        let mut jobs = JoinSet::new();
        let extractor = myctx_transfers::text::Extractor {
            embeddings: embeddings_on,
        };
        jobs.spawn(extractor.run(
            pools.clone(),
            self.store.clone(),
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
            self.transfers.clone(),
            pools.clone(),
            Duration::from_secs(60),
            shutdown.clone(),
        ));
        jobs.spawn(
            self.transfers
                .clone()
                .run_background_sweeper(Duration::from_secs(3600), shutdown.clone()),
        );
        if config.worker.clean_up {
            let config = config.clone();
            let db = pools.maintenance();
            let mut stop = shutdown.clone();
            jobs.spawn(async move {
                let mut last_block = None;
                while !*stop.borrow() {
                    let result = myctx_transfers::gc::clean(
                        &db,
                        myctx_database::maintenance::Operation::Daily,
                        true,
                        false,
                        Some(&stop),
                        || myctx_config::gc::open(&config.files, Default::default()).map(Some),
                    ).await;
                    match result {
                        Err(error) if repeated_deletion(&mut last_block, &error) => {}
                        Err(error) => tracing::error!(error = %format_args!("{error:#}"), "daily clean-up failed"),
                        Ok(Some(_)) => tracing::info!("daily clean-up finished"),
                        Ok(None) => {}
                    }
                    tokio::select! {
                        _=stop.changed()=>break,
                        ()=tokio::time::sleep(Duration::from_secs(60))=>{}
                    }
                }
            });
        }
        if let Some(sync) = &self.sync {
            jobs.spawn(
                sync.clone()
                    .run_background_loop(poll_interval, shutdown.clone()),
            );
        }
        jobs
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

/// Let the jobs finish what they are doing.
async fn finish_jobs(mut jobs: JoinSet<()>) {
    if jobs.is_empty() {
        return;
    }
    while let Some(result) = jobs.join_next().await {
        if let Err(error) = result {
            tracing::error!(%error, "background job failed");
        }
    }
    tracing::info!("background jobs stopped");
}

async fn start_service(
    wait: Duration,
    key_file: Option<&Path>,
    serve: bool,
    worker_address: Option<SocketAddr>,
) -> Result<(Runtime, Option<ListenerGuard>)> {
    let mut settings = StartupSettings::read_for_service()?;
    let address = if serve {
        settings.unlock_listen()
    } else {
        anyhow::ensure!(
            worker_address.is_some() || settings.unlock_listen().is_none(),
            "the server uses secrets.unlock_listen. Give the separate worker its own --unlock-listen"
        );
        worker_address
    };
    let (config, guard) = if let Some(address) = address {
        anyhow::ensure!(
            key_file.is_none(),
            "choose one of --key-file and the unlock address"
        );
        settings.check_before_wait()?;
        let (config, guard) = unlock::wait(settings, address, serve).await?;
        (config, Some(guard))
    } else {
        (settings.start(key_file)?, None)
    };
    Ok((
        Runtime::start(guard.is_none().then_some(wait), config).await?,
        guard,
    ))
}

/// Run the background jobs until `stop`. While the database is not ready, try again for `wait_for_db`.
pub async fn worker(
    wait_for_db: Duration,
    key_file: Option<&Path>,
    unlock_listen: Option<SocketAddr>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    tokio::pin!(stop);
    let (runtime, _guard) = tokio::select! {
        () = &mut stop => return Ok(()),
        started = start_service(wait_for_db, key_file, false, unlock_listen) => started?,
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut jobs = runtime.spawn_jobs(&shutdown_rx);
    tracing::info!(jobs = jobs.len(), "myctx worker started");
    let outcome = until_stopped(stop, &mut jobs).await;
    shutdown_tx.send_replace(true);
    finish_jobs(jobs).await;
    if let Some(sync) = &runtime.sync {
        sync.give_back_claims().await;
    }
    runtime.pools.close().await;
    outcome
}

/// Answer requests until `stop`. With `with_worker`, run the jobs of [`worker`] too. While the database is not ready,
/// try again for `wait_for_db`.
pub async fn serve(
    wait_for_db: Duration,
    with_worker: bool,
    key_file: Option<&Path>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    tokio::pin!(stop);
    let (runtime, mut guard) = tokio::select! {
        () = &mut stop => return Ok(()),
        started = start_service(wait_for_db, key_file, true, None) => started?,
    };
    let providers = tokio::select! {
        () = &mut stop => return Ok(()),
        found = runtime.oauth.discover_all_oidc_providers() => found,
    };
    providers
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
    let app = build_app(ServerComponents {
        config: runtime.config.clone(),
        database: runtime.database.clone(),
        pools: runtime.pools.clone(),
        keys: runtime.keys.clone(),
        oauth: runtime.oauth.clone(),
        transfers: runtime.transfers.clone(),
        connected_accounts: runtime
            .sync
            .clone()
            .map(|sync| ConnectedAccountsHandle { sync }),
    })?;
    let bind_addr = runtime.config.server.bind_addr;
    let listener = match &mut guard {
        Some(guard) => guard.take_public().await?,
        None => tokio::net::TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?,
    };
    let bind_addr = listener.local_addr()?;

    // After everything that can fail. A sync that is cut off keeps its claim for minutes.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut jobs = if with_worker {
        runtime.spawn_jobs(&shutdown_rx)
    } else {
        tracing::info!(
            "background jobs do not run in this process. Run `myctx worker` as well, or start with --with-worker"
        );
        JoinSet::new()
    };

    if runtime.enabled_users.is_empty() {
        tracing::info!(hint = %format_zero_users_hint(&runtime.config), "starting with zero registered users");
    }

    tracing::info!(
        bind_addr = %bind_addr,
        public_base_url = %runtime.config.server.public_base_url_trimmed(),
        external_as_issuer = %runtime.config.auth.external_as.issuer,
        enabled_users = runtime.enabled_users.len(),
        connectors_enabled = runtime.sync.is_some(),
        "myctx listening"
    );

    let drain = Arc::new(Notify::new());
    let server = axum::serve(listener, app).with_graceful_shutdown(drain.clone().notified_owned());
    let (served, outcome) = tokio::join!(server.into_future(), async {
        let outcome = until_stopped(stop, &mut jobs).await;
        drain.notify_one();
        // An open download can take longer than the service manager waits. The jobs must not wait for it.
        shutdown_tx.send_replace(true);
        finish_jobs(jobs).await;
        outcome
    });

    if let Some(sync) = &runtime.sync {
        sync.give_back_claims().await;
    }

    tracing::info!("draining database pools");
    runtime.pools.close().await;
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
                if let Err(err) = transfers.links().prune().await.map_err(anyhow::Error::from) {
                    tracing::warn!(error = %format!("{err:#}"), "failed to prune expired links");
                }
                if let Err(err) = connected_accounts::prune_expired(&pools).await.map_err(anyhow::Error::from) {
                    tracing::warn!(error = %format!("{err:#}"), "failed to prune expired setup links and requests to a phone");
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
                            error = %format!("{err:#}"),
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

    #[test]
    fn only_the_same_unresolved_deletion_is_quiet() -> Result<()> {
        let mut last = None;
        let first: UnresolvedDeletion =
            serde_json::from_str(r#"{"requested":"2026-01-01T00:00:00Z"}"#)?;
        let second: UnresolvedDeletion =
            serde_json::from_str(r#"{"requested":"2026-01-01T00:01:00Z"}"#)?;
        assert!(!repeated_deletion(&mut last, &first.into()));
        assert!(repeated_deletion(&mut last, &first.into()));
        assert!(!repeated_deletion(&mut last, &anyhow::anyhow!("other")));
        assert!(!repeated_deletion(&mut last, &second.into()));
        Ok(())
    }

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
    async fn after_unlock_only_an_unavailable_database_is_retried() -> Result<()> {
        let mut first = true;
        let opened = wait_for_database(None, || {
            std::future::ready(if std::mem::take(&mut first) {
                Err(anyhow::Error::new(myctx_schema::DatabaseUnreachable).context("test"))
            } else {
                anyhow::Ok(())
            })
        });
        tokio::time::timeout(Duration::from_secs(10), opened).await??;
        let invalid = wait_for_database(None, || async { anyhow::bail!("wrong settings") });
        let result: Result<()> = tokio::time::timeout(Duration::from_secs(1), invalid).await?;
        assert!(result.is_err());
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
        assert!(
            wait_for_database(Some(Duration::ZERO), connect)
                .await
                .is_err()
        );
        assert_eq!(attempts.get(), 1);
        attempts.set(0);
        wait_for_database(Some(Duration::from_secs(30)), connect).await?;
        assert_eq!(attempts.get(), 2);
        let refused = wait_for_database(Some(Duration::from_secs(3)), || async {
            Err::<(), _>(anyhow::Error::new(DestinationMismatch::Database))
        })
        .await;
        assert!(refused.is_err_and(|err| err.is::<DestinationMismatch>()));
        Ok(())
    }
}
