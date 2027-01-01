use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use myctx_config::Config;
use myctx_config::search::search_options;
use myctx_connector_host::{ConnectedAccountsHandle, Connections};
use myctx_database::Database;
use myctx_database::db::DbPools;
use myctx_database::self_check::check_connection;
use myctx_identity::OAuthState;
use myctx_mcp::ToolDeps;
use myctx_sealing::Keys;
use myctx_search::Search;
use myctx_transfers::FileTransfers;
use myctx_web_server::{Readiness, WebServer};

use crate::options::{http_options, mcp_options};

/// All wired runtime components needed to assemble the HTTP application router.
pub struct ServerComponents {
    pub config: Arc<Config>,
    pub database: Database,
    pub pools: DbPools,
    pub keys: Keys,
    pub oauth: Arc<OAuthState>,
    pub transfers: Arc<FileTransfers>,
    pub connected_accounts: Option<ConnectedAccountsHandle>,
}

/// Create the services, and give them to the web server and to the tools of assistants.
pub fn build_app(components: ServerComponents) -> Result<Router> {
    let ServerComponents {
        config,
        database,
        pools,
        keys,
        oauth,
        transfers,
        connected_accounts,
    } = components;

    let search = Search::new(Arc::new(search_options(&config)), database.clone());
    let connections = Connections::new(
        database.clone(),
        pools.clone(),
        keys,
        crate::connectors::connectors(),
    );
    let mcp = myctx_mcp::streamable_http_service(ToolDeps {
        options: Arc::new(mcp_options(&config)?),
        database: database.clone(),
        search: search.clone(),
        connections: connections.clone(),
        transfers: transfers.clone(),
        connected_accounts: connected_accounts.clone(),
    })?;
    let checked = transfers.clone();
    myctx_web_server::router(WebServer {
        options: Arc::new(http_options(&config)),
        search,
        database,
        connections,
        oauth,
        transfers,
        connected_accounts,
        mcp,
        ready: Arc::new(move || Box::pin(readiness(pools.clone(), checked.clone()))),
    })
}

/// The response only says "error", so the reason goes to the log.
fn ready_or_warn<T>(component: &str, check: anyhow::Result<T>) -> bool {
    if let Err(err) = &check {
        tracing::warn!(component, error = %format!("{err:#}"), "readiness check failed");
    }
    check.is_ok()
}

async fn readiness(pools: DbPools, transfers: Arc<FileTransfers>) -> Readiness {
    let db_check = tokio::time::timeout(Duration::from_secs(2), check_connection(&pools))
        .await
        .map_err(anyhow::Error::from)
        .flatten();
    let db_ok = ready_or_warn("database", db_check);

    let blob_ok = {
        let blob_check = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || transfers.check_local_stores()),
        )
        .await
        .map_err(anyhow::Error::from)
        .and_then(|joined| Ok(joined??));
        ready_or_warn("blob_store", blob_check)
    };

    Readiness {
        database: db_ok,
        blob_store: blob_ok,
    }
}

#[cfg(test)]
mod tests;
