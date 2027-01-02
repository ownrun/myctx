//! Do the web addresses and tools of the server do what they promise?
//!
//! Never knows: How to drive a browser.
//!
//! The contract tests use the same router as the application.
use std::collections::BTreeMap;
use std::ops::AsyncFnOnce;
use std::sync::Arc;

use anyhow::Result;
use axum::Router;
use myctx_config::Config;
use myctx_connector_host::ConnectedAccountsHandle;
use myctx_database::Database;
use myctx_embeddings::EmbeddingProvider;
use myctx_server::{ServerComponents, build_app};
use myctx_test_server::fixtures::{TestServer, with_fixture};
use myctx_types::EmbeddingProfile;

fn app(env: &TestServer) -> Result<Router> {
    app_with(env, env.config.clone())
}

/// The same server with other settings for the web addresses and tools.
pub fn app_with(env: &TestServer, config: Arc<Config>) -> Result<Router> {
    build_app(ServerComponents {
        database: Database::new(
            env.pools.clone(),
            env.keys.clone(),
            config.server.trash_days,
        ),
        config,
        pools: env.pools.clone(),
        keys: env.keys.clone(),
        oauth: env.oauth.clone(),
        transfers: env.transfers.clone(),
        connected_accounts: Some(ConnectedAccountsHandle {
            sync: env.sync_engine.clone(),
        }),
    })
}

pub async fn with_server(run: impl AsyncFnOnce(&TestServer) -> Result<()>) -> Result<()> {
    with_configured_server("", BTreeMap::new(), run).await
}

pub async fn with_configured_server(
    config: &str,
    profiles: BTreeMap<EmbeddingProfile, EmbeddingProvider>,
    run: impl AsyncFnOnce(&TestServer) -> Result<()>,
) -> Result<()> {
    with_fixture(config, profiles, Some(app), run).await
}
