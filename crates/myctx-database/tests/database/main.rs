//! What needs a real database.
mod access;
mod auth;
mod connected_accounts;
mod errors;
mod files;
mod multipart_part;
mod multipart_settle;
mod multipart_start;
mod replacing;
mod search;
mod self_check;
mod transactions;
mod transfers;

use std::time::Duration;

use anyhow::Result;
use myctx_caller::Caller;
use myctx_database::db::DbPools;
use myctx_test_database::TestDatabase;
use myctx_types::{EffectiveScopes, UserId};
use sqlx::postgres::PgPoolOptions;

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
fn caller(user: UserId, scopes: EffectiveScopes, actor: &str) -> Caller {
    Caller::new(user, scopes, actor)
}

fn in_console(user: UserId) -> Caller {
    caller(user, EffectiveScopes::console_full(), "console-ui")
}

/// With the login of the server.
async fn connect(db: &TestDatabase) -> Result<DbPools> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&db.prepare().await?)
        .await?;
    let timeout = Duration::from_secs(10);
    Ok(DbPools::from_pools(pool.clone(), pool, timeout, timeout))
}
