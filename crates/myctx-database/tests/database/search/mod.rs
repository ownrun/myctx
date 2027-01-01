//! The work and the locks of search and of its queues.
mod replacing;
mod workload;

use std::ops::AsyncFnOnce;
use std::time::Duration;

use anyhow::Result;
use myctx_database::db::DbPools;
use myctx_database::tx::UserTx;
use myctx_test_database::isolated;
use myctx_types::{EffectiveScopes, UserId};
use sqlx::PgPool;

use crate::{caller, connect};

/// Work for a person on a connection of the administrator, so that a test can go back to it with `RESET ROLE`.
async fn begin_as(admin: &PgPool, user: UserId, scopes: EffectiveScopes) -> Result<UserTx> {
    let timeout = Duration::from_secs(30);
    let pools = DbPools::from_pools(admin.clone(), admin.clone(), timeout, timeout);
    Ok(pools.begin_write_tx(&caller(user, scopes, "test")).await?)
}

struct StoreFixture {
    ephemeral_admin_pool: PgPool,
    pools: DbPools,
    alice_id: UserId,
}

impl StoreFixture {
    async fn begin_vault_tx(&self) -> Result<UserTx> {
        let scopes = EffectiveScopes::console_full().for_background();
        begin_as(&self.ephemeral_admin_pool, self.alice_id, scopes).await
    }
}

async fn with_store(run: impl AsyncFnOnce(&StoreFixture) -> Result<()>) -> Result<()> {
    isolated(async |db| {
        let env = StoreFixture {
            pools: connect(db).await?,
            ephemeral_admin_pool: db.admin.clone(),
            alice_id: UserId::from_non_nil(db.create_user("alice").await?)?,
        };
        run(&env).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn search_workload() -> Result<()> {
    with_store(workload::run).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn replacing_and_removing_a_file_wait_for_each_other() -> Result<()> {
    with_store(replacing::replacing_and_removing).await
}
