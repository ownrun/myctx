//! PostgreSQL workload and worker tests. No application server is needed.
mod hybrid;
mod publication;
mod workload;

use std::ops::AsyncFnOnce;

use anyhow::Result;
use myctx_core::db::DbPools;
use myctx_core::validated::UserId;
use myctx_postgres_tests::{begin_role_tx, isolated};
use sqlx::{PgPool, Postgres, Transaction};

struct StoreFixture {
    proxy_url: String,
    ephemeral_admin_pool: PgPool,
    pools: DbPools,
    alice_id: UserId,
}

impl StoreFixture {
    async fn begin_vault_tx(&self) -> Result<Transaction<'_, Postgres>> {
        begin_role_tx(&self.ephemeral_admin_pool, "myctx_vault", self.alice_id).await
    }
}

async fn with_store(run: impl AsyncFnOnce(&StoreFixture) -> Result<()>) -> Result<()> {
    isolated(async |db| {
        let proxy_url = db.prepare().await?;
        let proxy = PgPool::connect(&proxy_url).await?;
        let alice_id = UserId::from_non_nil(db.create_user("alice").await?)?;
        let env = StoreFixture {
            proxy_url,
            ephemeral_admin_pool: db.admin.clone(),
            pools: DbPools::from_pools(
                proxy.clone(),
                proxy.clone(),
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(30),
            ),
            alice_id,
        };
        let result = run(&env).await;
        proxy.close().await;
        result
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
async fn embedding_publication() -> Result<()> {
    with_store(publication::publication).await
}
