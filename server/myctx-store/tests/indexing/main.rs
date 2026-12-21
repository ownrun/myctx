//! PostgreSQL workload and worker tests. No application server is needed.
mod publication;
mod workload;

use std::ops::AsyncFnOnce;

use anyhow::Result;
use myctx_core::db::DbPools;
use myctx_core::validated::UserId;
use myctx_postgres_tests::{begin_role_tx, with_test_database};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

struct StoreFixture {
    ephemeral_admin_pool: PgPool,
    pools: DbPools,
    alice_id: UserId,
}

impl StoreFixture {
    async fn begin_vault_tx(&self) -> Result<Transaction<'_, Postgres>> {
        begin_role_tx(&self.ephemeral_admin_pool, "myctx_vault", self.alice_id).await
    }
}

async fn with_store(name: &str, run: impl AsyncFnOnce(&StoreFixture) -> Result<()>) -> Result<()> {
    with_test_database(name, async |db| {
        let proxy = PgPool::connect(&db.prepare().await?).await?;
        let alice_id = UserId::from_non_nil(Uuid::now_v7())?;
        sqlx::query("INSERT INTO context.users (id, username) VALUES ($1, 'alice')")
            .bind(alice_id.as_uuid())
            .execute(&db.admin)
            .await?;
        let env = StoreFixture {
            ephemeral_admin_pool: db.admin.clone(),
            pools: DbPools::from_pools(proxy.clone(), proxy.clone(), 30_000, 30_000),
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
    with_store("search_workload", workload::run).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn embedding_publication() -> Result<()> {
    with_store("embedding_publication", publication::publication).await
}
