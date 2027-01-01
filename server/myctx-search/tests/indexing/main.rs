//! PostgreSQL workload and worker tests. No application server is needed.
mod hybrid;
mod publication;
mod replacing;
mod workload;

use std::ops::AsyncFnOnce;

use anyhow::Result;
use myctx_caller::Caller;
use myctx_database::db::DbPools;
use myctx_database::records::sensitive::set_sensitive_in_tx;
use myctx_database::tx::UserTx;
use myctx_sealing::Keys;
use myctx_test_database::{isolated, new_data_key, store_blob};
use myctx_types::{EffectiveScopes, FILE_EXTRACTOR_VERSION, UserId};
use rstest::rstest;
use sqlx::PgPool;
use uuid::Uuid;

fn test_keys() -> Result<Keys> {
    Ok(new_data_key()?.1.into())
}

async fn protect(tx: &mut UserTx, record: Uuid, revision: i32) -> Result<()> {
    let records = [(record.try_into()?, Some(revision))].into();
    set_sensitive_in_tx(tx, &records, true, &test_keys()?)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok(())
}

/// Work for a person on a connection of the administrator, so that a test can go back to it with `RESET ROLE`.
async fn begin_as(admin: &PgPool, user: UserId, scopes: EffectiveScopes) -> Result<UserTx> {
    let timeout = std::time::Duration::from_secs(30);
    #[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
    let caller = Caller::new(user, scopes, "test");
    let pools = DbPools::from_pools(admin.clone(), admin.clone(), timeout, timeout);
    Ok(pools.begin_write_tx(&caller).await?)
}

struct StoreFixture {
    proxy_url: String,
    ephemeral_admin_pool: PgPool,
    pools: DbPools,
    alice_id: UserId,
}

impl StoreFixture {
    async fn begin_vault_tx(&self) -> Result<UserTx> {
        let scopes = EffectiveScopes::console_full().for_background();
        begin_as(&self.ephemeral_admin_pool, self.alice_id, scopes).await
    }

    async fn add_document(&self, title: &str, body: &str) -> Result<Uuid> {
        let mut tx = self.begin_vault_tx().await?;
        let id = sqlx::query_scalar(
            "SELECT context.add_record('document', context.acting_user(), $1, $2)",
        )
        .bind(title)
        .bind(body)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Add a file with the text of its first pages, as the worker reads them.
    async fn add_file(&self, name: &str, pages: &[&str]) -> Result<Uuid> {
        let contents = store_blob(&self.ephemeral_admin_pool, name).await?;
        let mut tx = self.begin_vault_tx().await?;
        let id: Uuid = sqlx::query_scalar(
            "SELECT context.add_record('file', context.acting_user(), $1, p_mime => 'application/pdf', p_checksum => $2)",
        )
        .bind(name)
        .bind(contents)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
             SELECT v.id, v.record_id, $2, p.number, p.body
             FROM context.record_versions v, unnest($3::text[]) WITH ORDINALITY p (body, number)
             WHERE v.record_id = $1",
        )
        .bind(id)
        .bind(FILE_EXTRACTOR_VERSION)
        .bind(pages)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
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
async fn embedding_publication() -> Result<()> {
    with_store(publication::publication).await
}

#[rstest]
#[case::local(true)]
#[case::outside(false)]
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn no_model_gets_sensitive_records(#[case] local: bool) -> Result<()> {
    with_store(async |env| publication::sensitive_records(env, local).await).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn an_edit_during_a_request_replaces_its_vectors() -> Result<()> {
    with_store(publication::edited_text).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_failure_of_the_model_is_counted_and_tried_again_later() -> Result<()> {
    with_store(publication::failing_model).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_long_text_is_indexed_in_steps() -> Result<()> {
    with_store(publication::long_text).await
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
