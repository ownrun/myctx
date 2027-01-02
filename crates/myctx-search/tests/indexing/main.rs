//! Tests of the workers and of the search with a real database. No application server is needed.
mod hybrid;
mod publication;

use std::ops::AsyncFnOnce;

use anyhow::Result;
use axum::http::StatusCode;
use myctx_database::access::rights::RecordsToChange;
use myctx_database::db::DbPools;
use myctx_database::records::sensitive::set_sensitive;
use myctx_database::{Caller, Database};
use myctx_test_database::{add_file, begin_role_tx, isolated, new_data_key};
use myctx_types::{EffectiveScopes, RecordKind, UserId};
use rstest::rstest;
use sqlx::PgPool;
use uuid::Uuid;

async fn protect(pools: &DbPools, user: UserId, record: Uuid, revision: i32) -> Result<()> {
    #[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
    let caller = Caller::new(user, EffectiveScopes::console_full(), "test");
    let database = Database::new(pools.clone(), new_data_key()?.1.into(), 3);
    let id = record.try_into()?;
    let records = RecordsToChange::new(&[id], [(id, revision)].into())?;
    set_sensitive(&database, &caller, &records, true).await?;
    Ok(())
}

struct StoreFixture {
    proxy_url: String,
    ephemeral_admin_pool: PgPool,
    pools: DbPools,
    alice_id: UserId,
}

impl StoreFixture {
    /// Make a record of Alice sensitive.
    async fn protect(&self, record: Uuid, revision: i32) -> Result<()> {
        protect(&self.pools, self.alice_id, record, revision).await
    }

    async fn add_document(&self, title: &str, body: &str) -> Result<Uuid> {
        let mut tx =
            begin_role_tx(&self.ephemeral_admin_pool, "myctx_request", self.alice_id).await?;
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

    async fn add_file(&self, name: &str, pages: &[&str]) -> Result<Uuid> {
        add_file(
            &self.ephemeral_admin_pool,
            self.alice_id.as_uuid(),
            name,
            pages,
        )
        .await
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

#[rstest]
#[case::person_opted_out(RecordKind::Document, "family", "DELETE FROM context.embedding_users")]
#[case::circle_opted_out(
    RecordKind::Document,
    "family",
    "DELETE FROM context.embedding_circles"
)]
#[case::access_lost(
    RecordKind::Document,
    "family",
    "UPDATE context.circle_members SET role = 'read' WHERE circle = 'family'"
)]
#[case::deleted(
    RecordKind::Document,
    "family",
    "UPDATE context.records SET deleted_at = now(), purge_at = now() + interval '1 day' WHERE title = 'Long'"
)]
#[case::person_opted_out_with_files(
    RecordKind::File,
    "alice",
    "DELETE FROM context.embedding_users"
)]
#[case::files_opted_out(
    RecordKind::File,
    "alice",
    "UPDATE context.embedding_users SET include_files = false"
)]
#[case::file_moved(
    RecordKind::File,
    "alice",
    "UPDATE context.records SET space = 'club' WHERE title = 'long.pdf'"
)]
#[case::circle_files_opted_out(
    RecordKind::File,
    "family",
    "UPDATE context.embedding_circles SET include_files = false"
)]
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn the_rest_of_a_text_is_not_sent_after(
    #[case] kind: RecordKind,
    #[case] space: &str,
    #[case] change: &'static str,
) -> Result<()> {
    with_store(async |env| publication::no_longer_allowed(env, kind, space, change).await).await
}

#[rstest]
#[case::down(StatusCode::SERVICE_UNAVAILABLE)]
// Some providers say this for a wrong token.
#[case::refuses_everything(StatusCode::BAD_REQUEST)]
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_failure_of_the_model_is_counted_and_tried_again_later(
    #[case] status: StatusCode,
) -> Result<()> {
    with_store(async |env| publication::failing_model(env, status).await).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_text_that_the_model_refuses_does_not_stop_the_others() -> Result<()> {
    with_store(publication::refused_text).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn the_parts_before_a_refused_one_keep_their_vectors() -> Result<()> {
    with_store(publication::refused_part).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_long_text_is_indexed_in_steps() -> Result<()> {
    with_store(publication::long_text).await
}
