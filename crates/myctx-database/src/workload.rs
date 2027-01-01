//! Count the work of a query in the transaction of a person, with many records. Wall time is diagnostic only.
use std::ops::AsyncFnOnce;
use std::time::Duration;

use anyhow::Result;
use myctx_test_database::{isolated, store_blob};
use myctx_types::{EffectiveScopes, FILE_EXTRACTOR_VERSION, UserId};
use sqlx::{Executor as _, PgPool};

use crate::Caller;
use crate::db::DbPools;
use crate::tx::UserTx;

/// So many documents, and as many files.
pub(crate) const DOCUMENTS: i32 = 2048;

pub(crate) const MODEL: &str = "compatible/v1/3/workload";

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
pub(crate) fn caller(user: UserId, scopes: EffectiveScopes, actor: &str) -> Caller {
    Caller::new(user, scopes, actor)
}

/// Work for a person on a connection of the administrator, so that a test can go back to it with `RESET ROLE`.
pub(crate) async fn begin_as(
    admin: &PgPool,
    user: UserId,
    scopes: EffectiveScopes,
) -> Result<UserTx> {
    let timeout = Duration::from_secs(30);
    let pools = DbPools::from_pools(admin.clone(), admin.clone(), timeout, timeout);
    Ok(pools.begin_write_tx(&caller(user, scopes, "test")).await?)
}

pub(crate) struct StoreFixture {
    pub(crate) ephemeral_admin_pool: PgPool,
    pub(crate) pools: DbPools,
    pub(crate) alice_id: UserId,
}

impl StoreFixture {
    pub(crate) async fn begin_vault_tx(&self) -> Result<UserTx> {
        let scopes = EffectiveScopes::console_full().for_background();
        begin_as(&self.ephemeral_admin_pool, self.alice_id, scopes).await
    }
}

pub(crate) async fn with_store(run: impl AsyncFnOnce(&StoreFixture) -> Result<()>) -> Result<()> {
    isolated(async |db| {
        let timeout = Duration::from_secs(30);
        let env = StoreFixture {
            pools: DbPools::from_pools(db.admin.clone(), db.admin.clone(), timeout, timeout),
            ephemeral_admin_pool: db.admin.clone(),
            alice_id: UserId::from_non_nil(db.create_user("alice").await?)?,
        };
        run(&env).await
    })
    .await
}

/// The same with [`DOCUMENTS`] documents and files.
pub(crate) async fn with_many_records(
    run: impl AsyncFnOnce(&StoreFixture) -> Result<()>,
) -> Result<()> {
    with_store(async |env| {
        add_many_records(env).await?;
        run(env).await
    })
    .await
}

async fn add_many_records(env: &StoreFixture) -> Result<()> {
    let contents = store_blob(&env.ephemeral_admin_pool, "abcdefgh").await?;
    let mut tx = env.begin_vault_tx().await?;
    // PostgreSQL plans for the empty tables, and would then read them completely for each record.
    tx.execute("SET LOCAL enable_seqscan = off").await?;
    sqlx::query(
        "SELECT context.add_record('document',context.acting_user(),'Review '||n,'abcdefgh',
                p_tags=>CASE WHEN n=2 THEN ARRAY['needle'] ELSE '{}'::text[] END,
                p_prefix=>'House/Room '||n%20),
                context.add_record('file',context.acting_user(),'Scan '||n,
                p_mime=>'application/pdf',p_checksum=>$2,p_prefix=>'House/Room '||n%20)
         FROM generate_series(1,$1) n",
    )
    .bind(DOCUMENTS)
    .bind(contents)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
         SELECT v.id,v.record_id,$1,p,'zircon page '||p
         FROM context.record_versions v CROSS JOIN generate_series(1,2) p WHERE v.kind='file'",
    )
    .bind(FILE_EXTRACTOR_VERSION)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    env.ephemeral_admin_pool.execute("ANALYZE").await?;
    Ok(())
}

/// How often the policies looked up the access to single records, and to all of them at once.
pub(crate) async fn checks(conn: &mut sqlx::PgConnection) -> Result<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT coalesce(pg_stat_get_xact_function_calls('context._record_access_for_user(uuid,uuid)'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls('context.my_records()'::regprocedure),0)",
    )
    .fetch_one(conn)
    .await?)
}
