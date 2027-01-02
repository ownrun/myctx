use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_database::db::DbPools;
use myctx_database::self_check::{refuse_unknown_caller, require_server_login};
use myctx_test_database::isolated;
use sqlx::postgres::PgConnectOptions;
use sqlx::{Executor as _, PgPool};

use crate::connect;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_server_requires_both_its_login_and_its_role() -> Result<()> {
    isolated(async |db| {
        let server: PgConnectOptions = db.prepare().await?.parse()?;
        let admin = (*db.admin.connect_options()).clone();
        let check = async |options: PgConnectOptions| -> Result<()> {
            let pool = PgPool::connect_with(options).await?;
            let time = Duration::from_secs(5);
            let pools = DbPools::from_pools(pool.clone(), pool, time, time);
            require_server_login(&pools).await
        };
        check(server.clone()).await?;
        for (login, role) in [(admin, "myctx_runtime"), (server, "myctx_request")] {
            let error = check(login.options([("role", role)]))
                .await
                .err()
                .with_context(|| format!("accepted a change to {role}"))?;
            assert!(
                error
                    .to_string()
                    .contains("must log in to the database as myctx_runtime"),
                "{error:#}"
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_request_without_a_person_must_not_write() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        // One that lets everybody write.
        db.admin
            .execute(
                "ALTER FUNCTION context.add_record RENAME TO real_add_record;
                 CREATE FUNCTION context.add_record(text, text, text) RETURNS uuid LANGUAGE sql AS 'SELECT uuidv7()';
                 GRANT EXECUTE ON FUNCTION context.add_record(text, text, text) TO myctx_request",
            )
            .await?;
        let refused = refuse_unknown_caller(&pools)
            .await
            .err()
            .context("anybody can write")?;
        assert!(
            format!("{refused:#}").contains("can write: SELECT context.add_record('document'"),
            "{refused:#}"
        );
        // An attempt that fails for another reason shows nothing.
        db.admin
            .execute(
                "CREATE OR REPLACE FUNCTION context.add_record(text, text, text) RETURNS uuid LANGUAGE plpgsql
                 AS 'BEGIN RAISE EXCEPTION ''broken''; END'",
            )
            .await?;
        let refused = refuse_unknown_caller(&pools)
            .await
            .err()
            .context("nobody knows who can write")?;
        assert!(format!("{refused:#}").contains("broken"), "{refused:#}");
        Ok(())
    })
    .await
}
