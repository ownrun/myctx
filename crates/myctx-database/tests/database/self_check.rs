use anyhow::{Context as _, Result};
use myctx_database::self_check::refuse_unknown_caller;
use myctx_test_database::isolated;
use sqlx::Executor as _;

use crate::connect;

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
                 GRANT EXECUTE ON FUNCTION context.add_record(text, text, text) TO myctx_user",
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
