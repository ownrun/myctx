use std::time::Duration;

use anyhow::{Context, Result};
use myctx_database::records::files::text::{FileText, save_text};
use myctx_test_database::{begin_role_tx, isolated, until_blocked};
use myctx_types::{RecordUuid, UserId, VersionUuid};
use sqlx::types::Uuid;

use crate::{connect, in_console};

/// The worker for texts reads a file, and somebody replaces it before the text is saved.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_text_of_a_replaced_file_is_not_saved() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        sqlx::raw_sql(
            "SELECT context.add_blob(repeat(c, 64), 6, 'blob:sha256/' || repeat(c, 64)) FROM unnest(ARRAY['a', 'b']) c;
             SELECT context.add_record('file', 'ana', 'scan.txt', p_mime => 'text/plain', p_checksum => repeat('a', 64))",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let (version, file): (Uuid, Uuid) =
            sqlx::query_as("SELECT id, record_id FROM context.record_versions")
                .fetch_one(&db.admin)
                .await?;
        let text = FileText {
            version: VersionUuid::from_non_nil(version)?,
            file: RecordUuid::from_non_nil(file)?,
            mime_type: "text/plain".into(),
            text: "Sheds".into(),
        };

        let mut replace = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        sqlx::query("SELECT context.replace_file($1, 1, 'text/plain', repeat('b', 64))")
            .bind(file)
            .execute(&mut *replace)
            .await?;
        let person = in_console(UserId::from_non_nil(ana)?);
        let save = pools.with_write_tx(&person, move |tx| {
            Box::pin(async move { save_text(tx, false, &text).await })
        });
        let (replaced, saved) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    replace.commit().await
                },
                save
            )
        })
        .await
        .context("the text never waited for the lock of the file")?;
        replaced?;
        assert!(!saved?);
        Ok(())
    })
    .await
}
