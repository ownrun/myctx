//! Two people change the same file at the same moment, or one changes it while the worker reads it.
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_test_database::{add_file, begin_role_tx, enroll_embeddings, isolated, until_blocked};
use myctx_types::FILE_EXTRACTOR_VERSION;
use sqlx::{Executor as _, PgConnection, PgPool};
use uuid::Uuid;

const TRASH: &str = "SELECT context.move_to_trash($1, $2, 30)";
const PROTECT: &str = "SELECT context.texts_to_convert(ARRAY[$1], ARRAY[$2], true)";
const REPLACE: &str =
    "SELECT context.replace_file($1, $2, 'application/pdf', NULL, 'paperless:doc/' || $2::integer)";

/// Run one statement about a file that the caller saw at this revision.
async fn act(
    conn: &mut PgConnection,
    statement: &'static str,
    file: Uuid,
    revision: i32,
) -> sqlx::Result<()> {
    sqlx::query(statement)
        .bind(file)
        .bind(revision)
        .execute(conn)
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn replacing_and_removing_a_file_wait_for_each_other() -> Result<()> {
    isolated(async |db| {
        let alice = db.create_user("alice").await?;
        replacing_and_removing(&db.admin, alice).await
    })
    .await
}

async fn replacing_and_removing(db: &PgPool, alice: Uuid) -> Result<()> {
    enroll_embeddings(db, alice).await?;
    // The second person decides about contents that nobody has shown them, so they get a conflict.
    for (first, second) in [
        (REPLACE, TRASH),
        (REPLACE, PROTECT),
        (REPLACE, REPLACE),
        (TRASH, REPLACE),
    ] {
        let file = add_file(db, alice, "plan.pdf", &["old page"]).await?;
        let mut saving = begin_role_tx(db, "myctx_request", alice).await?;
        act(&mut saving, first, file, 1).await?;
        let mut late = begin_role_tx(db, "myctx_request", alice).await?;
        let (committed, refused) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(db).await?;
                    saving.commit().await
                },
                act(&mut late, second, file, 1)
            )
        })
        .await
        .with_context(|| format!("{second} did not wait for {first}"))?;
        committed?;
        let error = refused
            .err()
            .with_context(|| format!("{second} changed what nobody has seen"))?;
        let code = error.as_database_error().and_then(|e| e.code());
        let expected = if first == TRASH { "42501" } else { "23514" };
        assert_eq!(
            code.as_deref(),
            Some(expected),
            "{first}, {second}: {error}"
        );
    }

    // The text of the old contents comes too late.
    let file = add_file(db, alice, "text.pdf", &[]).await?;
    let version =
        "SELECT id FROM context.record_versions WHERE record_id = $1 AND replaced_at IS NULL";
    let old: Uuid = sqlx::query_scalar(version).bind(file).fetch_one(db).await?;
    let mut saving = begin_role_tx(db, "myctx_request", alice).await?;
    act(&mut saving, REPLACE, file, 1).await?;
    let mut reading = begin_role_tx(db, "myctx_request", alice).await?;
    let (committed, inserted) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                until_blocked(db).await?;
                saving.commit().await
            },
            sqlx::query(
                "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
                 VALUES ($1, $2, $3, 1, 'old text')",
            )
            .bind(old)
            .bind(file)
            .bind(FILE_EXTRACTOR_VERSION)
            .execute(&mut *reading)
        )
    })
    .await
    .context("the save and the late text did not finish")?;
    committed?;
    let error = inserted
        .err()
        .context("the text of replaced contents was accepted")?;
    let code = error.as_database_error().and_then(|error| error.code());
    assert_eq!(code.as_deref(), Some("23514"), "{error}");
    reading.rollback().await?;
    let pages: i64 =
        sqlx::query_scalar("SELECT count(*) FROM context.record_pages WHERE record_id = $1")
            .bind(file)
            .fetch_one(db)
            .await?;
    assert_eq!(pages, 0, "the text of replaced contents was saved");

    // The worker locks the record and then its job, like a save. In another order, the two could wait for each other.
    let model = "compatible/v1/3/replacing";
    let ticket: Uuid = sqlx::query_scalar(
        "WITH state AS (
           INSERT INTO context.embedding_queue_state (profile, model, protected, extractors) VALUES ('default', $2, true, '{1}')
         )
         UPDATE context.embedding_work SET lease = gen_random_uuid(), writer = $3, ready_at = 'infinity'
         WHERE record_id = $1 RETURNING lease",
    )
    .bind(file)
    .bind(model)
    .bind(alice)
    .fetch_one(db)
    .await?;
    let mut worker = begin_role_tx(db, "myctx_request", alice).await?;
    worker
        .execute("SET LOCAL myctx.actor = 'embedding-worker'")
        .await?;
    sqlx::query("SELECT FROM context.records WHERE id = $1 FOR SHARE")
        .bind(file)
        .execute(&mut *worker)
        .await?;
    let mut saving = begin_role_tx(db, "myctx_request", alice).await?;
    let publish = async {
        let locked: bool = sqlx::query_scalar("SELECT context.lock_embedding_claim($1, $2, $3)")
            .bind(ticket)
            .bind(file)
            .bind(model)
            .fetch_one(&mut *worker)
            .await?;
        assert!(locked);
        until_blocked(db).await?;
        worker.commit().await
    };
    let (published, saved) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(publish, act(&mut saving, REPLACE, file, 2))
    })
    .await
    .context("the worker and a save waited for each other")?;
    published?;
    saved?;
    saving.commit().await?;
    let lease: Option<Uuid> =
        sqlx::query_scalar("SELECT lease FROM context.embedding_work WHERE record_id = $1")
            .bind(file)
            .fetch_one(db)
            .await?;
    assert_eq!(lease, None, "the new contents need new vectors");
    Ok(())
}
