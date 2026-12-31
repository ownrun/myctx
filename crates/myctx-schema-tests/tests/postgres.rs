//! SQL contracts on a disposable PostgreSQL 18 service without pgvector.
#![expect(
    clippy::disallowed_types,
    reason = "the tests of the database switch between all roles"
)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_admin::database::DatabaseUrl;
use myctx_schema_tests::{
    TestDatabase, allow_temporary_objects, begin_role_tx, describe, exclusive, irreversible,
    isolated, replace_db_and_creds,
};
use percent_encoding::percent_decode_str;
use rstest::rstest;
use sqlx::migrate::Migration;
use sqlx::{Connection, Executor, PgConnection};
use url::Url;
use uuid::Uuid;

#[tokio::test]
async fn error_drops_test_database() -> Result<()> {
    let mut name = String::new();
    let outcome = exclusive(async |db| {
        name.clone_from(&db.name);
        Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into())
    })
    .await;
    let Err(error) = outcome else {
        anyhow::bail!("the fixture discarded the test error");
    };
    assert_eq!(
        error.downcast::<std::io::Error>()?.kind(),
        std::io::ErrorKind::Interrupted
    );
    assert!(!name.is_empty());
    let mut conn = maintenance().await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)")
            .bind(name)
            .fetch_one(&mut conn)
            .await?;
    assert!(!exists);
    Ok(())
}

async fn maintenance() -> Result<PgConnection> {
    let url = replace_db_and_creds(&env::var("MYCTX_TEST_ADMIN_URL")?, None, None, "postgres")?;
    Ok(PgConnection::connect(&url).await?)
}

#[tokio::test]
async fn cleanup_failure_preserves_test_error() -> Result<()> {
    let result = exclusive(async |db| {
        // Dropping the database here forces the fixture's own DROP to fail.
        db.admin.close().await;
        maintenance()
            .await?
            .execute(sqlx::AssertSqlSafe(format!("DROP DATABASE {}", db.name)))
            .await?;
        anyhow::bail!("original test error")
    })
    .await;
    let error = result.err().context("expected test and cleanup errors")?;
    assert_eq!(error.root_cause().to_string(), "original test error");
    assert!(error.to_string().contains("dropping test database"));
    Ok(())
}

/// `rules/05_sharing.sql` has its tests in `rules/05_sharing.tests/`.
#[rstest]
fn rules_have_tests(#[files("../myctx-schema/sql/rules/*.sql")] rules: PathBuf) -> Result<()> {
    if rules.ends_with("00_reset.sql") {
        return Ok(());
    }
    let folder = rules.with_extension("tests");
    let tests = fs::read_dir(&folder).with_context(|| format!("reading {}", folder.display()))?;
    anyhow::ensure!(tests.count() > 0, "{} is empty", folder.display());
    Ok(())
}

#[tokio::test]
async fn runtime_roles_cannot_create_temporary_objects() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        // A temporary type can shadow a built-in one inside a SECURITY DEFINER function
        // and run its CHECK as the owner.
        let temporary: bool = sqlx::query_scalar(
            "SELECT bool_or(has_database_privilege(r, current_database(), 'TEMP'))
             FROM unnest(ARRAY['myctx_mcp', 'myctx_user']) r",
        )
        .fetch_one(&db.admin)
        .await?;
        anyhow::ensure!(!temporary, "a runtime role can create temporary objects");
        Ok(())
    })
    .await
}

#[rstest]
#[tokio::test]
async fn sql(#[files("../myctx-schema/sql/*/*.tests/*.sql")] file: PathBuf) -> Result<()> {
    let tested = file
        .parent()
        .context("tests are in a folder")?
        .with_extension("sql");
    anyhow::ensure!(tested.is_file(), "{} does not exist", tested.display());

    isolated(async |db| {
        db.prepare().await?;
        allow_temporary_objects(&db.admin).await?;

        let url = Url::parse(&env::var("MYCTX_TEST_ADMIN_URL")?)?;
        let output = Command::new("psql")
            .env_clear()
            .env("PATH", env::var_os("PATH").context("PATH")?)
            .env("PGHOST", url.host_str().context("expected a TCP host")?)
            .env("PGPORT", url.port().unwrap_or(5432).to_string())
            .env(
                "PGUSER",
                percent_decode_str(url.username()).decode_utf8()?.as_ref(),
            )
            .env(
                "PGPASSWORD",
                percent_decode_str(url.password().unwrap_or_default())
                    .decode_utf8()?
                    .as_ref(),
            )
            .env("PGDATABASE", &db.name)
            // Most suites use ordinary scopes without an assistant.
            .env("PGOPTIONS", "-c myctx.caller=background")
            .args(["-X", "-v", "ON_ERROR_STOP=1", "-f"])
            .arg(&file)
            .output()
            .context("running psql")?;
        anyhow::ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    })
    .await
}

async fn until_blocked(admin: &sqlx::PgPool) -> sqlx::Result<()> {
    while !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM pg_stat_activity
         WHERE datname = current_database()
           AND (cardinality(pg_blocking_pids(pid)) > 0 OR wait_event = 'PgSleep'))",
    )
    .fetch_one(admin)
    .await?
    {}
    Ok(())
}

async fn commit_once_blocked(
    admin: &sqlx::PgPool,
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
) -> sqlx::Result<()> {
    until_blocked(admin).await?;
    tx.commit().await
}

// The RLS check of an insert that waits for the document lock still sees the old owner.
#[tokio::test]
async fn former_owner_cannot_regain_a_moved_document() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let ben = db.create_user("ben").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        tx.execute("INSERT INTO context.circles (name) VALUES ('trip'), ('other')")
            .await?;
        tx.commit().await?;

        for regain in [
            "INSERT INTO context.record_members (record_id, user_id, role)
             VALUES ($1, context.acting_user_id(), 'read')",
            "INSERT INTO context.record_circles (record_id, circle, access)
             VALUES ($1, 'other', 'read')",
        ] {
            let mut tx = begin_role_tx(&db.admin, "myctx_user", ben).await?;
            let doc: Uuid =
                sqlx::query_scalar("SELECT context.add_record('document', 'trip', 'Planted')")
                    .fetch_one(&mut *tx)
                    .await?;
            sqlx::query(
                "INSERT INTO context.record_members (record_id, user_id, role)
                 VALUES ($1, $2, 'owner')",
            )
            .bind(doc)
            .bind(ana)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            let mut leave = begin_role_tx(&db.admin, "myctx_user", ben).await?;
            for step in [
                "DELETE FROM context.record_members
                 WHERE record_id = $1 AND user_id = context.acting_user_id()",
                "DELETE FROM context.record_circles WHERE record_id = $1",
            ] {
                sqlx::query(step).bind(doc).execute(&mut *leave).await?;
            }

            let mut back = begin_role_tx(&db.admin, "myctx_user", ben).await?;
            let (committed, regained) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    commit_once_blocked(&db.admin, leave),
                    sqlx::query(regain).bind(doc).execute(&mut *back)
                )
            })
            .await
            .context("the insert never waited for the document lock")?;
            committed?;
            let error = regained.err().context("a former owner regained access")?;
            anyhow::ensure!(
                error.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"),
                "unexpected refusal: {error}"
            );
            back.rollback().await?;

            let space: String =
                sqlx::query_scalar("SELECT space FROM context.records WHERE id = $1")
                    .bind(doc)
                    .fetch_one(&db.admin)
                    .await?;
            assert_eq!(space, "ana");
        }
        Ok(())
    })
    .await
}

// A rename must carry over a key that someone else is setting on one of the user's documents.
#[tokio::test]
async fn a_rename_waits_for_an_open_key() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let ben = db.create_user("ben").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let doc: Uuid = sqlx::query_scalar("SELECT context.add_record('document', 'ana', 'Plan')")
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO context.record_members (record_id, user_id, role)
             VALUES ($1, $2, 'write')",
        )
        .bind(doc)
        .bind(ben)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut key = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        sqlx::query("SELECT context.set_record_key($1, 'plan')")
            .bind(doc)
            .execute(&mut *key)
            .await?;
        let (set, renamed) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, key),
                db.admin
                    .execute("UPDATE context.users SET username = 'anna' WHERE username = 'ana'")
            )
        })
        .await
        .context("the rename never waited for the key")?;
        set?;
        renamed?;
        let kept: (String, bool) =
            sqlx::query_as("SELECT space, current FROM context.record_keys WHERE record_id = $1")
                .bind(doc)
                .fetch_one(&db.admin)
                .await?;
        assert_eq!(kept, ("anna".to_string(), true));
        Ok(())
    })
    .await
}

// Two documents get one key at the same time. The first save keeps it, and the second one is refused.
#[tokio::test]
async fn a_key_set_twice_at_once_stays_with_the_first_document() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        // Both saves also take the key away from the deleted document.
        let docs: Vec<Uuid> = sqlx::query_scalar(
            "SELECT context.add_record('document', 'ana', title) FROM unnest('{Deleted,First,Second}'::text[]) title",
        )
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("SELECT context.set_record_key($1, 'plan'), context.move_to_trash($1, 1, 30)")
            .bind(docs[0])
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        let set = "SELECT context.set_record_key($1, 'plan')";
        let mut first = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        sqlx::query(set).bind(docs[1]).execute(&mut *first).await?;
        let mut second = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (kept, refused) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, first),
                sqlx::query(set).bind(docs[2]).execute(&mut *second)
            )
        })
        .await
        .context("the second save never waited for the first one")?;
        kept?;
        let refused = refused.err().context("the second save got the key too")?;
        let refused = refused
            .as_database_error()
            .and_then(|err| err.try_downcast_ref::<sqlx::postgres::PgDatabaseError>())
            .context("not refused by PostgreSQL")?;
        // The unique index alone would refuse it without this detail.
        assert_eq!((refused.code(), refused.detail()), ("23505", Some("document_key_in_use")));
        second.rollback().await?;
        let with_key: Vec<Uuid> = sqlx::query_scalar("SELECT record_id FROM context.record_keys")
            .fetch_all(&db.admin)
            .await?;
        assert_eq!(with_key, [docs[1]]);
        Ok(())
    })
    .await
}

// A move ends the keys it can see. A key set meanwhile must not stay on the old space.
#[tokio::test]
async fn a_key_waits_for_an_open_move() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("INSERT INTO context.circles (name) VALUES ('trip')")
            .await?;
        let doc: Uuid = sqlx::query_scalar("SELECT context.add_record('document', 'ana', 'Plan')")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;

        let mut leave = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        sqlx::query("UPDATE context.records SET space = 'trip' WHERE id = $1")
            .bind(doc)
            .execute(&mut *leave)
            .await?;
        let mut key = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (moved, set) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, leave),
                sqlx::query("SELECT context.set_record_key($1, 'plan')")
                    .bind(doc)
                    .execute(&mut *key)
            )
        })
        .await
        .context("the key never waited for the move")?;
        moved?;
        set?;
        key.commit().await?;
        let space: String =
            sqlx::query_scalar("SELECT space FROM context.record_keys WHERE record_id = $1")
                .bind(doc)
                .fetch_one(&db.admin)
                .await?;
        assert_eq!(space, "trip");
        Ok(())
    })
    .await
}

const NOTE_AND_FILE_WITH_PAGE: &str = r#"
    SELECT context.add_record('document', 'ana', 'Garage');
    SELECT context.add_blob(repeat('a', 64), 6, 'blob:sha256/' || repeat('a', 64));
    SELECT context.add_record('file', 'ana', 'scan.pdf', p_mime => 'application/pdf', p_checksum => repeat('a', 64));
    INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
        SELECT id, record_id, 1, 1, 'Sheds' FROM context.record_versions WHERE kind = 'file'"#;

// Text saved during a language change must be split for the new languages.
#[tokio::test]
async fn a_save_waits_for_a_language_change() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(NOTE_AND_FILE_WITH_PAGE).await?;
        tx.commit().await?;
        for (save, stemmed) in [
            (
                "SELECT context.add_record('document', 'ana', 'Sheds')",
                "SELECT t.terms @@ 'shed' AND n.terms @@ 'shed'
                 FROM context.records r JOIN context.record_words t ON t.record_id = r.id
                 JOIN context.record_titles n ON n.record_id = r.id WHERE r.title = 'Sheds'",
            ),
            (
                "SELECT context.save_record(id, 1, NULL, NULL, p_body => 'Garages')
                 FROM context.records WHERE title = 'Garage'",
                "SELECT w.terms @@ 'garag' FROM context.record_words w JOIN context.record_texts USING (record_id) WHERE body = 'Garages'",
            ),
            (
                "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
                 SELECT id, record_id, 1, 2, 'Sheds' FROM context.record_versions WHERE kind = 'file'",
                "SELECT terms @@ 'shed' FROM context.record_pages WHERE page_no = 2",
            ),
        ] {
            db.admin
                .execute("SELECT context.search_set_languages('{}')")
                .await?;
            let mut change = db.admin.begin().await?;
            change
                .execute("SELECT context.search_set_languages('{english}')")
                .await?;
            let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            let (changed, saved) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(commit_once_blocked(&db.admin, change), tx.execute(save))
            })
            .await
            .with_context(|| format!("never waited for the language change: {save}"))?;
            changed?;
            saved?;
            tx.commit().await?;
            assert!(
                sqlx::query_scalar::<_, bool>(stemmed)
                    .fetch_one(&db.admin)
                    .await?,
                "{save}"
            );
        }
        Ok(())
    })
    .await
}

/// Two text files of an enrolled person, by ID, in the archive. Their jobs wait.
async fn two_archived_files(db: &TestDatabase) -> Result<Vec<Uuid>> {
    db.prepare().await?;
    let ana = db.create_user("ana").await?;
    sqlx::query("INSERT INTO context.embedding_users (user_id, include_files) VALUES ($1, true)")
        .bind(ana)
        .execute(&db.admin)
        .await?;
    let text = myctx_schema_tests::store_blob(&db.admin, "words").await?;
    let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
    sqlx::query(
        "SELECT context.add_record('file', 'ana', name, p_mime => 'text/plain', p_checksum => $1)
         FROM unnest('{one.txt,two.txt}'::text[]) name",
    )
    .bind(text)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    db.admin
        .execute(
            "UPDATE context.records SET archived_at = now();
             UPDATE context.file_text_work SET ready_at = 'infinity'",
        )
        .await?;
    Ok(
        sqlx::query_scalar("SELECT record_id FROM context.file_text_work ORDER BY record_id")
            .fetch_all(&db.admin)
            .await?,
    )
}

const CHANGE_OF_ACCESS: &str = "UPDATE context.embedding_users SET include_files = true";

#[tokio::test]
async fn a_change_of_access_skips_a_job_that_somebody_has() -> Result<()> {
    isolated(async |db| {
        let files = two_archived_files(db).await?;
        let mut other = db.admin.begin().await?;
        sqlx::query("SELECT FROM context.file_text_work WHERE record_id = $1 FOR UPDATE")
            .bind(files[0])
            .execute(&mut *other)
            .await?;
        let mut change = db.admin.begin().await?;
        change.execute("SET LOCAL lock_timeout = '200ms'").await?;
        change.execute(CHANGE_OF_ACCESS).await?;
        change.commit().await?;
        other.rollback().await?;
        let due: Vec<Uuid> = sqlx::query_scalar(
            "SELECT record_id FROM context.file_text_work WHERE ready_at <= clock_timestamp()",
        )
        .fetch_all(&db.admin)
        .await?;
        assert_eq!(due, files[1..]);
        Ok(())
    })
    .await
}

// The save takes both kinds of jobs for each file in turn. A change of access that takes those for texts before those
// for vectors would have the second file's when it waits for the first one's.
#[tokio::test]
async fn a_change_of_access_and_a_save_of_two_files_both_finish() -> Result<()> {
    isolated(async |db| {
        let files = two_archived_files(db).await?;
        let restore = "UPDATE context.records SET archived_at = NULL WHERE id = $1";
        let mut save = db.admin.begin().await?;
        sqlx::query(restore)
            .bind(files[0])
            .execute(&mut *save)
            .await?;
        let (saved, changed) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    sqlx::query(restore)
                        .bind(files[1])
                        .execute(&mut *save)
                        .await?;
                    save.commit().await
                },
                db.admin.execute(CHANGE_OF_ACCESS)
            )
        })
        .await
        .context("never waited for the save")?;
        saved.context("the save")?;
        changed.context("the change of access")?;
        Ok(())
    })
    .await
}

// A save can lock any of these first. A language change must wait for it without holding a
// lock that the save still needs, or the two deadlock.
#[tokio::test]
async fn a_language_change_waits_for_an_open_save() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        sqlx::query("INSERT INTO context.embedding_users (user_id) VALUES ($1)")
            .bind(ana)
            .execute(&db.admin)
            .await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(NOTE_AND_FILE_WITH_PAGE).await?;
        tx.commit().await?;
        for first in [
            "SELECT FROM context.records WHERE kind = 'document' FOR NO KEY UPDATE",
            "SELECT FROM context.record_versions WHERE kind = 'file' FOR SHARE",
            "SELECT FROM context.record_pages FOR UPDATE",
            "UPDATE context.embedding_work SET ready_at = now() WHERE record_id = (SELECT min(record_id::text)::uuid FROM context.embedding_work)",
        ] {
            let mut save = db.admin.begin().await?;
            let locked = save.execute(first).await?.rows_affected();
            assert_eq!(locked, 1, "{first}");
            let mut change = db.admin.begin().await?;
            change.execute("SET LOCAL lock_timeout = '200ms'").await?;
            let error = tokio::time::timeout(
                Duration::from_secs(10),
                change.execute("SELECT context.search_set_languages('{}')"),
            )
            .await
            .with_context(|| format!("ignored lock_timeout after {first}"))?
            .err()
            .with_context(|| format!("did not wait after {first}"))?;
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("55P03"),
                "{first}"
            );
            change.rollback().await?;

            let (saved, changed) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    async {
                        until_blocked(&db.admin).await?;
                        save.execute("SELECT FROM context.records FOR NO KEY UPDATE")
                            .await?;
                        save.commit().await
                    },
                    db.admin
                        .execute("SELECT context.search_set_languages('{english}')")
                )
            })
            .await
            .with_context(|| format!("never finished after {first}"))?;
            saved.with_context(|| format!("saving after {first}"))?;
            changed.with_context(|| format!("changing the languages after {first}"))?;
        }
        Ok(())
    })
    .await
}

// A record can become sensitive while a worker stores vectors of an outside model. Whichever is
// first, no vector may be left, and the two must take their locks in the same order.
#[tokio::test]
async fn no_vector_survives_a_record_that_becomes_sensitive() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        sqlx::query("INSERT INTO context.embedding_users (user_id, include_files) VALUES ($1, true)")
            .bind(ana)
            .execute(&db.admin)
            .await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(NOTE_AND_FILE_WITH_PAGE).await?;
        tx.commit().await?;
        db.admin
            .execute(
                "INSERT INTO context.embedding_queue_state (profile, model, protected, extractors)
                     VALUES ('default', 'compatible/v1/2/m', false, '{1}');
                 -- The lease of each job is the ID of its record.
                 UPDATE context.embedding_work SET lease = record_id, ready_at = 'infinity',
                     writer = (SELECT id FROM context.users)",
            )
            .await?;
        const WORKER: &str = "SET LOCAL myctx.scopes = 'console:full';
            SET LOCAL myctx.actor = 'embedding-worker'";
        for (kind, page, lock) in [
            (
                "document",
                0,
                "context.lock_embedding_claim(r.id, r.id, 'compatible/v1/2/m')",
            ),
            (
                "file",
                1,
                "context.lock_embedding_page(r.id, v.id, 1, 1)",
            ),
        ] {
            let find = format!(
                "FROM context.records r JOIN context.record_versions v ON v.record_id = r.id
                 WHERE r.kind = '{kind}'"
            );
            let lock = format!("SELECT {lock} {find}");
            let store = format!(
                "INSERT INTO context.record_chunks
                     (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
                 SELECT v.id, r.id, 'compatible/v1/2/m', {page}, {page}, 0, 0, 0, '{{1,0}}' {find}"
            );
            let set_sensitive = |on: bool| {
                set_sensitive(&format!("kind = '{kind}'"), on)
            };

            // The worker is first.
            let mut worker = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            worker.execute(WORKER).await?;
            let locked: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(lock))
                .fetch_one(&mut *worker)
                .await?;
            anyhow::ensure!(locked, "the worker did not get the {kind}");
            let mut save = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            save.execute(WORKER).await?;
            let (stored, saved) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    async {
                        until_blocked(&db.admin).await?;
                        let stored = worker.execute(sqlx::AssertSqlSafe(store.clone())).await?;
                        worker.commit().await?;
                        Ok::<_, sqlx::Error>(stored.rows_affected())
                    },
                    save.execute(sqlx::AssertSqlSafe(set_sensitive(true)))
                )
            })
            .await
            .with_context(|| format!("saving the {kind} never waited for the worker"))?;
            assert_eq!(stored?, 1, "{kind}");
            saved?;
            save.commit().await?;
            let left: i64 = sqlx::query_scalar("SELECT count(*) FROM context.record_chunks")
                .fetch_one(&db.admin)
                .await?;
            assert_eq!(left, 0, "{kind}");

            // The save is first.
            let mut reset = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            reset.execute(WORKER).await?;
            reset
                .execute(sqlx::AssertSqlSafe(set_sensitive(false)))
                .await?;
            reset.commit().await?;
            let mut save = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            save.execute(WORKER).await?;
            save.execute(sqlx::AssertSqlSafe(set_sensitive(true)))
                .await?;
            let mut worker = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            worker.execute(WORKER).await?;
            let (saved, stored) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    commit_once_blocked(&db.admin, save),
                    worker.execute(sqlx::AssertSqlSafe(store))
                )
            })
            .await
            .with_context(|| format!("the worker never waited for the save of the {kind}"))?;
            saved?;
            assert_eq!(stored?.rows_affected(), 0, "{kind}");
            worker.commit().await?;
        }
        Ok(())
    })
    .await
}

// The text of a page belongs to one version. If the file changes meanwhile, the text must not stay.
#[tokio::test]
async fn a_page_waits_for_an_open_replacement() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(NOTE_AND_FILE_WITH_PAGE).await?;
        tx.commit().await?;

        let mut replace = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        replace
            .execute(
                "SELECT context.replace_file(id, 1, 'text/plain', repeat('a', 64))
                 FROM context.records WHERE kind = 'file'",
            )
            .await?;
        let mut page = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (replaced, saved) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, replace),
                page.execute(
                    "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
                     SELECT id, record_id, 1, 2, 'Late' FROM context.record_versions WHERE kind = 'file'"
                )
            )
        })
        .await
        .context("the page never waited for the replacement")?;
        replaced?;
        let error = saved.err().context("saved a page of an old version")?;
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("23514"),
            "{error}"
        );
        Ok(())
    })
    .await
}

// Each upload changes the document after it attached its file. The second one must wait before it locks
// anything that the first one still needs.
#[tokio::test]
async fn two_uploads_to_one_document_do_not_deadlock() -> Result<()> {
    const ATTACH: &str =
        "SELECT context.add_record('file', 'ana', 'scan.pdf', p_mime => 'application/pdf',
             p_checksum => repeat('a', 64), p_attach_to => id)
         FROM context.records WHERE title = 'Garage'";
    const SAVE: &str = "SELECT context.save_record(id, revision, NULL, NULL, p_body => body || '+')
         FROM context.records JOIN context.record_texts ON record_id = id WHERE title = 'Garage'";
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(NOTE_AND_FILE_WITH_PAGE).await?;
        tx.commit().await?;

        let mut first = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        first.execute(ATTACH).await?;
        let mut second = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (one, two) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    first.execute(SAVE).await?;
                    first.commit().await
                },
                async {
                    second.execute(ATTACH).await?;
                    second.execute(SAVE).await?;
                    second.commit().await
                }
            )
        })
        .await
        .context("the second upload never waited for the first")?;
        one?;
        two?;
        let result: (String, i64) = sqlx::query_as(
            "SELECT t.body, (SELECT count(*) FROM context.record_links l WHERE l.from_id = r.id)
             FROM context.records r JOIN context.record_texts t ON t.record_id = r.id WHERE r.title = 'Garage'",
        )
        .fetch_one(&db.admin)
        .await?;
        assert_eq!(result, ("++".to_string(), 2));
        Ok(())
    })
    .await
}

// An upload to a document counts the file and then the text. A new document counts them the other way round.
#[tokio::test]
async fn two_uploads_do_not_deadlock_on_the_quota() -> Result<()> {
    const ATTACH: &str = "SELECT context.add_record('file', context.acting_user(), 'scan.pdf',
             p_mime => 'application/pdf', p_checksum => repeat('b', 64), p_attach_to => id)
         FROM context.records WHERE title = 'Of ' || context.acting_user()";
    const SAVE: &str = "SELECT context.save_record(id, revision, NULL, NULL, p_body => 'New')
         FROM context.records WHERE title = 'Of ana'";
    const ADD: &str =
        "SELECT context.add_record('document', 'ben', 'Of ben', p_body => 'Some text')";
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let ben = db.create_user("ben").await?;
        db.admin
            .execute(
                "INSERT INTO context.blobs (sha256, size_bytes, uri) VALUES (repeat('b', 64), 5, 'store:local/v1/b')",
            )
            .await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("SELECT context.add_record('document', 'ana', 'Of ana')")
            .await?;
        tx.commit().await?;

        let mut first = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        first.execute(ATTACH).await?;
        let mut second = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        let (one, two) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    first.execute(SAVE).await?;
                    first.commit().await
                },
                async {
                    second.execute(ADD).await?;
                    second.execute(ATTACH).await?;
                    second.commit().await
                }
            )
        })
        .await
        .context("the second upload never waited for the first")?;
        one?;
        two?;
        let used: Vec<(String, i64)> = sqlx::query_as(
            "SELECT resource::text, used FROM context.quota_usage WHERE user_id IS NULL ORDER BY 1",
        )
        .fetch_all(&db.admin)
        .await?;
        // "Of ana" and "New", "Of ben" and "Some text", and twice "scan.pdf".
        assert_eq!(
            used,
            [
                ("content_bytes".to_string(), 40),
                ("documents".to_string(), 4),
                ("file_bytes".to_string(), 10)
            ]
        );
        Ok(())
    })
    .await
}

// A save queues the record for the vectors and counts its size. An upload that has counted before can queue any
// record without waiting for that save.
#[tokio::test]
async fn a_save_does_not_hold_a_job_while_it_waits_for_the_quota() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        db.admin
            .execute("INSERT INTO context.embedding_users (user_id, include_files) SELECT id, true FROM context.users WHERE username = 'ana'")
            .await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("SELECT context.add_record('document', 'ana', 'Garage')")
            .await?;
        tx.commit().await?;

        let mut upload = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        upload
            .execute("SELECT context.add_record('document', 'ana', 'Other')")
            .await?;
        upload.execute("RESET ROLE").await?;
        let mut save = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (queued, saved) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    let queued = upload
                        .execute("UPDATE context.embedding_work SET ready_at = now() WHERE record_id = (SELECT id FROM context.records WHERE title = 'Garage')")
                        .await?;
                    upload.commit().await?;
                    Ok::<_, sqlx::Error>(queued.rows_affected())
                },
                save.execute(
                    "SELECT context.save_record(id, revision, NULL, NULL, 'Garage and car') FROM context.records WHERE title = 'Garage'",
                )
            )
        })
        .await
        .context("the save never waited for the upload")?;
        assert_eq!(queued?, 1);
        saved?;
        save.commit().await?;
        Ok(())
    })
    .await
}

// The policies let a move that waited see the circle as it was before the wait.
#[tokio::test]
async fn a_document_cannot_move_to_a_circle_that_was_just_archived() -> Result<()> {
    const MOVE: &str = "UPDATE context.records SET space = 'trip' WHERE title = 'Plan'";
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("INSERT INTO context.circles (name) VALUES ('trip')")
            .await?;
        tx.execute("SELECT context.add_record('document', 'ana', 'Plan')")
            .await?;
        tx.commit().await?;

        let mut save = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        save.execute("SELECT context.save_record(id, revision, NULL, NULL, p_body => 'New') FROM context.records")
            .await?;
        let mut archive = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        archive
            .execute("UPDATE context.circles SET archived_at = now() WHERE name = 'trip'")
            .await?;
        let mut moved = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (saved, result) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    archive.commit().await?;
                    save.commit().await
                },
                moved.execute(MOVE)
            )
        })
        .await
        .context("the move never waited")?;
        saved?;
        let error = result.err().context("moved to an archived circle")?;
        anyhow::ensure!(
            error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"),
            "unexpected refusal: {error}"
        );
        moved.rollback().await?;

        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("UPDATE context.circles SET archived_at = NULL WHERE name = 'trip'")
            .await?;
        assert_eq!(tx.execute(MOVE).await?.rows_affected(), 1);
        tx.commit().await?;
        let shared: i64 = sqlx::query_scalar("SELECT count(*) FROM context.record_circles")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(shared, 1);
        Ok(())
    })
    .await
}

// An upload spends its link and then changes the document. Whoever deletes the document has to wait for both.
#[tokio::test]
async fn an_upload_and_the_trash_do_not_deadlock() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("SELECT context.add_record('document', 'ana', 'Garage')")
            .await?;
        tx.commit().await?;
        db.admin
            .execute(
                "INSERT INTO mcp.file_links (digest, kind, payload, owner_id, target_id, issued_at, expires_at, attempt, lease_until)
                 SELECT sha256('a'), 'upload', '{}', created_by, id, now(), now() + interval '1 hour',
                   '00000000-0000-4000-8000-000000000001', now() + interval '1 minute' FROM context.records",
            )
            .await?;

        let mut upload = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let spent: bool = sqlx::query_scalar(
            "SELECT context.spend_file_link(id, '00000000-0000-4000-8000-000000000001') FROM context.records",
        )
        .fetch_one(&mut *upload)
        .await?;
        assert!(spent);
        let mut trash = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (uploaded, deleted) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    upload
                        .execute(
                            "SELECT context.add_record('file', 'ana', 'scan.pdf', p_mime => 'application/pdf',
                                 p_uri => 'https://files.example/1', p_attach_to => id) FROM context.records",
                        )
                        .await?;
                    upload.commit().await
                },
                async {
                    trash
                        .execute(
                            "SELECT context.move_to_trash(id, revision, 30) FROM context.records WHERE title = 'Garage'",
                        )
                        .await?;
                    trash.commit().await
                }
            )
        })
        .await
        .context("deleting never waited for the upload")?;
        uploaded?;
        deleted?;
        let (files, links): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM context.record_links), (SELECT count(*) FROM mcp.file_links)",
        )
        .fetch_one(&db.admin)
        .await?;
        assert_eq!((files, links), (1, 0));
        Ok(())
    })
    .await
}

// An upload locks its contents and then the counters of the quota, so a new version with the same contents must take
// them in this order too.
#[rstest]
#[case::edit(
    "SELECT context.save_record(id, revision, NULL, NULL, p_title => 'A longer name.pdf') FROM context.records"
)]
#[case::replace(
    "SELECT context.replace_file(id, revision, 'application/pdf', repeat('a', 64), p_title => 'A longer name.pdf')
     FROM context.records"
)]
#[case::restore(
    "SELECT context.restore_version(r.id, r.revision, v.id)
     FROM context.records r JOIN context.record_versions v ON v.record_id = r.id AND v.version = 1"
)]
#[tokio::test]
async fn an_upload_and_a_version_with_the_same_contents_do_not_deadlock(
    #[case] save: &'static str,
) -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let ben = db.create_user("ben").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(
            "SELECT context.add_blob(repeat(x, 64), 5, 'store:local/v1/' || x) FROM unnest('{a,b}'::text[]) x;
             SELECT context.add_record('file', 'ana', 'scan.pdf', p_mime => 'application/pdf', p_checksum => repeat('a', 64));
             SELECT context.replace_file(id, revision, 'application/pdf', repeat('b', 64)) FROM context.records",
        )
        .await?;
        tx.commit().await?;

        let mut upload = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        upload
            .execute("SELECT context.add_blob(repeat(x, 64), 5, 'store:local/v1/new-' || x) FROM unnest('{a,b}'::text[]) x")
            .await?;
        let mut version = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (uploaded, saved) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    upload
                        .execute(
                            "SELECT context.add_record('file', 'ben', 'copy.pdf', p_mime => 'application/pdf',
                                 p_checksum => repeat('a', 64))",
                        )
                        .await?;
                    upload.commit().await
                },
                async {
                    version.execute(save).await?;
                    version.commit().await
                }
            )
        })
        .await
        .context("the new version never waited for the upload")?;
        uploaded?;
        saved?;
        Ok(())
    })
    .await
}

// An assistant shares an ordinary record at the moment when the person makes it sensitive.
#[tokio::test]
async fn an_assistant_cannot_share_a_record_that_becomes_sensitive() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        db.create_user("ben").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(
            "INSERT INTO context.circles (name) VALUES ('trip');
             SELECT context.add_record('document', 'ana', 'Locker')",
        )
        .await?;
        tx.commit().await?;
        db.admin
            .execute(
                "INSERT INTO context.agents (user_id, agent_id, default_name)
                 SELECT id, repeat('a', 64), 'App' FROM context.users WHERE username = 'ana'",
            )
            .await?;

        for share in [
            "INSERT INTO context.record_members (record_id, user_id, role)
             SELECT id, context.resolve_user_id('ben'), 'read' FROM context.records",
            "INSERT INTO context.record_circles (record_id, circle, access)
             SELECT id, 'trip', 'read' FROM context.records",
        ] {
            let mut person = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            person
                .execute(sqlx::AssertSqlSafe(set_sensitive("r.kind = 'document'", true)))
                .await?;
            let mut assistant = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            assistant
                .execute(
                    "SELECT set_config('myctx.agent_id', repeat('a', 64), true),
                       set_config('myctx.scopes', 'context:read,context:write,sharing:write', true)",
                )
                .await?;
            let (committed, shared) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    commit_once_blocked(&db.admin, person),
                    assistant.execute(share)
                )
            })
            .await
            .context("sharing never waited for the record")?;
            committed?;
            let error = shared
                .err()
                .context("the assistant shared a sensitive record")?;
            anyhow::ensure!(
                error.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"),
                "unexpected refusal: {error}"
            );
            assistant.rollback().await?;

            let mut person = begin_role_tx(&db.admin, "myctx_user", ana).await?;
            person
                .execute(sqlx::AssertSqlSafe(set_sensitive("r.kind = 'document'", false)))
                .await?;
            person.commit().await?;
        }
        Ok(())
    })
    .await
}

// An assistant asks for more while the person loses the records. Both lock the open questions in the same order.
#[tokio::test]
async fn asking_again_locks_questions_in_order() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("SELECT context.add_record('document', 'ana', 'Code ' || n, p_sensitive => true,
               p_sealed => decode('02' || repeat('00', 48), 'hex')) FROM generate_series(1, 2) n")
            .await?;
        tx.commit().await?;
        // The IDs of the questions are in the opposite order of the records.
        db.admin
            .execute(
                "INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id, default_name)
                 SELECT id, repeat('a', 64), 'https://id.example', 'ana', 'app', 'App' FROM context.users;
                 INSERT INTO context.record_grants (id, user_id, agent_id, record_id, asked)
                 SELECT ('00000000-0000-4000-8000-00000000000' || 3 - row_number() OVER (ORDER BY r.id))::uuid,
                   user_id, agent_id, r.id, 'read' FROM context.agents, context.records r",
            )
            .await?;

        let mut other = db.admin.begin().await?;
        other
            .execute("SELECT FROM context.record_grants WHERE id = '00000000-0000-4000-8000-000000000001' FOR UPDATE")
            .await?;
        let mut ask = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        ask.execute(
            "SELECT set_config('myctx.agent_id', repeat('a', 64), true),
               set_config('myctx.scopes', 'context:read,context:write', true)",
        )
        .await?;
        let (rest, asked) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    other
                        .execute("SELECT FROM context.record_grants ORDER BY id FOR UPDATE NOWAIT")
                        .await?;
                    other.commit().await
                },
                ask.execute(
                    "SELECT context.ask_access(NULL, ARRAY(SELECT id FROM context.records))"
                )
            )
        })
        .await
        .context("asking never waited")?;
        rest.context("asking locked the later question first")?;
        assert_eq!(asked?.rows_affected(), 2);
        ask.commit().await?;

        // An answer replaces approvals, so ending them waits for it.
        let mut answer = db.admin.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 507))")
            .bind(ana)
            .execute(&mut *answer)
            .await?;
        let mut end = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (answered, ended) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, answer),
                end.execute("SELECT context.end_approvals('{}')")
            )
        })
        .await
        .context("ending approvals did not wait for an answer")?;
        answered?;
        ended?;
        Ok(())
    })
    .await
}

// Mom answers while she changes what the assistant may do. The request ends, so the answer finds none.
#[tokio::test]
async fn an_answer_waits_for_new_limits() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        db.admin
            .execute(
                "INSERT INTO context.agents (user_id, agent_id, default_name)
                 SELECT id, repeat('a', 64), 'App' FROM context.users;
                 INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records)
                 SELECT user_id, agent_id, access_revision, '{\"do\": \"list_sign_ins\"}', '{}' FROM context.agents",
            )
            .await?;
        let mut save = db.admin.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 507))")
            .bind(mom)
            .execute(&mut *save)
            .await?;
        save.execute("UPDATE context.agents SET access_revision = access_revision + 1")
            .await?;
        let mut answer = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        let (saved, answered) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, save),
                sqlx::query_scalar::<_, bool>(
                    "SELECT context.answer_request(id, true) IS NULL FROM context.action_requests"
                )
                .fetch_one(&mut *answer)
            )
        })
        .await
        .context("the answer did not wait")?;
        saved?;
        assert!(answered?, "the answer counts for the old limits");
        Ok(())
    })
    .await
}

// Mom deletes an account in one window while she answers a question about it in another. The deletion locks nothing before
// the answer is there, or the two would wait for each other.
#[tokio::test]
async fn deleting_an_account_waits_for_an_answer() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        db.admin
            .execute(
                "INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
                 SELECT id, 'Mail', 'imap', '{}', decode('02' || repeat('00', 48), 'hex') FROM context.users",
            )
            .await?;
        let mut answer = db.admin.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 507))")
            .bind(mom)
            .execute(&mut *answer)
            .await?;
        let mut delete = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        let use_it = async {
            until_blocked(&db.admin).await?;
            answer
                .execute("SELECT FROM ingest.connected_accounts FOR KEY SHARE NOWAIT")
                .await?;
            anyhow::Ok(answer.commit().await?)
        };
        let (used, deleted) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(use_it, delete.execute("DELETE FROM ingest.connected_accounts"))
        })
        .await
        .context("the deletion did not wait")?;
        used?;
        assert_eq!(deleted?.rows_affected(), 1);
        Ok(())
    })
    .await
}

// Leaving a circle locks the records in the order of their IDs. Choosing records for an assistant locks them too.
#[tokio::test]
async fn choosing_records_for_an_assistant_locks_them_in_order() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("SELECT context.add_record('document', 'ana', 'Note ' || n) FROM generate_series(1, 20) n")
            .await?;
        tx.commit().await?;
        db.admin
            .execute(
                "INSERT INTO context.agents (user_id, agent_id, default_name, last_seen)
                 SELECT id, repeat('a', 64), 'App', now() FROM context.users WHERE username = 'ana'",
            )
            .await?;

        let mut leave = db.admin.begin().await?;
        leave
            .execute("SELECT FROM context.records WHERE id = (SELECT id FROM context.records ORDER BY id LIMIT 1) FOR UPDATE")
            .await?;
        let mut choose = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (left, chosen) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    leave
                        .execute("SELECT FROM context.records ORDER BY id FOR UPDATE")
                        .await?;
                    leave.commit().await
                },
                sqlx::query_scalar::<_, bool>(
                    "SELECT context.set_agent_access(repeat('a', 64), 0, true, 'edit',
                         ARRAY(SELECT id FROM context.records ORDER BY id DESC), '{}')",
                )
                .fetch_one(&mut *choose)
            )
        })
        .await
        .context("choosing records never waited")?;
        left?;
        assert!(chosen?);
        choose.commit().await?;
        let chosen: i64 = sqlx::query_scalar("SELECT count(*) FROM context.agent_records")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(chosen, 20);
        Ok(())
    })
    .await
}

// Ben leaves the circle while Ana saves a document of the circle, or uploads to one.
#[tokio::test]
async fn leaving_a_circle_and_saving_wait_for_each_other_only_when_needed() -> Result<()> {
    const LEAVE: &str = "DELETE FROM context.circle_members
         WHERE circle = 'trip' AND user_id = context.acting_user_id()";
    const SAVE: &str = "SELECT context.save_record(id, revision, NULL, NULL, p_body => 'New')
         FROM context.records WHERE title = 'Of Ana'";
    const ATTACH: &str =
        "SELECT context.add_record('file', 'trip', 'scan.pdf', p_mime => 'application/pdf',
             p_checksum => repeat('a', 64), p_attach_to => id)
         FROM context.records WHERE title = 'Also of Ben'";
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let ben = db.create_user("ben").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("INSERT INTO context.circles (name) VALUES ('trip')")
            .await?;
        sqlx::query(
            "INSERT INTO context.circle_members (circle, user_id, role) VALUES ('trip', $1, 'write')",
        )
        .bind(ben)
        .execute(&mut *tx)
        .await?;
        tx.execute("SELECT context.add_record('document', 'trip', 'Of Ana')")
            .await?;
        tx.commit().await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        tx.execute("SELECT context.add_record('document', 'trip', 'Of Ben')")
            .await?;
        tx.execute("SELECT context.add_record('document', 'trip', 'Also of Ben')")
            .await?;
        tx.commit().await?;

        // Leaving does not touch the document of Ana, so it does not wait for her open save.
        let mut save = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        save.execute(SAVE).await?;
        let mut leave = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        tokio::time::timeout(Duration::from_secs(10), leave.execute(LEAVE))
            .await
            .context("leaving waited for a document that stays")??;
        leave.rollback().await?;
        save.rollback().await?;

        // It waits for the first one that goes home. An upload to the second one must not hold that document
        // while it waits for the circle.
        let mut save = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        save.execute(
            "SELECT context.save_record(id, revision, NULL, NULL, p_body => 'New')
             FROM context.records WHERE title = 'Of Ben'",
        )
        .await?;
        let mut leave = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        let mut attach = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (saved, left, attached) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    // The upload starts only now, and both wait.
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    save.commit().await
                },
                async {
                    leave.execute(LEAVE).await?;
                    leave.commit().await
                },
                async {
                    until_blocked(&db.admin).await?;
                    attach.execute(ATTACH).await
                }
            )
        })
        .await
        .context("leaving and uploading wait for each other")?;
        saved?;
        left?;
        // Ben took his documents with him, so there is nothing left to attach to.
        let error = attached.err().context("attached to a document that has left")?;
        anyhow::ensure!(
            error.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"),
            "unexpected refusal: {error}"
        );
        Ok(())
    })
    .await
}

// Someone who gets a file sees the version of that moment. The one that was replaced meanwhile stays hidden.
#[tokio::test]
async fn a_share_waits_for_an_open_replacement() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let ben = db.create_user("ben").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute("SELECT context.add_blob(repeat(d, 64), 4, 'blob:sha256/' || repeat(d, 64)) FROM unnest(ARRAY['a', 'b']) d")
            .await?;
        let file: Uuid = sqlx::query_scalar(
            "SELECT context.add_record('file', 'ana', 'pin.txt', p_mime => 'text/plain', p_checksum => repeat('a', 64))",
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut replace = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        sqlx::query(
            "SELECT context.replace_file(id, revision, 'text/plain', repeat('b', 64))
             FROM context.records WHERE id = $1",
        )
        .bind(file)
        .execute(&mut *replace)
        .await?;
        let mut share = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let (replaced, shared) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, replace),
                async {
                    sqlx::query(
                        "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, $2, 'read')",
                    )
                    .bind(file)
                    .bind(ben)
                    .execute(&mut *share)
                    .await?;
                    share.commit().await
                }
            )
        })
        .await
        .context("the share never waited for the replacement")?;
        replaced?;
        shared?;

        let mut tx = begin_role_tx(&db.admin, "myctx_user", ben).await?;
        let versions: Vec<i32> =
            sqlx::query_scalar("SELECT version FROM context.record_versions WHERE record_id = $1")
                .bind(file)
                .fetch_all(&mut *tx)
                .await?;
        assert_eq!(versions, [2]);
        Ok(())
    })
    .await
}

// Dad's assistant has an approval for one record that Dad reaches in two ways. ASK is its question about two
// others that he reaches in one way.
const RECORDS_FOR_AN_ASSISTANT: &str = "
    INSERT INTO context.circles (name) VALUES ('home');
    INSERT INTO context.circle_members (circle, user_id, role) VALUES ('home', context.resolve_user_id('dad'), 'read');
    SELECT context.add_record('document', 'mom', title) FROM unnest('{Circle,Direct,Both}'::text[]) title;
    INSERT INTO context.record_circles (record_id, circle, access)
        SELECT id, 'home', 'read' FROM context.records WHERE title IN ('Circle', 'Both');
    INSERT INTO context.record_members (record_id, user_id, role)
        SELECT id, context.resolve_user_id('dad'), 'read' FROM context.records WHERE title IN ('Direct', 'Both');
    RESET ROLE;
    INSERT INTO context.agents (user_id, agent_id, default_name)
        VALUES (context.resolve_user_id('dad'), repeat('a', 64), 'Helper');
    INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at)
        SELECT user_id, agent_id, id, 'read', 'read', now() FROM context.agents, context.records WHERE title = 'Both'";
const ASK: &str = "
    INSERT INTO context.record_grants (question_id, user_id, agent_id, record_id, asked)
    SELECT '00000000-0000-0000-0000-000000000000', user_id, agent_id, id, 'read'
    FROM context.agents, context.records WHERE title <> 'Both'";
const ALLOW: &str = "
    SELECT context.answer_question('00000000-0000-0000-0000-000000000000', array_agg(id), '{read,read}',
        '{until_ended,one_day}')
    FROM context.records WHERE title <> 'Both'";

async fn approvals(db: &TestDatabase) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM context.record_grants WHERE level IS NOT NULL")
        .fetch_one(&db.admin)
        .await
}

// The first transaction has done its work. Commit it when the second one waits for it.
async fn finish_in_turn(
    db: &TestDatabase,
    first: sqlx::Transaction<'_, sqlx::Postgres>,
    mut second: sqlx::Transaction<'_, sqlx::Postgres>,
    query: &'static str,
) -> Result<()> {
    let (committed, waited) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(commit_once_blocked(&db.admin, first), second.execute(query))
    })
    .await
    .context("the second transaction never waited for the first")?;
    committed?;
    anyhow::ensure!(waited?.rows_affected() > 0, "{query} did nothing");
    second.commit().await?;
    Ok(())
}

const LEAVE: &str =
    "DELETE FROM context.circle_members WHERE user_id = context.resolve_user_id('dad')";
const ARCHIVE_CIRCLE: &str = "UPDATE context.circles SET archived_at = now()";
/// Like the server, with a text that only looks encrypted.
const MAKE_SENSITIVE: &str =
    "SELECT context.set_sensitive(r.id, r.revision, true, p_records => x.ids, p_bodies => x.bodies, p_sealed => x.sealed)
     FROM context.records r, LATERAL (
       SELECT coalesce(array_agg(t.record_id), '{}') AS ids,
         coalesce(array_agg(coalesce(convert_from(substring(t.sealed FROM 34 FOR octet_length(t.sealed) - 49), 'UTF8'), t.body)), '{}')
           AS bodies,
         coalesce(array_agg(coalesce(t.sealed, decode('02' || repeat('00', 32), 'hex') || convert_to(t.body, 'UTF8')
           || decode(repeat('00', 16), 'hex'))), '{}') AS sealed
       FROM context.texts_to_convert(ARRAY[r.id], ARRAY[r.revision], true) t
     ) x WHERE title = 'Direct'";

fn set_sensitive(which: &str, on: bool) -> String {
    MAKE_SENSITIVE
        .replace("title = 'Direct'", which)
        .replace("true", &on.to_string())
}
// Nobody may write these columns directly, so this one resets the role before it.
const TRASH: &str =
    "UPDATE context.records SET deleted_at = now(), purge_at = now() + interval '30 days'
     WHERE title = 'Direct'";

enum Order {
    AskLoseAnswer,
    LoseAskAnswer,
    AskAnswerLose,
}

// Dad allows two records at the moment when he loses one, or when it becomes sensitive. In every order only
// the approvals of the other records stay.
#[rstest]
#[case::leave(LEAVE)]
#[case::archive(ARCHIVE_CIRCLE)]
#[case::unlink(
    "DELETE FROM context.record_circles WHERE record_id = (SELECT id FROM context.records WHERE title = 'Circle')"
)]
#[case::remove(
    "DELETE FROM context.record_members WHERE user_id = context.resolve_user_id('dad')
     AND record_id = (SELECT id FROM context.records WHERE title = 'Direct')"
)]
#[case::sensitive(MAKE_SENSITIVE)]
#[case::trash(TRASH)]
#[tokio::test]
async fn no_approval_stays_for_a_lost_record(
    #[case] lose: &'static str,
    #[values(Order::AskLoseAnswer, Order::LoseAskAnswer, Order::AskAnswerLose)] order: Order,
) -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        let dad = db.create_user("dad").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        tx.execute(RECORDS_FOR_AN_ASSISTANT).await?;
        tx.commit().await?;
        if !matches!(order, Order::LoseAskAnswer) {
            db.admin.execute(ASK).await?;
        }

        let mut losing = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        if lose == TRASH {
            losing.execute("RESET ROLE").await?;
        }
        let mut answering = begin_role_tx(&db.admin, "myctx_user", dad).await?;
        if matches!(order, Order::AskAnswerLose) {
            answering.execute(ALLOW).await?;
            finish_in_turn(db, answering, losing, lose).await?;
        } else {
            losing.execute(lose).await?;
            if matches!(order, Order::LoseAskAnswer) {
                // A change of one record locks it, so that nobody can ask in the meantime.
                let mut ask = db.admin.begin().await?;
                ask.execute("SET LOCAL lock_timeout = '200ms'").await?;
                if ask.execute(ASK).await.is_err() {
                    assert!(
                        ![LEAVE, ARCHIVE_CIRCLE].contains(&lose),
                        "{lose} locked a record"
                    );
                    return Ok(());
                }
                ask.commit().await?;
            }
            finish_in_turn(db, losing, answering, ALLOW).await?;
        }
        // An assistant may ask for a record that is sensitive already, so this answer counts.
        let counts = lose == MAKE_SENSITIVE && matches!(order, Order::LoseAskAnswer);
        assert_eq!(approvals(db).await?, if counts { 3 } else { 2 });
        Ok(())
    })
    .await
}

// Dad has a record in two ways and loses both at once. Neither session sees what the other one took.
#[rstest]
#[case::leave(LEAVE)]
#[case::archive(ARCHIVE_CIRCLE)]
#[case::unlink(
    "DELETE FROM context.record_circles WHERE record_id = (SELECT id FROM context.records WHERE title = 'Both')"
)]
#[tokio::test]
async fn an_approval_ends_when_both_ways_end_at_once(
    #[case] circle: &'static str,
    #[values(true, false)] circle_first: bool,
) -> Result<()> {
    const DIRECT: &str =
        "DELETE FROM context.record_members WHERE user_id = context.resolve_user_id('dad')
         AND record_id = (SELECT id FROM context.records WHERE title = 'Both')";
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        db.create_user("dad").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        tx.execute(RECORDS_FOR_AN_ASSISTANT).await?;
        tx.commit().await?;
        assert_eq!(approvals(db).await?, 1);

        let (one, two) = if circle_first {
            (circle, DIRECT)
        } else {
            (DIRECT, circle)
        };
        let mut first = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        first.execute(one).await?;
        let second = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        finish_in_turn(db, first, second, two).await?;
        assert_eq!(approvals(db).await?, 0);
        Ok(())
    })
    .await
}

async fn apply(conn: &mut PgConnection, m: &Migration) -> sqlx::Result<()> {
    let mut tx = conn.begin().await?;
    tx.execute(sqlx::AssertSqlSafe(m.sql.as_ref())).await?;
    tx.commit().await
}

type State = Vec<(String, String)>;

/// Undo each migration, compare with the state before it, then apply all again.
async fn replay(
    db: &TestDatabase,
    conn: &mut PgConnection,
    run: &[(&Migration, &Migration, State)],
) -> Result<()> {
    for (_, down, before) in run.iter().rev() {
        apply(conn, down)
            .await
            .with_context(|| format!("revert {}", down.version))?;
        let after = describe(&db.admin).await?;
        let changed: Vec<_> = after
            .iter()
            .filter(|row| !before.contains(row))
            .chain(before.iter().filter(|row| !after.contains(row)))
            .map(|(item, _)| item)
            .collect();
        anyhow::ensure!(
            changed.is_empty(),
            "{} does not undo its migration: {changed:?}",
            down.version
        );
    }
    for (up, _, _) in run {
        apply(conn, up)
            .await
            .with_context(|| format!("reapply {}", up.version))?;
    }
    Ok(())
}

// `context` owns the database, so it can plant functions and change the default search path.
#[tokio::test]
async fn administrator_never_runs_owner_code() -> Result<()> {
    exclusive(async |db| {
        db.admin.execute(myctx_schema::SETUP_SQL).await?;
        let url = DatabaseUrl::try_new(db.owner_url.as_str().into())?;
        let owner = myctx_admin::database::connect(&url).await?;
        myctx_admin::database::cmd_migrate(
            &owner,
            &Default::default(),
            &myctx_connector_host::Connectors::new([]),
        )
        .await?;
        owner
            .execute(sqlx::AssertSqlSafe(format!(
                "CREATE FUNCTION public.planted() RETURNS text LANGUAGE plpgsql
                   AS 'BEGIN RAISE EXCEPTION ''ran owner code''; END';
                 CREATE FUNCTION public.format(text, name) RETURNS text LANGUAGE sql
                   AS 'SELECT public.planted()';
                 CREATE FUNCTION public.current_database() RETURNS name LANGUAGE sql
                   AS 'SELECT public.planted()::name';
                 CREATE DOMAIN public.text AS pg_catalog.text CHECK (public.planted() IS NULL);
                 ALTER DATABASE {} SET search_path = public, pg_catalog",
                db.name
            )))
            .await?;
        owner.close().await;

        // A new connection picks up the database default.
        let mut admin = PgConnection::connect_with(&db.admin.connect_options()).await?;
        let planted = admin
            .execute("SELECT format('%I', current_database())")
            .await;
        anyhow::ensure!(planted.is_err(), "the planted functions are not active");
        admin.execute(myctx_schema::SETUP_SQL).await?;
        admin.close().await?;

        // `gc-blobs` opens its own connection and relies on the check of the login alone. This command
        // starts with the same check.
        let pool = sqlx::PgPool::connect_with((*db.admin.connect_options()).clone()).await?;
        let error = myctx_admin::users::list_users(&pool)
            .await
            .err()
            .context("owner commands accepted an administrator login")?;
        anyhow::ensure!(
            error
                .to_string()
                .contains("must log in as the database owner"),
            "{error:#}"
        );
        pool.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn migration_reversibility() -> Result<()> {
    exclusive(async |db| {
        db.admin.execute(myctx_schema::SETUP_SQL).await?;
        let mut conn = PgConnection::connect(&db.owner_url).await?;
        let mut run = Vec::new();
        for up in myctx_schema::up_migrations() {
            let down = myctx_schema::MIGRATOR
                .iter()
                .find(|m| m.version == up.version && m.migration_type.is_down_migration())
                .with_context(|| format!("missing down migration {}", up.version))?;
            let barrier = irreversible(down);
            if barrier {
                replay(db, &mut conn, &run).await?;
                run.clear();
            }
            let before = describe(&db.admin).await?;
            apply(&mut conn, up)
                .await
                .with_context(|| format!("apply {}", up.version))?;
            if barrier {
                let err = apply(&mut conn, down)
                    .await
                    .err()
                    .with_context(|| format!("irreversible migration {} reverted", down.version))?;
                anyhow::ensure!(
                    err.as_database_error().and_then(|e| e.code()).as_deref() == Some("0A000"),
                    "revert {}: {err}",
                    down.version
                );
            } else {
                run.push((up, down, before));
            }
        }
        replay(db, &mut conn, &run).await
    })
    .await
}

#[tokio::test]
async fn cancelled_fixture_releases_databases_and_roles() -> Result<()> {
    let (ready, names) = tokio::sync::oneshot::channel();
    let cancelled = exclusive(async |db| {
        db.prepare().await?;
        db.with_sibling(async |other| {
            ready
                .send(vec![db.name.clone(), other.name.clone()])
                .map_err(|_closed| anyhow::anyhow!("fixture receiver closed"))?;
            std::future::pending().await
        })
        .await
    });
    let names = tokio::select! {
        names = names => names?,
        result = cancelled => anyhow::bail!("fixture returned before cancellation: {result:?}"),
    };

    // Acquiring all slots waits for any cancelled fixtures to finish cleanup.
    exclusive(async |db| {
        let leaked: Vec<String> =
            sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE datname = ANY($1)")
                .bind(&names)
                .fetch_all(&db.admin)
                .await?;
        assert!(leaked.is_empty(), "leftover databases: {leaked:?}");
        let proxy: bool = sqlx::query_scalar("SELECT to_regrole('myctx_mcp') IS NOT NULL")
            .fetch_one(&db.admin)
            .await?;
        assert!(!proxy, "leftover proxy role");
        Ok(())
    })
    .await
}

// Installations from before this migration recorded names.
#[tokio::test]
async fn names_become_the_people_who_had_them() -> Result<()> {
    exclusive(async |db| {
        db.admin.execute(myctx_schema::SETUP_SQL).await?;
        let mut conn = PgConnection::connect(&db.owner_url).await?;
        for up in myctx_schema::up_migrations().filter(|m| m.version < 20261228000001) {
            apply(&mut conn, up).await?;
        }
        let up = myctx_schema::up_migrations()
            .find(|m| m.version == 20261228000001)
            .context("missing migration")?;
        // `lee` became `harvey`, and later someone else took the name `lee`.
        conn.execute(
            "INSERT INTO context.users (id, username) VALUES
               ('00000000-0000-7000-8000-000000000001', 'harvey'),
               ('00000000-0000-7000-8000-000000000002', 'lee');
             INSERT INTO context.audit_log
               (changed_at, table_name, action, space, changed_by, actor_app, change_reason, old_data, new_data)
             VALUES
               ('2026-01-01', 'context.circles', 'INSERT', 'home', 'lee', 'console', 'first', NULL, NULL),
               ('2026-02-01', 'context.users', 'UPDATE', 'harvey', 'context', 'myctx-cli', 'rename',
                '{\"username\": \"lee\"}',
                '{\"username\": \"harvey\", \"user_id\": \"00000000-0000-7000-8000-000000000001\"}'),
               ('2026-03-01', 'context.circles', 'UPDATE', 'home', 'lee', 'console', 'second', NULL, NULL),
               ('2026-03-02', 'context.circles', 'UPDATE', 'home', 'harvey', 'console', 'third', NULL, NULL),
               ('2026-03-03', 'context.circles', 'UPDATE', 'home', 'job', 'job', 'server', NULL, NULL),
               ('2026-03-04', 'context.circles', 'UPDATE', 'home', 'bob', 'console', 'unknown', NULL, NULL);
             INSERT INTO context.circles (name, created_by, created_at) VALUES ('home', 'lee', '2026-01-01');
             INSERT INTO mcp.user_invites (token_hash, user_id, created_by, created_at, expires_at)
             SELECT sha256(name::bytea), '00000000-0000-7000-8000-000000000002', name, '2026-01-01', 'infinity'
             FROM unnest(ARRAY['context', 'lee', 'bob']) name",
        )
        .await?;
        apply(&mut conn, up).await?;

        let changes: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT a.change_reason, u.username FROM context.audit_log a
             LEFT JOIN context.users u ON u.id = a.changed_by ORDER BY a.changed_at",
        )
        .fetch_all(&mut conn)
        .await?;
        let expected = [
            ("first", Some("harvey")),
            ("rename", None),
            ("second", Some("lee")),
            ("third", Some("harvey")),
            ("server", None),
            ("unknown (by bob)", None),
        ];
        assert_eq!(
            changes,
            expected.map(|(reason, name)| (reason.to_owned(), name.map(str::to_owned)))
        );
        let circle: String = sqlx::query_scalar(
            "SELECT u.username FROM context.circles c JOIN context.users u ON u.id = c.created_by",
        )
        .fetch_one(&mut conn)
        .await?;
        assert_eq!(circle, "harvey");
        // Without a creator an invite comes from the administrator, so the one of `bob` must be closed.
        let open: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT u.username FROM mcp.user_invites i LEFT JOIN context.users u ON u.id = i.created_by
             WHERE i.revoked_at IS NULL ORDER BY 1 NULLS LAST",
        )
        .fetch_all(&mut conn)
        .await?;
        assert_eq!(open, [Some("harvey".to_owned()), None]);
        conn.close().await?;
        Ok(())
    })
    .await
}

// The purge finds a record that is due while its owner restores it, a moment before the last day.
#[tokio::test]
async fn the_purge_leaves_a_record_that_is_restored_meanwhile() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(
            "SELECT context.move_to_trash(context.add_record('document', 'ana', 'Garage'), 1, 1)",
        )
        .await?;
        tx.commit().await?;
        db.admin
            .execute(
                "UPDATE context.records SET purge_at = clock_timestamp() + interval '2 seconds'",
            )
            .await?;

        let mut restore = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        restore
            .execute("SELECT context.restore_from_trash(record_id) FROM context.my_trash()")
            .await?;
        // Only the restore has changed the day, and it is not committed.
        db.admin
            .execute("SELECT pg_sleep_until(max(purge_at)) FROM context.records")
            .await?;
        let (restored, purged) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, restore),
                sqlx::query_as::<_, (i32, i32)>("SELECT * FROM context.purge_trash()")
                    .fetch_one(&db.admin)
            )
        })
        .await
        .context("the purge never waited for the restore")?;
        restored?;
        assert_eq!(purged?, (0, 0));
        let kept: bool =
            sqlx::query_scalar("SELECT bool_and(deleted_at IS NULL) FROM context.records")
                .fetch_one(&db.admin)
                .await?;
        assert!(kept);
        Ok(())
    })
    .await
}

// The purge removes an earlier version while somebody gives the file the same contents again. The one who comes second
// must see what the first one did, or nobody pays for the contents, and their text stays with an old version.
#[rstest]
#[tokio::test]
async fn the_purge_and_a_replacement_wait_for_each_other(
    #[values(true, false)] replace_first: bool,
) -> Result<()> {
    const REPLACE: &str = "SELECT context.replace_file(id, revision, 'application/pdf', repeat('a', 64)) FROM context.records";
    const PURGE: &str = "SELECT context.purge_trash()";
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        tx.execute(
            "SELECT context.add_blob(repeat(x, 64), 5, 'store:local/v1/' || x) FROM unnest('{a,b}'::text[]) x;
             SELECT context.add_record('file', 'ana', 'scan.pdf', p_mime => 'application/pdf', p_checksum => repeat('a', 64));
             INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
               SELECT id, record_id, 1, 1, 'page' FROM context.record_versions;
             SELECT context.replace_file(id, revision, 'application/pdf', repeat('b', 64)) FROM context.records;
             SELECT context.move_to_trash(r.id, r.revision, 0, v.id)
               FROM context.records r JOIN context.record_versions v ON v.record_id = r.id AND v.version = 1",
        )
        .await?;
        tx.commit().await?;

        let mut replace = begin_role_tx(&db.admin, "myctx_user", ana).await?;
        let mut purge = db.admin.begin().await?;
        let (first, mut second, then) = if replace_first {
            replace.execute(REPLACE).await?;
            (replace, purge, PURGE)
        } else {
            purge.execute(PURGE).await?;
            (purge, replace, REPLACE)
        };
        let (committed, waited) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(commit_once_blocked(&db.admin, first), async {
                second.execute(then).await?;
                second.commit().await
            })
        })
        .await
        .context("the second one never waited for the first")?;
        committed?;
        waited?;
        let result: (i64, Option<i64>, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM context.record_versions),
                    (SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource = 'file_bytes'),
                    (SELECT count(*) FROM context.record_pages p JOIN context.record_versions v ON v.id = p.version_id
                     WHERE v.replaced_at IS NULL)",
        )
        .fetch_one(&db.admin)
        .await?;
        // The old and the new contents. The text that was read goes with the last version that has the contents.
        assert_eq!(result, (2, Some(10), i64::from(replace_first)));
        Ok(())
    })
    .await
}
