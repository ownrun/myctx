//! SQL contracts on a disposable PostgreSQL 18 service without pgvector.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_database_tests::{
    allow_temporary_objects, begin_role_tx, exclusive, irreversible, isolated, replace_db_and_creds,
};
use percent_encoding::percent_decode_str;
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

/// The files in a folder that have this extension, in order.
fn list(folder: &Path, extension: &str) -> Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(folder)
        .with_context(|| format!("reading {}", folder.display()))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|path| path.extension().is_some_and(|ext| ext == extension));
    paths.sort();
    Ok(paths)
}

/// `rules/05_sharing.sql` has its tests in `rules/05_sharing.tests/`.
fn sql_suites() -> Result<Vec<PathBuf>> {
    let sql = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sql");
    let suites = ["rules", "tables"]
        .into_iter()
        .map(|folder| list(&sql.join(folder), "tests"))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .map(|tests| {
            anyhow::ensure!(
                tests.with_extension("sql").is_file(),
                "{} has no SQL file of the same name",
                tests.display()
            );
            list(&tests, "sql")
        })
        .collect::<Result<Vec<_>>>()?
        .concat();
    list(&sql.join("rules"), "sql")?
        .into_iter()
        .filter(|rules| !rules.ends_with("00_reset.sql"))
        .try_for_each(|rules| {
            let tests = rules.with_extension("tests");
            anyhow::ensure!(
                suites.iter().any(|suite| suite.starts_with(&tests)),
                "{} has no tests in {}",
                rules.display(),
                tests.display()
            );
            Ok(())
        })?;
    Ok(suites)
}

#[tokio::test]
async fn transactional_sql() -> Result<()> {
    let suites = sql_suites()?;

    exclusive(async |db| {
        db.admin.execute(myctx::ROLES_SQL).await?;
        let owner = myctx::connect(&db.owner_url).await?;
        myctx::cmd_migrate(&owner).await?;
        owner.close().await;

        // A temporary type can shadow a built-in one inside a SECURITY DEFINER function
        // and run its CHECK as the owner.
        let temporary: bool = sqlx::query_scalar(
            "SELECT bool_or(has_database_privilege(r, current_database(), 'TEMP'))
             FROM unnest(ARRAY['myctx_mcp', 'myctx_user', 'myctx_vault']) r",
        )
        .fetch_one(&db.admin)
        .await?;
        anyhow::ensure!(!temporary, "a runtime role can create temporary objects");
        allow_temporary_objects(&db.admin).await?;

        let url = Url::parse(&env::var("MYCTX_TEST_ADMIN_URL")?)?;
        suites.into_iter().try_for_each(|suite| {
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
                .arg(&suite)
                .output()
                .with_context(|| format!("running psql on {}", suite.display()))?;
            anyhow::ensure!(
                output.status.success(),
                "{}: {}",
                suite.display(),
                String::from_utf8_lossy(&output.stderr)
            );
            anyhow::Ok(())
        })?;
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
        let mut tx = begin_role_tx(&db.admin, "myctx_vault", ben).await?;
        tx.execute("INSERT INTO context.circles (name) VALUES ('trip'), ('other')")
            .await?;
        tx.commit().await?;

        for regain in [
            "INSERT INTO context.document_members (document_id, user_id, role)
             VALUES ($1, context.acting_user_id(), 'read')",
            "INSERT INTO context.document_circles (document_id, circle, access)
             VALUES ($1, 'other', 'read')",
        ] {
            let mut tx = begin_role_tx(&db.admin, "myctx_vault", ben).await?;
            let doc: Uuid = sqlx::query_scalar(
                "INSERT INTO context.documents (space, title)
                 VALUES ('trip', 'Planted') RETURNING id",
            )
            .fetch_one(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO context.document_members (document_id, user_id, role)
                 VALUES ($1, $2, 'owner')",
            )
            .bind(doc)
            .bind(ana)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            let mut leave = begin_role_tx(&db.admin, "myctx_vault", ben).await?;
            for step in [
                "DELETE FROM context.document_members
                 WHERE document_id = $1 AND user_id = context.acting_user_id()",
                "DELETE FROM context.document_circles WHERE document_id = $1",
            ] {
                sqlx::query(step).bind(doc).execute(&mut *leave).await?;
            }

            let mut back = begin_role_tx(&db.admin, "myctx_vault", ben).await?;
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
                sqlx::query_scalar("SELECT space FROM context.documents WHERE id = $1")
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
        let mut tx = begin_role_tx(&db.admin, "myctx_vault", ana).await?;
        let doc: Uuid = sqlx::query_scalar(
            "INSERT INTO context.documents (space, title) VALUES ('ana', 'Plan') RETURNING id",
        )
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO context.document_members (document_id, user_id, role)
             VALUES ($1, $2, 'write')",
        )
        .bind(doc)
        .bind(ben)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut key = begin_role_tx(&db.admin, "myctx_vault", ben).await?;
        sqlx::query("SELECT context.set_document_key($1, 'plan')")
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
        let kept: (String, bool) = sqlx::query_as(
            "SELECT space, current FROM context.document_keys WHERE document_id = $1",
        )
        .bind(doc)
        .fetch_one(&db.admin)
        .await?;
        assert_eq!(kept, ("anna".to_string(), true));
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
        let mut tx = begin_role_tx(&db.admin, "myctx_vault", ana).await?;
        tx.execute("INSERT INTO context.circles (name) VALUES ('trip')")
            .await?;
        let doc: Uuid = sqlx::query_scalar(
            "INSERT INTO context.documents (space, title) VALUES ('ana', 'Plan') RETURNING id",
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut leave = begin_role_tx(&db.admin, "myctx_vault", ana).await?;
        sqlx::query("UPDATE context.documents SET space = 'trip' WHERE id = $1")
            .bind(doc)
            .execute(&mut *leave)
            .await?;
        let mut key = begin_role_tx(&db.admin, "myctx_vault", ana).await?;
        let (moved, set) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                commit_once_blocked(&db.admin, leave),
                sqlx::query("SELECT context.set_document_key($1, 'plan')")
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
            sqlx::query_scalar("SELECT space FROM context.document_keys WHERE document_id = $1")
                .bind(doc)
                .fetch_one(&db.admin)
                .await?;
        assert_eq!(space, "trip");
        Ok(())
    })
    .await
}

const NOTE_WITH_SECRET_AND_PAGE: &str = r#"
    INSERT INTO context.documents (space, title) VALUES ('ana', 'Garage');
    INSERT INTO vault.secrets (document_id, data)
        SELECT id, '{"spare":"v1:0000000000000000:1"}' FROM context.documents;
    INSERT INTO vault.files (document_id, filename, mime_type, data)
        SELECT id, 'scan.pdf', 'application/pdf', 'sample' FROM context.documents;
    INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
        SELECT id, checksum, 1, 1, 'Sheds' FROM vault.files"#;

// Text saved during a language change must be split for the new languages.
#[tokio::test]
async fn a_save_waits_for_a_language_change() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let ana = db.create_user("ana").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_vault", ana).await?;
        tx.execute(NOTE_WITH_SECRET_AND_PAGE).await?;
        tx.commit().await?;
        for (save, stemmed) in [
            (
                "INSERT INTO context.documents (space, title) VALUES ('ana', 'Sheds')",
                "SELECT d.search_tsv @@ 'shed' AND t.terms @@ 'shed'
                 FROM context.documents d JOIN context.title_terms t ON t.document_id = d.id
                 WHERE d.title = 'Sheds'",
            ),
            (
                "UPDATE vault.secrets SET data = data || '{\"door_codes\":\"v1:0000000000000000:1\"}'",
                "SELECT terms @@ 'code' FROM vault.field_terms WHERE name = 'door_codes'",
            ),
            (
                "INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
                 SELECT id, checksum, 1, 2, 'Sheds' FROM vault.files",
                "SELECT terms @@ 'shed' FROM vault.file_pages WHERE page_no = 2",
            ),
        ] {
            db.admin
                .execute("SELECT context.search_set_languages('{}')")
                .await?;
            let mut change = db.admin.begin().await?;
            change
                .execute("SELECT context.search_set_languages('{english}')")
                .await?;
            let mut tx = begin_role_tx(&db.admin, "myctx_vault", ana).await?;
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
        let mut tx = begin_role_tx(&db.admin, "myctx_vault", ana).await?;
        tx.execute(NOTE_WITH_SECRET_AND_PAGE).await?;
        tx.commit().await?;
        for first in [
            "SELECT FROM context.documents FOR SHARE",
            "SELECT FROM vault.secrets FOR UPDATE",
            "SELECT FROM vault.file_pages FOR UPDATE",
            "UPDATE context.embedding_work SET ready_at = now()",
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
                        save.execute("SELECT FROM context.documents FOR SHARE")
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

async fn apply(conn: &mut PgConnection, m: &Migration) -> sqlx::Result<()> {
    let mut tx = conn.begin().await?;
    tx.execute(sqlx::AssertSqlSafe(m.sql.as_ref())).await?;
    tx.commit().await
}

async fn replay(conn: &mut PgConnection, run: &[(&Migration, &Migration)]) -> Result<()> {
    for (_, down) in run.iter().rev() {
        apply(conn, down)
            .await
            .with_context(|| format!("revert {}", down.version))?;
    }
    for (up, _) in run {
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
        db.admin.execute(myctx::ROLES_SQL).await?;
        let owner = myctx::connect(&db.owner_url).await?;
        myctx::cmd_migrate(&owner).await?;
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
        admin.execute(myctx::ROLES_SQL).await?;
        admin.close().await?;

        // `gc-blobs` opens its own connection and relies on this check alone.
        let pool = sqlx::PgPool::connect_with((*db.admin.connect_options()).clone()).await?;
        let error = myctx::files::assert_db_owner_context(&pool)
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
        db.admin.execute(myctx::ROLES_SQL).await?;
        let mut conn = PgConnection::connect(&db.owner_url).await?;
        let mut run = Vec::new();
        for up in myctx::up_migrations() {
            let down = myctx::MIGRATOR
                .iter()
                .find(|m| m.version == up.version && m.migration_type.is_down_migration())
                .with_context(|| format!("missing down migration {}", up.version))?;
            let barrier = irreversible(down);
            if barrier {
                replay(&mut conn, &run).await?;
                run.clear();
            }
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
                run.push((up, down));
            }
        }
        replay(&mut conn, &run).await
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
