use std::env;
use std::process::Command;

use anyhow::{Context, Result};
use myctx_blobs::LocalPlaintextBlobStore;
use myctx_test_basics::TestTempDir;
use myctx_test_database::{TestDatabase, exclusive, irreversible, isolated};
use sqlx::Executor;

use super::worker::server_config;

fn cli(db: &TestDatabase, args: &[&str], error: Option<&str>) -> Result<String> {
    cli_with(db, &[], args, error)
}

/// Run a command with settings in its environment. With `error`, it must fail and say that.
pub fn cli_with(
    db: &TestDatabase,
    settings: &[(&str, &str)],
    args: &[&str],
    error: Option<&str>,
) -> Result<String> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_myctx"));
    command.env_clear();
    if !matches!(args.first(), Some(&"gc" | &"gc-blobs")) {
        command.env("MYCTX_DATABASE_URL", &db.owner_url);
    }
    let result = command
        .env("PATH", env::var_os("PATH").context("PATH")?)
        .envs(settings.iter().copied())
        .args(args)
        .output()?;
    let output = format!(
        "{}{}",
        String::from_utf8(result.stdout)?,
        String::from_utf8(result.stderr)?
    );
    anyhow::ensure!(
        result.status.success() == error.is_none(),
        "{args:?}: {output}"
    );
    if let Some(expected) = error {
        anyhow::ensure!(
            output.contains(expected),
            "{args:?}: expected {expected}, got {output}"
        );
    }
    Ok(output)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn cli_lifecycle() -> Result<()> {
    exclusive(async |db| {
        let run = |args: &[&str]| cli(db, args, None);
        let check_failure = |reason: &str| -> Result<()> {
            let message = cli(db, &["db", "check"], Some(reason))?;
            anyhow::ensure!(message.contains("Database check failed"), "{message}");
            Ok(())
        };
        check_failure("Run `myctx db migrate`")?;
        let roles = run(&["db", "setup-sql"])?;
        let mut tx = db.admin.begin().await?;
        tx.execute(sqlx::AssertSqlSafe(roles.as_str())).await?;
        tx.rollback().await?;
        for _ in 0..2 {
            db.admin
                .execute(sqlx::AssertSqlSafe(roles.as_str()))
                .await?;
        }
        run(&["db", "migrate"])?;
        let status = run(&["db", "status"])?;
        assert_eq!(status, run(&["status"])?);
        assert_eq!(
            status.lines().filter(|l| l.starts_with("applied ")).count(),
            myctx_schema::up_migrations().count()
        );
        run(&["db", "check"])?;
        db.admin
            .execute("ALTER VIEW mcp.users_ro RENAME TO missing_users_ro")
            .await?;
        check_failure("mcp.users_ro is missing")?;
        db.admin
            .execute("ALTER VIEW mcp.missing_users_ro RENAME TO users_ro")
            .await?;
        run(&["db", "check"])?;

        // The rules are still the ones of this version, but someone changed a right by hand.
        db.admin
            .execute("GRANT DELETE ON context.records TO myctx_request")
            .await?;
        check_failure("on context.records instead of")?;
        run(&["db", "migrate"])?;
        run(&["db", "check"])?;

        let runtime=db.prepare().await?;
        db.admin.execute("REVOKE MAINTAIN ON context.records FROM myctx_runtime").await?;
        check_failure("wrong MAINTAIN rights on context.records")?;
        db.admin.execute("GRANT MAINTAIN ON context.records TO myctx_runtime; GRANT MAINTAIN ON context.records TO myctx_request").await?;
        check_failure("wrong MAINTAIN rights on context.records")?;
        db.admin.execute("REVOKE MAINTAIN ON context.records FROM myctx_request").await?;
        run(&["db","check"])?;

        // With other tables, `gc-blobs` could miss files that are in use and delete them.
        db.admin
            .execute("COMMENT ON SCHEMA context IS 'access rules of another version'")
            .await?;
        let other_version = "not the ones of this myctx version";
        check_failure(other_version)?;
        [
            &["users", "list"][..],
            &["ownership", "orphans"],
            &["embeddings"],
            &["search-languages"],
        ]
        .into_iter()
        .try_for_each(|command| cli(db, command, Some(other_version)).map(drop))?;
        let dir = TestTempDir::new("cli-other-version")?;
        LocalPlaintextBlobStore::open(dir.join("blobs"))?;
        let toml = server_config(dir.path(), &runtime);
cli_with(db,&[("MYCTX_DATABASE_URL",&runtime)],&["gc","--only","trash"],Some(other_version))?;
        [&["gc"][..], &["gc-blobs", "--all-stores"]]
            .into_iter()
            .try_for_each(|command| {
                let settings = [("MYCTX_CONFIG_TOML", toml.as_str())];
                cli_with(db, &settings, command, Some(other_version)).map(drop)
            })?;
        run(&["db", "migrate"])?;
        run(&["users", "list"])?;

        // What another version applied is shown too, above all if it failed.
        db.admin
            .execute(
                "INSERT INTO public._sqlx_migrations (version, description, success, checksum, execution_time)
                 VALUES (99999999999998, 'later', true, '', 0), (99999999999999, 'latest', false, '', 0)",
            )
            .await?;
        let with_later = run(&["db", "status"])?;
        assert!(
            with_later.contains("applied  99999999999998") && with_later.contains("FAILED   99999999999999"),
            "{with_later}"
        );
        db.admin
            .execute("DELETE FROM public._sqlx_migrations WHERE version >= 99999999999998")
            .await?;

        run(&["db", "revert", "--dry-run"])?;
        cli(
            db,
            &["db", "revert", "--steps", "1"],
            Some("Refusing to revert without --yes"),
        )?;
        assert_eq!(run(&["db", "status"])?, status);
        let barrier = myctx_schema::MIGRATOR
            .iter()
            .filter(|m| irreversible(m))
            .map(|m| m.version)
            .max()
            .unwrap_or(0);
        if myctx_schema::up_migrations().any(|m| m.version > barrier) {
            run(&["db", "revert", "--to", &barrier.to_string(), "--yes"])?;
            assert_ne!(run(&["db", "status"])?, status);
            run(&["db", "migrate"])?;
            run(&["db", "check"])?;
            assert_eq!(run(&["db", "status"])?, status);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn override_selects_the_login_but_cannot_move_the_stores() -> Result<()> {
    isolated(async |db| {
        let runtime = db.prepare().await?;
        let dir = TestTempDir::new("override")?;
        LocalPlaintextBlobStore::open(dir.join("blobs"))?;
        let config = server_config(dir.path(), &runtime);
        let settings = ("MYCTX_CONFIG_TOML", config.as_str());
        let path = dir.join("address");
        std::fs::write(&path, format!("{}\r\n", db.owner_url))?;
        let file = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .env("MYCTX_DATABASE_URL_FILE", &path)
            .env("DATABASE_URL", "ignored")
            .args(["db", "check"])
            .output()?;
        assert!(file.status.success(), "{file:?}");
        let gc = ["gc", "--dry-run"];
        cli_with(db, &[settings], &gc, None)?;
        cli_with(
            db,
            &[("MYCTX_CONFIG_TOML", &super::worker::config(dir.path()))],
            &gc,
            Some("server.db_url"),
        )?;
        cli_with(
            db,
            &[("MYCTX_DATABASE_URL", &runtime)],
            &["gc", "--only", "trash", "--dry-run"],
            None,
        )?;
        cli_with(
            db,
            &[settings, ("MYCTX_DATABASE_URL", &db.owner_url)],
            &gc,
            Some("myctx_runtime"),
        )?;
        let waiting = ["worker", "--wait-for-db-secs", "1"];
        cli_with(
            db,
            &[
                settings,
                (
                    "MYCTX_DATABASE_URL",
                    "postgresql://myctx_runtime@127.0.0.1:1/context",
                ),
            ],
            &waiting,
            Some("timed out waiting for database startup"),
        )?;
        db.with_sibling(async |other| {
            let wrong = ("MYCTX_DATABASE_URL", other.owner_url.as_str());
            let message = cli_with(db, &[settings, wrong], &gc, Some("different databases"))?;
            assert!(!message.contains("postgresql://") && !message.contains("postgres://"));
            cli_with(
                db,
                &[settings, wrong],
                &["gc-blobs", "--dry-run"],
                Some("different databases"),
            )?;
            cli_with(
                db,
                &[settings, wrong],
                &waiting,
                Some("different databases"),
            )?;
            Ok(())
        })
        .await
    })
    .await
}
