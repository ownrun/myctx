use std::fs::{self, File};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_blobs::test_helpers::TestTempDir;
use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
use myctx_database_tests::isolated;
use sqlx::PgPool;
use tokio::process::Command;

async fn wait_for_log(log: &Path, text: &str) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(60), async {
        while !fs::read_to_string(log)?.contains(text) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    })
    .await
    .with_context(|| format!("no {text:?} in the log"))?
}

async fn while_running(
    database: &str,
    args: &[&str],
    ready: &str,
    check: impl AsyncFnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let dir = TestTempDir::new("cli-worker")?;
    while_running_in(dir.path(), database, args, ready, check).await
}

/// Run a command until its log contains `ready`, check something, and stop it as a service manager would.
async fn while_running_in(
    dir: &Path,
    database: &str,
    args: &[&str],
    ready: &str,
    check: impl AsyncFnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let log = dir.join("log");
    let config = format!(
        r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://127.0.0.1:1"
client_id = "myctx-console"
[auth.external_as]
[files]
blob_dir = "{}"
"#,
        dir.join("blobs").display()
    );
    let mut process = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG_TOML", config)
        .env("MYCTX_DB_URL", database)
        // Makes the worker read files. Only PDFs are sent to this address.
        .env("MYCTX_PDF_EXTRACTOR_URL", "http://127.0.0.1:1/extract")
        .current_dir(dir)
        .args(args)
        .stdout(File::create(&log)?)
        .stderr(File::create(dir.join("errors"))?)
        .kill_on_drop(true)
        .spawn()?;
    tokio::time::timeout(Duration::from_secs(60), async {
        while !fs::read_to_string(&log)?.contains(ready) {
            if let Some(status) = process.try_wait()? {
                let errors = fs::read_to_string(dir.join("errors"))?;
                anyhow::bail!("{args:?}: {status}: {errors}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    })
    .await
    .with_context(|| format!("{args:?} did not log {ready:?}"))??;
    check(&log).await?;

    let pid = process.id().context("already stopped")?.to_string();
    anyhow::ensure!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await?
            .success()
    );
    let status = tokio::time::timeout(Duration::from_secs(30), process.wait())
        .await
        .with_context(|| format!("{args:?} did not stop"))??;
    anyhow::ensure!(status.success(), "{args:?}: {status}");
    Ok(())
}

async fn add_expired_row(admin: &PgPool) -> Result<()> {
    sqlx::query(
        "INSERT INTO mcp.logout_token_jtis (issuer, jti, expires_at)
         VALUES ('https://id.example.com', 'old', now() - interval '1 day')",
    )
    .execute(admin)
    .await?;
    Ok(())
}

async fn cleaned_up(admin: &PgPool) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT FROM mcp.logout_token_jtis)")
            .fetch_one(admin)
            .await?,
    )
}

async fn wait_for_clean_up(admin: &PgPool) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        while !cleaned_up(admin).await? {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        anyhow::Ok(())
    })
    .await
    .context("the expired row is still there")?
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn background_jobs_run_only_where_requested() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let without_jobs = "background jobs do not run in this process";

        add_expired_row(&db.admin).await?;
        while_running(&url, &["serve"], "myctx listening", async |log| {
            let log = fs::read_to_string(log)?;
            assert!(log.contains(without_jobs), "{log}");
            // The clean-up starts at once, so it would be done by now.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!cleaned_up(&db.admin).await?);
            Ok(())
        })
        .await?;

        while_running(&url, &["worker"], "myctx worker started", async |_log| {
            wait_for_clean_up(&db.admin).await
        })
        .await?;

        add_expired_row(&db.admin).await?;
        while_running(
            &url,
            &["serve", "--with-worker"],
            "myctx listening",
            async |log| {
                let log = fs::read_to_string(log)?;
                assert!(!log.contains(without_jobs), "{log}");
                wait_for_clean_up(&db.admin).await
            },
        )
        .await
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_server_waits_for_the_migrated_database_only_if_asked() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let set_migrated = async |done: bool| {
            sqlx::query(
                "UPDATE public._sqlx_migrations SET success = $1
                 WHERE version = (SELECT max(version) FROM public._sqlx_migrations)",
            )
            .bind(done)
            .execute(&db.admin)
            .await
        };
        set_migrated(false).await?;

        let ready = "myctx listening";
        let refused = while_running(&url, &["serve"], ready, async |_log| Ok(())).await;
        let error = format!(
            "{:#}",
            refused.err().context("served an unfinished database")?
        );
        assert!(error.contains("Run `myctx db migrate`"), "{error}");

        while_running(
            &url,
            &["serve", "--wait-for-db-secs", "60"],
            "database not ready; retrying",
            async |log| {
                assert!(!fs::read_to_string(log)?.contains(ready));
                set_migrated(true).await?;
                wait_for_log(log, ready).await
            },
        )
        .await
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_worker_saves_the_text_of_files_in_the_storage_folder() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        db.create_user("alice").await?;
        let dir = TestTempDir::new("cli-worker")?;
        let contents = "Spare poles";
        let stored = LocalPlaintextBlobStore::open(dir.join("blobs"))?
            .put(Box::pin(contents.as_bytes()), 1024)
            .await?;
        sqlx::query(
            "WITH document AS (
               INSERT INTO context.documents (space, title) VALUES ('alice', 'Packing list') RETURNING id
             ), blob AS (
               INSERT INTO vault.blobs (sha256, size_bytes, uri)
               VALUES ($1, octet_length($2), 'blob:sha256/' || $1) RETURNING sha256
             )
             INSERT INTO vault.files (document_id, filename, mime_type, checksum)
             SELECT id, 'poles.txt', 'text/plain', sha256 FROM document, blob",
        )
        .bind(stored.sha256_hex.as_str())
        .bind(contents)
        .execute(&db.admin)
        .await?;

        while_running_in(
            dir.path(),
            &url,
            &["worker"],
            "myctx worker started",
            async |_log| {
                let text = async || {
                    sqlx::query_scalar::<_, String>("SELECT body FROM vault.file_pages")
                        .fetch_optional(&db.admin)
                        .await
                };
                tokio::time::timeout(Duration::from_secs(20), async {
                    while text().await?.is_none() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    anyhow::Ok(())
                })
                .await
                .context("the worker did not read the file")??;
                assert_eq!(text().await?.as_deref(), Some(contents));
                Ok(())
            },
        )
        .await
    })
    .await
}
