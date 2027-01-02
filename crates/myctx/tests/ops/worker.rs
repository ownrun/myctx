use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
use myctx_schema::{KeyUse, open_data_key};
use myctx_test_basics::TestTempDir;
use myctx_test_database::{begin_role_tx, isolated};
use myctx_types::DatabaseKey;
use myctx_types::blob::BlobPutResult;
use sqlx::{Executor as _, PgPool};
use tokio::process::Command;
use uuid::Uuid;

/// Add a file on its own to the space of its owner, as the server does after an upload.
pub async fn add_file(
    admin: &PgPool,
    owner: Uuid,
    name: &str,
    stored: &BlobPutResult,
) -> Result<Uuid> {
    let mut tx = begin_role_tx(admin, "myctx_request", owner).await?;
    sqlx::query("SELECT context.add_blob($1, $2, $3)")
        .bind(stored.sha256_hex.as_str())
        .bind(stored.size_bytes as i64)
        .bind(stored.blob_ref.to_uri())
        .execute(&mut *tx)
        .await?;
    let id = sqlx::query_scalar(
        "SELECT context.add_record('file', context.acting_user(), $1, p_mime => 'text/plain', p_checksum => $2)",
    )
    .bind(name)
    .bind(stored.sha256_hex.as_str())
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

async fn wait_for(what: &str, mut done: impl AsyncFnMut() -> Result<bool>) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(60), async {
        while !done().await? {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    })
    .await
    .with_context(|| format!("timed out waiting for {what}"))?
}

/// The configuration of a server that keeps its files in the folder `blobs`.
pub fn config(dir: &Path) -> String {
    format!(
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
    )
}

pub fn server_config(dir: &Path, database: &str) -> String {
    let config = config(dir);
    if database.is_empty() {
        return config;
    }
    config.replacen("[server]", &format!("[server]\ndb_url = {database:?}"), 1)
}

/// Run a command until its log contains `ready`, check something, and stop it as a service manager would.
pub async fn while_running(
    dir: &Path,
    database: &str,
    args: &[&str],
    ready: &str,
    check: impl AsyncFnOnce(&Path) -> Result<()>,
) -> Result<()> {
    with_settings(dir, &server_config(dir, database), args, ready, check).await
}

async fn with_settings(
    dir: &Path,
    settings: &str,
    args: &[&str],
    ready: &str,
    check: impl AsyncFnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let log = dir.join("log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_myctx"));
    command.env_clear();
    let mut process = command
        .env("MYCTX_CONFIG_TOML", settings)
        .current_dir(dir)
        .args(args)
        .stdout(File::create(&log)?)
        .stderr(File::create(dir.join("errors"))?)
        .kill_on_drop(true)
        .spawn()?;
    wait_for(&format!("{args:?} to log {ready:?}"), async || {
        if fs::read_to_string(&log)?.contains(ready) {
            return Ok(true);
        }
        if let Some(status) = process.try_wait()? {
            let errors = fs::read_to_string(dir.join("errors"))?;
            anyhow::bail!("{args:?}: {status}: {errors}");
        }
        Ok(false)
    })
    .await?;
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

#[rstest::rstest]
#[case("serve")]
#[case("worker")]
#[tokio::test]
async fn a_service_stops_while_waiting_for_its_main_key(#[case] service: &str) -> Result<()> {
    let dir = TestTempDir::new("cli-stop-waiting")?;
    let (_, recipient) = myctx_age_keys::new_identity()?;
    let encrypted = age::encrypt_and_armor(
        &recipient.to_age()?,
        b"server.db_url = 'postgres://127.0.0.1:1/test'",
    )?;
    let base = config(dir.path()).replace("[server]", "[server]\ndb_url = { encrypted = true }");
    let address = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let settings = format!(
        "{base}\n[secrets]\nencrypted = '''{encrypted}'''\ntransport_key_file = '{}'\n",
        dir.join("transport.age").display()
    );
    let address_text = address.to_string();
    let (settings, args) = if service == "serve" {
        (
            format!("{settings}unlock_listen = '{address}'\n"),
            vec![service],
        )
    } else {
        (
            settings,
            vec![service, "--unlock-listen", address_text.as_str()],
        )
    };
    with_settings(
        dir.path(),
        &settings,
        &args,
        "waiting for the main key",
        async |_log| {
            let mut stream = TcpStream::connect(address)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.write_all(
                b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )?;
            let mut response = String::new();
            stream.read_to_string(&mut response)?;
            assert!(response.starts_with("HTTP/1.1 200 ") && response.ends_with("\r\n\r\nwaiting"));
            Ok(())
        },
    )
    .await?;
    assert!(fs::read_to_string(dir.join("log"))?.contains("received SIGTERM"));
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

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn background_jobs_run_only_where_requested() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let dir = TestTempDir::new("cli-worker")?;
        let without_jobs = "background jobs do not run in this process";

        add_expired_row(&db.admin).await?;
        while_running(
            dir.path(),
            &url,
            &["serve"],
            "myctx listening",
            async |log| {
                let log = fs::read_to_string(log)?;
                assert!(log.contains(without_jobs), "{log}");
                // The clean-up starts at once, so it would be done by now.
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(!cleaned_up(&db.admin).await?);
                Ok(())
            },
        )
        .await?;

        while_running(
            dir.path(),
            &url,
            &["worker"],
            "myctx worker started",
            async |_log| wait_for("the clean-up", async || cleaned_up(&db.admin).await).await,
        )
        .await?;

        add_expired_row(&db.admin).await?;
        while_running(
            dir.path(),
            &url,
            &["serve", "--with-worker"],
            "myctx listening",
            async |log| {
                let log = fs::read_to_string(log)?;
                assert!(!log.contains(without_jobs), "{log}");
                wait_for("the clean-up", async || cleaned_up(&db.admin).await).await
            },
        )
        .await
    })
    .await
}

/// A job that is cut off at the start can hold a mailbox for minutes.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_server_looks_at_its_jobs_only_after_it_has_the_port() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let dir = TestTempDir::new("cli-worker")?;
        let taken = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = taken.local_addr()?.to_string();
        let config = server_config(dir.path(), &url).replace("127.0.0.1:0", &address);
        // With a key, the sync of connected accounts is one of the jobs.
        let config = with_database_key(&db.admin, &config).await?;
        let refused = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .env("MYCTX_CONFIG_TOML", config)
            .current_dir(dir.path())
            .args(["serve", "--with-worker"])
            .output()
            .await?;
        assert!(!refused.status.success());
        let error = String::from_utf8(refused.stderr)?;
        assert!(error.contains("failed to bind"), "{error}");
        let log = String::from_utf8(refused.stdout)?;
        assert!(!log.contains("background sync loop started"), "{log}");
        Ok(())
    })
    .await
}

/// A service manager stops a server that takes too long, and a job that is cut off can hold a mailbox for minutes.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_jobs_stop_while_a_request_is_still_open() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let dir = TestTempDir::new("cli-worker")?;
        let mut waiting = None;
        while_running(
            dir.path(),
            &url,
            &["serve", "--with-worker"],
            "myctx listening",
            async |log| {
                let text = fs::read_to_string(log)?;
                let (_, rest) = text.split_once(r#""bind_addr":""#).context("no address")?;
                let (address, _) = rest.split_once('"').context("no address")?;
                let mut request = TcpStream::connect(address)?;
                request.set_read_timeout(Some(Duration::from_secs(10)))?;
                request.write_all(
                    b"POST /oauth/backchannel-logout/default HTTP/1.1\r\nHost: ctx.example.com\r\n\
                      Content-Length: 9\r\nExpect: 100-continue\r\n\r\n",
                )?;
                // The server asks for the body, so it waits for this request.
                let mut asked = [0; 12];
                request.read_exact(&mut asked)?;
                assert_eq!(&asked, b"HTTP/1.1 100");
                let log = log.to_owned();
                waiting = Some(std::thread::spawn(move || {
                    let stopped = std::iter::repeat_with(|| {
                        std::thread::sleep(Duration::from_millis(100));
                        fs::read_to_string(&log)
                            .is_ok_and(|log| log.contains("background jobs stopped"))
                    })
                    // Less than the server waits for the body.
                    .take(100)
                    .any(|stopped| stopped);
                    drop(request);
                    stopped
                }));
                Ok(())
            },
        )
        .await?;
        let stopped = waiting.context("no request")?.join();
        assert!(
            stopped.is_ok_and(|stopped| stopped),
            "the jobs waited for the request"
        );
        Ok(())
    })
    .await
}

/// Only a server or worker may register a database key, so do that before management commands.
async fn with_database_key(admin: &PgPool, config: &str) -> Result<String> {
    let key = DatabaseKey::generate();
    open_data_key(admin, Some(&key), KeyUse::Startup).await?;
    Ok(config.replacen(
        "[server]",
        &format!("[server]\ndatabase_key = {:?}", key.encode().expose()),
        1,
    ))
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_mailbox_can_be_connected_and_changed_by_command() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let alice = db.create_user("alice").await?;
        let dir = TestTempDir::new("cli-mailbox")?;
        let config = with_database_key(&db.admin, &server_config(dir.path(), &url)).await?;
        fs::write(dir.join("password"), "secret\n")?;
        let upsert = async |user: &str, host: &str| -> Result<(bool, String)> {
            let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
                .env_clear()
                .env("MYCTX_CONFIG_TOML", &config)
                .current_dir(dir.path())
                .args(["upsert-connected-account", "--no-test", "--password-stdin"])
                .args(["--name", "Mail", "--username", "alice@example.com"])
                .args(["--user", user, "--host", host])
                .stdin(File::open(dir.join("password"))?)
                .output()
                .await?;
            let text = if output.status.success() { output.stdout } else { output.stderr };
            Ok((output.status.success(), String::from_utf8(text)?))
        };

        let (ok, created) = upsert("alice", "imap.example.com").await?;
        assert!(ok && created.contains(r#""created":true"#), "{created}");
        // A command has no option for these.
        sqlx::query(r#"UPDATE ingest.connected_accounts SET config = config || '{"only_matching_rules": true}'"#)
            .execute(&db.admin)
            .await?;
        let (ok, changed) = upsert(&alice.to_string(), "mail.example.com").await?;
        assert!(ok && changed.contains(r#""created":false"#), "{changed}");
        let saved: Vec<(String, bool)> = sqlx::query_as(
            "SELECT config->>'host', (config->>'only_matching_rules')::boolean FROM ingest.connected_accounts",
        )
        .fetch_all(&db.admin)
        .await?;
        assert_eq!(saved, [("mail.example.com".to_owned(), true)]);

        let (ok, error) = upsert("bob", "imap.example.com").await?;
        assert!(!ok && error.contains("enabled user"), "{error}");
        Ok(())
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

        let dir = TestTempDir::new("cli-worker")?;
        let ready = "myctx listening";
        let refused = while_running(dir.path(), &url, &["serve"], ready, async |_log| Ok(())).await;
        let error = format!(
            "{:#}",
            refused.err().context("served an unfinished database")?
        );
        assert!(error.contains("Run `myctx db migrate`"), "{error}");

        while_running(
            dir.path(),
            &url,
            &["serve", "--wait-for-db-secs", "60"],
            "database not ready; retrying",
            async |log| {
                assert!(!fs::read_to_string(log)?.contains(ready));
                set_migrated(true).await?;
                wait_for("the server", async || {
                    Ok(fs::read_to_string(log)?.contains(ready))
                })
                .await
            },
        )
        .await
    })
    .await
}

/// A missing key stops the server and doctor. Doctor must never claim a fresh database.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn nothing_starts_without_the_database_key() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let dir = TestTempDir::new("cli-worker")?;
        let refused_because = async |reason: &str| -> Result<()> {
            let ready = "myctx listening";
            let refused =
                while_running(dir.path(), &url, &["serve"], ready, async |_log| Ok(())).await;
            let error = format!("{:#}", refused.err().context("the server started")?);
            assert!(error.contains(reason), "{error}");

            let doctor = Command::new(env!("CARGO_BIN_EXE_myctx"))
                .env_clear()
                .env("MYCTX_CONFIG_TOML", server_config(dir.path(), &url))
                .current_dir(dir.path())
                .arg("doctor")
                .output()
                .await?;
            let report = String::from_utf8(doctor.stdout)?;
            assert!(report.contains(reason), "{report}");
            assert!(!doctor.status.success(), "{report}");
            Ok(())
        };
        let key = DatabaseKey::generate();
        let config = server_config(dir.path(), &url).replacen(
            "[server]",
            &format!("[server]\ndatabase_key = {:?}", key.encode().expose()),
            1,
        );
        let doctor = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .env("MYCTX_CONFIG_TOML", config)
            .current_dir(dir.path())
            .arg("doctor")
            .output()
            .await?;
        assert!(!doctor.status.success());
        assert!(String::from_utf8(doctor.stdout)?.contains("no database key ID"));
        assert!(
            open_data_key(&db.admin, None, KeyUse::Check)
                .await?
                .id()
                .is_none()
        );
        open_data_key(&db.admin, Some(&key), KeyUse::Startup).await?;
        refused_because("the database requires server.database_key").await?;

        // An upgrade can still add the key, so the version comes first.
        sqlx::query("UPDATE public._sqlx_migrations SET success = false")
            .execute(&db.admin)
            .await?;
        refused_because("Run `myctx db migrate`").await?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_worker_saves_the_text_of_files_in_the_storage_folder() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let alice = db.create_user("alice").await?;
        let dir = TestTempDir::new("cli-worker")?;
        let contents = "Spare\u{202E} poles";
        let stored = LocalPlaintextBlobStore::open(dir.join("blobs"))?
            .put(Box::pin(contents.as_bytes()), 1024)
            .await?;
        let file = add_file(&db.admin, alice, "poles.txt", &stored).await?;

        while_running(
            dir.path(),
            &url,
            &["worker"],
            "myctx worker started",
            async |_log| {
                wait_for("the text of the file", async || {
                    let saved = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT FROM context.record_pages WHERE body = $1)",
                    );
                    Ok(saved.bind("Spare\u{FFFD} poles").fetch_one(&db.admin).await?)
                })
                .await
            },
        )
        .await?;

        // Someone removes the file while the worker reads it. Its text must not stay.
        db.admin.execute("DELETE FROM context.record_pages").await?;
        let mut removing = db.admin.begin().await?;
        sqlx::query("UPDATE context.records SET archived_at = now() WHERE id = $1")
            .bind(file)
            .execute(&mut *removing)
            .await?;
        while_running(
            dir.path(),
            &url,
            &["worker"],
            "myctx worker started",
            async |_log| {
                wait_for("the worker to wait for the removal", async || {
                    let waits = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT FROM pg_stat_activity
                         WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)",
                    );
                    Ok(waits.fetch_one(&db.admin).await?)
                })
                .await?;
                Ok(removing.commit().await?)
            },
        )
        .await?;
        // The worker has stopped, so its last write is done.
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM context.record_pages")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(left, 0, "the text of a removed file stayed");
        Ok(())
    })
    .await
}
