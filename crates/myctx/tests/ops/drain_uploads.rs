//! Draining uploads and collecting unused files in S3.
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use http::StatusCode;
use myctx_test_database::{TestDatabase, isolated};
use myctx_test_server::fixtures::encryption_toml_block;
use myctx_test_stores::MockS3Server;
use myctx_types::StoreId;
use tokio::process::Command;
use uuid::Uuid;

/// A store in S3, and uploads to it that began before the last change of the generation key.
struct Uploads<'a> {
    db: &'a TestDatabase,
    s3: MockS3Server,
    mom: Uuid,
    store: StoreId,
    old_commitment: String,
    toml: String,
}

impl<'a> Uploads<'a> {
    async fn new(db: &'a TestDatabase) -> Result<Self> {
        let runtime = db.prepare().await?;
        let mom = db.create_user("mom").await?;
        let s3 = MockS3Server::start("myctx-drain").await?;
        let store = StoreId::now_v7();
        let recipient = age::pq::Identity::generate().to_public().to_string();
        let (old_commitment, active) = ("a".repeat(64), "b".repeat(64));
        let toml = format!(
            r#"
[server]
db_url = "{runtime}"
public_base_url = "https://ctx.example.com"

[auth.provider]
issuer = "https://id.example.com"
client_id = "myctx-console"
[auth.external_as]

[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
access_key_id = "test"
secret_access_key = "test"
endpoint = "{}"
region = "us-east-1"
bucket = "{}"
prefix = "prod"
path_style = true
allow_insecure_http = true

{}"#,
            s3.endpoint(),
            s3.bucket(),
            encryption_toml_block(
                "myb2",
                store,
                2,
                3,
                &[(1, &old_commitment), (2, &active)],
                &[&recipient]
            ),
        );
        Ok(Self {
            db,
            s3,
            mom,
            store,
            old_commitment,
            toml,
        })
    }

    async fn failed_gc(&self, cause: &str) -> Result<serde_json::Value> {
        let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .arg("gc")
            .env_clear()
            .env("MYCTX_CONFIG_TOML", &self.toml)
            .output()
            .await?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(cause), "{stderr}");
        let stdout = String::from_utf8(output.stdout)?;
        let (trash, files) = stdout.split_once('\n').context("missing report")?;
        let prefix = "Removed from the trash: 0 records";
        assert!(trash.starts_with(prefix), "{stdout}");
        serde_json::from_str(files).context("file report")
    }

    /// All parts arrived, and S3 joined them.
    async fn add(&self, key: &str, status: &str) -> Result<Uuid> {
        self.s3.put_raw_object(key, b"parts".to_vec());
        Ok(sqlx::query_scalar(
            "INSERT INTO mcp.blob_uploads (user_id, actor, space, store_name, store_id, blob_id, s3_key, s3_upload_id,
               chunks_per_part, gen_id, gen_commitment, encrypted_dek, filename, resolved_mime_type, reason,
               total_size_bytes, part_size_bytes, total_parts, next_part_number, computed_sha256, status, expires_at)
             VALUES ($1, 'console', 'mom', 'myb2', $2, uuidv7(), $3, 'upload', 5, 1, $4,
               CASE WHEN $5 <> 'published' THEN decode(repeat('00', 72), 'hex') END, 'scan.pdf', 'application/pdf',
               'Scan', 5, 5242880, 1, 2, repeat('c', 64), $5, now() + interval '1 hour')
             RETURNING id",
        )
        .bind(self.mom)
        .bind(self.store.as_uuid())
        .bind(key)
        .bind(&self.old_commitment)
        .bind(status)
        .fetch_one(&self.db.admin)
        .await?)
    }

    async fn status(&self, upload: Uuid) -> Result<String> {
        Ok(
            sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
                .bind(upload)
                .fetch_one(&self.db.admin)
                .await?,
        )
    }

    /// `gens` is the option that says which generations.
    async fn drain(&self, gens: &[&str]) -> Result<Drained> {
        let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .args(["keys", "--store", "myb2", "drain-uploads"])
            .args(gens)
            .env_clear()
            .env("MYCTX_DATABASE_URL", &self.db.owner_url)
            .env("MYCTX_CONFIG_TOML", &self.toml)
            .output()
            .await?;
        Ok(Drained {
            succeeded: output.status.success(),
            report: serde_json::from_slice(&output.stdout)?,
            stderr: String::from_utf8(output.stderr)?,
        })
    }
}

struct Drained {
    succeeded: bool,
    report: serde_json::Value,
    stderr: String,
}

/// The upload is already `aborted`, so another run would not repeat the request.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_failed_abort_does_not_stop_the_delete_but_fails_the_command() -> Result<()> {
    isolated(async |db| {
        let uploads = Uploads::new(db).await?;
        // Only one file is in a record.
        let key = "prod/blobs/00/01/01890000-0000-7000-8000-000000000001";
        let published_key = "prod/blobs/00/02/01890000-0000-7000-8000-000000000002";
        let published = uploads.add(published_key, "published").await?;
        let unpublished = uploads.add(key, "completing").await?;

        uploads
            .s3
            .inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "Access Denied");
        let Drained {
            succeeded,
            report,
            stderr,
        } = uploads.drain(&["--all-gens"]).await?;
        assert!(!succeeded, "{stderr}");
        assert!(
            stderr.contains("failed 1 S3 cleanup request(s)"),
            "{stderr}"
        );
        assert!(stderr.contains(key), "{stderr}");
        assert_eq!(report["aborted"], 1);
        assert_eq!(report["s3_cleanup_errors"], 1);
        assert_eq!(report["s3_deleted_objects"], 1);
        assert_eq!(report["remaining_non_terminal"], 0);
        assert!(uploads.s3.get_raw_object(key).is_none());
        assert!(uploads.s3.get_raw_object(published_key).is_some());
        assert_eq!(uploads.status(unpublished).await?, "aborted");
        assert_eq!(uploads.status(published).await?, "published");
        Ok(())
    })
    .await
}

/// S3 joined the parts and then answered with an error, so the upload is open again. Draining another generation leaves
/// it alone.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_open_upload_leaves_no_object() -> Result<()> {
    isolated(async |db| {
        let uploads = Uploads::new(db).await?;
        let key = "prod/blobs/00/03/01890000-0000-7000-8000-000000000003";
        let open = uploads.add(key, "open").await?;
        let other = uploads.drain(&["--gen", "2"]).await?;
        assert!(other.succeeded, "{}", other.stderr);
        assert_eq!(other.report["inspected"], 0);
        assert_eq!(other.report["remaining_non_terminal"], 0);
        assert_eq!(uploads.status(open).await?, "open");
        let drained = uploads.drain(&["--all-gens"]).await?;
        assert!(drained.succeeded, "{}", drained.stderr);
        assert_eq!(drained.report["s3_deleted_objects"], 1);
        assert!(uploads.s3.get_raw_object(key).is_none());
        assert_eq!(uploads.status(open).await?, "aborted");
        Ok(())
    })
    .await
}

/// A refused deletion must neither hide the command's report nor count as a successful daily run.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn full_gc_reports_a_failed_file_and_exits_with_an_error() -> Result<()> {
    isolated(async |db| {
        let uploads = Uploads::new(db).await?;
        let key = "prod/blobs/00/04/01890000-0000-7000-8000-000000000004";
        uploads.s3.put_raw_object(key, vec![1]);
        let changed = uploads
            .s3
            .set_object_last_modified(key, SystemTime::UNIX_EPOCH);
        assert!(changed);
        uploads.s3.set_delete_error_keys([key.to_owned()]);

        let report = uploads.failed_gc("totals.failed=1").await?;
        assert_eq!(report["totals"]["failed"], 1);
        assert_eq!(report["stores"][0]["failed"], 1);
        assert!(uploads.s3.get_raw_object(key).is_some());
        // The next pass can delete the file even if the database refresh fails.
        uploads.s3.set_delete_error_keys([]);
        sqlx::query(
            "CREATE OR REPLACE FUNCTION mcp.refresh_search(token uuid, samples boolean)
             RETURNS void LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'refresh interrupted'; END; $$",
        )
        .execute(&db.admin)
        .await?;
        let report = uploads.failed_gc("refresh interrupted").await?;
        assert_eq!(report["totals"]["failed"], 0);
        assert!(uploads.s3.get_raw_object(key).is_none());
        let sql = "SELECT ticket IS NULL AND last_success IS NULL FROM mcp.maintenance";
        let released: bool = sqlx::query_scalar(sql).fetch_one(&db.admin).await?;
        assert!(released);
        Ok(())
    })
    .await
}
