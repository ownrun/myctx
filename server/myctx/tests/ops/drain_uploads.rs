//! `myctx keys drain-uploads` when the file store refuses a request.
use anyhow::Result;
use http::StatusCode;
use myctx_blobs::MockS3Server;
use myctx_schema_tests::isolated;
use myctx_test_support::fixtures::encryption_toml_block;
use myctx_types::StoreId;
use tokio::process::Command;

/// The upload is already `aborted`, so another run would not repeat the request.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_failed_abort_does_not_stop_the_delete_but_fails_the_command() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        let s3 = MockS3Server::start("myctx-drain").await?;
        let store = StoreId::now_v7();
        let recipient = age::pq::Identity::generate().to_public().to_string();
        // The upload began before the last change of the generation key.
        let (old, active) = ("a".repeat(64), "b".repeat(64));
        let toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{}"
region = "us-east-1"
bucket = "{}"
prefix = "prod"
path_style = true
allow_insecure_http = true

{}"#,
            s3.endpoint(),
            s3.bucket(),
            encryption_toml_block("myb2", store, 2, 3, &[(1, &old), (2, &active)], &[&recipient]),
        );

        // All parts arrived, but the file is not in any record.
        let key = "prod/blobs/unpublished";
        s3.put_raw_object(key, b"parts".to_vec());
        sqlx::query(
            "INSERT INTO mcp.blob_uploads (user_id, actor, space, store_name, store_id, blob_id, s3_key, s3_upload_id,
               chunks_per_part, gen_id, gen_commitment, encrypted_dek, filename, resolved_mime_type, reason,
               total_size_bytes, part_size_bytes, total_parts, next_part_number, computed_sha256, status, expires_at)
             VALUES ($1, 'console', 'mom', 'myb2', $2, uuidv7(), $3, 'upload', 5, 1, $4, decode(repeat('00', 72), 'hex'),
               'scan.pdf', 'application/pdf', 'Scan', 5, 5242880, 1, 2, repeat('c', 64), 'completing', now() + interval '1 hour')",
        )
        .bind(mom)
        .bind(store.as_uuid())
        .bind(key)
        .bind(&old)
        .execute(&db.admin)
        .await?;

        s3.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "Access Denied");
        let drain = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .args(["keys", "--store", "myb2", "drain-uploads", "--all-gens"])
            .env_clear()
            .env("DATABASE_URL", &db.owner_url)
            .env("MYCTX_CONFIG_TOML", &toml)
            .env("MYCTX_STORE_MYB2_ACCESS_KEY_ID", "test")
            .env("MYCTX_STORE_MYB2_SECRET_ACCESS_KEY", "test")
            .output()
            .await?;
        let stderr = String::from_utf8(drain.stderr)?;
        assert!(!drain.status.success(), "{stderr}");
        assert!(stderr.contains("failed 1 S3 cleanup request(s)"), "{stderr}");
        assert!(stderr.contains(key), "{stderr}");
        let report: serde_json::Value = serde_json::from_slice(&drain.stdout)?;
        assert_eq!(report["aborted"], 1);
        assert_eq!(report["s3_cleanup_errors"], 1);
        assert_eq!(report["s3_deleted_objects"], 1);
        assert_eq!(report["remaining_non_terminal"], 0);
        assert!(s3.get_raw_object(key).is_none());
        let status: String = sqlx::query_scalar("SELECT status FROM mcp.blob_uploads")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(status, "aborted");
        Ok(())
    })
    .await
}
