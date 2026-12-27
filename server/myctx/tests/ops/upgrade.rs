//! The upgrade of an installation that has secret fields, with the command that people run.
use std::fs;

use anyhow::{Context, Result};
use myctx_blobs::test_helpers::TestTempDir;
use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
use myctx_database_tests::{describe, isolated};
use sqlx::Executor as _;

use super::cli::cli_with;
use super::worker::config;

/// The values were encrypted by an older version for this document, with the public key of the demo.
/// The first value of the Wi-Fi password was replaced in the save that added it.
const OLD_DATA: &str = "
    INSERT INTO context.users (username) VALUES ('mom');
    INSERT INTO context.documents (id, space, title, body)
      VALUES ('01a2d000-0000-7000-8000-000000000042', 'mom', 'Home Wi-Fi', 'The guest network is Maple.');
    INSERT INTO vault.entries (id, document_id, kind, name, is_secret, archived_at)
      SELECT ('00000000-0000-7000-8000-00000000000' || n)::uuid, '01a2d000-0000-7000-8000-000000000042', kind, name, secret, ended
      FROM (VALUES
        (1, 'field', 'wifi_password', true, NULL::timestamptz), (2, 'field', 'router_pin', true, NULL),
        (3, 'file', NULL, false, NULL), (4, 'file', NULL, true, NULL), (5, 'file', NULL, false, '2026-02-01')
      ) e (n, kind, name, secret, ended);
    INSERT INTO vault.field_versions (entry_id, revision, value, replaced_at, created_at) VALUES
      ('00000000-0000-7000-8000-000000000001', 1, 'v1:9b3738f3e41c42d4:TipvQSNOwr09WNrdWuqgKxzk4bBWzhlknG4MveESNhotl1OvAbWIMiukdw', '2026-01-01', '2026-01-01'),
      ('00000000-0000-7000-8000-000000000001', 2, 'v1:9b3738f3e41c42d4:TipvQSNOwr09WNrdWuqgKxzk4bBWzhlknG4MveESNhotl1OvAbWIMiukdw', NULL, '2026-01-01'),
      ('00000000-0000-7000-8000-000000000002', 1, 'v1:9b3738f3e41c42d4:XQBI7VvfrpWMfRZpKq1JWpgjSchixZxHNvCcGjSE4KrWl9uIziAQlSx4', NULL, '2026-01-01')";

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_upgrade_needs_the_key_of_secret_fields_and_keeps_all_contents() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        cli_with(db, &[], &["db", "revert", "--to", "20261231000006", "--yes"], None)?;
        db.admin.execute(OLD_DATA).await?;
        let dir = TestTempDir::new("cli-upgrade")?;
        let store = LocalPlaintextBlobStore::open(dir.join("blobs"))?;
        // An earlier version, the current one, a secret file and an archived one.
        for (contents, entry, version, replaced) in [
            ("first", 3, 1, Some("2026-01-02")),
            ("second", 3, 2, None),
            ("secret", 4, 1, None),
            ("archived", 5, 1, None),
        ] {
            let stored = store.put(Box::pin(contents.as_bytes()), 1024).await?;
            sqlx::query("INSERT INTO vault.blobs (sha256, size_bytes, uri) VALUES ($1, $2, $3)")
                .bind(stored.sha256_hex.as_str())
                .bind(stored.size_bytes as i64)
                .bind(stored.blob_ref.to_uri())
                .execute(&db.admin)
                .await?;
            sqlx::query(
                "INSERT INTO vault.file_versions (entry_id, revision, filename, mime_type, checksum, size_bytes, replaced_at, created_at)
                 VALUES (('00000000-0000-7000-8000-00000000000' || $1::integer)::uuid, $2, $3 || '.txt', 'text/plain', $4, $5, $6::text::timestamptz, '2026-01-01')",
            )
            .bind(entry)
            .bind(version)
            .bind(contents)
            .bind(stored.sha256_hex.as_str())
            .bind(stored.size_bytes as i64)
            .bind(replaced)
            .execute(&db.admin)
            .await?;
        }

        let before = describe(&db.admin).await?;
        let migrate = ["db", "migrate"];
        let refusal = cli_with(db, &[], &migrate, Some("--secrets-key-file"))?;
        assert!(refusal.contains("Nothing was changed"), "{refusal}");
        let key_file = dir.join("secrets_key");
        fs::write(&key_file, "08".repeat(32))?;
        let key_path = key_file.to_str().context("path")?;
        let with_wrong_file = [("MYCTX_SECRETS_KEY_FILE", key_path)];
        let refusal = cli_with(db, &with_wrong_file, &migrate, Some("encrypted with key 9b3738f3e41c42d4"))?;
        assert!(refusal.contains("Nothing was changed"), "{refusal}");
        assert!(before == describe(&db.admin).await?);
        let fields: i64 = sqlx::query_scalar("SELECT count(*) FROM vault.field_versions")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(fields, 3);

        // The option counts before the environment.
        fs::write(&key_file, "de".repeat(32))?;
        let done = cli_with(
            db,
            &[("MYCTX_SECRETS_KEY", "not a key")],
            &["db", "migrate", "--secrets-key-file", key_path],
            None,
        )?;
        assert!(done.contains("1 earlier values of secret fields were replaced"), "{done}");
        assert!(!done.contains("DEMO-"), "{done}");
        let (title, sensitive, text): (String, bool, String) = sqlx::query_as(
            "SELECT r.title, r.sensitive, t.body FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
             JOIN context.record_links l ON l.to_id = r.id AND l.relation = 'secret_fields'
             WHERE l.from_id = '01a2d000-0000-7000-8000-000000000042'",
        )
        .fetch_one(&db.admin)
        .await?;
        assert_eq!((title.as_str(), sensitive), ("Home Wi-Fi (secret fields)", true));
        assert!(text.contains("DEMO-maple-42") && text.contains("DEMO-private"), "{text}");

        // The fields are gone, so the key can go too.
        cli_with(db, &[("MYCTX_SECRETS_KEY_FILE", "/gone")], &migrate, None)?;
        cli_with(db, &[], &["db", "check"], None)?;

        let toml = config(dir.path());
        let gc = cli_with(
            db,
            &[("MYCTX_CONFIG_TOML", &toml)],
            &["gc", "--grace-hours", "0", "--allow-short-grace"],
            None,
        )?;
        assert!(gc.contains("0 records and 0 earlier versions"), "{gc}");
        assert!(gc.contains("\"referenced\": 4") && gc.contains("\"deleted\": 0"), "{gc}");
        Ok(())
    })
    .await
}
