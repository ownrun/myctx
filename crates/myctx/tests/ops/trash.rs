//! `myctx gc` removes for good what is overdue in the trash, and only that.
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
use myctx_test_basics::TestTempDir;
use myctx_test_database::{begin_role_tx, isolated};
use sqlx::Executor as _;

use crate::cli::cli_with;
use crate::worker::{add_file, server_config, while_running};

/// The samples that PostgreSQL keeps of the columns, for its plans.
const SAMPLED: &str =
    "SELECT coalesce(string_agg(tablename || '.' || attname, ' ' ORDER BY tablename, attname), '')
    FROM pg_stats WHERE schemaname IN ('context', 'mcp')
    AND concat_ws(' ', most_common_vals, histogram_bounds, most_common_elems) LIKE '%zqgone%'";

const A_TOKEN: &str =
    "\n[embeddings.profiles.default]\nprovider='bge-m3'\nhost='novita'\ntoken='DEMO-token'\n";

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn gc_removes_what_is_overdue_and_then_its_contents() -> Result<()> {
    isolated(async |db| {
        let runtime = db.prepare().await?;
        let mom = db.create_user("mom").await?;
        let dir = TestTempDir::new("cli-gc")?;
        let store = LocalPlaintextBlobStore::open(dir.join("blobs"))?;
        let mut stored = Vec::new();
        for contents in ["kept", "gone", "waiting", "draft", "final"] {
            stored.push(store.put(Box::pin(contents.as_bytes()), 1024).await?);
        }
        let on_disk = |number: usize| -> PathBuf {
            let hex = stored[number].sha256_hex.as_str();
            dir.join("blobs/sha256").join(&hex[..2]).join(&hex[2..4]).join(hex)
        };
        let disk = || [0, 1, 2, 3, 4].map(|number| on_disk(number).exists());

        add_file(&db.admin, mom, "kept.txt", &stored[0]).await?;
        let copy = add_file(&db.admin, mom, "zqgone copy.txt", &stored[0]).await?;
        let gone = add_file(&db.admin, mom, "zqgone.txt", &stored[1]).await?;
        let waiting = add_file(&db.admin, mom, "waiting.txt", &stored[2]).await?;
        let replaced = add_file(&db.admin, mom, "plan.txt", &stored[3]).await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_request", mom).await?;
        sqlx::query("SELECT context.add_blob($1, $2, $3)")
            .bind(stored[4].sha256_hex.as_str())
            .bind(stored[4].size_bytes as i64)
            .bind(stored[4].blob_ref.to_uri())
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT context.replace_file($1, 1, 'text/plain', $2)")
            .bind(replaced)
            .bind(stored[4].sha256_hex.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_request", mom).await?;
        // The only page of all files, so its table is empty afterwards.
        sqlx::query(
            "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
             SELECT v.id, v.record_id, 1, n, 'zqgone page ' || n
             FROM context.record_versions v, generate_series(1, 3) n WHERE v.record_id = $1",
        )
        .bind(gone)
        .execute(&mut *tx)
        .await?;
        for (id, days) in [(copy, 0), (gone, 0), (waiting, 30)] {
            sqlx::query("SELECT context.move_to_trash($1, 1, $2)")
                .bind(id)
                .bind(days)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "SELECT context.move_to_trash(r.id, r.revision, 0, v.id)
             FROM context.records r JOIN context.record_versions v ON v.record_id = r.id
             WHERE r.id = $1 AND v.version = 1",
        )
        .bind(replaced)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        db.admin.execute("ANALYZE").await?;
        let sampled = || sqlx::query_scalar::<_, String>(SAMPLED).fetch_one(&db.admin);
        assert_eq!(
            sampled().await?,
            "record_pages.body record_pages.terms record_titles.normalized record_titles.terms record_titles.words record_versions.title record_words.terms records.title search_vocab.word"
        );

        let toml = server_config(dir.path(), &runtime);
        let settings = [("MYCTX_CONFIG_TOML", toml.as_str())];
        let at_once = ["--grace-hours", "0", "--allow-short-grace"];
        let run = |args: &[&str]| cli_with(db, &settings, args, None);

        // The same contents are in use elsewhere, so only two of the three go.
        let dry = run(&[&["gc", "--dry-run"][..], &at_once].concat())?;
        assert!(
            dry.contains("2 records and 1 earlier versions of others. Nothing else uses 2 of their stored contents (9 bytes)"),
            "{dry}"
        );
        // All commands that read the contents of several stores load the settings in the same way.
        let path = dir.join("config.toml");
        fs::write(&path, format!("{toml}{A_TOKEN}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let from_file = ("MYCTX_CONFIG", path.to_str().context("path")?);
        let open = Some("everybody on this machine can use the file");
        cli_with(db, &[from_file], &["gc-blobs"], open)?;
        let old = ("MYCTX_S3_ACCESS_KEY_ID_FILE", "/key");
        let moved = Some("MYCTX_S3_ACCESS_KEY_ID_FILE is no longer read");
        cli_with(db, &[from_file, old], &["gc-blobs"], moved)?;
        // A wrong setting stops before anything is deleted. As a service too, it ends and does not try again for ever.
        let no_folder = server_config(&dir.join("elsewhere"), &runtime);
        [
            (&toml, &["--store", "elsewhere"][..], "\"elsewhere\" is not configured"),
            (&toml, &["--store", "Not A Name"], "invalid --store"),
            (&toml, &["--grace-hours", "1"], "below the minimum safe grace floor"),
            (&toml, &["--only", "trash", "--store", "elsewhere"], "cannot be used with --only trash"),
            (&no_folder, &[], "failed opening unencrypted local store"),
        ]
        .into_iter()
        .try_for_each(|(toml, wrong, reason)| {
            let settings = [("MYCTX_CONFIG_TOML", toml.as_str())];
            cli_with(db, &settings, &[&["gc"], wrong].concat(), Some(reason))?;
            assert_eq!(run(&[&["gc", "--dry-run"][..], &at_once].concat())?, dry);
            cli_with(db, &settings, &[&["gc", "--daily"], wrong].concat(), Some("myctx worker")).map(drop)
        })?;
        // The old command leaves the trash alone.
        run(&[&["gc-blobs"][..], &at_once].concat())?;
        run(&[&["gc", "--only", "contents"][..], &at_once].concat())?;
        assert_eq!(disk(), [true; 5]);

        // The first step works where no store is configured.
        let first = cli_with(db, &[("MYCTX_DATABASE_URL",&runtime)], &["gc", "--only", "trash"], None)?;
        assert!(first.contains("2 records and 1 earlier versions"), "{first}");
        assert_eq!(disk(), [true; 5]);
        assert_eq!(sampled().await?, "audit_log.old_data");
        let left: Vec<String> = sqlx::query_scalar(
            "SELECT r.title || ' ' || v.version FROM context.records r
             JOIN context.record_versions v ON v.record_id = r.id ORDER BY 1",
        )
        .fetch_all(&db.admin)
        .await?;
        assert_eq!(left, ["kept.txt 1", "plan.txt 2", "waiting.txt 1"]);

        let second = run(&[&["gc"][..], &at_once].concat())?;
        assert!(second.contains("0 records and 0 earlier versions"), "{second}");
        assert_eq!(disk(), [true, false, true, false, true]);

        // The worker empties the trash, schedules the next run and stops when asked.
        let mut tx = begin_role_tx(&db.admin, "myctx_request", mom).await?;
        sqlx::query(
            "SELECT context.delete_now(record_id, purge_at) FROM context.my_trash() WHERE record_id = $1",
        )
            .bind(waiting)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        while_running(
            dir.path(),
            &runtime,
            &["worker"],
            "myctx worker started",
            async |log| {
                // Upload expiry can hold the first maintenance claim. Allow one minute for
                // the daily job to try again, in addition to the usual minute for the work.
                tokio::time::timeout(Duration::from_secs(120), async {
                    loop {
                        let output = fs::read_to_string(log)?;
                        if output.contains("daily clean-up failed") {
                            anyhow::bail!("daily clean-up failed");
                        }
                        if output.contains("daily clean-up finished") {
                            return anyhow::Ok(());
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
                .context("the worker did not finish daily clean-up")??;
                let done: bool = sqlx::query_scalar(
                    "SELECT last_success IS NOT NULL AND due > now()
                        AND NOT EXISTS (SELECT FROM context.records WHERE id = $1)
                     FROM mcp.maintenance",
                )
                .bind(waiting)
                .fetch_one(&db.admin)
                .await?;
                assert!(done);
                Ok(())
            },
        )
        .await
    })
    .await
}
