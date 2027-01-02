//! The setup of a new installation makes the main key itself, and the restore key can come later.
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result};
use myctx_test_basics::TestTempDir;
use myctx_test_database::exclusive;
use sqlx::Executor as _;

use crate::cli::cli_with;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_setup_makes_one_main_key_and_never_replaces_it() -> Result<()> {
    exclusive(async |db| {
        // The database has no tables yet.
        db.admin.execute(myctx_schema::SETUP_SQL).await?;
        let dir = TestTempDir::new("setup-keys")?;
        let folder = dir.join("keys");
        fs::create_dir(&folder)?;
        let main_file = folder.join("main_key");
        let main_path = main_file.to_str().context("path")?;
        let main_key = ("MYCTX_MAIN_KEY_FILE", main_path);
        let migrate = ["db", "migrate"];

        // Several jobs at the same time.
        let jobs = (0..4)
            .map(|_| {
                Command::new(env!("CARGO_BIN_EXE_myctx"))
                    .env_clear()
                    .env("MYCTX_DATABASE_URL", &db.owner_url)
                    .env(main_key.0, main_key.1)
                    .args(migrate)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        jobs.into_iter().try_for_each(|job| {
            let output = job.wait_with_output()?;
            anyhow::ensure!(output.status.success(), "{output:?}");
            anyhow::Ok(())
        })?;
        let files = fs::read_dir(&folder)?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(files.len(), 1, "{files:?}");
        assert_eq!(files[0].metadata()?.permissions().mode() & 0o777, 0o600);
        let made = fs::read_to_string(&main_file)?;
        let key_id = || -> Result<String> {
            let shown = cli_with(db, &[main_key], &["db", "key", "show"], None)?;
            Ok(shown.split(", made at").next().context("no ID")?.to_owned())
        };
        let first = key_id()?;

        // Without a restore key, the main key does not count as one, and can be replaced alone.
        let shown = cli_with(db, &[main_key], &["db", "key", "show"], None)?;
        assert!(shown.contains("There is no restore key."), "{shown}");
        let test = |file| ["db", "key", "test", "--restore-key-file", file];
        cli_with(db, &[], &test(main_path), Some("not the restore key"))?;
        cli_with(db, &[main_key], &["db", "key", "reseal"], None)?;
        let said = cli_with(db, &[main_key], &migrate, None)?;
        assert!(said.contains("There is no restore key yet"), "{said}");

        // It comes later, and opens the same data key.
        let restore = cli_with(db, &[], &["db", "key", "new"], None)?;
        let public = restore
            .lines()
            .find_map(|line| line.strip_prefix("# public key: "))
            .context("public key")?;
        let restore_file = dir.join("restore");
        fs::write(&restore_file, &restore)?;
        fs::set_permissions(&restore_file, fs::Permissions::from_mode(0o600))?;
        let with_restore = [main_key, ("MYCTX_RESTORE_RECIPIENT", public)];
        let said = cli_with(db, &with_restore, &migrate, None)?;
        assert!(
            said.contains("The restore key opens the data key now"),
            "{said}"
        );
        cli_with(db, &[], &test(restore_file.to_str().context("path")?), None)?;
        assert_eq!(key_id()?, first);
        let again = cli_with(db, &with_restore, &migrate, None)?;
        assert!(!again.contains("estore key"), "{again}");

        // Nobody may trust a restore key that opens nothing.
        let other = cli_with(db, &[], &["db", "key", "new"], None)?;
        let other = other
            .lines()
            .find_map(|line| line.strip_prefix("# public key: "))
            .context("public key")?;
        [
            (
                vec![main_key, ("MYCTX_RESTORE_RECIPIENT", other)],
                "is another restore key",
            ),
            (
                vec![main_key, ("MYCTX_RESTORE_RECIPIENT", "not a key")],
                "invalid --restore-recipient",
            ),
            (
                vec![main_key, ("MYCTX_RECOVERY_RECIPIENT", public)],
                "has a new name",
            ),
            (
                vec![("MYCTX_RESTORE_RECIPIENT", other)],
                "without the main key",
            ),
        ]
        .into_iter()
        .try_for_each(|(settings, warning)| {
            let said = cli_with(db, &settings, &migrate, None)?;
            anyhow::ensure!(
                said.matches("Warning: ").count() == 1 && said.contains(warning),
                "{said}"
            );
            anyhow::Ok(())
        })?;
        cli_with(db, &[], &test(restore_file.to_str().context("path")?), None)?;

        // A new main key would hide that the old one is lost.
        fs::remove_file(&main_file)?;
        cli_with(db, &with_restore, &migrate, Some("the main key is missing"))?;
        assert!(!main_file.exists());
        fs::write(&main_file, made)?;
        fs::set_permissions(&main_file, fs::Permissions::from_mode(0o600))?;
        assert_eq!(key_id()?, first);
        Ok(())
    })
    .await
}
