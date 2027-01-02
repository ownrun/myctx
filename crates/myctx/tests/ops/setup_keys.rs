//! A fresh install, a manual move, and the proof of an offline copy.
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys, new_identity};
use myctx_schema::{KeyUse, open_data_key};
use myctx_sealing::SealedKey;
use myctx_test_basics::TestTempDir;
use myctx_test_database::{exclusive, isolated};
use myctx_types::DatabaseKey;
use sqlx::Executor as _;

use crate::cli::cli_with;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn setup_creates_a_key_only_on_request_and_proof_needs_a_copy() -> Result<()> {
    exclusive(async |db| {
        db.admin.execute(myctx_schema::SETUP_SQL).await?;
        let dir = TestTempDir::new("setup-keys")?;
        let file = dir.join("database_key");
        let path = file.to_str().context("path")?;
        let migrate = ["db", "migrate", "--create-database-key-file", path];
        let jobs = (0..4)
            .map(|_| {
                Command::new(env!("CARGO_BIN_EXE_myctx"))
                    .env_clear()
                    .env("MYCTX_DATABASE_URL", &db.owner_url)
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
        assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
        let made = fs::read_to_string(&file)?;
        let key = DatabaseKey::parse(&made.as_str().into())?;
        let config = format!("[server]\ndatabase_key = {{ file = {path:?} }}");
        let settings = [("MYCTX_CONFIG_TOML", config.as_str())];
        let prove = |copy| ["db", "key", "prove", "--database-key-file", copy];
        cli_with(db, &settings, &prove(path), Some("separate copy"))?;
        let copy = dir.join("copy");
        fs::write(&copy, DatabaseKey::generate().encode().expose())?;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600))?;
        let prove = prove(copy.to_str().context("copy path")?);
        cli_with(db, &settings, &prove, Some("copy does not match"))?;
        fs::write(&copy, &made)?;
        cli_with(db, &settings, &prove, Some("no matching key ID"))?;
        let keys = open_data_key(&db.admin, Some(&key), KeyUse::Startup).await?;
        assert!(keys.require_for_texts().is_err());
        keys.require_for_logins()?;
        let proved = cli_with(db, &settings, &prove, None)?;
        assert!(!proved.contains(made.trim()));
        let keys = open_data_key(&db.admin, Some(&key), KeyUse::Check).await?;
        assert!(keys.copy_proved());
        keys.require_for_texts()?;
        cli_with(db, &[], &migrate, None)?;
        assert_eq!(fs::read_to_string(&file)?, made);
        fs::remove_file(&file)?;
        cli_with(db, &[], &migrate, None)?;
        assert!(!file.exists());
        cli_with(
            db,
            &[],
            &["db", "revert", "--yes"],
            Some("Cannot discard a proof"),
        )?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_manual_move_checks_the_export_and_keeps_the_old_row() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let dir = TestTempDir::new("manual-key")?;
        let file = dir.join("old");
        let (main, _) = new_identity()?;
        fs::write(&file, main.as_ref().expose())?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o400))?;
        let path = file.to_str().context("path")?;
        let identities = AgeIdentities::parse(main.as_ref(), ClassicalKeys::Refused)?;
        let (sealed, opened) = SealedKey::generate(&identities, None)?;
        sqlx::query("INSERT INTO mcp.database_key (sealed, proof) VALUES ($1, $2)")
            .bind(&sealed.sealed)
            .bind(&sealed.proof)
            .execute(&db.admin)
            .await?;
        let old = ["--old-main-key-file", path];
        let export = [&["db", "key", "export"][..], &old].concat();
        let migrate = [&["db", "migrate"][..], &old].concat();
        cli_with(db, &[], &migrate, Some("db key export"))?;
        let exported = cli_with(db, &[], &export, None)?;
        assert_eq!(exported.trim(), opened.database_key().encode().expose());
        let wrong = DatabaseKey::generate().encode();
        let config = |value: &str| format!("[server]\ndatabase_key = {value:?}");
        let bad = config(wrong.expose());
        let refused = cli_with(
            db,
            &[("MYCTX_CONFIG_TOML", &bad)],
            &migrate,
            Some("does not match"),
        )?;
        assert!(!refused.contains(wrong.expose()));
        let good = config(exported.trim());
        let settings = [("MYCTX_CONFIG_TOML", good.as_str())];
        cli_with(db, &settings, &migrate, None)?;
        assert_eq!(cli_with(db, &[], &export, None)?, exported);
        let keys = open_data_key(&db.admin, Some(opened.database_key()), KeyUse::Check).await?;
        assert!(!keys.copy_proved());
        assert!(keys.require_for_texts().is_err());
        assert!(!dir.join("database_key").exists());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn opening_the_settings_proves_only_a_database_key_inside_them() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let dir = TestTempDir::new("encrypted-proof")?;
        let save = |name: &str, text: &str| -> Result<String> {
            let file = dir.join(name);
            fs::write(&file, text)?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o400))?;
            Ok(file.to_str().context("path")?.to_owned())
        };
        let (main, recipient) = new_identity()?;
        let (other, _) = new_identity()?;
        let correct = save("main", main.as_ref().expose())?;
        let wrong = save("other", other.as_ref().expose())?;
        let key = DatabaseKey::generate();
        let text = key.encode();
        let plain = save("database_key", text.expose())?;
        open_data_key(&db.admin, Some(&key), KeyUse::Startup).await?;
        let settings = |marks: &str, list: &str| -> Result<String> {
            let message = age::encrypt_and_armor(&recipient.to_age()?, list.as_bytes())?;
            Ok(format!("{marks}\nsecrets.encrypted = {message:?}\n"))
        };
        let encrypted = settings(
            "server.database_key = { encrypted = true }",
            &format!("server.database_key = {:?}", text.expose()),
        )?;
        let mixed = settings(
            &format!("server.database_key = {{ file = {plain:?} }}\nserver.db_url = {{ encrypted = true }}"),
            "server.db_url = 'postgres://demo.invalid/example'",
        )?;
        let prove = |config: &str, file: Option<&str>, error: Option<&str>| -> Result<()> {
            let mut args = vec!["db", "key", "prove"];
            if let Some(path) = file {
                args.extend(["--key-file", path]);
            }
            let output = cli_with(db, &[("MYCTX_CONFIG_TOML", config)], &args, error)?;
            assert!(!output.contains(text.expose()));
            assert!(!output.contains(main.as_ref().expose()));
            assert!(!output.contains(other.as_ref().expose()));
            Ok(())
        };
        prove(&encrypted, None, Some("--key-file"))?;
        prove(&encrypted, Some(&wrong), Some("main key"))?;
        prove(&mixed, Some(&correct), Some("--database-key-file"))?;
        let keys = open_data_key(&db.admin, Some(&key), KeyUse::Check).await?;
        assert!(!keys.copy_proved());
        assert!(keys.require_for_texts().is_err());

        prove(&encrypted, Some(&correct), None)?;
        let keys = open_data_key(&db.admin, Some(&key), KeyUse::Check).await?;
        assert!(keys.copy_proved());
        keys.require_for_texts()?;
        Ok(())
    })
    .await
}
