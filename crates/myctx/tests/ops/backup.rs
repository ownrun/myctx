//! The backup script asks the program what to save. The restore needs the database and the files to fit together.
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use myctx_admin::blobs::{
    RotateGenReencryptOptions, VerifyBlobsOptions, run_keys_rotate_gen_reencrypt_encrypted,
    run_verify_blobs_encrypted,
};
use myctx_admin::database::{DatabaseUrl, connect};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::maintenance::{add_generation, init_keys};
use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
use myctx_config::stores;
use myctx_config::{Config, EncryptedStoreCliConfig, EncryptedStoreCliTarget, StoreConfig};
use myctx_test_basics::TestTempDir;
use myctx_test_database::{begin_role_tx, isolated};
use myctx_test_server::fixtures::{
    StoredBlob, attach_stored_file, check_attachment, encryption_toml_block, sha256_hex,
};
use myctx_types::{GenerationId, StoreId, StoreName};
use uuid::Uuid;

use crate::cli::cli_with;

// Uses the same PostgreSQL 18 programs as the service, after a change of the generation key and before `gc`.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18, restic, jq and flock"]
async fn a_restored_backup_opens_all_files() -> Result<()> {
    Box::pin(isolated(async |db| {
        let runtime = db.prepare().await?;
        let mom = db.create_user("mom").await?;
        let dir = TestTempDir::new("backed-up")?;
        let name = StoreName::parse_strict("local_enc")?;
        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public().to_string();
        let private = identity.to_string().expose_secret().to_owned();
        let parsed = AgeIdentities::parse(&private.as_str().into(), ClassicalKeys::Refused)?;

        // An encrypted store with two generation keys, next to a readable one and one in S3.
        let encrypted = format!(
            "[files]\ndefault_store = \"local_enc\"\n\n\
             [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"{}\"\n",
            dir.join("encrypted").display()
        );
        let load = |toml: &str| {
            let variable =
                |v: &str| (v == "MYCTX_STORE_LOCAL_ENC_IDENTITIES").then(|| private.clone());
            Config::from_toml_for_encrypted_cli_with_env(toml, &name, true, variable)
        };
        let new_store = format!(
            "{encrypted}\n[files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
             recipient_policy = \"pq-required\"\nrecipients = [\"{recipient}\"]\n"
        );
        let new_store = Config::from_toml_for_encrypted_keys_init(&new_store, &name)?;
        let first = init_keys(&stores::key_setup(&new_store), Some(&parsed)).await?;
        let generations = |active, all: &[(u32, &str)]| {
            encryption_toml_block(
                "local_enc",
                first.store_id,
                active,
                active + 1,
                all,
                &[&recipient],
            )
        };
        let first_key = (1, first.commitment.as_str());
        let with_first = load(&format!("{encrypted}\n{}", generations(1, &[first_key])))?;
        let second = add_generation(&stores::maintenance(&with_first)?, Some(&parsed)).await?;
        // Without the store in S3, because a migration opens all stores.
        let on_disk = format!(
            r#"
[server]
db_url = "{runtime}"
bind_addr = "127.0.0.1:0"
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://id.example.com"
client_id = "myctx-console"
[auth.external_as]

{encrypted}
{}
[files.stores.local]
type = "local"
blob_dir = "{}"
"#,
            generations(2, &[first_key, (2, second.commitment.as_str())]),
            dir.join("readable").display(),
        );
        let toml = format!(
            r#"{on_disk}
[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "myctx"
prefix = "prod"

{}"#,
            encryption_toml_block(
                "myb2",
                StoreId::now_v7(),
                1,
                2,
                &[(1, &"a".repeat(64))],
                &[&recipient]
            ),
        );
        let readable = LocalPlaintextBlobStore::open(dir.join("readable"))?;
        let identities = AgeIdentities::parse(&private.as_str().into(), ClassicalKeys::Refused)?;
        let before_rotation = stores::open_encrypted_store(&with_first, &identities).await?;
        let store = stores::open_encrypted_store(&load(&toml)?, &identities).await?;

        let mut tx = begin_role_tx(&db.admin, "myctx_request", mom).await?;
        let document: Uuid =
            sqlx::query_scalar("SELECT context.add_record('document', 'mom', 'Scans')")
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        let migrated = Uuid::now_v7();
        for (contents, version, archived) in [
            ("current", Uuid::now_v7(), false),
            ("archived", Uuid::now_v7(), true),
            ("migrated", migrated, false),
        ] {
            let bytes = Box::pin(contents.as_bytes());
            let stored = if version == migrated {
                readable.put(bytes, 1024).await?
            } else {
                before_rotation.put(bytes, 1024).await?
            };
            let blob = StoredBlob::from(&stored);
            let filename = format!("{contents}.txt");
            attach_stored_file(
                &db.admin,
                version,
                document,
                &filename,
                "text/plain",
                blob,
                archived,
            )
            .await?;
        }
        let owner = connect(&DatabaseUrl::try_new(db.owner_url.as_str().into())?).await?;
        let options = RotateGenReencryptOptions {
            from_gen: GenerationId::FIRST,
            to_gen: GenerationId::try_from(2)?,
            concurrency: 2,
            dry_run: false,
        };
        let moved = run_keys_rotate_gen_reencrypt_encrypted(&store, &owner, options).await?;
        assert_eq!((moved.reencrypted, moved.failed), (2, 0));
        owner.close().await;
        let settings = [
            ("MYCTX_CONFIG_TOML", on_disk.as_str()),
            ("MYCTX_STORE_LOCAL_ENC_IDENTITIES", private.as_str()),
        ];
        let migrate = ["migrate-blobs", "--from", "local", "--to", "local_enc"];
        let report = cli_with(db, &settings, &migrate, None)?;
        assert!(report.contains("\"migrated\": 1"), "{report}");

        db.with_sibling(async |restored_db| {
            let (source, target) = (db.owner_url.clone(), restored_db.name.clone());
            let root =
                tokio::task::spawn_blocking(move || backup_and_restore(&source, &target, &toml))
                    .await??;
            let restored = |path: &Path| -> Result<PathBuf> {
                Ok(root.join("restored").join(path.strip_prefix("/")?))
            };
            let config = fs::read_to_string(restored(&root.join("config.toml"))?)?;
            let files = Config::from_toml_files_only(&config)?;
            // The migration left the first copy in the readable store, and that store is saved too.
            let hash = sha256_hex(b"migrated");
            let readable = restored(&dir.join("readable/sha256"))?;
            let first_copy = readable.join(&hash[..2]).join(&hash[2..4]).join(&hash);
            assert_eq!(fs::read(first_copy)?, b"migrated");
            let Some(StoreConfig::LocalEncrypted(local)) = files.store(&name) else {
                anyhow::bail!("missing restored store");
            };
            let mut local = local.clone();
            local.blob_dir = restored(&local.blob_dir)?;
            let mut tmp = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                // The manifest archives the store contents, so restic creates their parent.
                fs::set_permissions(&local.blob_dir, fs::Permissions::from_mode(0o700))?;
                tmp.mode(0o700);
            }
            tmp.create(local.blob_dir.join(".tmp"))?;
            let bundle = EncryptedStoreCliConfig {
                store_name: name.clone(),
                files,
                target: EncryptedStoreCliTarget::Local(local),
                identities: None,
            };
            let store = stores::open_encrypted_store(&bundle, &identities).await?;
            let pool = connect(&DatabaseUrl::try_new(
                restored_db.owner_url.as_str().into(),
            )?)
            .await?;
            // A restore has a copy of the backup ticket. Simulate waiting for its expiry in isolation.
            sqlx::query("UPDATE mcp.maintenance SET expires=clock_timestamp() - interval '1 second' WHERE operation='backup'").execute(&pool).await?;
            cli_with(restored_db,&[],&["db","maintenance","pause"],None)?;
            let options = VerifyBlobsOptions {
                forbid_gen: Some(GenerationId::FIRST),
                ..Default::default()
            };
            let report = Box::pin(run_verify_blobs_encrypted(&store, &pool, options)).await?;
            anyhow::ensure!(
                report.failed == 0 && report.verified == 3,
                "restored blob verification failed: {report:?}"
            );
            check_attachment(&pool, &store, document, migrated, b"migrated").await?;
            pool.close().await;
            Ok(())
        })
        .await
    }))
    .await
}

/// Back up with the example script, then restore the files and the database.
fn backup_and_restore(source: &str, target: &str, toml: &str) -> Result<TestTempDir> {
    let root = TestTempDir::new("recovery")?;
    #[cfg(unix)]
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
    let config = root.join("config.toml");
    fs::write(&config, toml)?;
    let staging = root.join("staging");
    let lock = root.join("backup.lock");

    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = project.join("self-hosting/restic/backup.sh");
    let hook = root.join("mirror");
    fs::write(
        &hook,
        "#!/bin/sh\ntest -s \"$2\" && test -z \"$MYCTX_DATABASE_URL\" && grep -q s3.example.com \"$1\"\n",
    )?;
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let command = |program: &str| {
        let mut command = Command::new(program);
        command
            .env_clear()
            .envs(std::env::var_os("PATH").map(|path| ("PATH", path)))
            .env("HOME", root.path())
            .env("RESTIC_REPOSITORY", root.join("repository"))
            .env("RESTIC_PASSWORD", "test")
            .env("PGDATABASE", "wrong_database")
            .env("MYCTX_CONFIG", &config)
            .env("MYCTX_BACKUP_PAIR", root.join("expected.json"))
            .env("S3_BACKUP_HOOK", &hook)
            .env("BACKUP_STAGING_DIR", &staging)
            .env("BACKUP_LOCK_FILE", &lock)
            .env("CONFIG_FILE", &config)
            .env("MYCTX_BIN", env!("CARGO_BIN_EXE_myctx"))
            .current_dir(root.path());
        command
    };
    let run = |command: &mut Command| -> Result<()> {
        let status = command.status().with_context(|| format!("{command:?}"))?;
        anyhow::ensure!(status.success(), "{command:?} failed: {status}");
        Ok(())
    };
    let owner_file = root.join("owner_url");
    fs::write(&owner_file, source)?;
    fs::set_permissions(&owner_file, fs::Permissions::from_mode(0o600))?;
    run(command("restic").arg("init"))?;
    run(command(env!("CARGO_BIN_EXE_myctx"))
        .env("MYCTX_DATABASE_URL_FILE", &owner_file)
        .args(["db", "maintenance", "pair"]))?;

    // Reject conflicting defaults before opening either connection. The pairing
    // and dump cannot silently land on different clusters with the same name.
    ["PGPORT", "PGHOSTADDR"]
        .into_iter()
        .try_for_each(|setting| {
            let output = command(env!("CARGO_BIN_EXE_myctx"))
                .env(
                    "MYCTX_DATABASE_URL",
                    "postgresql://myctx_owner@db.example/context",
                )
                .env(
                    setting,
                    if setting == "PGPORT" {
                        "6543"
                    } else {
                        "127.0.0.1"
                    },
                )
                .args(["db", "maintenance", "pair"])
                .output()?;
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains(setting));
            anyhow::Ok(())
        })?;

    // Neither a missing mirror nor an unpaired repository may reach pg_dump.
    ["S3_BACKUP_HOOK", "RESTIC_REPOSITORY"]
        .into_iter()
        .try_for_each(|change| {
            let mut attempt = command("bash");
            attempt
                .env("MYCTX_DATABASE_URL_FILE", &owner_file)
                .arg(&script);
            if change == "S3_BACKUP_HOOK" {
                attempt.env_remove(change);
            } else {
                attempt.env(change, root.join("another"));
            }
            let output = attempt.output()?;
            assert!(!output.status.success());
            assert!(!staging.join("context.dump").exists());
            anyhow::Ok(())
        })?;

    // The documented way to run maintenance holds the same lock, so there must be no backup.
    let during_maintenance = command("flock")
        .arg("-n")
        .arg(&lock)
        .arg("bash")
        .arg(&script)
        .output()?;
    let error = String::from_utf8_lossy(&during_maintenance.stderr);
    anyhow::ensure!(
        !during_maintenance.status.success() && error.contains("refusing to run concurrently"),
        "backed up during maintenance: {error}"
    );
    anyhow::ensure!(
        !staging.join("context.dump").exists(),
        "dumped during maintenance"
    );

    // Capture must not try to unlock the server's connection setting.
    fs::write(
        &config,
        toml.lines()
            .map(|line| {
                if line.starts_with("db_url =") {
                    "db_url = \"sealed:unavailable-to-job\""
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )?;
    run(command("bash")
        .env("MYCTX_DATABASE_URL_FILE", &owner_file)
        .arg(&script))?;
    // A later attempt saved only the config. Restoring it would lose the dump and stores.
    run(command("restic")
        .args(["backup", "--tag", "myctx-pending"])
        .arg(&config))?;
    let restored = root.join("restored");
    run(command("restic")
        .args(["restore", "latest", "--tag", "myctx-complete", "--target"])
        .arg(&restored))?;
    let dump = restored
        .join(staging.strip_prefix("/")?)
        .join("context.dump");
    run(Command::new("bash")
        .arg(project.join("crates/myctx-e2e-tests/restore_pg.sh"))
        .arg(
            std::env::var_os("MYCTX_TEST_POSTGRES_CONTAINER")
                .context("set MYCTX_TEST_POSTGRES_CONTAINER for encrypted restore")?,
        )
        .arg(target)
        .stdin(fs::File::open(dump)?))?;
    Ok(root)
}
