use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use myctx::blobs_cli::{
    KeysInitOutcome, RecoverBlobFromStoreOptions, VerifyBlobsOptions, run_keys_init_encrypted,
    run_keys_rotate_gen_init_encrypted, run_recover_blob_from_store, run_verify_blobs_encrypted,
    validate_all_referenced_encrypted_stores,
};
use myctx_blobs::MockS3Server;
use myctx_blobs::test_helpers::{TestTempDir, test_s3_credentials};
use myctx_blobs::{
    BlobStore, EncryptedStore, LocalEncryptedBlobStore, ParsedIdentities, StoreRegistry,
};
use myctx_config::{Config, StoreSecrets};
use myctx_database_tests::replace_db_and_creds;
use myctx_files::{
    GcBlobsOptions, MigrateBlobsOptions, RotateGenReencryptOptions, run_gc_blobs_with_options,
    run_keys_rotate_gen_reencrypt_encrypted, run_migrate_blobs,
};
use myctx_test_support::fixtures::{
    TEST_OIDC_ISSUER, TestServer, VaultBlob, default_test_runtime_secrets, encryption_toml_block,
    insert_vault_file_owner, sha256_hex,
};
use myctx_types::{BlobRef, StoreId, StoreName};
use secrecy::SecretString;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

use super::gc::file_size;

struct LocalEncryptedE2eCtx {
    context_pool: PgPool,
    enc_root: PathBuf,
    _enc_root_guard: TestTempDir,
    mock_s3: MockS3Server,
    pub1: String,
    id1_str: String,
    local_name: StoreName,
    local_enc_name: StoreName,
    s3_name: StoreName,
    enc_g1: KeysInitOutcome,
    s3_g1: KeysInitOutcome,
    enc_g2: KeysInitOutcome,
    stores_toml: String,
    full_cfg: Config,
    registry: Arc<StoreRegistry>,
    local_enc_store: EncryptedStore,
    document_id: Uuid,
}

fn build_local_enc_toml(
    store_name: &str,
    blob_dir: &Path,
    store_id: StoreId,
    active_gen: u32,
    min_next_gen: u32,
    gens: &[(u32, &str)],
    recipients: &[&str],
) -> String {
    format!(
        "\n[files.stores.{store_name}]\ntype = \"local\"\nblob_dir = \"{}\"\n\n{}",
        blob_dir.display(),
        encryption_toml_block(
            store_name,
            store_id,
            active_gen,
            min_next_gen,
            gens,
            recipients
        ),
    )
}

fn build_s3_toml(
    store_name: &str,
    mock: &MockS3Server,
    store_id: StoreId,
    active_gen: u32,
    min_next_gen: u32,
    gens: &[(u32, &str)],
    recipients: &[&str],
) -> String {
    format!(
        "\n[files.stores.{store_name}]\n\
         type = \"s3\"\n\
         endpoint = \"{}\"\n\
         region = \"us-east-1\"\n\
         bucket = \"{}\"\n\
         prefix = \"prod\"\n\
         path_style = true\n\
         allow_insecure_http = true\n\n{}",
        mock.endpoint(),
        mock.bucket(),
        encryption_toml_block(
            store_name,
            store_id,
            active_gen,
            min_next_gen,
            gens,
            recipients
        ),
    )
}

fn build_full_toml(env: &TestServer, default_store: &str, extra_stores_toml: &str) -> String {
    format!(
        r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "http://127.0.0.1:18099"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "{TEST_OIDC_ISSUER}"
internal_url = "http://{rauthy}"
forward_public_host = true
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
required_scopes = ["context:read"]

[files]
default_store = "{default_store}"

[files.stores.local]
type = "local"
blob_dir = "{cas}"
{extra_stores_toml}
"#,
        rauthy = env.rauthy.addr,
        cas = env.blob_dir.display(),
    )
}

fn build_full_config(
    env: &TestServer,
    default_store: &str,
    extra_stores_toml: &str,
    store_secrets: BTreeMap<StoreName, StoreSecrets>,
) -> Result<Config> {
    let toml = build_full_toml(env, default_store, extra_stores_toml);
    let secrets =
        default_test_runtime_secrets(env.proxy_url.clone(), store_secrets.into_iter().collect());
    Config::from_toml_and_secrets(&toml, secrets)
}

fn generate_pq_test_identity() -> Result<(String, String, SecretString, ParsedIdentities)> {
    let id1 = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let id1_str = id1.to_string().expose_secret().to_string();
    drop(id1);
    let id1_secret = SecretString::from(id1_str.clone());
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;
    Ok((pub1, id1_str, id1_secret, parsed_id1))
}

async fn init_stores_and_gen2(
    enc_root: &Path,
    mock_s3: &MockS3Server,
    local_enc_name: &StoreName,
    s3_name: &StoreName,
    pub1: &str,
    parsed_id1: &ParsedIdentities,
) -> Result<(KeysInitOutcome, KeysInitOutcome, KeysInitOutcome)> {
    // 1. Initialize `local_enc` and `myb2` via unified `run_keys_init_encrypted`
    let enc_boot_toml = format!(
        r#"
[files]
default_store = "local_enc"

[files.stores.local_enc]
type = "local"
blob_dir = "{}"

[files.stores.local_enc.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
        enc_root.display(),
    );
    let enc_boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &enc_boot_toml,
        local_enc_name,
        |_| None,
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let enc_g1 = Box::pin(run_keys_init_encrypted(&enc_boot, Some(parsed_id1), false)).await?;

    let s3_boot_toml = format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
        ep = mock_s3.endpoint(),
        bkt = mock_s3.bucket(),
    );
    let s3_boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &s3_boot_toml,
        s3_name,
        |v| match v {
            "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAE2E".to_string()),
            "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secrete2e".to_string()),
            _ => None,
        },
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let s3_g1 = Box::pin(run_keys_init_encrypted(&s3_boot, Some(parsed_id1), false)).await?;

    // Mint generation 2 on `local_enc` via `rotate-gen --init-only`
    let enc_g1_toml = build_local_enc_toml(
        "local_enc",
        enc_root,
        enc_g1.store_id,
        1,
        2,
        &[(1, enc_g1.commitment.as_str())],
        &[pub1],
    );
    let enc_g1_cli = Config::from_toml_for_encrypted_cli_with_env(
        &format!("[files]\ndefault_store = \"local_enc\"\n{enc_g1_toml}"),
        local_enc_name,
        false,
        |_| None,
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let enc_g2 = Box::pin(run_keys_rotate_gen_init_encrypted(
        &enc_g1_cli,
        Some(parsed_id1),
    ))
    .await?;
    assert_eq!(enc_g2.gen_id, 2);

    Ok((enc_g1, s3_g1, enc_g2))
}

async fn setup_local_encrypted_e2e(env: &TestServer) -> Result<Box<LocalEncryptedE2eCtx>> {
    let context_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&env.context_url)
        .await
        .context("failed connecting as context owner")?;

    let enc_root_guard = TestTempDir::uncreated("e2e-local-enc");
    let enc_root = enc_root_guard.path().to_path_buf();
    let mock_s3 = MockS3Server::start("lc-e2e-local-enc-s3").await?;

    let (pub1, id1_str, id1_secret, parsed_id1) = generate_pq_test_identity()?;

    let local_name = StoreName::parse_strict("local")?;
    let local_enc_name = StoreName::parse_strict("local_enc")?;
    let s3_name = StoreName::parse_strict("myb2")?;

    let (enc_g1, s3_g1, enc_g2) = Box::pin(init_stores_and_gen2(
        &enc_root,
        &mock_s3,
        &local_enc_name,
        &s3_name,
        &pub1,
        &parsed_id1,
    ))
    .await?;
    drop(parsed_id1);

    // Build full config with `local`, `local_enc` (gens 1 & 2, active_gen = 2), and `myb2` (gen 1)
    let stores_toml = format!(
        "{}\n{}",
        build_local_enc_toml(
            "local_enc",
            &enc_root,
            enc_g1.store_id,
            2,
            3,
            &[
                (1, enc_g1.commitment.as_str()),
                (2, enc_g2.commitment.as_str()),
            ],
            &[pub1.as_str()],
        ),
        build_s3_toml(
            "myb2",
            &mock_s3,
            s3_g1.store_id,
            1,
            2,
            &[(1, s3_g1.commitment.as_str())],
            &[pub1.as_str()],
        ),
    );
    let mut store_secrets = BTreeMap::new();
    store_secrets.insert(
        local_enc_name.clone(),
        StoreSecrets {
            s3: None,
            identities: Some(id1_secret.clone()),
            identities_path: None,
        },
    );
    store_secrets.insert(
        s3_name.clone(),
        StoreSecrets {
            s3: Some(test_s3_credentials("AKIAE2E", "secrete2e")),
            identities: Some(id1_secret),
            identities_path: None,
        },
    );
    let full_cfg = build_full_config(env, "local_enc", &stores_toml, store_secrets)?;
    let registry = Arc::new(Box::pin(StoreRegistry::open_from_config(&full_cfg)).await?);

    // Create a parent document in `alice` space
    let document_id = Uuid::now_v7();
    {
        let mut tx = context_pool.begin().await?;
        sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'e2e-local-enc', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'seed document', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO context.documents (id, space, title, body, tags)
             VALUES ($1, 'alice', 'Local Enc E2E Document', 'body', ARRAY['test'])",
        )
        .bind(document_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let local_enc_store = registry
        .encrypted_store(&local_enc_name)
        .context("missing local_enc in registry")?;

    Ok(Box::new(LocalEncryptedE2eCtx {
        context_pool,
        enc_root,
        _enc_root_guard: enc_root_guard,
        mock_s3,
        pub1,
        id1_str,
        local_name,
        local_enc_name,
        s3_name,
        enc_g1,
        s3_g1,
        enc_g2,
        stores_toml,
        full_cfg,
        registry,
        local_enc_store,
        document_id,
    }))
}

async fn phase_seed_rotate_and_verify_gen2(ctx: &LocalEncryptedE2eCtx) -> Result<()> {
    // Seed 2 blobs directly under gen 1 (1 active, 1 soft-archived) in `local_enc`
    let pt1 = b"%PDF-1.7\nlocal encrypted gen1 active payload\n%%EOF".to_vec();
    let pt2 = b"%PDF-1.7\nlocal encrypted gen1 archived payload\n%%EOF".to_vec();
    let put1 = ctx
        .local_enc_store
        .put_with_gen(Box::pin(Cursor::new(pt1.clone())), 1024 * 1024, 1)
        .await?;
    let put2 = ctx
        .local_enc_store
        .put_with_gen(Box::pin(Cursor::new(pt2)), 1024 * 1024, 1)
        .await?;
    // The second one is from a version that did not record the size.
    sqlx::query("INSERT INTO vault.blobs (sha256, uri) VALUES ($1, $2)")
        .bind(put2.sha256_hex.as_str())
        .bind(put2.blob_ref.to_uri())
        .execute(&ctx.context_pool)
        .await?;
    let f_g1_active = Uuid::now_v7();
    let f_g1_arch = Uuid::now_v7();
    insert_vault_file_owner(
        &ctx.context_pool,
        f_g1_active,
        ctx.document_id,
        "g1-active.pdf",
        "application/pdf",
        VaultBlob::from(&put1),
        false,
    )
    .await?;
    insert_vault_file_owner(
        &ctx.context_pool,
        f_g1_arch,
        ctx.document_id,
        "g1-archived.pdf",
        "application/pdf",
        VaultBlob::from(&put2),
        true,
    )
    .await?;

    // Rotate gen 1 -> 2 holding shared write lock via `EncryptedStore::acquire_write_lock`
    let rotate = || {
        Box::pin(run_keys_rotate_gen_reencrypt_encrypted(
            &ctx.local_enc_store,
            &ctx.context_pool,
            RotateGenReencryptOptions {
                from_gen: 1,
                to_gen: 2,
                concurrency: 2,
                dry_run: false,
            },
        ))
    };

    // Another command moves the active file while rotation copies it. Rotation reads the old
    // address, waits for this transaction at its own update, and must then keep the new address.
    let moved = ctx
        .local_enc_store
        .put_with_gen(Box::pin(Cursor::new(pt1)), 1024 * 1024, 1)
        .await?;
    let moved_uri = moved.blob_ref.to_uri();
    let mut tx = ctx.context_pool.begin().await?;
    sqlx::query("UPDATE vault.blobs SET uri = $1 WHERE sha256 = $2")
        .bind(&moved_uri)
        .bind(moved.sha256_hex.as_str())
        .execute(&mut *tx)
        .await?;
    let commit_once_rotation_waits = Box::pin(async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_stat_activity
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)",
        )
        .fetch_one(&ctx.context_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tx.commit().await?;
        anyhow::Ok(())
    });
    let (rot, committed) = tokio::join!(
        rotate(),
        tokio::time::timeout(Duration::from_secs(30), commit_once_rotation_waits)
    );
    committed.context("rotation never waited for the moved row")??;
    let rot = rot?;
    assert_eq!(rot.skipped_concurrent_change, 1);
    assert_eq!(rot.reencrypted, 1);
    assert_eq!(rot.failed, 0);
    let uri_after: String =
        sqlx::query_scalar("SELECT b.uri FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256 WHERE f.id = $1")
            .bind(f_g1_active)
            .fetch_one(&ctx.context_pool)
            .await?;
    assert_eq!(uri_after, moved_uri);

    assert_eq!(
        file_size(&ctx.context_pool, put2.sha256_hex.as_str()).await?,
        Some(i64::try_from(put2.size_bytes)?)
    );

    // A second run picks the moved file up.
    let rot = rotate().await?;
    assert_eq!(rot.reencrypted, 1);
    assert_eq!(rot.skipped_other_gen, 1);
    assert_eq!(rot.failed, 0);

    // `verify-blobs --store local_enc --forbid-gen 1` MUST PASS (all rows now gen 2)
    let ver_enc = Box::pin(run_verify_blobs_encrypted(
        &ctx.local_enc_store,
        &ctx.context_pool,
        VerifyBlobsOptions {
            sample: None,
            headers_only: false,
            forbid_gen: Some(1),
        },
    ))
    .await?;
    assert_eq!(ver_enc.verified, 2);
    assert_eq!(ver_enc.failed, 0);

    Ok(())
}

async fn phase_migrate_local_to_enc_and_recover(
    ctx: &LocalEncryptedE2eCtx,
) -> Result<(Uuid, Vec<u8>)> {
    // 2. Seed a `LocalPlaintext` row -> migrate `local -> local_enc` with `verify: None`
    let (_, cas_store) = ctx
        .registry
        .legacy_cas_store()
        .context("missing legacy LocalPlaintext store")?;
    let pt_cas = b"%PDF-1.7\nlegacy plaintext payload\n%%EOF".to_vec();
    let cas_put = cas_store
        .put(Box::pin(Cursor::new(pt_cas.clone())), 1024 * 1024)
        .await?;
    let f_cas = Uuid::now_v7();
    insert_vault_file_owner(
        &ctx.context_pool,
        f_cas,
        ctx.document_id,
        "legacy-local.pdf",
        "application/pdf",
        VaultBlob::from(&cas_put),
        false,
    )
    .await?;

    let mig_l2e = Box::pin(run_migrate_blobs(
        &ctx.registry,
        &ctx.full_cfg,
        &ctx.context_pool,
        MigrateBlobsOptions {
            from_store: ctx.local_name.clone(),
            to_store: ctx.local_enc_name.clone(),
            dry_run: false,
            verify: None, // defaults to true for plaintext -> encrypted!
            concurrency: 2,
        },
    ))
    .await?;
    assert_eq!(mig_l2e.migrated, 1);
    assert_eq!(mig_l2e.failed, 0);
    assert!(mig_l2e.verified);

    let (migrated_uri, kept_sha): (String, String) = sqlx::query_as(
        "SELECT b.uri, f.checksum FROM vault.files f
             JOIN vault.blobs b ON b.sha256 = f.blob_sha256 WHERE f.id = $1",
    )
    .bind(f_cas)
    .fetch_one(&ctx.context_pool)
    .await?;
    assert!(migrated_uri.starts_with("store:local_enc/v1/"));
    assert_eq!(kept_sha, sha256_hex(&pt_cas));

    // Direct `recover-blob --store local_enc` (zero PG) recovers the migrated blob identically
    let BlobRef::StoreV1 {
        blob_id: migrated_blob_id,
        ..
    } = BlobRef::parse_uri(&migrated_uri).context("parse migrated uri")?
    else {
        anyhow::bail!("expected StoreV1");
    };
    let rec_out = ctx
        .enc_root
        .parent()
        .context("parent")?
        .join(format!("e2e-rec-{}.pdf", Uuid::now_v7()));
    let enc_g2_cli = Config::from_toml_for_encrypted_cli_with_env(
        &format!(
            "[files]\ndefault_store = \"local_enc\"\n{}",
            build_local_enc_toml(
                "local_enc",
                &ctx.enc_root,
                ctx.enc_g1.store_id,
                2,
                3,
                &[
                    (1, ctx.enc_g1.commitment.as_str()),
                    (2, ctx.enc_g2.commitment.as_str()),
                ],
                &[ctx.pub1.as_str()],
            )
        ),
        &ctx.local_enc_name,
        true,
        |v| match v {
            "MYCTX_STORE_LOCAL_ENC_IDENTITIES" => Some(ctx.id1_str.clone()),
            _ => None,
        },
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let rec_info = Box::pin(run_recover_blob_from_store(
        &enc_g2_cli,
        &RecoverBlobFromStoreOptions {
            blob_id: migrated_blob_id,
            output_path: rec_out.clone(),
            identity_override: None,
        },
    ))
    .await?;
    assert_eq!(rec_info.plaintext_sha256_hex, sha256_hex(&pt_cas));
    assert_eq!(fs::read(&rec_out)?, pt_cas);
    if let Err(err) = fs::remove_file(&rec_out)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(error = %err, "failed to clean up temporary path");
    }

    Ok((f_cas, pt_cas))
}

// Exercise the same PostgreSQL 18 binaries as the service, after key rotation and before GC.
async fn restore_snapshot(
    env: &TestServer,
    ctx: &LocalEncryptedE2eCtx,
    file: Uuid,
    expected: &[u8],
) -> Result<()> {
    env.db
        .with_sibling(async |db| {
            let source = env.db.name.clone();
            let target = db.name.clone();
            let toml = build_full_toml(env, "local_enc", &ctx.stores_toml);
            let root =
                tokio::task::spawn_blocking(move || backup_and_restore(&source, &target, &toml))
                    .await??;
            let restored = |path: &Path| -> Result<PathBuf> {
                Ok(root.join("restored").join(path.strip_prefix("/")?))
            };
            let files = Config::from_toml_files_only(&fs::read_to_string(restored(
                &root.join("config.toml"),
            )?)?)?;
            let name = &ctx.local_enc_name;
            let mut local = files
                .local_encrypted_store(name)
                .context("missing restored store")?
                .clone();
            local.blob_dir = restored(&local.blob_dir)?;
            let mut tmp = fs::DirBuilder::new();
            let mut lock = fs::File::options();
            #[cfg(unix)]
            {
                // The manifest archives the store contents, so restic creates their parent.
                fs::set_permissions(&local.blob_dir, fs::Permissions::from_mode(0o700))?;
                tmp.mode(0o700);
                lock.mode(0o600);
            }
            tmp.create(local.blob_dir.join(".tmp"))?;
            lock.write(true)
                .create_new(true)
                .open(local.blob_dir.join(".maintenance.lock"))?;
            let identities = ctx
                .full_cfg
                .secrets
                .store_identities(name)
                .context("missing recovery identity")?;
            let reopened =
                LocalEncryptedBlobStore::open(name.clone(), local, &files, identities).await?;
            let store = EncryptedStore::Local(Arc::new(reopened));
            let pool = myctx::admin_cli::database::connect(&db.owner_url).await?;
            let report = Box::pin(run_verify_blobs_encrypted(
                &store,
                &pool,
                VerifyBlobsOptions {
                    forbid_gen: Some(1),
                    ..Default::default()
                },
            ))
            .await?;
            anyhow::ensure!(
                report.failed == 0 && report.verified == 3,
                "restored blob verification failed: {report:?}"
            );
            check_attachment(&pool, &store, ctx.document_id, file, expected).await?;
            pool.close().await;
            Ok(())
        })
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
    let script = project.join("examples/integrations/restic/backup.sh");
    let admin = std::env::var("MYCTX_TEST_ADMIN_URL").context("set MYCTX_TEST_ADMIN_URL")?;
    let database = replace_db_and_creds(&admin, None, None, source)?;
    let command = |program: &str| {
        let mut command = Command::new(program);
        command
            .env_clear()
            .envs(std::env::var_os("PATH").map(|path| ("PATH", path)))
            .env("HOME", root.path())
            .env("RESTIC_REPOSITORY", root.join("repository"))
            .env("RESTIC_PASSWORD", "test")
            .env("PGDATABASE", &database)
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
    run(command("restic").arg("init"))?;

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

    run(command("bash").arg(&script))?;
    let restored = root.join("restored");
    run(command("restic")
        .args(["restore", "latest", "--target"])
        .arg(&restored))?;
    let dump = restored
        .join(staging.strip_prefix("/")?)
        .join("context.dump");
    run(Command::new("bash")
        .arg(project.join(".github/release/restore_pg.sh"))
        .arg(
            std::env::var_os("MYCTX_TEST_POSTGRES_CONTAINER")
                .context("set MYCTX_TEST_POSTGRES_CONTAINER for encrypted restore")?,
        )
        .arg(target)
        .stdin(fs::File::open(dump)?))?;
    Ok(root)
}

async fn check_attachment(
    pool: &PgPool,
    store: &dyn BlobStore,
    document: Uuid,
    file: Uuid,
    expected: &[u8],
) -> Result<()> {
    let uri: String = sqlx::query_scalar(
        "SELECT b.uri FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256
         WHERE f.id = $1 AND f.document_id = $2",
    )
    .bind(file)
    .bind(document)
    .fetch_one(pool)
    .await?;
    let mut opened = store
        .open_verified_full(
            &BlobRef::parse_uri(&uri).context("invalid attachment URI")?,
            Some(expected.len() as u64),
            Some(&sha256_hex(expected)),
        )
        .await?;
    let mut data = Vec::new();
    opened.reader.read_to_end(&mut data).await?;
    assert_eq!(data, expected);
    Ok(())
}

async fn phase_migrate_enc_to_s3_and_verify_all(
    ctx: &LocalEncryptedE2eCtx,
    f_cas: Uuid,
    pt_cas: &[u8],
) -> Result<()> {
    // 3. Migrate `local_enc -> myb2` and verify all encrypted stores (`--all-stores`)
    let mig_e2s = Box::pin(run_migrate_blobs(
        &ctx.registry,
        &ctx.full_cfg,
        &ctx.context_pool,
        MigrateBlobsOptions {
            from_store: ctx.local_enc_name.clone(),
            to_store: ctx.s3_name.clone(),
            dry_run: false,
            verify: Some(true),
            concurrency: 2,
        },
    ))
    .await?;
    assert_eq!(mig_e2s.migrated, 3);
    assert_eq!(mig_e2s.failed, 0);

    validate_all_referenced_encrypted_stores(&ctx.full_cfg.files, &ctx.context_pool).await?;
    let mut total_verified = 0u64;
    for (_sname, estore) in ctx.registry.encrypted_stores() {
        let rep = Box::pin(run_verify_blobs_encrypted(
            &estore,
            &ctx.context_pool,
            VerifyBlobsOptions::default(),
        ))
        .await?;
        assert_eq!(rep.failed, 0);
        total_verified += rep.verified;
    }
    assert_eq!(total_verified, 3);

    check_attachment(
        &ctx.context_pool,
        ctx.registry.as_ref(),
        ctx.document_id,
        f_cas,
        pt_cas,
    )
    .await
}

async fn phase_identity_free_gc_local_enc(
    env: &TestServer,
    ctx: &LocalEncryptedE2eCtx,
) -> Result<()> {
    // 4. Identity-free `gc-blobs` on `local_enc`: preserves active + archived references while
    //    reaping unreferenced blobs AND `.tmp/*.part` orphans!
    let pt_keep_active = b"%PDF-1.7\nlocal_enc retained active payload\n%%EOF".to_vec();
    let pt_keep_arch = b"%PDF-1.7\nlocal_enc retained archived payload\n%%EOF".to_vec();
    let put_keep_active = ctx
        .local_enc_store
        .put(Box::pin(Cursor::new(pt_keep_active)), 1024 * 1024)
        .await?;
    let put_keep_arch = ctx
        .local_enc_store
        .put(Box::pin(Cursor::new(pt_keep_arch)), 1024 * 1024)
        .await?;
    insert_vault_file_owner(
        &ctx.context_pool,
        Uuid::now_v7(),
        ctx.document_id,
        "keep-active.pdf",
        "application/pdf",
        VaultBlob::from(&put_keep_active),
        false,
    )
    .await?;
    insert_vault_file_owner(
        &ctx.context_pool,
        Uuid::now_v7(),
        ctx.document_id,
        "keep-archived.pdf",
        "application/pdf",
        VaultBlob::from(&put_keep_arch),
        true,
    )
    .await?;

    let orphan_tmp = ctx
        .enc_root
        .join(".tmp")
        .join(format!("{}.part", Uuid::now_v7()));
    fs::write(&orphan_tmp, b"orphan-staging-bytes")?;

    // Construct an identity-free blobs-CLI config (ZERO age identities, ZERO S3 credentials).
    let gc_toml = build_full_toml(env, "local_enc", &ctx.stores_toml);
    let gc_cfg = Config::from_toml_for_blobs_cli_with_env(
        &gc_toml,
        &env.context_url,
        false,
        Some(&ctx.local_enc_name),
        |_| None,
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let gc_report = Box::pin(run_gc_blobs_with_options(
        &gc_cfg,
        &env.context_url,
        GcBlobsOptions {
            all_stores: false,
            store: Some(ctx.local_enc_name.clone()),
            grace_period: Some(Duration::ZERO),
            allow_short_grace: true,
            dry_run: false,
        },
    ))
    .await?;
    assert_eq!(gc_report.stores.len(), 1);
    assert_eq!(
        gc_report.stores[0].referenced, 2,
        "active + soft-archived local_enc references must be preserved"
    );
    assert!(
        gc_report.stores[0].deleted >= 5,
        "expected unreferenced gen-1 + migrated gen-2 blobs reaped, got: {:?}",
        gc_report.stores[0]
    );
    assert_eq!(
        gc_report.stores[0]
            .tmp_orphans
            .context("expected tmp_orphans stats for local encrypted store")?
            .deleted,
        1
    );
    assert!(!orphan_tmp.exists());

    // Confirm both retained active and soft-archived blobs still decrypt and verify cleanly.
    let post_gc_ver = Box::pin(run_verify_blobs_encrypted(
        &ctx.local_enc_store,
        &ctx.context_pool,
        VerifyBlobsOptions::default(),
    ))
    .await?;
    assert_eq!(post_gc_ver.verified, 2);
    assert_eq!(post_gc_ver.failed, 0);

    Ok(())
}

async fn phase_gc_marker_name_mismatch_guard(
    env: &TestServer,
    ctx: &LocalEncryptedE2eCtx,
) -> Result<()> {
    // 5. Fail-closed guard when `.myctx-store` `initial_store_name` ("local_enc") differs
    //    from the configured store name ("local_enc_renamed"): destructive GC must refuse before
    //    deleting any unreferenced blob.
    let renamed_name = StoreName::parse_strict("local_enc_renamed")?;
    let orphan_for_mismatch = ctx
        .local_enc_store
        .put(
            Box::pin(Cursor::new(
                b"%PDF-1.7\nmismatch guard orphan\n%%EOF".to_vec(),
            )),
            1024 * 1024,
        )
        .await?;
    let mismatch_stores_toml = format!(
        "{}\n{}",
        build_local_enc_toml(
            "local_enc_renamed",
            &ctx.enc_root,
            ctx.enc_g1.store_id,
            2,
            3,
            &[
                (1, ctx.enc_g1.commitment.as_str()),
                (2, ctx.enc_g2.commitment.as_str()),
            ],
            &[ctx.pub1.as_str()],
        ),
        build_s3_toml(
            "myb2",
            &ctx.mock_s3,
            ctx.s3_g1.store_id,
            1,
            2,
            &[(1, ctx.s3_g1.commitment.as_str())],
            &[ctx.pub1.as_str()],
        ),
    );
    let mismatch_toml = build_full_toml(env, "local_enc_renamed", &mismatch_stores_toml);
    let mismatch_cfg = Config::from_toml_for_blobs_cli_with_env(
        &mismatch_toml,
        &env.context_url,
        false,
        Some(&renamed_name),
        |_| None,
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let Err(mismatch_err) = Box::pin(run_gc_blobs_with_options(
        &mismatch_cfg,
        &env.context_url,
        GcBlobsOptions {
            all_stores: false,
            store: Some(renamed_name),
            grace_period: Some(Duration::ZERO),
            allow_short_grace: true,
            dry_run: false,
        },
    ))
    .await
    else {
        anyhow::bail!(
            "gc-blobs must fail closed when marker initial_store_name mismatches configured store name"
        );
    };
    let mismatch_msg = format!("{mismatch_err:#}");
    assert!(
        mismatch_msg.contains("initial_store_name"),
        "expected initial_store_name mismatch diagnostic, got: {mismatch_msg}"
    );
    // Confirm the unreferenced blob was untouched by the refused GC attempt.
    let mut untouched = ctx
        .local_enc_store
        .open_verified_full(
            &orphan_for_mismatch.blob_ref,
            Some(orphan_for_mismatch.size_bytes),
            Some(&orphan_for_mismatch.sha256_hex),
        )
        .await?;
    let mut untouched_bytes = Vec::new();
    untouched.reader.read_to_end(&mut untouched_bytes).await?;
    assert_eq!(untouched_bytes, b"%PDF-1.7\nmismatch guard orphan\n%%EOF");

    Ok(())
}

/// Live PostgreSQL 18 E2E suite for RFC 0008 (`LocalEncrypted` stores):
/// 1. `keys init` -> `keys rotate-gen --init-only` -> `keys rotate-gen --from 1 --to 2`
///    (holding shared `.maintenance.lock` via `StoreRegistry`) -> `verify-blobs --forbid-gen 1`
/// 2. `migrate-blobs`: `local -> local_enc` with `verify: None` (default verify ON + empty
///    legacy checksum backfill) and `local_enc -> myb2`
/// 3. `verify-blobs --all-stores` across both `local_enc` and `myb2`
/// 4. `recover-blob --store local_enc` (zero PG)
/// 5. Identity-free `gc-blobs` on `local_enc` sweeping unreferenced blobs & `.tmp/*.part` orphans,
///    plus fail-closed guard when `.myctx-store` `initial_store_name` differs.
pub async fn encrypted_store(env: &TestServer) -> Result<()> {
    let ctx = Box::pin(setup_local_encrypted_e2e(env)).await?;
    Box::pin(phase_seed_rotate_and_verify_gen2(&ctx)).await?;
    let (f_cas, pt_cas) = Box::pin(phase_migrate_local_to_enc_and_recover(&ctx)).await?;
    Box::pin(restore_snapshot(env, &ctx, f_cas, &pt_cas)).await?;
    Box::pin(phase_migrate_enc_to_s3_and_verify_all(&ctx, f_cas, &pt_cas)).await?;
    Box::pin(phase_identity_free_gc_local_enc(env, &ctx)).await?;
    Box::pin(phase_gc_marker_name_mismatch_guard(env, &ctx)).await?;

    ctx.context_pool.close().await;
    Ok(())
}

#[test]
#[ignore = "run with the encrypted storage recovery suite"]
fn local_encrypted_e2e_futures_stay_under_stack_budget() -> Result<()> {
    fn ret_size_1<A, R, F: FnOnce(A) -> R>(_: F) -> usize {
        std::mem::size_of::<R>()
    }
    fn ret_size_2<A, B, R, F: FnOnce(A, B) -> R>(_: F) -> usize {
        std::mem::size_of::<R>()
    }
    fn ret_size_3<A, B, C, R, F: FnOnce(A, B, C) -> R>(_: F) -> usize {
        std::mem::size_of::<R>()
    }

    const MAX_PHASE_FUTURE_BYTES: usize = 8 * 1024;

    let top = ret_size_1(encrypted_store);
    let setup = ret_size_1(setup_local_encrypted_e2e);
    let p1 = ret_size_1(phase_seed_rotate_and_verify_gen2);
    let p2 = ret_size_1(phase_migrate_local_to_enc_and_recover);
    let p3 = ret_size_3(phase_migrate_enc_to_s3_and_verify_all);
    let p4 = ret_size_2(phase_identity_free_gc_local_enc);
    let p5 = ret_size_2(phase_gc_marker_name_mismatch_guard);
    let verify = ret_size_3(run_verify_blobs_encrypted);
    let recover = ret_size_2(run_recover_blob_from_store);

    assert!(
        top < MAX_PHASE_FUTURE_BYTES,
        "top future too large: {top} B"
    );
    assert!(
        setup < MAX_PHASE_FUTURE_BYTES,
        "setup future too large: {setup} B"
    );
    assert!(p1 < MAX_PHASE_FUTURE_BYTES, "p1 future too large: {p1} B");
    assert!(p2 < MAX_PHASE_FUTURE_BYTES, "p2 future too large: {p2} B");
    assert!(p3 < MAX_PHASE_FUTURE_BYTES, "p3 future too large: {p3} B");
    assert!(p4 < MAX_PHASE_FUTURE_BYTES, "p4 future too large: {p4} B");
    assert!(p5 < MAX_PHASE_FUTURE_BYTES, "p5 future too large: {p5} B");
    assert!(
        verify < MAX_PHASE_FUTURE_BYTES,
        "run_verify_blobs_encrypted future too large: {verify} B"
    );
    assert!(
        recover < MAX_PHASE_FUTURE_BYTES,
        "run_recover_blob_from_store future too large: {recover} B"
    );

    // Also prove the local PQ init -> rotate-gen -> open -> put -> verify_blob path
    // runs comfortably inside a tight 1 MiB debug thread stack (half of Linux's 2 MiB default).
    let handle = std::thread::Builder::new()
        .name("pq-stack-probe".to_string())
        .stack_size(1024 * 1024)
        .spawn(|| -> Result<()> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async {
                let (pub1, id1_str, id1_secret, parsed_id1) = generate_pq_test_identity()?;
                let root_dir = TestTempDir::uncreated("stack-probe");
                let root = root_dir.path().to_path_buf();
                let store_name = StoreName::parse_strict("local_enc")?;
                let boot_toml = format!(
                    "[files]\ndefault_store = \"local_enc\"\n\n\
                     [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"{}\"\n\n\
                     [files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
                     recipient_policy = \"pq-required\"\nrecipients = [\"{pub1}\"]\n",
                    root.display()
                );
                let boot = Config::from_toml_for_encrypted_keys_init_with_env(
                    &boot_toml,
                    &store_name,
                    |_| None,
                    |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
                )?;
                let g1 = Box::pin(run_keys_init_encrypted(&boot, Some(&parsed_id1), false)).await?;
                let g1_toml = build_local_enc_toml(
                    "local_enc",
                    &root,
                    g1.store_id,
                    1,
                    2,
                    &[(1, g1.commitment.as_str())],
                    &[pub1.as_str()],
                );
                let g1_cli = Config::from_toml_for_encrypted_cli_with_env(
                    &format!("[files]\ndefault_store = \"local_enc\"\n{g1_toml}"),
                    &store_name,
                    true,
                    |v| match v {
                        "MYCTX_STORE_LOCAL_ENC_IDENTITIES" => Some(id1_str.clone()),
                        _ => None,
                    },
                    |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
                )?;
                let g2 = Box::pin(run_keys_rotate_gen_init_encrypted(
                    &g1_cli,
                    Some(&parsed_id1),
                ))
                .await?;
                let g2_toml = build_local_enc_toml(
                    "local_enc",
                    &root,
                    g1.store_id,
                    2,
                    3,
                    &[(1, g1.commitment.as_str()), (2, g2.commitment.as_str())],
                    &[pub1.as_str()],
                );
                let g2_cli = Config::from_toml_for_encrypted_cli_with_env(
                    &format!("[files]\ndefault_store = \"local_enc\"\n{g2_toml}"),
                    &store_name,
                    true,
                    |v| match v {
                        "MYCTX_STORE_LOCAL_ENC_IDENTITIES" => Some(id1_str.clone()),
                        _ => None,
                    },
                    |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
                )?;
                let store =
                    myctx::blobs_cli::open_encrypted_store_from_cli_bundle(&g2_cli, &id1_secret)
                        .await?;
                let put = store
                    .put(Box::pin(Cursor::new(b"stack probe payload".to_vec())), 4096)
                    .await?;
                let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
                    anyhow::bail!("expected StoreV1");
                };
                let ver = store
                    .verify_blob(blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
                    .await?;
                assert!(ver.full_payload_verified);
                Ok(())
            })
        })
        .context("failed spawning pq-stack-probe thread")?;
    handle
        .join()
        .map_err(|_panic| anyhow::anyhow!("pq-stack-probe thread panicked"))??;
    Ok(())
}
