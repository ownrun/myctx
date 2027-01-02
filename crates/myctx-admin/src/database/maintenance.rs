//! Operator controls. Nothing here accepts a live ticket from the command line.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{env, fs};

use anyhow::{Context, Result};
use myctx_config::gc::store_ids;
use myctx_config::{Config, StoreConfig};
use myctx_database::maintenance::{Maintenance, MaintenanceEvidence, MaintenanceTarget, Operation};
use myctx_types::{BlobRef, StoreName};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::blobs::backup_manifest::build_backup_manifest;
use crate::database::{
    DatabaseUrl, check_store_database, connect_same_version, resolve_owner_database_url,
};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Show active work, the schedule, pause and any unconfirmed requests.
    Status,
    /// Stop destructive work at its next check. Poll status until complete.
    Pause,
    /// Allow maintenance again once all previous work has stopped.
    Resume,
    /// After stopping the old process, settle one target with evidence.
    Reconcile {
        #[arg(long)]
        request_id: Uuid,
        #[arg(long)]
        target: MaintenanceTarget,
        #[arg(long)]
        evidence: MaintenanceEvidence,
        /// Required for S3. Confirm the provider's final result, even if it was a refusal.
        #[arg(long, value_enum)]
        provider_result: Option<Outcome>,
    },
    /// Write the expected database, stores and repository to a new job file.
    Pair,
    /// Run the dump and file capture under one claim. Called by backup.sh.
    Backup {
        #[arg(long)]
        script: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Outcome {
    Finished,
    Cancelled,
    Refused,
}

pub(super) async fn run(cmd: Command) -> Result<()> {
    let url = resolve_owner_database_url()?;
    if matches!(cmd, Command::Pair | Command::Backup { .. }) {
        // SQLx honors PGHOSTADDR even for a URL with a host. Never let a default
        // redirect just one of the claim and the dump to a different server.
        anyhow::ensure!(
            env::var_os("PGHOSTADDR").is_none(),
            "unset PGHOSTADDR for backups"
        );
        let address = endpoint(&url)?;
        anyhow::ensure!(
            address.port().is_some() || env::var_os("PGPORT").is_none_or(|v| v == "5432"),
            "unset PGPORT or specify the port in the backup URL"
        );
    }
    let pool = connect_same_version(&url).await?;
    let db = Maintenance::new(pool.clone());
    let output = match cmd {
        Command::Pair => {
            let config = Config::load_for_blobs_cli(false)?;
            check_store_database(&url, config.server.db_url.as_ref()).await?;
            let expected = pairing(&pool, &db, &url).await?;
            let file = fs::File::create_new(job()?)
                .context("create a new MYCTX_BACKUP_PAIR file outside the stores")?;
            serde_json::to_writer_pretty(file, &expected)?;
            "Backup pairing saved".to_string()
        }
        Command::Backup { script } => {
            db.run(Operation::Backup, backup(&pool, &db, &url, &script))
                .await?
        }
        Command::Reconcile {
            request_id,
            target,
            evidence,
            provider_result,
        } => {
            let target = target.into_inner();
            let evidence = evidence.into_inner();
            anyhow::ensure!(
                !evidence.trim().is_empty(),
                "supply evidence for this target"
            );
            let status = db.status().await?;
            anyhow::ensure!(
                status["pause"] == "requested" && status["request_id"] == json!(request_id),
                "pause maintenance first and check the request ID"
            );
            let detail = status["targets"]
                .get(&target)
                .context("unknown pending target")?;
            let config = Config::load_for_blobs_cli(false)?;
            check_store_database(&url, config.server.db_url.as_ref()).await?;
            let ids = store_ids(&config.files)?;
            let live = db.copies(&ids, true).await?;
            let store =
                StoreName::parse_strict(detail["store"].as_str().context("missing store")?)?;
            let cfg = config.files.store(&store).context("store is missing")?;
            anyhow::ensure!(
                detail["store_id"] == json!(ids.get(&store)),
                "store identity changed since dispatch"
            );
            let mut deleted_blob = None;
            let proof = match cfg {
                StoreConfig::S3Encrypted(s3) => {
                    anyhow::ensure!(
                        detail["endpoint"] == s3.endpoint.as_str()
                            && detail["bucket"] == s3.bucket.as_str(),
                        "S3 destination changed since dispatch"
                    );
                    let result = provider_result.context(
                        "S3 needs a final provider result, not an observation of the key",
                    )?;
                    let id = myctx_types::BlobId::parse_canonical(
                        target.rsplit('/').next().context("missing S3 key")?,
                    )?;
                    anyhow::ensure!(
                        myctx_config::stores::s3_location(s3).blob_object_key(id) == target,
                        "store destination changed"
                    );
                    let used = live.contains(&BlobRef::StoreV1 { store, blob_id: id });
                    // An abort_requested upload also appears in live_copies. PostgreSQL
                    // checks the upload and published references under the request lock.
                    if detail["upload_id"].is_null() && matches!(result, Outcome::Finished) {
                        deleted_blob = Some(id.as_uuid());
                    }
                    format!("{result:?}, referenced={used}. {evidence}")
                }
                StoreConfig::LocalPlaintext(local) => {
                    let Some(address @ BlobRef::LocalSha256(_)) = BlobRef::parse(&target) else {
                        anyhow::bail!("invalid local address")
                    };
                    restore_local(&local.blob_dir, detail, &address, live.contains(&address))?;
                    evidence
                }
                StoreConfig::LocalEncrypted(local) => {
                    let path = Path::new(&target);
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .context("missing file name")?;
                    let root = fs::canonicalize(&local.blob_dir)?;
                    let parent = path.parent().context("missing directory")?;
                    anyhow::ensure!(
                        fs::canonicalize(parent)?.starts_with(&root),
                        "wrong local store"
                    );
                    if !name.ends_with(".part") {
                        let blob_id = myctx_types::BlobId::parse_canonical(name)?;
                        anyhow::ensure!(
                            !live.contains(&BlobRef::StoreV1 { store, blob_id }) || path.is_file(),
                            "restore the missing live copy first"
                        );
                    }
                    format!("file present={}. {evidence}", path.try_exists()?)
                }
            };
            step(
                &pool,
                "resolve",
                json!({"id":request_id,"keys":[target],"evidence":proof,"deleted_blob":deleted_blob}),
            )
            .await?;
            serde_json::to_string_pretty(&db.status().await?)?
        }
        _ => {
            let action = match cmd {
                Command::Pause => "pause",
                Command::Resume => "resume",
                _ => "status",
            };
            serde_json::to_string_pretty(&step(&pool, action, json!({})).await?)?
        }
    };
    pool.close().await;
    println!("{output}");
    Ok(())
}

async fn step(pool: &PgPool, action: &str, args: Value) -> Result<Value> {
    Ok(
        sqlx::query_scalar("SELECT mcp.maintenance_step($1,NULL,$2)")
            .bind(action)
            .bind(args)
            .fetch_one(pool)
            .await?,
    )
}

fn restore_local(root: &Path, detail: &Value, address: &BlobRef, used: bool) -> Result<()> {
    use sha2::{Digest as _, Sha256};
    let BlobRef::LocalSha256(hash) = address else {
        anyhow::bail!("expected local file")
    };
    let path = root
        .join("sha256")
        .join(&hash[..2])
        .join(&hash[2..4])
        .join(hash.as_str());
    let moved = Path::new(detail["moved"].as_str().context("missing temporary path")?);
    anyhow::ensure!(
        json!(path) == detail["path"]
            && moved.parent() == Some(root.join(".tmp").as_path())
            && moved.extension().is_some_and(|ext| ext == "gc")
            && moved
                .file_stem()
                .and_then(|name| name.to_str()?.parse::<Uuid>().ok())
                .is_some(),
        "unexpected recovery paths"
    );
    let canonical = fs::canonicalize(root)?;
    [moved, path.as_path()].into_iter().try_for_each(|file| {
        anyhow::ensure!(
            fs::canonicalize(file.parent().context("missing parent")?)?.starts_with(&canonical),
            "path outside store"
        );
        if file.try_exists()? {
            anyhow::ensure!(
                fs::symlink_metadata(file)?.is_file(),
                "expected a regular file"
            );
        }
        anyhow::Ok(())
    })?;
    if used {
        let source = if path.try_exists()? {
            path.as_path()
        } else {
            moved
        };
        let mut digest = Sha256::new();
        use std::io::Read as _;
        let mut file = fs::File::open(source)?;
        let mut buf = vec![0; 65536];
        std::iter::from_fn(|| match file.read(&mut buf) {
            Ok(0) => None,
            Ok(n) => {
                digest.update(&buf[..n]);
                Some(Ok(()))
            }
            Err(err) => Some(Err(err)),
        })
        .collect::<std::io::Result<()>>()?;
        anyhow::ensure!(
            hex::encode(digest.finalize()) == hash.as_str(),
            "restore a verified copy before continuing"
        );
        if source == moved {
            fs::hard_link(moved, &path)?;
            fs::File::open(path.parent().context("missing parent")?)?.sync_all()?;
        }
    }
    // No sweep visits .gc files. Unlink the temporary name only after the live
    // copy is durable. A retry after an interrupted unlink is safe.
    if moved.try_exists()? {
        fs::remove_file(moved)?;
        fs::File::open(root.join(".tmp"))?.sync_all()?;
    }
    Ok(())
}

fn job() -> Result<PathBuf> {
    Ok(env::var_os("MYCTX_BACKUP_PAIR")
        .context("set MYCTX_BACKUP_PAIR")?
        .into())
}

fn endpoint(url: &DatabaseUrl) -> Result<url::Url> {
    let mut parsed = url::Url::parse(url.as_ref().expose()).context("invalid backup URL")?;
    let socket = parsed
        .query_pairs()
        .any(|(key, value)| key == "host" && value.starts_with('/'));
    anyhow::ensure!(
        (parsed.username() == "myctx_owner" || (socket && parsed.username().is_empty()))
            && (parsed.host().is_some() || socket)
            && parsed.path().len() > 1
            && parsed.query_pairs().all(|(key, value)| match &*key {
                "host" => value.starts_with('/'),
                "sslmode" | "sslrootcert" | "connect_timeout" | "application_name" => true,
                _ => false,
            }),
        "use a direct owner URL with host or Unix socket and database for backup"
    );
    if parsed.password().is_some() {
        parsed
            .set_password(None)
            .map_err(|()| anyhow::anyhow!("invalid owner address"))?;
    }
    // DatabaseUrl normalizes away libpq's system root setting for SQLx.
    // Reconstruct it for libpq without replacing a configured CA bundle.
    if parsed
        .query_pairs()
        .any(|(k, v)| k == "sslmode" && v == "verify-full")
        && !parsed.query_pairs().any(|(k, _)| k == "sslrootcert")
    {
        parsed
            .query_pairs_mut()
            .append_pair("sslrootcert", "system");
    }
    Ok(parsed)
}

async fn pairing(pool: &PgPool, db: &Maintenance, url: &DatabaseUrl) -> Result<Value> {
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await?;
    let config = PathBuf::from(myctx_config::resolve_config_path()?);
    anyhow::ensure!(
        env::var_os("MYCTX_CONFIG_TOML").is_none(),
        "pair a config file on disk, not inline settings"
    );
    let manifest = build_backup_manifest(&config)?;
    if let Some(secret) = env::var_os("MYCTX_DATABASE_URL_FILE") {
        let secret = fs::canonicalize(secret).context("cannot resolve owner URL file")?;
        manifest.backup_paths.iter().try_for_each(|path| {
            anyhow::ensure!(
                !secret.starts_with(fs::canonicalize(path)?),
                "owner URL file inside the backup"
            );
            anyhow::Ok(())
        })?;
    }
    let files = Config::from_toml_files_only(&fs::read_to_string(&config)?)?;
    let stores = store_ids(&files)?;
    db.copies(&stores, true).await?;
    let mut remote = BTreeMap::new();
    files.stores.iter().for_each(|(key, store)| {
        if let StoreConfig::S3Encrypted(s) = store {
            let location = json!({
                "endpoint":s.endpoint.as_str(),
                "bucket":s.bucket.as_str(),
                "prefix":s.prefix.as_str(),
                "region":s.region.as_str()
            });
            remote.insert(key.as_str(), location);
        }
    });
    let stage = env::var("S3_BACKUP_REMOTE").unwrap_or_default();
    let hook = env::var("S3_BACKUP_HOOK").unwrap_or_default();
    if !stage.is_empty() {
        let location = remote
            .values()
            .next()
            .context("unexpected S3 staging remote")?;
        let path = format!(
            "{}/{}",
            location["bucket"].as_str().unwrap_or_default(),
            location["prefix"].as_str().unwrap_or_default()
        );
        anyhow::ensure!(
            remote.len() == 1
                && stage
                    .split_once(':')
                    .is_some_and(|(_, v)| v.trim_end_matches('/') == path.trim_end_matches('/')),
            "pair one matching S3 remote or use the mirror hook"
        );
    } else {
        anyhow::ensure!(
            remote.is_empty() || !hook.is_empty(),
            "set S3_BACKUP_REMOTE or S3_BACKUP_HOOK for all S3 stores"
        );
    }
    let repository = env::var("RESTIC_REPOSITORY").context("set RESTIC_REPOSITORY")?;
    use sha2::{Digest as _, Sha256};
    Ok(json!({
        "database":name,
        "endpoint":endpoint(url)?.as_str(),
        "local":manifest.local_stores,
        "config":manifest.config_path,
        "stores":stores,
        "s3":remote,
        "stage":stage,
        "hook":hook,
        "repository_sha256":hex::encode(Sha256::digest(repository.as_bytes()))
    }))
}

fn child(program: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    cmd.kill_on_drop(true)
        .env_clear()
        .envs(env::vars_os().filter(|(name, _)| {
            let key = name.to_string_lossy();
            !key.starts_with("PG")
                && !key.starts_with("MYCTX_DATABASE_URL")
                && key != "MYCTX_MAIN_KEY"
                && key != "MYCTX_CONFIG_TOML"
        }));
    cmd
}

async fn backup(
    pool: &PgPool,
    db: &Maintenance,
    url: &DatabaseUrl,
    script: &Path,
) -> Result<String> {
    let expected: Value = serde_json::from_reader(fs::File::open(job()?)?)?;
    anyhow::ensure!(
        pairing(pool, db, url).await? == expected,
        "backup pairing changed. Check the owner connection, stores and repository"
    );
    let dir =
        PathBuf::from(env::var_os("BACKUP_STAGING_DIR").context("missing staging directory")?);
    let dump = tempfile::NamedTempFile::new_in(&dir)?;
    // pg_dump normally disables row security. This one forced table has an unconditional
    // policy for the owner. Refuse drift rather than silently dumping a filtered subset.
    let filtered: bool = sqlx::query_scalar(
        "SELECT EXISTS (
          SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname IN ('context','ingest','mcp') AND c.relkind IN ('r','p')
          AND (c.relowner <> current_user::regrole OR (c.relforcerowsecurity AND (
            c.oid <> 'context.preview_passages'::regclass
            OR NOT EXISTS (SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND p.polpermissive
              AND p.polcmd IN ('*','r') AND current_user::regrole=ANY(p.polroles)
              AND pg_get_expr(p.polqual,p.polrelid)='true')
            OR EXISTS (SELECT FROM pg_policy p WHERE p.polrelid=c.oid AND NOT p.polpermissive)
          ))))",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        !filtered,
        "refusing a dump that could omit rows. Check table ownership and row policies"
    );
    let mut pg = child("pg_dump");
    pg.env("PGUSER", "myctx_owner").env("PGPORT", "5432");
    let address = endpoint(url)?;
    let raw = url::Url::parse(url.as_ref().expose())?;
    if let Some(password) = raw.password() {
        pg.env(
            "PGPASSWORD",
            percent_encoding::percent_decode_str(password)
                .decode_utf8()?
                .as_ref(),
        );
    }
    let dumped = pg
        .args([
            "--no-password",
            "-Fc",
            "--no-unlogged-table-data",
            "--enable-row-security",
            "--dbname",
            address.as_str(),
            "-f",
        ])
        .arg(dump.path())
        .status()
        .await?;
    anyhow::ensure!(
        dumped.success() && dump.as_file().metadata()?.len() > 0,
        "pg_dump failed"
    );
    dump.persist(dir.join("context.dump"))?;
    myctx_database::maintenance::check().await?;
    let mut capture = child("bash");
    if expected["stage"] != "" {
        let remote = expected["s3"]
            .as_object()
            .and_then(|all| all.values().next())
            .context("missing S3 destination")?;
        capture.env(
            "MYCTX_STAGE_ENDPOINT",
            remote["endpoint"].as_str().context("missing S3 endpoint")?,
        );
    }
    let result = capture
        .arg(script)
        .arg("--capture")
        .stderr(std::process::Stdio::inherit())
        .output()
        .await?;
    anyhow::ensure!(result.status.success(), "backup capture failed");
    let id = std::str::from_utf8(&result.stdout)?.trim();
    anyhow::ensure!(
        matches!(id.len(), 8 | 64) && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "expected one pending snapshot ID"
    );
    anyhow::ensure!(
        pairing(pool, db, url).await? == expected,
        "backup settings changed during capture"
    );
    Ok(id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dump_target_keeps_the_database_and_never_the_password() -> Result<()> {
        let url = DatabaseUrl::try_new(
            "postgresql://myctx_owner:secret@example.com:5433/app?sslmode=require".into(),
        )?;
        assert_eq!(
            endpoint(&url)?.as_str(),
            "postgresql://myctx_owner@example.com:5433/app?sslmode=require"
        );
        let peer = DatabaseUrl::try_new("postgresql:///context?host=/run/postgresql".into())?;
        assert_eq!(
            endpoint(&peer)?.as_str(),
            "postgresql:///context?host=/run/postgresql"
        );
        Ok(())
    }

    #[test]
    fn dump_uses_system_or_explicit_ca_roots() -> Result<()> {
        ["", "&sslrootcert=system", "&sslrootcert=/etc/ca.pem"]
            .into_iter()
            .try_for_each(|suffix| {
                let raw = format!(
                    "postgresql://myctx_owner@db.example/context?sslmode=verify-full{suffix}"
                );
                let url = DatabaseUrl::try_new(raw.into())?;
                let certs = endpoint(&url)?
                    .query_pairs()
                    .filter_map(|(k, v)| (k == "sslrootcert").then(|| v.into_owned()))
                    .collect::<Vec<_>>();
                assert_eq!(
                    certs,
                    [if suffix.contains("/etc") {
                        "/etc/ca.pem"
                    } else {
                        "system"
                    }]
                );
                anyhow::Ok(())
            })
    }

    #[test]
    fn restore_a_displaced_copy_only_after_checking_its_name_and_bytes() -> Result<()> {
        use sha2::{Digest as _, Sha256};
        let dir = tempfile::tempdir()?;
        let hash = hex::encode(Sha256::digest(b"live"));
        let uri = format!("blob:sha256/{hash}");
        let address = BlobRef::parse(&uri).context("bad address")?;
        let parent = dir.path().join("sha256").join(&hash[..2]).join(&hash[2..4]);
        fs::create_dir_all(&parent)?;
        let path = parent.join(hash);
        let tmp = dir.path().join(".tmp");
        fs::create_dir(&tmp)?;
        let moved = tmp.join(format!("{}.gc", Uuid::now_v7()));
        let detail = json!({"path":path,"moved":moved});
        fs::write(&moved, b"broken")?;
        assert!(restore_local(dir.path(), &detail, &address, true).is_err());
        assert!(!path.exists());
        fs::write(&moved, b"live")?;
        restore_local(dir.path(), &detail, &address, true)?;
        assert_eq!(fs::read(&path)?, b"live");
        assert!(!moved.exists());
        restore_local(dir.path(), &detail, &address, true)?;
        fs::write(&moved, b"unused")?;
        restore_local(dir.path(), &detail, &address, false)?;
        assert!(!moved.exists());
        assert_eq!(fs::read(&path)?, b"live");
        Ok(())
    }
}
