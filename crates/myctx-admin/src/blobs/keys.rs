//! `myctx keys`: the keys of an encrypted store.

use std::io::Write as _;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{ArgGroup, Args, Subcommand};
use myctx_age_keys::ClassicalKeys;
use myctx_blobs::maintenance::{
    NewKeyCheck, add_generation, finish_init, init_keys, inspect_key, rewrap_keys,
};
use myctx_config::stores;
use myctx_config::{Config, load_store_identities};
use myctx_types::{GenerationId, StoreName};

use crate::blobs::drain::run_keys_drain_uploads;
use crate::blobs::keys_text::{
    render_keys_init_snippet, render_keys_inspect_snippet, render_keys_recover_existing_snippet,
    render_keys_update_hint,
};
use crate::blobs::rotate::{
    DEFAULT_ROTATE_GEN_CONCURRENCY, RotateGenReencryptOptions,
    run_keys_rotate_gen_reencrypt_encrypted,
};
use crate::database::{check_store_database, connect_same_version, resolve_owner_database_url};
use crate::key_file::{read_identities, take_identities};

#[derive(Args)]
pub struct KeysArgs {
    /// Configured encrypted store name from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
    #[command(subcommand)]
    action: KeysAction,
}

#[derive(Subcommand)]
enum KeysAction {
    /// Initialize generation 1 in bootstrap mode, publish keys/gen-1.age exclusively, and print TOML snippet
    Init {
        /// Optional age private identity file (owner-only) for round-trip verification (required with --recover-existing)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Allow minting a fresh store_id on S3 even when config.toml already configures store_id or generations (local stores never overwrite existing init artifacts)
        #[arg(long, conflicts_with = "recover_existing")]
        force: bool,
        /// Recover an interrupted local encrypted store init (`keys/gen-1.age` exists without `.myctx-store`) and print TOML snippet
        #[arg(long, requires = "identity", conflicts_with = "force")]
        recover_existing: bool,
    },
    /// Show what is in a key file (`keys/gen-<N>.age`) and store marker
    Inspect {
        /// Generation ID to inspect (defaults to 1)
        #[arg(long = "gen", default_value_t = GenerationId::FIRST)]
        gen_id: GenerationId,
        /// Owner-only age private identity file used to open the key file
        #[arg(long)]
        identity: PathBuf,
    },
    /// Encrypt the key file(s) again for the recipients in the settings
    Rewrap(KeysRewrapArgs),
    /// Mint a new generation (`--init-only`) or re-encrypt blobs from `--from <X>` to `--to <Y>`
    RotateGen(KeysRotateGenArgs),
    /// Drain/abort non-terminal S3 multipart upload sessions for this store (S3-only)
    DrainUploads(KeysDrainUploadsArgs),
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("mode")
        .required(true)
        .args(["init_only", "from"])
))]
struct KeysRotateGenArgs {
    /// Mint and upload the next generation key (`keys/gen-<Y>.age`) with `If-None-Match: *` without touching blobs
    #[arg(
        long,
        conflicts_with_all = ["from", "to", "concurrency", "dry_run"]
    )]
    init_only: bool,
    /// Optional owner-only age private identity file for `--init-only` round-trip decryption verification
    #[arg(long, conflicts_with_all = ["from", "to", "concurrency", "dry_run"])]
    identity: Option<PathBuf>,
    /// Source generation ID to re-encrypt off (requires `--to`; must run as DB owner `myctx_owner`)
    #[arg(long, requires = "to", conflicts_with = "init_only")]
    from: Option<GenerationId>,
    /// Target generation ID to re-encrypt onto (requires `--from`; must equal configured `active_gen`)
    #[arg(long, requires = "from", conflicts_with = "init_only")]
    to: Option<GenerationId>,
    /// Bounded concurrent row re-encryption workers (`1..=16`, default `4`)
    #[arg(long, conflicts_with = "init_only")]
    concurrency: Option<usize>,
    /// Inspect 160-byte EOF footers and report matching rows without writing S3 or PostgreSQL
    #[arg(long, conflicts_with = "init_only")]
    dry_run: bool,
}

#[derive(Args)]
struct KeysDrainUploadsArgs {
    #[command(flatten)]
    target: KeysDrainUploadsTarget,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct KeysDrainUploadsTarget {
    /// Drain/abort non-terminal uploads pinned to a specific generation ID
    #[arg(long = "gen")]
    gen_id: Option<GenerationId>,
    /// Drain/abort all non-terminal uploads for this store regardless of generation ID
    #[arg(long)]
    all_gens: bool,
}

#[derive(Args)]
struct KeysRewrapArgs {
    #[command(flatten)]
    target: KeysRewrapTarget,
    /// Override age private identity file only for opening the present key files (owner-only; ignores env identities)
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Check that this age identity file (owner-only) alone opens the new key file, before it replaces the old one
    #[arg(long, conflicts_with = "skip_roundtrip_check")]
    verify_identity: Option<PathBuf>,
    /// Skip pre-commit round-trip decryption check (escape hatch when rotating a separate offline key)
    #[arg(long, conflicts_with = "verify_identity")]
    skip_roundtrip_check: bool,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct KeysRewrapTarget {
    /// Re-wrap a single generation ID
    #[arg(long = "gen")]
    gen_id: Option<GenerationId>,
    /// Re-wrap every generation listed in `[files.stores.<name>.encryption].generations`
    #[arg(long)]
    all: bool,
}

pub async fn cmd_keys(args: KeysArgs) -> Result<()> {
    // Only text for config.toml goes to stdout.
    let mut notes = std::io::stderr();
    let store_name = StoreName::parse_strict(&args.store)
        .map_err(|e| anyhow::anyhow!("invalid --store {:?}: {e}", args.store))?;
    match args.action {
        KeysAction::Init {
            identity,
            force,
            recover_existing,
        } => {
            if recover_existing {
                let id_path = identity
                    .as_deref()
                    .context("--identity <path> is required with --recover-existing")?;
                let bundle = Config::load_encrypted_store_for_inspect(&store_name)?;
                let identities = read_identities("--identity", id_path, ClassicalKeys::Refused)?;
                let outcome = finish_init(&stores::key_setup(&bundle), &identities).await?;
                drop(identities);
                if outcome.marker_created {
                    writeln!(
                        notes,
                        "Recovered interrupted init for store {:?}: committed missing .myctx-store (store_id={}).",
                        outcome.store_name, outcome.store_id
                    )?;
                } else {
                    writeln!(
                        notes,
                        "Verified existing store {:?}: .myctx-store matches keys/gen-1.age (store_id={}, initial_store_name={:?}).",
                        outcome.store_name, outcome.store_id, outcome.initial_store_name
                    )?;
                }
                writeln!(
                    notes,
                    "NOTE: Reconstructed commitment is trust-on-first-use operator output; never silently replace existing trusted pins in config.toml.\n"
                )?;
                print!(
                    "{}",
                    render_keys_recover_existing_snippet(&outcome, bundle.target.encryption())
                );
                return Ok(());
            }

            let bundle = Config::load_encrypted_store_for_keys_init(&store_name)?;
            let encryption = bundle.target.encryption();
            if !force && (encryption.store_id.is_some() || !encryption.generations.is_empty()) {
                anyhow::bail!(
                    "store {store_name:?} already configures `store_id` or `generations` in config.toml; refusing to mint a fresh store_id (pass --force only if intentionally re-initializing a clean S3 bucket/prefix)"
                );
            }
            let verify_identities = match &identity {
                Some(path) => Some(read_identities("--identity", path, ClassicalKeys::Refused)?),
                None => load_store_identities(&store_name)?,
            };
            let outcome =
                init_keys(&stores::key_setup(&bundle), verify_identities.as_ref()).await?;
            let verified = verify_identities.is_some();
            drop(verify_identities);
            let verify_note = if verified {
                "round-trip decryption verified"
            } else {
                "round-trip decryption skipped (no identity configured yet)"
            };
            writeln!(
                notes,
                "Initialized store {:?}: published {} ({} bytes, version={}, recipients={}, {verify_note}).",
                outcome.store_name,
                outcome.location,
                outcome.key_file_bytes,
                outcome.version,
                encryption.recipients.len()
            )?;
            writeln!(notes, "Add the following block to config.toml:\n")?;
            print!(
                "{}",
                render_keys_init_snippet(&outcome, bundle.target.encryption())
            );
            Ok(())
        }
        KeysAction::Inspect { gen_id, identity } => {
            let bundle = Config::load_encrypted_store_for_inspect(&store_name)?;
            let classical_keys = bundle.target.encryption().recipient_policy.classical_keys();
            let identities = read_identities("--identity", &identity, classical_keys)?;
            let outcome = inspect_key(&stores::key_setup(&bundle), gen_id, &identities).await?;
            drop(identities);
            let marker_note = match outcome.marker_initial_store_name {
                Some(ref init_name) => {
                    format!("marker verified (initial_store_name={init_name:?})")
                }
                None => "no local marker".to_string(),
            };
            writeln!(
                notes,
                "Inspected store {:?} gen {} at {} (store_id={}, {marker_note}).",
                outcome.store_name, outcome.gen_id, outcome.location, outcome.store_id
            )?;
            writeln!(
                notes,
                "NOTE: Inspected commitment is trust-on-first-use operator output; never silently replace existing trusted pins in config.toml.\n"
            )?;
            print!(
                "{}",
                render_keys_inspect_snippet(&outcome, bundle.target.encryption())
            );
            Ok(())
        }
        KeysAction::Rewrap(rewrap_args) => {
            let mut bundle =
                Config::load_encrypted_store_for_cli(&store_name, rewrap_args.identity.is_none())?;
            let target_gen = if rewrap_args.target.all {
                None
            } else {
                rewrap_args.target.gen_id
            };
            let decrypt_identities = match &rewrap_args.identity {
                Some(path) => read_identities("--identity", path, ClassicalKeys::Refused)?,
                None => take_identities(&mut bundle)?,
            };
            let verify_identities = rewrap_args
                .verify_identity
                .as_deref()
                .map(|path| read_identities("--verify-identity", path, ClassicalKeys::Refused))
                .transpose()?;
            let outcome = rewrap_keys(
                &stores::maintenance(&bundle)?,
                target_gen,
                &decrypt_identities,
                match &verify_identities {
                    Some(identities) => NewKeyCheck::Only(identities),
                    None if rewrap_args.skip_roundtrip_check => NewKeyCheck::Skip,
                    None => NewKeyCheck::SameIdentities,
                },
            )
            .await?;
            drop((decrypt_identities, verify_identities));
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
        KeysAction::RotateGen(rotate_args) => {
            if rotate_args.init_only {
                let mut bundle = Config::load_encrypted_store_for_cli(
                    &store_name,
                    rotate_args.identity.is_none(),
                )?;
                let verify_identities = match &rotate_args.identity {
                    Some(path) => {
                        Some(read_identities("--identity", path, ClassicalKeys::Refused)?)
                    }
                    None => bundle.identities.take(),
                };
                let outcome =
                    add_generation(&stores::maintenance(&bundle)?, verify_identities.as_ref())
                        .await?;
                let verified = verify_identities.is_some();
                drop(verify_identities);
                let verify_note = if verified {
                    "round-trip decryption verified"
                } else {
                    "round-trip decryption skipped (no identity configured)"
                };
                writeln!(
                    notes,
                    "Minted generation {} for store {:?}: published {} ({} bytes, version={}, recipients={}, {verify_note}).",
                    outcome.gen_id,
                    outcome.store_name,
                    outcome.location,
                    outcome.key_file_bytes,
                    outcome.version,
                    bundle.target.encryption().recipients.len()
                )?;
                print!("{}", render_keys_update_hint(&outcome));
                return Ok(());
            }

            let db_url = resolve_owner_database_url()?;
            let (mut bundle, original) = Config::load_encrypted_store_with_database(
                &store_name,
                rotate_args.identity.is_none(),
            )?;
            check_store_database(&db_url, original.as_ref()).await?;
            let from_gen = rotate_args
                .from
                .context("--from <X> is required when --init-only is not set")?;
            let to_gen = rotate_args
                .to
                .context("--to <Y> is required when --init-only is not set")?;
            let concurrency = rotate_args
                .concurrency
                .unwrap_or(DEFAULT_ROTATE_GEN_CONCURRENCY);

            let identities = bundle.identities.take().with_context(|| {
                format!(
                    "missing age private identities for store {:?} (set MYCTX_STORE_{}_IDENTITIES_FILE or MYCTX_BLOBS_IDENTITIES_FILE)",
                    bundle.store_name,
                    bundle.store_name.env_suffix()
                )
            })?;
            let opened = stores::open_encrypted_store(&bundle, &identities).await?;
            // Drop and zeroize the private age keys immediately after opening store.
            drop(identities);

            let pool = connect_same_version(&db_url).await?;
            let report = run_keys_rotate_gen_reencrypt_encrypted(
                &opened,
                &pool,
                RotateGenReencryptOptions {
                    from_gen,
                    to_gen,
                    concurrency,
                    dry_run: rotate_args.dry_run,
                },
            )
            .await;
            pool.close().await;

            let report = report?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.failed > 0 {
                anyhow::bail!(
                    "keys rotate-gen failed for {} blob(s) in store {:?} (gen {} -> {})",
                    report.failed,
                    report.store_name,
                    report.from_gen,
                    report.to_gen
                );
            }
            Ok(())
        }
        KeysAction::DrainUploads(drain_args) => {
            let db_url = resolve_owner_database_url()?;
            let (bundle, original) =
                Config::load_encrypted_store_with_database(&store_name, false)?;
            let store = bundle.target.into_s3(&store_name).with_context(
                || {
                    format!(
                        "`keys drain-uploads` is only supported for S3 stores (store {store_name:?} is not type = \"s3\")"
                    )
                },
            )?;
            check_store_database(&db_url, original.as_ref()).await?;
            let gen_filter = if drain_args.target.all_gens {
                None
            } else {
                drain_args.target.gen_id
            };
            let pool = connect_same_version(&db_url).await?;
            let report = run_keys_drain_uploads(&store_name, &store, &pool, gen_filter).await;
            pool.close().await;

            let report = report?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            // Checked first: these uploads are already `aborted`, so another run skips them.
            if report.s3_cleanup_errors > 0 {
                anyhow::bail!(
                    "keys drain-uploads failed {} S3 cleanup request(s) in store {:?} and will not retry them; remove the data at the keys in the warnings above by hand",
                    report.s3_cleanup_errors,
                    report.store_name
                );
            }
            if report.remaining_non_terminal > 0 {
                anyhow::bail!(
                    "keys drain-uploads finished with {} remaining non-terminal upload(s) in store {:?}",
                    report.remaining_non_terminal,
                    report.store_name
                );
            }
            Ok(())
        }
    }
}
