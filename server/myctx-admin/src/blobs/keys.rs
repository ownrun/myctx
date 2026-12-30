//! `myctx keys`: the keys of an encrypted store.

use std::io::Write as _;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{ArgGroup, Args, Subcommand};
use myctx_age_keys::{ClassicalKeys, ParsedIdentities};
use myctx_blobs::maintenance::{
    run_keys_init_encrypted, run_keys_init_recover_existing, run_keys_inspect,
    run_keys_rewrap_encrypted, run_keys_rotate_gen_init_encrypted,
};
use myctx_config::stores;
use myctx_config::{Config, load_store_identities, store_identities_source};
use myctx_types::StoreName;
use secrecy::{ExposeSecret as _, SecretString};

use crate::blobs::drain::run_keys_drain_uploads;
use crate::blobs::keys_text::{
    render_keys_init_snippet, render_keys_inspect_snippet, render_keys_recover_existing_snippet,
    render_keys_update_hint,
};
use crate::blobs::rotate::{
    DEFAULT_ROTATE_GEN_CONCURRENCY, RotateGenReencryptOptions,
    run_keys_rotate_gen_reencrypt_encrypted,
};
use crate::database::{DatabaseUrlArg, connect_same_version, resolve_owner_database_url};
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
    /// Strictly read-only inspection of a generation KEK envelope (`keys/gen-<N>.age`) and store marker
    Inspect {
        /// Generation ID to inspect (defaults to 1)
        #[arg(long = "gen", default_value_t = 1)]
        gen_id: u32,
        /// Owner-only age private identity file used to decrypt and inspect the generation envelope
        #[arg(long)]
        identity: PathBuf,
    },
    /// Re-wrap generation key(s) to current PQ recipients using strict CAS
    Rewrap(KeysRewrapArgs),
    /// Mint a new generation (`--init-only`) or re-encrypt blobs from `--from <X>` to `--to <Y>` (Playbook B)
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
        conflicts_with_all = ["from", "to", "concurrency", "dry_run", "database_url"]
    )]
    init_only: bool,
    /// Optional owner-only age private identity file for `--init-only` round-trip decryption verification
    #[arg(long, conflicts_with_all = ["from", "to", "concurrency", "dry_run", "database_url"])]
    identity: Option<PathBuf>,
    /// Source generation ID to re-encrypt off (requires `--to`; must run as DB owner `context`)
    #[arg(long, requires = "to", conflicts_with = "init_only")]
    from: Option<u32>,
    /// Target generation ID to re-encrypt onto (requires `--from`; must equal configured `active_gen`)
    #[arg(long, requires = "from", conflicts_with = "init_only")]
    to: Option<u32>,
    /// Bounded concurrent row re-encryption workers (`1..=16`, default `4`)
    #[arg(long, conflicts_with = "init_only")]
    concurrency: Option<usize>,
    /// Inspect 160-byte EOF footers and report matching rows without writing S3 or PostgreSQL
    #[arg(long, conflicts_with = "init_only")]
    dry_run: bool,
    /// PostgreSQL owner (`context`) connection URL for `--from`/`--to` mode (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, conflicts_with = "init_only")]
    database_url: Option<String>,
}

#[derive(Args)]
struct KeysDrainUploadsArgs {
    #[command(flatten)]
    target: KeysDrainUploadsTarget,
    #[command(flatten)]
    db: DatabaseUrlArg,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct KeysDrainUploadsTarget {
    /// Drain/abort non-terminal uploads pinned to a specific generation ID
    #[arg(long = "gen")]
    gen_id: Option<u32>,
    /// Drain/abort all non-terminal uploads for this store regardless of generation ID
    #[arg(long)]
    all_gens: bool,
}

#[derive(Args)]
struct KeysRewrapArgs {
    #[command(flatten)]
    target: KeysRewrapTarget,
    /// Override age private identity file strictly for decrypting existing envelopes (owner-only; ignores env identities)
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Verify the newly re-encrypted envelope decrypts using ONLY this owner-only age identity file before committing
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
    gen_id: Option<u32>,
    /// Re-wrap every generation listed in `[files.stores.<name>.encryption].generations`
    #[arg(long)]
    all: bool,
}

fn parse_configured(store_name: &StoreName, identities: &SecretString) -> Result<ParsedIdentities> {
    ParsedIdentities::parse(identities.expose_secret(), ClassicalKeys::Refused).with_context(|| {
        format!(
            "invalid age private identities for store {store_name:?} in {}",
            store_identities_source(store_name)
        )
    })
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
                let outcome =
                    run_keys_init_recover_existing(&stores::key_setup(&bundle), &identities)
                        .await?;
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
                    render_keys_recover_existing_snippet(
                        &outcome,
                        &bundle.target.encryption().recipients
                    )
                );
                return Ok(());
            }

            let bundle = Config::load_encrypted_store_for_keys_init(&store_name)?;
            let verify_identities = match &identity {
                Some(path) => Some(read_identities("--identity", path, ClassicalKeys::Refused)?),
                None => load_store_identities(&store_name)?
                    .map(|raw| parse_configured(&store_name, &raw))
                    .transpose()?,
            };
            let outcome = run_keys_init_encrypted(
                &stores::key_setup(&bundle),
                verify_identities.as_ref(),
                force,
            )
            .await?;
            drop(verify_identities);
            let verify_note = if outcome.roundtrip_verified {
                "round-trip decryption verified"
            } else {
                "round-trip decryption skipped (no identity configured yet)"
            };
            writeln!(
                notes,
                "Initialized store {:?}: published {} ({} bytes, version={}, recipients={}, {verify_note}).",
                outcome.store_name,
                outcome.object_key,
                outcome.envelope_bytes,
                outcome.etag,
                outcome.recipient_count
            )?;
            writeln!(notes, "Add the following block to config.toml:\n")?;
            print!(
                "{}",
                render_keys_init_snippet(&outcome, &bundle.target.encryption().recipients)
            );
            Ok(())
        }
        KeysAction::Inspect { gen_id, identity } => {
            let bundle = Config::load_encrypted_store_for_inspect(&store_name)?;
            let classical_keys = bundle.target.encryption().recipient_policy.classical_keys();
            let identities = read_identities("--identity", &identity, classical_keys)?;
            let outcome =
                run_keys_inspect(&stores::key_setup(&bundle), gen_id, &identities).await?;
            drop(identities);
            let marker_note = match outcome.marker_initial_store_name {
                Some(ref init_name) => {
                    format!("marker verified (initial_store_name={init_name:?})")
                }
                None if outcome.marker_present => "marker verified".to_string(),
                None => "no local marker".to_string(),
            };
            writeln!(
                notes,
                "Inspected store {:?} gen {} at {} (store_id={}, {marker_note}).",
                outcome.store_name, outcome.gen_id, outcome.envelope_location, outcome.store_id
            )?;
            writeln!(
                notes,
                "NOTE: Inspected commitment is trust-on-first-use operator output; never silently replace existing trusted pins in config.toml.\n"
            )?;
            print!(
                "{}",
                render_keys_inspect_snippet(&outcome, &bundle.target.encryption().recipients)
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
                None => parse_configured(&store_name, &take_identities(&mut bundle)?)?,
            };
            let verify_identities = rewrap_args
                .verify_identity
                .as_deref()
                .map(|path| read_identities("--verify-identity", path, ClassicalKeys::Refused))
                .transpose()?;
            let outcome = run_keys_rewrap_encrypted(
                &stores::maintenance(&bundle)?,
                target_gen,
                &decrypt_identities,
                verify_identities.as_ref(),
                rewrap_args.skip_roundtrip_check,
            )
            .await?;
            drop((decrypt_identities, verify_identities));
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
        KeysAction::RotateGen(rotate_args) => {
            let mut bundle =
                Config::load_encrypted_store_for_cli(&store_name, rotate_args.identity.is_none())?;
            if rotate_args.init_only {
                let verify_identities = match &rotate_args.identity {
                    Some(path) => {
                        Some(read_identities("--identity", path, ClassicalKeys::Refused)?)
                    }
                    None => bundle
                        .identities
                        .take()
                        .map(|raw| parse_configured(&store_name, &raw))
                        .transpose()?,
                };
                let outcome = run_keys_rotate_gen_init_encrypted(
                    &stores::maintenance(&bundle)?,
                    verify_identities.as_ref(),
                )
                .await?;
                drop(verify_identities);
                let verify_note = if outcome.roundtrip_verified {
                    "round-trip decryption verified"
                } else {
                    "round-trip decryption skipped (no identity configured)"
                };
                writeln!(
                    notes,
                    "Minted generation {} for store {:?}: published {} ({} bytes, version={}, recipients={}, {verify_note}).",
                    outcome.gen_id,
                    outcome.store_name,
                    outcome.object_key,
                    outcome.envelope_bytes,
                    outcome.etag,
                    outcome.recipient_count
                )?;
                print!("{}", render_keys_update_hint(&outcome));
                return Ok(());
            }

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
            // Drop and zeroize raw age private identities immediately after opening store.
            drop(identities);

            let db_url = resolve_owner_database_url(rotate_args.database_url.as_deref())?;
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
            let bundle = Config::load_s3_store_for_cli_no_identities(&store_name).with_context(
                || {
                    format!(
                        "`keys drain-uploads` is only supported for S3 stores (store {store_name:?} is not type = \"s3\")"
                    )
                },
            )?;
            let gen_filter = if drain_args.target.all_gens {
                None
            } else {
                drain_args.target.gen_id
            };
            let db_url = resolve_owner_database_url(drain_args.db.database_url.as_deref())?;
            let pool = connect_same_version(&db_url).await?;
            let report = run_keys_drain_uploads(&bundle, &pool, gen_filter).await;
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
