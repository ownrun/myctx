//! `myctx recover-blob`: decrypt one stored content without the database.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{ArgGroup, Args};
use myctx_age_keys::{ClassicalKeys, ParsedIdentities};
use myctx_blobs::maintenance::{
    RecoverBlobFromStoreOptions, RecoverBlobOfflineOptions, run_recover_blob_from_store,
    run_recover_blob_offline,
};
use myctx_config::stores;
use myctx_config::{Config, read_secret_file};
use myctx_types::{BlobId, StoreId, StoreName};
use secrecy::ExposeSecret as _;

use crate::key_file::{read_identities, take_identities};

#[derive(Args)]
#[command(group(
    ArgGroup::new("source")
        .required(true)
        .args(["store", "key_file"])
))]
pub struct RecoverBlobArgs {
    /// Configured S3 store name for direct S3 streaming recovery (zero Postgres; mutually exclusive with offline `--key-file`/`--store-id`/`--input`)
    #[arg(long, conflicts_with_all = ["key_file", "store_id", "input"])]
    store: Option<String>,
    /// Path to generation key envelope file (`gen-<N>.age`, standalone offline mode)
    #[arg(
        long,
        alias = "gen-file",
        conflicts_with = "store",
        requires_all = ["identity", "store_id", "input"]
    )]
    key_file: Option<PathBuf>,
    /// Path to owner-only age private identity file (required in offline mode; optional override in `--store` mode)
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Immutable store UUIDv7 (`store_id`, standalone offline mode)
    #[arg(
        long,
        conflicts_with = "store",
        requires_all = ["key_file", "identity", "input"]
    )]
    store_id: Option<String>,
    /// Blob UUIDv7 (`blob_id`)
    #[arg(long)]
    blob_id: String,
    /// Path to raw encrypted LCB2 blob file (standalone offline mode)
    #[arg(
        long,
        conflicts_with = "store",
        requires_all = ["key_file", "identity", "store_id"]
    )]
    input: Option<PathBuf>,
    /// Path where verified plaintext will be written (refuses to overwrite existing files)
    #[arg(long)]
    output: PathBuf,
}

pub async fn cmd_recover_blob(args: RecoverBlobArgs) -> Result<()> {
    let blob_id = BlobId::parse(&args.blob_id)
        .map_err(|e| anyhow::anyhow!("invalid --blob-id {:?}: {e}", args.blob_id))?;

    let info = if let Some(ref raw_store) = args.store {
        let store_name = StoreName::parse_strict(raw_store)
            .map_err(|e| anyhow::anyhow!("invalid --store {raw_store:?}: {e}"))?;
        let mut bundle =
            Config::load_encrypted_store_for_cli(&store_name, args.identity.is_none())?;
        let options = RecoverBlobFromStoreOptions {
            blob_id,
            output_path: args.output,
        };
        let identities = match &args.identity {
            Some(path) => {
                let with_file = || format!("cannot use --identity {}", path.display());
                let text = read_secret_file(path).with_context(with_file)?;
                // The store takes the text. This only names the file if it has no valid keys.
                let classical_keys = bundle.target.encryption().recipient_policy.classical_keys();
                ParsedIdentities::parse(text.expose_secret(), classical_keys)
                    .with_context(with_file)?;
                text
            }
            None => take_identities(&mut bundle)?,
        };
        run_recover_blob_from_store(&stores::maintenance(&bundle)?, identities, &options).await?
    } else {
        let key_file = args
            .key_file
            .context("--key-file is required in offline recover-blob mode")?;
        let identity = args
            .identity
            .context("--identity is required in offline recover-blob mode")?;
        let raw_store_id = args
            .store_id
            .context("--store-id is required in offline recover-blob mode")?;
        let input_path = args
            .input
            .context("--input is required in offline recover-blob mode")?;
        let store_id = StoreId::parse(&raw_store_id)
            .map_err(|e| anyhow::anyhow!("invalid --store-id {raw_store_id:?}: {e}"))?;

        // Also with classical keys, so that old archived stores stay recoverable.
        let identities = read_identities("--identity", &identity, ClassicalKeys::Allowed)?;
        run_recover_blob_offline(
            &RecoverBlobOfflineOptions {
                key_file,
                store_id,
                blob_id,
                input_path,
                output_path: args.output,
            },
            identities,
        )?
    };

    println!(
        "{}",
        serde_json::json!({
            "store_id": info.store_id.to_string(),
            "gen_id": info.gen_id,
            "blob_id": info.blob_id.to_string(),
            "plaintext_len": info.plaintext_len,
            "plaintext_sha256": info.plaintext_sha256_hex,
        })
    );
    Ok(())
}
