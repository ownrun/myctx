//! `myctx s3-qualify` and `myctx local-qualify`: does this storage do what a store needs?

use anyhow::{Context, Result};
use clap::Args;
use myctx_blobs::{S3Client, run_local_filesystem_qualification, run_s3_provider_qualification};
use myctx_config::Config;
use myctx_config::options::stores;
use myctx_types::{S3Prefix, StoreName};

#[derive(Args)]
pub struct S3QualifyArgs {
    /// Name of an encrypted store from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
    /// Optional probe key prefix inside the bucket (defaults to `<store.prefix>/_qualify`)
    #[arg(long)]
    prefix: Option<String>,
}

#[derive(Args)]
pub struct LocalQualifyArgs {
    /// Configured local store name (`LocalPlaintext` or `LocalEncrypted`) from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
}

pub async fn cmd_s3_qualify(args: S3QualifyArgs) -> Result<()> {
    let store_name = StoreName::parse_strict(&args.store)
        .map_err(|e| anyhow::anyhow!("invalid --store {:?}: {e}", args.store))?;
    // Works pre-init (bootstrap mode), post-init, and on legacy-read-only stores without age identities.
    let bundle = Config::load_for_s3_qualify(&store_name).with_context(|| {
        format!(
            "`s3-qualify` only supports S3 stores (for local stores run `myctx local-qualify --store {store_name}`)"
        )
    })?;
    let client = S3Client::new(
        &stores::s3_connection(&bundle.store),
        &stores::s3_credentials(&bundle.credentials),
    )
    .with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;
    let probe_prefix = match args.prefix {
        Some(ref raw) => {
            let validated = S3Prefix::try_new(raw)
                .map_err(|e| anyhow::anyhow!("invalid --prefix {raw:?}: {e}"))?;
            validated.as_str().to_string()
        }
        None => bundle.store.prefix.join_key("_qualify"),
    };
    let report = run_s3_provider_qualification(&client, &probe_prefix).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "store_name": bundle.store_name.as_str(),
            "endpoint": bundle.store.canonical_endpoint(),
            "bucket": bundle.store.bucket.as_str(),
            "probe_prefix": probe_prefix,
            "conditional_put": report.conditional_put,
            "passed": true,
        }))?
    );
    Ok(())
}

pub fn cmd_local_qualify(args: LocalQualifyArgs) -> Result<()> {
    let store_name = StoreName::parse_strict(&args.store)
        .map_err(|e| anyhow::anyhow!("invalid --store {:?}: {e}", args.store))?;
    let bundle = Config::load_for_local_qualify(&store_name)?;
    let report = run_local_filesystem_qualification(&bundle.blob_dir, bundle.is_encrypted)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "store_name": bundle.store_name.as_str(),
            "root": report.root,
            "is_encrypted": report.is_encrypted,
            "passed": report.passed,
            "checks": report.checks,
        }))?
    );
    if !report.passed {
        anyhow::bail!(
            "local-qualify failed for store {:?} at {}",
            bundle.store_name,
            bundle.blob_dir.display()
        );
    }
    Ok(())
}
