use anyhow::Result;
use myctx_blobs::SweepStats;
use myctx_config::Config;
pub use myctx_config::gc::GcBlobsOptions;
use myctx_database::options::DatabaseUrl;
pub use myctx_transfers::gc::GcBlobsReport;

/// Offline orphan blob garbage collector (`myctx gc-blobs`) using default options
/// (all configured stores, the default grace period, live deletion).
///
/// Delegates to [`run_gc_blobs_with_options`].
pub async fn run_gc_blobs(config: &Config, db_url: &DatabaseUrl) -> Result<SweepStats> {
    let report = run_gc_blobs_with_options(config, db_url, GcBlobsOptions::default()).await?;
    Ok(report.totals)
}

pub async fn run_gc_blobs_with_options(
    config: &Config,
    db_url: &DatabaseUrl,
    opts: GcBlobsOptions,
) -> Result<GcBlobsReport> {
    let dry = opts.dry_run;
    let plan = myctx_config::gc::open(&config.files, opts)?;
    crate::gc::manual(db_url, Some(plan), false, false, dry)
        .await?
        .contents
        .ok_or_else(|| anyhow::anyhow!("missing contents report"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, SystemTime};

    use anyhow::Context as _;
    use myctx_age_keys::AgeRecipient;
    use myctx_blobs::options::RecipientPolicy;
    use myctx_blobs::{LocalEncryptedGcStore, TmpSweepStats};
    use myctx_config::gc::*;
    use myctx_config::{RuntimeSecrets, StoreConfig};
    use myctx_transfers::gc::{StoreGcReport, accumulate_store_gc_totals};
    use myctx_types::StoreKind;
    use myctx_types::{GenerationCommitment, StoreId, StoreName};

    use super::*;
    use crate::blobs::tests::test_s3_store_cfg;

    #[tokio::test]
    async fn run_gc_blobs_with_options_validates_flags_store_name_and_overlapping_namespaces()
    -> anyhow::Result<()> {
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id_a = StoreId::now_v7();
        let store_id_b = StoreId::now_v7();
        let comm_a = GenerationCommitment::try_from_bytes([0xA1; 32])?;
        let comm_b = GenerationCommitment::try_from_bytes([0xB2; 32])?;

        let toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]
"#;
        let secrets = RuntimeSecrets::default();
        let mut config = Config::from_toml_and_secrets(toml, secrets)?;

        // 1. Conflicting options: store = Some(...) AND all_stores = true
        let err = run_gc_blobs_with_options(
            &config,
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
            GcBlobsOptions {
                store: Some(StoreName::try_new("local")?),
                all_stores: true,
                grace_period: Some(GC_GRACE_PERIOD),
                allow_short_grace: false,
                dry_run: true,
            },
        )
        .await
        .err()
        .context("conflicting options must fail")?;
        assert!(
            err.to_string()
                .contains("both a single store and all_stores")
        );

        // 1b. Short grace period without allow_short_grace MUST fail closed
        let short_err = run_gc_blobs_with_options(
            &config,
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
            GcBlobsOptions {
                store: Some(StoreName::try_new("local")?),
                all_stores: false,
                grace_period: Some(Duration::ZERO),
                allow_short_grace: false,
                dry_run: true,
            },
        )
        .await
        .err()
        .context("short grace period without allow_short_grace must fail closed")?;
        assert!(short_err.to_string().contains("allow-short-grace"));

        // 2. Unknown store name rejected
        let err = run_gc_blobs_with_options(
            &config,
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
            GcBlobsOptions {
                store: Some(StoreName::try_new("missing_store")?),
                all_stores: false,
                grace_period: Some(GC_GRACE_PERIOD),
                allow_short_grace: false,
                dry_run: true,
            },
        )
        .await
        .err()
        .context("unknown store must fail")?;
        assert!(err.to_string().contains("is not configured"));

        // 3. Overlapping S3 physical namespaces rejected BEFORE connecting to DB or touching S3
        let s3_a = test_s3_store_cfg(
            "https://s3.example.com".to_string(),
            "shared-bucket",
            "prod",
            store_id_a,
            comm_a,
            recipient.clone(),
        )?;
        let s3_b = test_s3_store_cfg(
            "https://S3.EXAMPLE.COM:443/".to_string(),
            "shared-bucket",
            "prod/v2",
            store_id_b,
            comm_b,
            recipient,
        )?;
        config.files.stores.insert(
            StoreName::try_new("store_a")?,
            StoreConfig::S3Encrypted(Box::new(s3_a)),
        );
        config.files.stores.insert(
            StoreName::try_new("store_b")?,
            StoreConfig::S3Encrypted(Box::new(s3_b)),
        );

        let err = run_gc_blobs_with_options(
            &config,
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
            GcBlobsOptions::default(),
        )
        .await
        .err()
        .context("overlapping S3 namespaces must fail")?;
        assert!(err.to_string().contains("overlapping"));
        Ok(())
    }

    #[tokio::test]
    async fn gc_totals_include_tmp_orphan_deletion_failures() -> Result<()> {
        let store_name = StoreName::try_new("local_enc")?;
        let blob_stats = SweepStats {
            scanned: 3,
            referenced: 2,
            deleted: 1,
            freed_bytes: 512,
            failed: 0,
            ..Default::default()
        };
        let tmp_stats = TmpSweepStats {
            scanned: 2,
            eligible: 2,
            failed: 2,
            ..Default::default()
        };

        let mut totals = SweepStats::default();
        accumulate_store_gc_totals(&mut totals, &blob_stats, Some(tmp_stats));
        assert_eq!(
            totals.failed, 2,
            "report.totals.failed must include tmp_orphans.failed when blob failures == 0"
        );

        let report = GcBlobsReport {
            dry_run: false,
            grace_period_secs: 0,
            stores: vec![StoreGcReport {
                store: store_name.clone(),
                store_type: StoreKind::LocalEncrypted,
                dry_run: false,
                stats: blob_stats,
                tmp_orphans: Some(tmp_stats),
            }],
            totals,
        };
        let json = serde_json::to_value(&report)?;
        assert_eq!(json["totals"]["failed"], 2);
        assert_eq!(json["stores"][0]["store_type"], "local_encrypted");
        assert_eq!(json["stores"][0]["tmp_orphans"]["failed"], 2);

        // End-to-end non-root filesystem test: read-only `.tmp/` causes unlink failure recorded
        // in `tmp_orphans.failed` and propagated into `totals.failed`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

            let fx = myctx_test_stores::TestLocalEncFixture::open_new(
                "gc-tmp-fail",
                "local_enc",
                RecipientPolicy::PqRequired,
            )
            .await?;

            if fs::metadata(&fx.root)?.uid() != 0 {
                let orphan_part = fx.root.join(".tmp/stuck.part");
                fs::write(&orphan_part, b"stuck-orphan-bytes")?;
                let gc_store =
                    LocalEncryptedGcStore::open(fx.store_name.clone(), &fx.root, fx.store_id)?;

                // Make `.tmp/` read-only so unlink_child fails with EACCES.
                fs::set_permissions(fx.root.join(".tmp"), fs::Permissions::from_mode(0o500))?;
                let cutoff = SystemTime::now() + Duration::from_secs(7200);
                let live_tmp = gc_store
                    .sweep_tmp_orphans(Duration::from_secs(60), cutoff, false)
                    .await?;
                fs::set_permissions(fx.root.join(".tmp"), fs::Permissions::from_mode(0o700))?;

                assert_eq!(live_tmp.failed, 1);
                assert_eq!(live_tmp.deleted, 0);
                let mut live_totals = SweepStats::default();
                accumulate_store_gc_totals(
                    &mut live_totals,
                    &SweepStats::default(),
                    Some(live_tmp),
                );
                assert_eq!(live_totals.failed, 1);
            }
        }

        Ok(())
    }
}
