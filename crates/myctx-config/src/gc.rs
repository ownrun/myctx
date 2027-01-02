//! Validate all store settings before allowing a purge.
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_blobs::gc::{OpenedGc, PreparedGcStore};
use myctx_blobs::{
    LocalEncryptedGcStore, LocalPlaintextBlobStore, S3EncryptedGcStore, refuse_overlapping_stores,
};
use myctx_types::{StoreId, StoreName};

use crate::stores::s3_location;
use crate::{FilesConfig, StoreConfig};

/// Minimum age before an unreferenced orphan blob is eligible for deletion.
pub const GC_GRACE_PERIOD: Duration = Duration::from_secs(24 * 3600);

/// Compute the minimum safe orphan GC grace period (`max(24h, files.multipart_session_ttl)`).
///
/// Ensures GC cannot delete in-flight or recently completed multipart objects whose provider
/// `LastModified` timestamp reflects `CreateMultipartUpload` initiation time.
pub fn min_safe_gc_grace_period(files: &FilesConfig) -> Duration {
    GC_GRACE_PERIOD.max(files.multipart_session_ttl.into_inner())
}

/// Options governing offline orphan blob garbage collection ([`run_gc_blobs_with_options`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcBlobsOptions {
    /// Sweep only this named store when `Some`; when `None`, sweep all configured stores.
    pub store: Option<StoreName>,
    /// Explicitly sweep all configured stores (mutually exclusive with `store: Some(_)`).
    pub all_stores: bool,
    /// Optional override for minimum orphan age before deletion. When `None`, defaults to
    /// `max(24h, files.multipart_session_ttl)`.
    pub grace_period: Option<Duration>,
    /// Explicitly permit `grace_period < min_safe_gc_grace_period` (ONLY after quiescing live
    /// uploads, `migrate-blobs`, and `rotate-gen`).
    pub allow_short_grace: bool,
    /// When `true`, report eligible orphans without issuing any `delete_batch` calls.
    pub dry_run: bool,
}

impl Default for GcBlobsOptions {
    fn default() -> Self {
        Self {
            store: None,
            all_stores: true,
            grace_period: None,
            allow_short_grace: false,
            dry_run: false,
        }
    }
}

impl GcBlobsOptions {
    /// Refuse what the settings do not allow. Returns the grace period and the stores to sweep.
    fn check(&self, files: &FilesConfig) -> Result<(Duration, Vec<StoreName>)> {
        if self.store.is_some() && self.all_stores {
            anyhow::bail!("gc-blobs options cannot specify both a single store and all_stores");
        }

        // Enforce safe minimum grace floor (`max(24h, multipart_session_ttl)`) unless explicitly overridden.
        let min_safe_grace = min_safe_gc_grace_period(files);
        let effective_grace = self.grace_period.unwrap_or(min_safe_grace);
        if effective_grace < min_safe_grace && !self.allow_short_grace {
            anyhow::bail!(
                "gc-blobs refused: requested grace period ({}s) is below the minimum safe grace floor \
                 ({}s = max(24h, files.multipart_session_ttl)); pass --allow-short-grace ONLY \
                 after quiescing live uploads, migrate-blobs, and rotate-gen",
                effective_grace.as_secs(),
                min_safe_grace.as_secs()
            );
        }

        // Stage 1: Validate physical namespace ownership across ALL configured stores.
        files
            .validate_store_namespaces()
            .context("gc-blobs refused: invalid or overlapping store namespaces")?;

        // Resolve target stores in deterministic ascending `StoreName` order (BTreeMap keys).
        let target_stores = match &self.store {
            Some(name) => {
                if !files.stores.contains_key(name) {
                    anyhow::bail!(
                        "gc-blobs target store {:?} is not configured in [files.stores]",
                        name.as_str()
                    );
                }
                vec![name.clone()]
            }
            None => files.stores.keys().cloned().collect(),
        };
        Ok((effective_grace, target_stores))
    }
}

pub fn open(files: &FilesConfig, opts: GcBlobsOptions) -> Result<OpenedGc> {
    let (effective_grace, target_stores) = opts.check(files)?;

    // 1. Prepare ALL targeted least-privilege GC handles BEFORE connecting to PostgreSQL.
    let prepared = target_stores
        .iter()
        .map(|store_name| {
            let Some(store_cfg) = files.stores.get(store_name) else {
                anyhow::bail!("gc-blobs target store {store_name:?} not found in config");
            };
            let gc_store = match store_cfg {
                StoreConfig::LocalPlaintext(local_cfg) => {
                    let local = if opts.dry_run {
                        LocalPlaintextBlobStore::open_read_only(local_cfg.blob_dir.clone())
                    } else {
                        LocalPlaintextBlobStore::open_existing(local_cfg.blob_dir.clone())
                    }
                    .with_context(|| {
                        format!(
                            "gc-blobs failed opening unencrypted local store {store_name:?} at {}",
                            local_cfg.blob_dir.display()
                        )
                    })?;
                    PreparedGcStore::LocalPlaintext(local)
                }
                StoreConfig::LocalEncrypted(enc_cfg) => {
                    // Identity-free GC handle; validates `.myctx-store` including strict
                    // `initial_store_name == store_name` match.
                    let gc_store = LocalEncryptedGcStore::open(
                        store_name.clone(),
                        &enc_cfg.blob_dir,
                        enc_cfg.encryption.require_store_id()?,
                    )
                    .with_context(|| {
                        format!(
                            "gc-blobs failed opening local encrypted GC handle for {store_name:?}"
                        )
                    })?;
                    PreparedGcStore::LocalEncrypted(Box::new(gc_store))
                }
                StoreConfig::S3Encrypted(s3_cfg) => {
                    // S3EncryptedGcStore requires ONLY S3 credentials -- zero `age` private decryption identities.
                    let gc_store = S3EncryptedGcStore::open(
                        store_name.clone(),
                        s3_location(s3_cfg),
                        &s3_cfg.credentials,
                    )
                    .with_context(|| {
                        format!("gc-blobs failed initializing S3 GC handle for {store_name:?}")
                    })?;
                    PreparedGcStore::S3Encrypted(Box::new(gc_store))
                }
            };
            Ok((store_name.clone(), gc_store))
        })
        .collect::<Result<Vec<_>>>()?;

    // Stage 2: Validate dirfd `(st_dev, st_ino)` non-overlap across all configured local stores.
    #[cfg(unix)]
    {
        let all_local_roots: Vec<(StoreName, PathBuf)> = files
            .local_stores()
            .map(|(name, path, _)| (name.clone(), path.to_path_buf()))
            .collect();
        refuse_overlapping_stores(&all_local_roots)
            .context("gc-blobs refused: Stage 2 local directory overlap detected")?;
    }

    let ids = store_ids(files)?;
    Ok(OpenedGc {
        ids,
        dry_run: opts.dry_run,
        effective_grace,
        stores: prepared,
    })
}

/// Complete mapping used for collection, recovery and backup coverage checks.
pub fn store_ids<C>(files: &FilesConfig<C>) -> Result<BTreeMap<StoreName, Option<StoreId>>> {
    files
        .stores
        .iter()
        .map(|(name, cfg)| {
            Ok((
                name.clone(),
                cfg.encryption()
                    .map(|enc| enc.require_store_id())
                    .transpose()?,
            ))
        })
        .collect()
}
