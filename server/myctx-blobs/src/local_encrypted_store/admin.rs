use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use myctx_config::LocalEncryptedConfig;
use myctx_types::blob::{
    BlobDeleteBatchResult, BlobError, BlobListEntry, BlobListPage, BlobRef, BoxFuture,
};
use myctx_types::validated::{BlobId, StoreName};
use rustix::fs::FileType;
use serde::Serialize;

use super::marker::LocalStoreMarker;
use super::store::open_verified_local_root;
use crate::blob_store::BlobStoreAdmin;
use crate::encrypted_store::extract_encrypted_blob_id;
use crate::safe_fs::{
    DEFAULT_LOCK_TIMEOUT, MAINTENANCE_LOCK_FILE, SafeDir, StoreLockGuard, StoreLockHandle,
    StoreLockMode, WeakStoreLock, acquire_store_lock, checked_stat_effective_timestamp,
    invalid_timestamp_sentinel,
};

/// Summary returned by [`LocalEncryptedAdminStore::sweep_tmp_orphans`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TmpSweepStats {
    pub scanned: u64,
    pub skipped_grace: u64,
    pub eligible: u64,
    pub would_delete: u64,
    pub would_free_bytes: u64,
    pub deleted: u64,
    pub freed_bytes: u64,
    pub failed: u64,
}

/// Least-privilege, identity-free administrative handle for `LocalEncrypted` stores (RFC 0008 Section 6.1).
///
/// Used by offline `gc-blobs`:
/// - Requires ZERO `age` private identities and structurally NEVER opens or enumerates `keys/`.
/// - Validates `.myctx-store` `store_id == config.encryption.store_id` AND fails closed if
///   `initial_store_name != configured store_name`.
/// - Provides sorted within-shard `BlobStoreAdmin::list_page` and exclusive-lock `.tmp/*.part`
///   orphan sweeps with strict timestamp safety.
#[derive(Clone, Debug)]
pub struct LocalEncryptedAdminStore {
    store_name: StoreName,
    store_config: LocalEncryptedConfig,
    root_dir: SafeDir,
    blobs_dir: SafeDir,
    tmp_dir: SafeDir,
    marker: LocalStoreMarker,
    active_exclusive_lock: Arc<Mutex<Option<WeakStoreLock>>>,
}

impl LocalEncryptedAdminStore {
    /// Open an identity-free administrative handle for a configured `LocalEncrypted` store.
    pub fn open(store_name: StoreName, store_config: LocalEncryptedConfig) -> Result<Self> {
        let expected_store_id = store_config.encryption.require_store_id()?;
        // Strict store_name check: destructive GC fails closed on rename/name-reuse mismatch!
        let (root_dir, marker) = open_verified_local_root(
            &store_config.blob_dir,
            &store_name,
            expected_store_id,
            true,
            &format!(
                "gc-blobs failed opening local encrypted store {:?} at {}",
                store_name,
                store_config.blob_dir.display()
            ),
        )?;
        let blobs_dir = root_dir.open_child_dir("blobs", true).with_context(|| {
            format!("gc-blobs failed opening blobs/ in local encrypted store {store_name:?}")
        })?;
        let tmp_dir = root_dir.open_child_dir(".tmp", true).with_context(|| {
            format!("gc-blobs failed opening .tmp/ in local encrypted store {store_name:?}")
        })?;
        let _lock_check = root_dir
            .open_existing_lock_file(MAINTENANCE_LOCK_FILE, true)
            .with_context(|| {
                format!(
                    "gc-blobs failed opening {MAINTENANCE_LOCK_FILE} in local encrypted store {store_name:?}"
                )
            })?;

        Ok(Self {
            store_name,
            store_config,
            root_dir,
            blobs_dir,
            tmp_dir,
            marker,
            active_exclusive_lock: Arc::new(Mutex::new(None)),
        })
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn store_config(&self) -> &LocalEncryptedConfig {
        &self.store_config
    }

    pub fn root(&self) -> &Path {
        self.root_dir.path()
    }

    pub fn marker(&self) -> &LocalStoreMarker {
        &self.marker
    }

    /// Acquire the exclusive `.maintenance.lock` for this store.
    pub async fn acquire_exclusive_lock(&self) -> Result<StoreLockGuard, BlobError> {
        self.acquire_exclusive_lock_with_timeout(DEFAULT_LOCK_TIMEOUT)
            .await
    }

    /// Acquire the exclusive `.maintenance.lock` with an explicit timeout.
    pub async fn acquire_exclusive_lock_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<StoreLockGuard, BlobError> {
        let guard = acquire_store_lock(
            &self.root_dir,
            &self.store_name,
            StoreLockMode::Exclusive,
            timeout,
            false,
        )
        .await?;
        *self
            .active_exclusive_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(guard.downgrade());
        Ok(guard)
    }

    fn upgrade_active_exclusive_lock(&self) -> Result<StoreLockHandle, BlobError> {
        let slot = self
            .active_exclusive_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match slot.as_ref() {
            Some(weak) => match weak.upgrade() {
                Some(handle) if handle.mode() == StoreLockMode::Exclusive => Ok(handle),
                _ => Err(BlobError::Internal(anyhow::anyhow!(
                    "exclusive maintenance lock for store {:?} was released before admin mutation",
                    self.store_name
                ))),
            },
            None => Err(BlobError::Internal(anyhow::anyhow!(
                "admin mutation on LocalEncryptedAdminStore {:?} requires an active exclusive maintenance lock",
                self.store_name
            ))),
        }
    }

    /// Sweep orphaned `.tmp/*.part` staging files under the caller's held exclusive
    /// `.maintenance.lock`, enforcing the exact same `grace_period`, `cutoff_now`, checked
    /// `max(mtime, ctime)` timestamps (skipping invalid/future even at zero grace), and `dry_run`.
    pub async fn sweep_tmp_orphans(
        &self,
        held_exclusive_lock: &StoreLockGuard,
        grace_period: Duration,
        cutoff_now: SystemTime,
        dry_run: bool,
    ) -> Result<TmpSweepStats, BlobError> {
        if held_exclusive_lock.store_name() != &self.store_name
            || held_exclusive_lock.mode() != StoreLockMode::Exclusive
        {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "sweep_tmp_orphans requires an exclusive lock for store {:?}",
                self.store_name
            )));
        }

        let lock_handle = held_exclusive_lock.clone_handle();
        let tmp_dir = self.tmp_dir.clone();
        tokio::task::spawn_blocking(move || -> Result<TmpSweepStats, BlobError> {
            let _lock = lock_handle;
            let mut stats = TmpSweepStats::default();
            let mut names = tmp_dir.read_dir_names().map_err(BlobError::Io)?;
            names.sort();

            let mut deleted_any = false;
            names.into_iter().try_for_each(|name| {
                if !name.ends_with(".part") {
                    return Ok::<_, BlobError>(());
                }
                let Some(st) = tmp_dir.lstat_child(&name).map_err(BlobError::Io)? else {
                    return Ok::<_, BlobError>(());
                };
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    return Ok::<_, BlobError>(());
                }
                stats.scanned += 1;

                let Some(effective_ts) = checked_stat_effective_timestamp(&st) else {
                    stats.skipped_grace += 1;
                    return Ok::<_, BlobError>(());
                };
                let Ok(age) = cutoff_now.duration_since(effective_ts) else {
                    // Future timestamp: skip even when grace_period == Duration::ZERO.
                    stats.skipped_grace += 1;
                    return Ok::<_, BlobError>(());
                };
                if age < grace_period {
                    stats.skipped_grace += 1;
                    return Ok::<_, BlobError>(());
                }

                let size_bytes = u64::try_from(st.st_size).unwrap_or(0);
                stats.eligible += 1;
                if dry_run {
                    stats.would_delete += 1;
                    stats.would_free_bytes = stats.would_free_bytes.saturating_add(size_bytes);
                } else {
                    match tmp_dir.unlink_child(&name) {
                        Ok(true) => {
                            deleted_any = true;
                            stats.deleted += 1;
                            stats.freed_bytes = stats.freed_bytes.saturating_add(size_bytes);
                        }
                        Ok(false) => {}
                        Err(err) => {
                            stats.failed += 1;
                            tracing::warn!(
                                file = %name,
                                error = %err,
                                "failed to unlink orphan .tmp/*.part file"
                            );
                        }
                    }
                }
                Ok::<_, BlobError>(())
            })?;

            if deleted_any {
                tmp_dir.sync().map_err(BlobError::Io)?;
            }

            Ok(stats)
        })
        .await
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("sweep_tmp_orphans task failed: {e}")))?
    }
}

impl BlobStoreAdmin for LocalEncryptedAdminStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let cursor = cursor.map(str::to_string);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                list_local_encrypted_blobs_page_sync(
                    &blobs_dir,
                    &store_name,
                    cursor.as_deref(),
                    limit,
                )
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("list_page task failed: {e}")))?
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let blobs = blobs.to_vec();
        let lock_res = self.upgrade_active_exclusive_lock();
        Box::pin(async move {
            let lock_handle = lock_res?;
            tokio::task::spawn_blocking(move || {
                let _lock = lock_handle;
                delete_local_encrypted_blobs_batch_sync(&blobs_dir, &store_name, &blobs)
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("delete_batch task failed: {e}")))?
        })
    }
}

fn is_hex_shard(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Unlink a regular blob file in `blobs/<hh>/<jj>/<blob_id>` if present, returning
/// `Ok(Some((hh, jj, jj_dir)))` when an entry was unlinked and its shard directory needs syncing,
/// or `Ok(None)` when the shard or blob did not exist.
fn unlink_blob_in_shard(
    blobs_dir: &SafeDir,
    blob_id: BlobId,
) -> Result<Option<(String, String, SafeDir)>, BlobError> {
    let (hh, jj) = blob_id.shard_components();
    let Some(hh_dir) = blobs_dir
        .open_child_dir_optional(&hh, false)
        .map_err(BlobError::Internal)?
    else {
        return Ok(None);
    };
    let Some(jj_dir) = hh_dir
        .open_child_dir_optional(&jj, false)
        .map_err(BlobError::Internal)?
    else {
        return Ok(None);
    };
    let blob_name = blob_id.to_string();
    let Some(st) = jj_dir.lstat_child(&blob_name).map_err(BlobError::Io)? else {
        return Ok(None);
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(BlobError::Forbidden(
            "Refusing to delete non-regular blob entry.".to_string(),
        ));
    }
    if jj_dir.unlink_child(&blob_name).map_err(BlobError::Io)? {
        Ok(Some((hh, jj, jj_dir)))
    } else {
        Ok(None)
    }
}

pub fn delete_local_encrypted_blob_sync(
    blobs_dir: &SafeDir,
    blob_id: BlobId,
) -> Result<bool, BlobError> {
    if let Some((_hh, _jj, jj_dir)) = unlink_blob_in_shard(blobs_dir, blob_id)? {
        jj_dir.sync().map_err(BlobError::Io)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn delete_local_encrypted_blobs_batch_sync(
    blobs_dir: &SafeDir,
    store_name: &StoreName,
    blobs: &[BlobRef],
) -> Result<BlobDeleteBatchResult, BlobError> {
    let mut out = BlobDeleteBatchResult::default();
    let mut synced_shards: BTreeSet<(String, String)> = BTreeSet::new();

    blobs.iter().for_each(|bref| {
        let blob_id = match extract_encrypted_blob_id(store_name, bref) {
            Ok(id) => id,
            Err(err) => {
                out.failed.push((bref.clone(), err.to_string()));
                return;
            }
        };
        match unlink_blob_in_shard(blobs_dir, blob_id) {
            Ok(Some((hh, jj, _))) => {
                synced_shards.insert((hh, jj));
                out.deleted.push(bref.clone());
            }
            Ok(None) => {
                out.deleted.push(bref.clone());
            }
            Err(err) => {
                out.failed.push((bref.clone(), err.to_string()));
            }
        }
    });

    synced_shards.into_iter().try_for_each(|(hh, jj)| {
        if let Ok(Some(hh_dir)) = blobs_dir.open_child_dir_optional(&hh, false)
            && let Ok(Some(jj_dir)) = hh_dir.open_child_dir_optional(&jj, false)
        {
            jj_dir.sync().map_err(BlobError::Io)?;
        }
        Ok::<_, BlobError>(())
    })?;

    Ok(out)
}

/// Sorted bounded incremental pagination over `blobs/<hh>/<jj>/<uuidv7>` (RFC 0008 Section 6.1).
///
/// Walks `<hh>` and `<jj>` shards in lexicographical order, sorts canonical UUIDv7 regular files
/// within each visited shard, filters keys strictly `> cursor` (`"<hh>/<jj>/<uuidv7>"`), and
/// returns at most `limit` entries with `next_cursor` set to the last returned key iff more
/// entries exist.
pub fn list_local_encrypted_blobs_page_sync(
    blobs_dir: &SafeDir,
    store_name: &StoreName,
    cursor: Option<&str>,
    limit: usize,
) -> Result<BlobListPage, BlobError> {
    let limit = limit.max(1);
    let cursor_prefix = cursor.and_then(|c| {
        let mut parts = c.split('/');
        let hh = parts.next()?;
        let jj = parts.next()?;
        Some((hh, jj))
    });

    let mut l1_names: Vec<String> = blobs_dir
        .read_dir_names()
        .map_err(BlobError::Io)?
        .into_iter()
        .filter(|n| is_hex_shard(n))
        .collect();
    l1_names.sort();

    let mut entries: Vec<BlobListEntry> = Vec::with_capacity(limit.min(1024));
    let mut has_more = false;

    l1_names.into_iter().try_for_each(|hh| {
        if has_more {
            return Ok::<_, BlobError>(());
        }
        if let Some((c_hh, _)) = cursor_prefix
            && hh.as_str() < c_hh
        {
            return Ok::<_, BlobError>(());
        }
        let Some(l1_st) = blobs_dir.lstat_child(&hh).map_err(BlobError::Io)? else {
            return Ok::<_, BlobError>(());
        };
        if FileType::from_raw_mode(l1_st.st_mode) != FileType::Directory {
            return Ok::<_, BlobError>(());
        }
        let Some(hh_dir) = blobs_dir
            .open_child_dir_optional(&hh, false)
            .map_err(BlobError::Internal)?
        else {
            return Ok::<_, BlobError>(());
        };

        let mut l2_names: Vec<String> = hh_dir
            .read_dir_names()
            .map_err(BlobError::Io)?
            .into_iter()
            .filter(|n| is_hex_shard(n))
            .collect();
        l2_names.sort();

        l2_names.into_iter().try_for_each(|jj| {
            if has_more {
                return Ok::<_, BlobError>(());
            }
            if let Some((c_hh, c_jj)) = cursor_prefix
                && (hh.as_str(), jj.as_str()) < (c_hh, c_jj)
            {
                return Ok::<_, BlobError>(());
            }
            let Some(l2_st) = hh_dir.lstat_child(&jj).map_err(BlobError::Io)? else {
                return Ok::<_, BlobError>(());
            };
            if FileType::from_raw_mode(l2_st.st_mode) != FileType::Directory {
                return Ok::<_, BlobError>(());
            }
            let Some(jj_dir) = hh_dir
                .open_child_dir_optional(&jj, false)
                .map_err(BlobError::Internal)?
            else {
                return Ok::<_, BlobError>(());
            };

            let mut item_names = jj_dir.read_dir_names().map_err(BlobError::Io)?;
            item_names.sort();

            item_names.into_iter().try_for_each(|item_name| {
                if has_more {
                    return Ok::<_, BlobError>(());
                }
                let Ok(blob_id) = BlobId::parse_canonical(&item_name) else {
                    return Ok::<_, BlobError>(());
                };
                let (exp_hh, exp_jj) = blob_id.shard_components();
                if exp_hh != hh || exp_jj != jj {
                    return Ok::<_, BlobError>(());
                }
                let key = format!("{hh}/{jj}/{item_name}");
                if let Some(after) = cursor
                    && key.as_str() <= after
                {
                    return Ok::<_, BlobError>(());
                }
                let Some(st) = jj_dir.lstat_child(&item_name).map_err(BlobError::Io)? else {
                    return Ok::<_, BlobError>(());
                };
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    return Ok::<_, BlobError>(());
                }

                if entries.len() >= limit {
                    has_more = true;
                    return Ok::<_, BlobError>(());
                }

                let size_bytes = u64::try_from(st.st_size).unwrap_or(0);
                let modified_at = checked_stat_effective_timestamp(&st)
                    .unwrap_or_else(invalid_timestamp_sentinel);
                entries.push(BlobListEntry {
                    blob_ref: BlobRef::StoreV1 {
                        store: store_name.clone(),
                        blob_id,
                    },
                    key,
                    size_bytes,
                    modified_at,
                });
                Ok(())
            })
        })
    })?;

    let next_cursor = if has_more {
        entries.last().map(|e| e.key.clone())
    } else {
        None
    };

    Ok(BlobListPage {
        entries,
        next_cursor,
    })
}
