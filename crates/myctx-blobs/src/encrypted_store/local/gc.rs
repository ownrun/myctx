//! Lists and deletes encrypted files in a folder, without the keys. The caller decides which.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use myctx_pinned_dir::{DirError, OtherModes, PinnedDir};
use myctx_types::blob::{BlobError, BlobRef, BoxFuture};
use myctx_types::{BlobId, StoreId, StoreName};
use serde::Serialize;

use crate::blob_store::BlobStoreGc;
use crate::blob_store::{BlobDeleteBatchResult, BlobListEntry, BlobListPage};
use crate::encrypted_store::local::marker::{open_store_folder, open_verified_local_root};
use crate::local_folder::last_changed::last_changed;
use crate::local_folder::layout::LocalStoreError;
use crate::local_folder::shards::{list_files, open_shard};

/// Summary returned by [`LocalEncryptedGcStore::sweep_tmp_orphans`].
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

/// Lists and deletes files of an encrypted local store, and removes what was left in `.tmp`. It has no key of
/// the store, and never opens `keys/`. A store that was made under another name is refused, because its
/// files may belong to somebody else.
#[derive(Clone, Debug)]
pub struct LocalEncryptedGcStore {
    store_name: StoreName,
    blobs_dir: PinnedDir,
    tmp_dir: PinnedDir,
}

impl LocalEncryptedGcStore {
    /// Needs no private key.
    pub fn open(
        store_name: StoreName,
        blob_dir: &Path,
        store_id: StoreId,
    ) -> Result<Self, LocalStoreError> {
        let (root_dir, _marker) = open_verified_local_root(blob_dir, &store_name, store_id, true)?;
        let blobs_dir = open_store_folder(&root_dir, &store_name, "blobs")?;
        let tmp_dir = open_store_folder(&root_dir, &store_name, ".tmp")?;
        Ok(Self {
            store_name,
            blobs_dir,
            tmp_dir,
        })
    }

    /// Sweep orphaned `.tmp/*.part` staging files, enforcing the exact same `grace_period`, `cutoff_now`, checked
    /// `max(mtime, ctime)` timestamps (skipping invalid/future even at zero grace), and `dry_run`.
    pub async fn sweep_tmp_orphans(
        &self,
        grace_period: Duration,
        cutoff_now: SystemTime,
        dry_run: bool,
    ) -> Result<TmpSweepStats, BlobError> {
        let tmp_dir = self.tmp_dir.clone();
        let log = crate::gc::journal();
        tokio::task::spawn_blocking(move || -> Result<TmpSweepStats, BlobError> {
            let mut stats = TmpSweepStats::default();
            let mut names = tmp_dir.read_dir_names().map_err(anyhow::Error::from)?;
            names.sort();

            let mut deleted_any = false;
            names.into_iter().try_for_each(|name| {
                if !name.ends_with(".part") {
                    return Ok::<_, BlobError>(());
                }
                let Some(entry) = tmp_dir.lstat_child(&name).map_err(anyhow::Error::from)? else {
                    return Ok::<_, BlobError>(());
                };
                if !entry.is_file() {
                    return Ok::<_, BlobError>(());
                }
                stats.scanned += 1;

                let Some(effective_ts) = last_changed(&entry) else {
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

                let size_bytes = entry.bytes();
                stats.eligible += 1;
                if dry_run {
                    stats.would_delete += 1;
                    stats.would_free_bytes = stats.would_free_bytes.saturating_add(size_bytes);
                } else {
                    match crate::gc::unlink(
                        log.clone(),
                        &tmp_dir.path().join(&name),
                        Some(effective_ts),
                        || tmp_dir.unlink_child(&name),
                    )? {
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
                                error = %format!("{:#}", anyhow::Error::from(err)),
                                "failed to unlink orphan .tmp/*.part file"
                            );
                        }
                    }
                }
                Ok::<_, BlobError>(())
            })?;

            if deleted_any {
                tmp_dir.sync().map_err(anyhow::Error::from)?;
            }

            Ok(stats)
        })
        .await
        .context("sweep_tmp_orphans task failed")?
    }
}

impl BlobStoreGc for LocalEncryptedGcStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let cursor = cursor.map(str::to_string);
        Box::pin(async move {
            let listed = tokio::task::spawn_blocking(move || {
                list_files(&blobs_dir, cursor.as_deref(), limit, |hh, jj, name| {
                    let blob_id = BlobId::parse_canonical(name).ok()?;
                    let (right_hh, right_jj) = blob_id.shard_components();
                    (right_hh == hh && right_jj == jj).then(|| BlobRef::StoreV1 {
                        store: store_name.clone(),
                        blob_id,
                    })
                })
            });
            let page = listed.await.context("list_page task failed")?;
            Ok(page.map_err(anyhow::Error::from)?)
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        // Nobody knows the age of a file without a date, so it stays.
        let dated = blobs.iter().filter(|b| b.modified_at.is_some());
        let blobs: Vec<_> = dated.map(|b| (b.blob_ref.clone(), b.modified_at)).collect();
        Box::pin(async move {
            let log = crate::gc::journal();
            tokio::task::spawn_blocking(move || {
                delete_local_encrypted_blobs_batch_sync(&blobs_dir, &store_name, &blobs, log)
            })
            .await
            .context("delete_batch task failed")?
        })
    }
}

/// Unlink a regular blob file in `blobs/<hh>/<jj>/<blob_id>` if present, returning
/// `Ok(Some((hh, jj, jj_dir)))` when an entry was unlinked and its shard directory needs syncing,
/// or `Ok(None)` when the shard or blob did not exist.
fn unlink_blob_in_shard(
    blobs_dir: &PinnedDir,
    blob_id: BlobId,
) -> Result<Option<(String, String, PinnedDir)>, BlobError> {
    let (hh, jj) = blob_id.shard_components();
    let Some(jj_dir) =
        open_shard(blobs_dir, &hh, &jj, OtherModes::Allowed).map_err(anyhow::Error::from)?
    else {
        return Ok(None);
    };
    let blob_name = blob_id.to_string();
    let Some(entry) = jj_dir
        .lstat_child(&blob_name)
        .map_err(anyhow::Error::from)?
    else {
        return Ok(None);
    };
    if !entry.is_file() {
        return Err(BlobError::Forbidden(
            "Refusing to delete non-regular blob entry.".to_string(),
        ));
    }
    if jj_dir
        .unlink_child(&blob_name)
        .map_err(anyhow::Error::from)?
    {
        Ok(Some((hh, jj, jj_dir)))
    } else {
        Ok(None)
    }
}

pub fn delete_local_encrypted_blob_sync(
    blobs_dir: &PinnedDir,
    blob_id: BlobId,
) -> Result<bool, BlobError> {
    if let Some((_hh, _jj, jj_dir)) = unlink_blob_in_shard(blobs_dir, blob_id)? {
        jj_dir.sync().map_err(anyhow::Error::from)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn delete_local_encrypted_blobs_batch_sync(
    blobs_dir: &PinnedDir,
    store_name: &StoreName,
    blobs: &[(BlobRef, Option<SystemTime>)],
    log: Option<std::sync::Arc<dyn crate::gc::Journal>>,
) -> Result<BlobDeleteBatchResult, BlobError> {
    let mut out = BlobDeleteBatchResult::default();
    let mut synced_shards: BTreeSet<(String, String)> = BTreeSet::new();

    blobs
        .iter()
        .try_for_each(|(bref, modified)| -> Result<(), BlobError> {
            let blob_id = match bref.blob_id_in(store_name) {
                Ok(id) => id,
                Err(err) => {
                    out.failed
                        .push((bref.clone(), format!("{:#}", anyhow::Error::from(err))));
                    return Ok(());
                }
            };
            let (hh, jj) = blob_id.shard_components();
            let path = blobs_dir.path().join(hh).join(jj).join(blob_id.to_string());
            match crate::gc::unlink(log.clone(), &path, *modified, || {
                unlink_blob_in_shard(blobs_dir, blob_id)
            })? {
                Ok(Some((hh, jj, _))) => {
                    synced_shards.insert((hh, jj));
                    out.deleted.push(bref.clone());
                }
                Ok(None) => {
                    out.deleted.push(bref.clone());
                }
                Err(err) => {
                    out.failed
                        .push((bref.clone(), format!("{:#}", anyhow::Error::from(err))));
                }
            }
            Ok(())
        })?;

    // Not an error: a deleted file that comes back after a power cut is found by the next cleanup.
    synced_shards.into_iter().for_each(|(hh, jj)| {
        if let Err(err) = sync_shard(blobs_dir, &hh, &jj) {
            let error = format!("{:#}", anyhow::Error::from(err));
            tracing::warn!(folder = %blobs_dir.path().join(hh).join(jj).display(), error, "cannot sync a folder after deleting files");
        }
    });

    Ok(out)
}

fn sync_shard(blobs_dir: &PinnedDir, hh: &str, jj: &str) -> Result<(), DirError> {
    open_shard(blobs_dir, hh, jj, OtherModes::Allowed)?.map_or(Ok(()), |shard| shard.sync())
}
