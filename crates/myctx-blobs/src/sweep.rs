//! Deletes the files of a store that nobody uses.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use myctx_types::blob::{BlobError, BlobRef};
use serde::Serialize;

use crate::blob_store::{BlobListEntry, BlobStoreGc};

const PAGE_SIZE: usize = 1000;

/// Protects against an S3 server that never ends its list.
const MAX_PAGES: usize = 100_000;

#[derive(Debug, thiserror::Error)]
pub enum SweepError {
    #[error("failed to list the files of the store")]
    List(#[source] BlobError),
    #[error("failed deleting files that nothing uses")]
    Delete(#[source] BlobError),
    #[error("stopped after {0} pages, because the list of files does not end")]
    TooManyPages(usize),
    #[error("stopped, because the list of files goes in a circle or has an empty cursor: {0:?}")]
    SamePageAgain(String),
}

/// What [`sweep_unused`] found and did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SweepStats {
    pub scanned: u64,
    pub referenced: u64,
    pub skipped_grace: u64,
    pub eligible: u64,
    pub would_delete: u64,
    pub would_free_bytes: u64,
    pub deleted: u64,
    pub freed_bytes: u64,
    /// Files that could not be deleted, and one more if the store could not be cleaned completely.
    pub failed: u64,
}

impl SweepStats {
    pub fn add(&mut self, other: &Self) {
        self.scanned = self.scanned.saturating_add(other.scanned);
        self.referenced = self.referenced.saturating_add(other.referenced);
        self.skipped_grace = self.skipped_grace.saturating_add(other.skipped_grace);
        self.eligible = self.eligible.saturating_add(other.eligible);
        self.would_delete = self.would_delete.saturating_add(other.would_delete);
        self.would_free_bytes = self.would_free_bytes.saturating_add(other.would_free_bytes);
        self.deleted = self.deleted.saturating_add(other.deleted);
        self.freed_bytes = self.freed_bytes.saturating_add(other.freed_bytes);
        self.failed = self.failed.saturating_add(other.failed);
    }
}

/// Delete all files of a store that are not in `used` and older than `grace_period`, page by page. An upload stores its
/// file before anything refers to it, so the grace period has to be longer than an upload takes. `stats` has what was
/// done, also after an error. With `dry_run` nothing is deleted.
pub async fn sweep_unused(
    store: &dyn BlobStoreGc,
    used: &HashSet<BlobRef>,
    grace_period: Duration,
    now: SystemTime,
    dry_run: bool,
    stats: &mut SweepStats,
) -> Result<(), SweepError> {
    sweep_pages(store, used, grace_period, now, dry_run, MAX_PAGES, stats).await
}

async fn sweep_pages(
    store: &dyn BlobStoreGc,
    used: &HashSet<BlobRef>,
    grace_period: Duration,
    now: SystemTime,
    dry_run: bool,
    max_pages: usize,
    stats: &mut SweepStats,
) -> Result<(), SweepError> {
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut pages_fetched: usize = 0;

    loop {
        pages_fetched += 1;
        if pages_fetched > max_pages {
            return Err(SweepError::TooManyPages(max_pages));
        }

        let page = store
            .list_page(cursor.as_deref(), PAGE_SIZE)
            .await
            .map_err(SweepError::List)?;

        let mut to_delete: Vec<BlobListEntry> = Vec::new();
        let mut sizes_by_ref: HashMap<BlobRef, u64> = HashMap::new();

        page.entries.into_iter().for_each(|entry| {
            stats.scanned += 1;
            if used.contains(&entry.blob_ref) {
                stats.referenced += 1;
                return;
            }
            // Without a date, or with one in the future, nobody knows the age. Then it stays, also without a grace period.
            let Some(age) = entry.modified_at.and_then(|at| now.duration_since(at).ok()) else {
                stats.skipped_grace += 1;
                return;
            };
            if age < grace_period {
                stats.skipped_grace += 1;
                return;
            }
            stats.eligible += 1;
            if dry_run {
                stats.would_delete += 1;
                stats.would_free_bytes = stats
                    .would_free_bytes
                    .saturating_add(entry.stored_size_bytes);
            } else {
                sizes_by_ref.insert(entry.blob_ref.clone(), entry.stored_size_bytes);
                to_delete.push(entry);
            }
        });

        if !dry_run && !to_delete.is_empty() {
            let batch = store
                .delete_batch(&to_delete)
                .await
                .map_err(SweepError::Delete)?;
            batch.deleted.into_iter().for_each(|deleted_ref| {
                stats.deleted += 1;
                if let Some(sz) = sizes_by_ref.get(&deleted_ref) {
                    stats.freed_bytes = stats.freed_bytes.saturating_add(*sz);
                }
            });
            batch.failed.into_iter().for_each(|(failed_ref, reason)| {
                stats.failed += 1;
                tracing::warn!(
                    blob_ref = %failed_ref,
                    reason = %reason,
                    "cannot delete a stored file that nothing uses"
                );
            });
        }

        match page.next_cursor {
            Some(next) => {
                if next.is_empty()
                    || cursor.as_deref() == Some(next.as_str())
                    || !seen_cursors.insert(next.clone())
                {
                    return Err(SweepError::SamePageAgain(next));
                }
                cursor = Some(next);
            }
            None => break,
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anyhow::{Context as _, Result};
    use myctx_types::{BlobId, BoxFuture, StoreName};

    use super::*;
    use crate::blob_store::{BlobDeleteBatchResult, BlobListPage};

    const DAY: Duration = Duration::from_secs(24 * 3600);

    async fn sweep(
        store: &dyn BlobStoreGc,
        grace_period: Duration,
        now: SystemTime,
        dry_run: bool,
    ) -> Result<SweepStats, SweepError> {
        let mut stats = SweepStats::default();
        sweep_unused(
            store,
            &HashSet::new(),
            grace_period,
            now,
            dry_run,
            &mut stats,
        )
        .await?;
        Ok(stats)
    }

    struct StubGcStore {
        cursors: Mutex<Vec<Option<String>>>,
        delete_calls: AtomicUsize,
    }

    impl StubGcStore {
        fn new(cursors: Vec<Option<String>>) -> Self {
            Self {
                cursors: Mutex::new(cursors),
                delete_calls: AtomicUsize::new(0),
            }
        }
    }

    impl BlobStoreGc for StubGcStore {
        fn list_page(
            &self,
            _cursor: Option<&str>,
            _limit: usize,
        ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
            let next = self
                .cursors
                .lock()
                .ok()
                .and_then(|mut q| {
                    if q.is_empty() {
                        None
                    } else {
                        Some(q.remove(0))
                    }
                })
                .flatten();
            Box::pin(async move {
                let store =
                    StoreName::try_new("myb2").map_err(|e| BlobError::Internal(e.into()))?;
                let blob_id = BlobId::now_v7();
                Ok(BlobListPage {
                    entries: vec![BlobListEntry {
                        blob_ref: BlobRef::StoreV1 { store, blob_id },
                        stored_size_bytes: 128,
                        modified_at: Some(SystemTime::UNIX_EPOCH),
                    }],
                    next_cursor: next,
                })
            })
        }

        fn delete_batch(
            &self,
            blobs: &[BlobListEntry],
        ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            let deleted = blobs.iter().map(|b| b.blob_ref.clone()).collect();
            Box::pin(async move {
                Ok(BlobDeleteBatchResult {
                    deleted,
                    failed: Vec::new(),
                })
            })
        }
    }

    #[tokio::test]
    async fn sweep_aborts_on_stuck_cyclic_empty_or_excessive_pagination() -> anyhow::Result<()> {
        let now = SystemTime::now();

        // 1. Stuck cursor: returns same cursor twice ("tok1" -> "tok1")
        let stuck = StubGcStore::new(vec![Some("tok1".to_string()), Some("tok1".to_string())]);
        let err = sweep(&stuck, DAY, now, true)
            .await
            .err()
            .context("stuck cursor must fail")?;
        assert!(matches!(err, SweepError::SamePageAgain(_)));
        assert_eq!(stuck.delete_calls.load(Ordering::SeqCst), 0);

        // 2. Cyclic cursor: "tok1" -> "tok2" -> "tok1"
        let cyclic = StubGcStore::new(vec![
            Some("tok1".to_string()),
            Some("tok2".to_string()),
            Some("tok1".to_string()),
        ]);
        let err = sweep(&cyclic, DAY, now, true)
            .await
            .err()
            .context("cyclic cursor must fail")?;
        assert!(matches!(err, SweepError::SamePageAgain(_)));

        // 3. Empty cursor: Some("")
        let empty = StubGcStore::new(vec![Some(String::new())]);
        assert!(sweep(&empty, DAY, now, true).await.is_err());

        // 4. Exceeding max_pages safety cap. What was done before is still counted.
        for (dry_run, deleted, would_delete) in [(true, 0, 2), (false, 2, 0)] {
            let endless = StubGcStore::new(
                ["p1", "p2", "p3", "p4"]
                    .map(|p| Some(p.to_string()))
                    .to_vec(),
            );
            let mut stats = SweepStats::default();
            let err = sweep_pages(&endless, &HashSet::new(), DAY, now, dry_run, 2, &mut stats)
                .await
                .err()
                .context("excessive pages must fail")?;
            assert!(matches!(err, SweepError::TooManyPages(2)));
            assert_eq!((stats.scanned, stats.eligible), (2, 2));
            assert_eq!((stats.deleted, stats.would_delete), (deleted, would_delete));
        }
        Ok(())
    }

    /// Has one old file on its first page, and cannot list the second one.
    struct BrokenList(Mutex<Vec<BlobRef>>);

    impl BlobStoreGc for BrokenList {
        fn list_page(
            &self,
            cursor: Option<&str>,
            _limit: usize,
        ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
            let first = cursor.is_none();
            Box::pin(async move {
                if !first {
                    return Err(BlobError::NotFound("the bucket is gone".to_owned()));
                }
                let store =
                    StoreName::try_new("myb2").map_err(|e| BlobError::Internal(e.into()))?;
                let blob_id = BlobId::now_v7();
                Ok(BlobListPage {
                    entries: vec![BlobListEntry {
                        blob_ref: BlobRef::StoreV1 { store, blob_id },
                        stored_size_bytes: 128,
                        modified_at: Some(SystemTime::UNIX_EPOCH),
                    }],
                    next_cursor: Some("second".to_owned()),
                })
            })
        }

        fn delete_batch(
            &self,
            blobs: &[BlobListEntry],
        ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
            let deleted: Vec<BlobRef> = blobs.iter().map(|b| b.blob_ref.clone()).collect();
            if let Ok(mut all) = self.0.lock() {
                all.extend(deleted.clone());
            }
            Box::pin(async move {
                Ok(BlobDeleteBatchResult {
                    deleted,
                    failed: Vec::new(),
                })
            })
        }
    }

    #[tokio::test]
    async fn what_was_deleted_before_the_list_failed_is_counted() -> Result<()> {
        let store = BrokenList(Mutex::default());
        let mut stats = SweepStats::default();
        let now = SystemTime::now();
        let swept = sweep_unused(&store, &HashSet::new(), DAY, now, false, &mut stats).await;
        assert!(
            matches!(swept, Err(SweepError::List(BlobError::NotFound(_)))),
            "{swept:?}"
        );
        let deleted = store.0.into_inner()?;
        assert_eq!(
            (deleted.len(), stats.deleted, stats.freed_bytes),
            (1, 1, 128)
        );
        assert_eq!((stats.scanned, stats.eligible, stats.failed), (1, 1, 0));
        Ok(())
    }

    #[tokio::test]
    async fn sweep_skips_future_and_invalid_timestamps_even_at_zero_grace() -> Result<()> {
        struct FutureGcStore {
            entries: Vec<BlobListEntry>,
            deleted: Mutex<Vec<BlobRef>>,
        }

        impl BlobStoreGc for FutureGcStore {
            fn list_page(
                &self,
                cursor: Option<&str>,
                _limit: usize,
            ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
                let entries = if cursor.is_none() {
                    self.entries.clone()
                } else {
                    Vec::new()
                };
                Box::pin(async move {
                    Ok(BlobListPage {
                        entries,
                        next_cursor: None,
                    })
                })
            }

            fn delete_batch(
                &self,
                blobs: &[BlobListEntry],
            ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
                let blobs: Vec<BlobRef> = blobs.iter().map(|b| b.blob_ref.clone()).collect();
                Box::pin(async move {
                    if let Ok(mut guard) = self.deleted.lock() {
                        guard.extend(blobs.clone());
                    }
                    Ok(BlobDeleteBatchResult {
                        deleted: blobs,
                        failed: Vec::new(),
                    })
                })
            }
        }

        let store_name = StoreName::try_new("local_enc")?;
        let now = SystemTime::now();
        let future_ref = BlobRef::StoreV1 {
            store: store_name.clone(),
            blob_id: BlobId::now_v7(),
        };
        let invalid_ref = BlobRef::StoreV1 {
            store: store_name.clone(),
            blob_id: BlobId::now_v7(),
        };
        let past_ref = BlobRef::StoreV1 {
            store: store_name,
            blob_id: BlobId::now_v7(),
        };

        let gc_store = FutureGcStore {
            entries: vec![
                BlobListEntry {
                    blob_ref: future_ref.clone(),
                    stored_size_bytes: 100,
                    modified_at: Some(now + Duration::from_secs(5)),
                },
                BlobListEntry {
                    blob_ref: invalid_ref.clone(),
                    stored_size_bytes: 200,
                    modified_at: None,
                },
                BlobListEntry {
                    blob_ref: past_ref.clone(),
                    stored_size_bytes: 300,
                    modified_at: Some(now - Duration::from_secs(1)),
                },
            ],
            deleted: Mutex::new(Vec::new()),
        };

        let stats = sweep(&gc_store, Duration::ZERO, now, false).await?;

        assert_eq!(stats.scanned, 3);
        assert_eq!(stats.skipped_grace, 2);
        assert_eq!(stats.eligible, 1);
        assert_eq!(stats.deleted, 1);
        assert_eq!(stats.freed_bytes, 300);
        let deleted = gc_store
            .deleted
            .lock()
            .map_err(|_poisoned| anyhow::anyhow!("poisoned"))?
            .clone();
        assert_eq!(deleted, vec![past_ref]);
        Ok(())
    }
}
