use std::fs::{File, TryLockError};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

#[cfg(unix)]
use anyhow::Result;
use lifecontext_types::blob::BlobError;
use lifecontext_types::validated::StoreName;

#[cfg(unix)]
use super::dir::SafeDir;

/// Permanent advisory lock file inside every `LocalEncrypted` root (NEVER unlinked or replaced).
pub const MAINTENANCE_LOCK_FILE: &str = ".maintenance.lock";

/// Default timeout when acquiring a shared or exclusive `.maintenance.lock`.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Lock acquisition mode for `.maintenance.lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreLockMode {
    Shared,
    Exclusive,
}

/// Owns an independent file descriptor holding a shared or exclusive flock on `.maintenance.lock`.
///
/// Dropping this guard releases its reference to the descriptor; once all outstanding
/// [`StoreLockHandle`] clones (e.g., those held by in-flight `spawn_blocking` mutations) are also
/// dropped, the descriptor closes and the flock is released immediately.
#[derive(Debug)]
pub struct StoreLockGuard {
    file: Arc<File>,
    store_name: StoreName,
    mode: StoreLockMode,
}

/// Strong shared ownership handle keeping an active `.maintenance.lock` file descriptor open
/// (and therefore its advisory flock held) across detached `spawn_blocking` closures even if
/// the outer async future and [`StoreLockGuard`] are cancelled/dropped.
#[derive(Debug, Clone)]
pub struct StoreLockHandle {
    _file: Arc<File>,
    store_name: StoreName,
    mode: StoreLockMode,
}

impl StoreLockHandle {
    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn mode(&self) -> StoreLockMode {
        self.mode
    }
}

/// Weak reference to an active [`StoreLockGuard`] that does NOT extend lock lifetime while idle,
/// and can be upgraded into a strong [`StoreLockHandle`] right before entering a blocking
/// filesystem mutation (failing closed if the guard was already dropped).
#[derive(Debug, Clone)]
pub struct WeakStoreLock {
    file: Weak<File>,
    store_name: StoreName,
    mode: StoreLockMode,
}

impl WeakStoreLock {
    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn mode(&self) -> StoreLockMode {
        self.mode
    }

    pub fn upgrade(&self) -> Option<StoreLockHandle> {
        self.file.upgrade().map(|file| StoreLockHandle {
            _file: file,
            store_name: self.store_name.clone(),
            mode: self.mode,
        })
    }
}

impl StoreLockGuard {
    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn mode(&self) -> StoreLockMode {
        self.mode
    }

    /// Clone a strong [`StoreLockHandle`] to move into a `spawn_blocking` mutation closure.
    pub fn clone_handle(&self) -> StoreLockHandle {
        StoreLockHandle {
            _file: Arc::clone(&self.file),
            store_name: self.store_name.clone(),
            mode: self.mode,
        }
    }

    /// Downgrade to a [`WeakStoreLock`] that does not keep the lock alive when idle.
    pub fn downgrade(&self) -> WeakStoreLock {
        WeakStoreLock {
            file: Arc::downgrade(&self.file),
            store_name: self.store_name.clone(),
            mode: self.mode,
        }
    }
}

/// Acquire a shared or exclusive flock on `<root>/.maintenance.lock` via bounded async retry
/// over `std::fs::File::try_lock_shared()` / `try_lock()`, opening a fresh independent file
/// descriptor per acquisition. Offloads synchronous open and `flock(LOCK_NB)` syscalls to
/// `tokio::task::spawn_blocking` so degraded storage never stalls Tokio worker threads, and
/// never calls blocking `File::lock()` inside `spawn_blocking`.
#[cfg(unix)]
pub async fn acquire_store_lock(
    root: &SafeDir,
    store_name: &StoreName,
    mode: StoreLockMode,
    timeout: Duration,
    create_if_missing: bool,
) -> Result<StoreLockGuard, BlobError> {
    let started = Instant::now();
    let root_for_open = root.clone();
    let (file, mut attempt) = tokio::task::spawn_blocking(move || {
        let file = if create_if_missing {
            root_for_open.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)
        } else {
            root_for_open
                .open_existing_lock_file(MAINTENANCE_LOCK_FILE, mode == StoreLockMode::Exclusive)
        }?;
        let file = Arc::new(file);
        let attempt = match mode {
            StoreLockMode::Shared => file.try_lock_shared(),
            StoreLockMode::Exclusive => file.try_lock(),
        };
        Ok::<_, anyhow::Error>((file, attempt))
    })
    .await
    .map_err(|e| {
        BlobError::Internal(anyhow::anyhow!(
            "blocking open/flock task failed for {MAINTENANCE_LOCK_FILE} in store {store_name:?}: {e}"
        ))
    })?
    .map_err(|e| {
        BlobError::Internal(anyhow::anyhow!(
            "failed opening {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {e}"
        ))
    })?;

    let mut backoff = Duration::from_millis(5);
    let max_backoff = Duration::from_millis(50);

    loop {
        match attempt {
            Ok(()) => {
                return Ok(StoreLockGuard {
                    file,
                    store_name: store_name.clone(),
                    mode,
                });
            }
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= timeout {
                    let kind = match mode {
                        StoreLockMode::Shared => "shared write",
                        StoreLockMode::Exclusive => "exclusive maintenance",
                    };
                    return Err(BlobError::Internal(anyhow::anyhow!(
                        "timed out after {}ms acquiring {kind} lock on {} for store {:?}",
                        timeout.as_millis(),
                        MAINTENANCE_LOCK_FILE,
                        store_name
                    )));
                }
                let remaining = timeout.saturating_sub(started.elapsed());
                tokio::time::sleep(backoff.min(remaining)).await;
                backoff = (backoff * 2).min(max_backoff);
            }
            Err(TryLockError::Error(err)) => {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "flock failed on {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {err}"
                )));
            }
        }

        let file_for_try = Arc::clone(&file);
        attempt = tokio::task::spawn_blocking(move || match mode {
            StoreLockMode::Shared => file_for_try.try_lock_shared(),
            StoreLockMode::Exclusive => file_for_try.try_lock(),
        })
        .await
        .map_err(|e| {
            BlobError::Internal(anyhow::anyhow!(
                "blocking flock task failed on {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {e}"
            ))
        })?;
    }
}

/// Synchronously acquire a non-blocking shared flock on `<root>/.maintenance.lock`, failing
/// closed immediately if an exclusive maintenance lock is held.
///
/// Intended for blocking publication closures so that even if an outer async future (and its
/// caller-held [`StoreLockGuard`]) is cancelled mid-publish, this independent shared-lock fd
/// remains held until the blocking filesystem mutation completes.
#[cfg(unix)]
pub fn try_acquire_shared_store_lock_sync(
    root: &SafeDir,
    store_name: &StoreName,
) -> Result<StoreLockGuard, BlobError> {
    let file = root
        .open_existing_lock_file(MAINTENANCE_LOCK_FILE, false)
        .map_err(|e| {
            BlobError::Internal(anyhow::anyhow!(
                "failed opening {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {e}"
            ))
        })?;
    match file.try_lock_shared() {
        Ok(()) => Ok(StoreLockGuard {
            file: Arc::new(file),
            store_name: store_name.clone(),
            mode: StoreLockMode::Shared,
        }),
        Err(TryLockError::WouldBlock) => Err(BlobError::Internal(anyhow::anyhow!(
            "refusing to publish to store {store_name:?} while exclusive maintenance lock on {MAINTENANCE_LOCK_FILE} is held"
        ))),
        Err(TryLockError::Error(err)) => Err(BlobError::Internal(anyhow::anyhow!(
            "flock failed on {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {err}"
        ))),
    }
}
