use std::collections::HashSet;
use std::sync::Mutex;

use myctx_types::ConnectedAccountUuid;
use sha2::{Digest as _, Sha256};

/// RAII guard for per-connected-account single-flight locking inside this process.
/// Because `in_flight` uses `std::sync::Mutex`, dropping this guard on cancellation,
/// timeout, or panic synchronously releases `id` and never wedges the connected account.
pub struct InFlightGuard<'a> {
    set: &'a Mutex<HashSet<ConnectedAccountUuid>>,
    id: ConnectedAccountUuid,
}

impl<'a> InFlightGuard<'a> {
    pub fn try_acquire(
        set: &'a Mutex<HashSet<ConnectedAccountUuid>>,
        id: ConnectedAccountUuid,
    ) -> Option<Self> {
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(id) {
            Some(Self { set, id })
        } else {
            None
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.id);
    }
}

/// The session lock that keeps `myctx serve`, `myctx worker` and `myctx sync-connected-accounts` from syncing the same
/// connected account at once.
pub fn advisory_lock_key(connected_account_id: ConnectedAccountUuid) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"myctx:connected_account_sync:");
    hasher.update(connected_account_id.as_uuid().as_bytes());
    let digest = hasher.finalize();
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}
