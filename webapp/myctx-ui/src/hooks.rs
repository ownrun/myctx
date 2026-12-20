use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use leptos::prelude::*;

/// `Copy` owner-scoped liveness guard. Snapshot `.token()` synchronously before `spawn_local`
/// and check `.load(Ordering::Acquire)` after every `.await` without touching disposed arenas.
#[derive(Clone, Copy)]
pub struct AliveGuard(StoredValue<Arc<AtomicBool>>);

impl AliveGuard {
    pub fn new() -> Self {
        let flag = Arc::new(AtomicBool::new(true));
        let cleanup = Arc::clone(&flag);
        on_cleanup(move || {
            cleanup.store(false, Ordering::Release);
        });
        Self(StoredValue::new(flag))
    }

    pub fn token(self) -> Option<Arc<AtomicBool>> {
        self.0.try_get_value()
    }
}

impl Default for AliveGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// `Copy` monotonic request-generation counter for discarding stale out-of-order async replies.
#[derive(Clone, Copy)]
pub struct GenCounter(StoredValue<Arc<AtomicU64>>);

impl GenCounter {
    pub fn new() -> Self {
        Self(StoredValue::new(Arc::new(AtomicU64::new(0))))
    }

    pub fn next_token(self) -> Option<(u64, Arc<AtomicU64>)> {
        let arc = self.0.try_get_value()?;
        let next = arc.fetch_add(1, Ordering::AcqRel) + 1;
        Some((next, arc))
    }

    pub fn current_token(self) -> Option<(u64, Arc<AtomicU64>)> {
        let arc = self.0.try_get_value()?;
        let current = arc.load(Ordering::Acquire);
        Some((current, arc))
    }

    pub fn bump(self) {
        if let Some(arc) = self.0.try_get_value() {
            arc.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Default for GenCounter {
    fn default() -> Self {
        Self::new()
    }
}
