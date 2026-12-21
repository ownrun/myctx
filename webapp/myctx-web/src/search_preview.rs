use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_wire::content::{ContentDocumentsResponse, DocumentsQuery, SearchMatch};
use uuid::Uuid;

static NEXT_PREVIEW_ID: AtomicU64 = AtomicU64::new(1);

/// Ephemeral focus target when opening a document from a `SearchMatch` hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentFocusTarget {
    File(Uuid),
    SecretField(String),
}

impl DocumentFocusTarget {
    pub fn from_match(hit: &SearchMatch) -> Self {
        match hit {
            SearchMatch::SecretField { key } => Self::SecretField(key.clone()),
            SearchMatch::File { file_id, .. } | SearchMatch::SecretFile { file_id, .. } => {
                Self::File(*file_id)
            }
        }
    }
}

/// Lifecycle state of an in-flight or completed first-page search preview.
#[derive(Clone)]
pub enum PreviewFetchState {
    Loading,
    Ready(ContentDocumentsResponse),
    Failed(ApiClientError),
}

/// Shared handle for a Command Palette live-search preview (`GET /api/content/documents?q=...`).
///
/// Uses an `ArcRwSignal` so the reactive state outlives `CommandPalette` unmounting when handed
/// off to `DocumentsView` for "Show all results".
#[derive(Clone)]
pub struct SearchPreviewHandle {
    pub id: u64,
    pub query: String,
    abort: Option<Rc<web_sys::AbortController>>,
    pub state: ArcRwSignal<PreviewFetchState>,
}

impl SearchPreviewHandle {
    pub fn start(client: ConsoleApi, query: String) -> Self {
        let id = NEXT_PREVIEW_ID.fetch_add(1, Ordering::Relaxed);
        let controller = web_sys::AbortController::new().ok().map(Rc::new);
        let signal = controller.as_ref().map(|c| c.signal());
        let state = ArcRwSignal::new(PreviewFetchState::Loading);
        let state_bg = state.clone();
        let req = DocumentsQuery {
            q: Some(query.clone()),
            sort: Some("relevance".to_string()),
            offset: Some("0".to_string()),
            ..DocumentsQuery::default()
        };
        spawn_local(async move {
            let res = client.documents(&req).signal_opt(signal.as_ref()).await;
            match res {
                Ok(page) => state_bg.set(PreviewFetchState::Ready(page)),
                Err(err) => state_bg.set(PreviewFetchState::Failed(err)),
            }
        });
        Self {
            id,
            query,
            abort: controller,
            state,
        }
    }

    pub fn is_aborted(&self) -> bool {
        self.abort.as_ref().is_some_and(|c| c.signal().aborted())
    }

    pub fn abort(&self) {
        if let Some(c) = &self.abort {
            c.abort();
        }
    }
}

/// `Copy` thread-local handoff slot passed from `CommandPalette` -> `App` -> `DocumentsView`.
///
/// Pairs the non-Send `AbortController` handle with a reactive sequence counter so even
/// same-query "Show all results" actions wake `DocumentsView` to consume the accepted preview.
#[derive(Clone, Copy)]
pub struct PreviewHandoffSlot {
    handle: StoredValue<Option<SearchPreviewHandle>, LocalStorage>,
    seq: RwSignal<u64>,
}

impl PreviewHandoffSlot {
    pub fn new() -> Self {
        Self {
            handle: StoredValue::new_local(None),
            seq: RwSignal::new(0),
        }
    }

    /// Publish an accepted preview handle and notify subscribers.
    pub fn accept(self, next: Option<SearchPreviewHandle>) {
        self.handle.update_value(|slot| {
            if let Some(prev) = std::mem::replace(slot, next) {
                prev.abort();
            }
        });
        self.seq.update(|n| *n = n.saturating_add(1));
    }

    /// Reactive sequence counter tracked by `DocumentsView` so same-query handoffs are consumed.
    pub fn seq(self) -> ReadSignal<u64> {
        self.seq.read_only()
    }

    pub fn take_matching(self, trimmed_query: &str) -> Option<SearchPreviewHandle> {
        let mut taken = None;
        self.handle.update_value(|slot| {
            let matches = slot
                .as_ref()
                .is_some_and(|h| h.query == trimmed_query && !h.is_aborted());
            if matches {
                taken = slot.take();
            } else if let Some(stale) = slot.take() {
                stale.abort();
            }
        });
        taken
    }

    /// Abort and discard any unconsumed preview without bumping the consumer sequence.
    pub fn clear(self) {
        self.handle.update_value(|slot| {
            if let Some(prev) = slot.take() {
                prev.abort();
            }
        });
    }
}

impl Default for PreviewHandoffSlot {
    fn default() -> Self {
        Self::new()
    }
}
