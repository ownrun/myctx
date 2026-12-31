//! Tell the indexers in this process that there is something new. PostgreSQL has the work itself, and they also look for
//! it now and then.
use std::sync::Arc;

use tokio::sync::{Notify, watch};

/// Make one when the program starts, and give a clone to everything that saves or indexes. One that is made later reaches
/// nobody. Routes and tools do not get it.
#[derive(Clone, Default)]
pub struct Signals {
    embeddings: watch::Sender<()>,
    files: Arc<Notify>,
}

impl Signals {
    /// Every profile observes its own pending change, including commits
    /// during a scan. Bursts coalesce and the work itself lives in Postgres.
    pub fn wake_embeddings(&self) {
        self.embeddings.send_replace(());
    }

    /// A published file has a searchable name before its pages are extracted.
    pub fn wake_file_indexing(&self) {
        self.files.notify_one();
        self.wake_embeddings();
    }

    pub fn subscribe_embedding_work(&self) -> watch::Receiver<()> {
        self.embeddings.subscribe()
    }

    pub async fn wait_for_extraction_work(&self) {
        self.files.notified().await;
    }
}
