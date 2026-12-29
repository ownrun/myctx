//! What the sync needs to know. The caller reads its settings, checks them and fills in this type.

use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// How often the worker looks for sources whose turn it is.
    pub poll_tick: Duration,
    /// The limit for one email.
    pub max_message_bytes: usize,
    /// The limit for one file.
    pub max_blob_bytes: u64,
    /// Sources that one person can have.
    pub max_sources_per_user: usize,
    /// Hosts that may have a private address.
    pub allowed_private_hosts: Vec<String>,
}
