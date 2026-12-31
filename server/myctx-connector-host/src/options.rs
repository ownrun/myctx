//! What the sync needs to know. The caller reads its settings, checks them and fills in this type.

use std::time::Duration;

use myctx_net_guard::Host;

#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// How often the worker looks for connected accounts whose turn it is.
    pub poll_tick: Duration,
    /// The limit for one email.
    pub max_message_bytes: usize,
    /// The limit for one file.
    pub max_blob_bytes: u64,
    /// Connected accounts that one person can have.
    pub max_connected_accounts_per_user: usize,
    /// Hosts that may have a private address.
    pub allowed_private_hosts: Vec<Host>,
}
