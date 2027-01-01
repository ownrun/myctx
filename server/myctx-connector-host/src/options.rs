//! What the sync needs to know. The caller reads its settings, checks them and fills in this type.

use myctx_net_guard::Host;

#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// The limit for one mail. A file that a connector reads keeps to this limit and to the next one.
    pub max_message_bytes: usize,
    /// The limit for one file that is stored.
    pub max_blob_bytes: u64,
    /// Connected accounts that one person can have.
    pub max_connected_accounts_per_user: usize,
    /// Hosts that may have a private address.
    pub allowed_private_hosts: Vec<Host>,
}
