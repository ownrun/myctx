use std::time::Duration;

use myctx_types::{BoxFuture, SyncPart};
use serde_json::Value;

use crate::connection::Connection;
use crate::draft::Draft;
use crate::error::ConnectorError;

/// How long a connector may look for new items in one part. It has to stop by itself, because a sync has a limit only
/// for all parts together.
pub const FIND_NEW_TIMEOUT: Duration = Duration::from_secs(180);

pub trait FindsNew: Send + Sync {
    /// Look for items after the saved place, for at most [`FIND_NEW_TIMEOUT`]. `None` means that this part never
    /// synced.
    fn find_new<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        part: &'a SyncPart,
        place: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<News, ConnectorError>>;
}

/// What a sync found in one part of a connection.
pub struct News {
    /// In the order in which they are saved.
    pub items: Vec<NewItem>,
    /// Where the next sync starts when all items are saved.
    pub place: Value,
    pub skipped_oversized: u32,
}

pub struct NewItem {
    /// For errors and logs, such as `email UID 7 from folder "INBOX"`.
    pub name: String,
    /// Where the next sync starts when this item is saved, but not the later ones.
    pub place: Value,
    /// Reads the item. This can take a while, so it runs on a thread of its own, one item after the other.
    pub open: Box<dyn FnOnce() -> Result<Found, ConnectorError> + Send>,
}

pub enum Found {
    Draft(Box<Draft<'static>>),
    /// The settings of the connection leave it out.
    Unwanted,
    /// Nobody can read it. The connector logs it.
    Unreadable,
}
