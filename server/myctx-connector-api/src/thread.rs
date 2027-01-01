use std::time::Duration;

use myctx_types::BoxFuture;

use crate::connection::Connection;
use crate::error::ConnectorError;
use crate::items::{ItemRef, Preview};

pub trait Threads: Send + Sync {
    /// The conversation of a message, wherever its messages are. Fails if `time` is over before it finds the message
    /// itself, and else returns what it has by then.
    fn thread<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        item: &'a ItemRef,
        time: Duration,
    ) -> BoxFuture<'a, Result<Thread, ConnectorError>>;
}

/// A conversation with the texts of its newest messages.
#[derive(Debug, Clone)]
pub struct Thread {
    /// Oldest first.
    pub messages: Vec<ThreadMessage>,
    /// False if a text is missing, or a message of the places that the connector searches can be missing.
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct ThreadMessage {
    pub item: ItemRef,
    /// If this is false, the text and the files of `preview` are empty.
    pub has_text: bool,
    pub preview: Preview,
}
