use std::fmt;

use jiff::Timestamp;
use myctx_types::{BoxFuture, ExternalKey};
use serde_json::{Map, Value};

use crate::PluginError;

/// The document and the files that one item, or one conversation, becomes. Nothing of it is saved yet.
pub struct Draft<'a> {
    /// Another import with the same key finds the document of this one.
    pub external_key: ExternalKey,
    /// What a person calls it, such as `email`.
    pub label: &'static str,
    /// The parts it was made from, oldest first. One for a single mail or scan.
    pub messages: Vec<DraftMessage>,
    /// Whether later messages can be added to the document.
    pub is_conversation: bool,
    /// All import keys under which a part of it can be saved already.
    pub saved_keys: Vec<String>,
    /// Whether a saved conversation can hold a part of it, although no key above names that conversation.
    pub in_conversations: bool,
    /// Names the item in its own system, if it stays there.
    pub external_uri: Option<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub files: Vec<DraftFile<'a>>,
    /// What the log of the import shows besides the document.
    pub noted: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftMessage {
    /// Its ID in the whole world and not only in this connection. `None` if a mail has none.
    pub own_id: Option<String>,
    /// Its import key, which belongs to this connection.
    pub key: ExternalKey,
    pub sender: Option<String>,
    pub date: Option<Timestamp>,
}

pub struct DraftFile<'a> {
    pub filename: String,
    pub mime_type: &'static str,
    pub description: &'static str,
    /// The place in [`Draft::messages`] of the message that it came with.
    pub message: usize,
    /// What the file says, if the other system knows it.
    pub text: String,
    pub content: Content<'a>,
}

pub enum Content<'a> {
    Bytes(Vec<u8>),
    /// Starts only when the import is allowed. It gives the final name of the file and its bytes.
    Download(BoxFuture<'a, Result<(String, Vec<u8>), PluginError>>),
    /// The file stays in the other system.
    Elsewhere,
}

impl fmt::Debug for Content<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => write!(f, "Bytes({})", bytes.len()),
            Self::Download(_) => f.write_str("Download"),
            Self::Elsewhere => f.write_str("Elsewhere"),
        }
    }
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
    pub open: Box<dyn FnOnce() -> Result<Found, PluginError> + Send>,
}

pub enum Found {
    Draft(Box<Draft<'static>>),
    /// The settings of the connection leave it out.
    Unwanted,
    /// Nobody can read it. The plugin logs it.
    Unreadable,
}
