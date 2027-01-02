use anyhow::Context as _;
use jiff::Timestamp;
use jiff::civil::Date;
use myctx_types::{
    BoxFuture, ConnectedAccountUuid, DocumentTitle, ExternalKey, SearchTerm, SyncPart,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::connection::Connection;
use crate::draft::Draft;
use crate::error::ConnectorError;

/// Mails, scans or other things that become documents.
pub trait Items: Sync {
    /// The first words of its import keys. The ID of the connection follows after a colon.
    fn key_prefixes(&self) -> &'static [&'static str];

    /// Whether a list can be limited to a folder, a sender and dates.
    fn can_filter(&self) -> bool {
        false
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, ConnectorError>>;

    fn preview<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        item: &'a ItemRef,
    ) -> BoxFuture<'a, Result<Preview, ConnectorError>>;

    fn fetch<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        asked: &'a Asked,
        wish: &'a Wish,
    ) -> BoxFuture<'a, Result<Draft<'a>, ConnectorError>>;

    /// The import key of an item, without asking the other system. `None` if only a preview can say it.
    fn key(
        &self,
        connected_account: ConnectedAccountUuid,
        item: &ItemRef,
    ) -> Result<Option<ExternalKey>, ConnectorError>;
}

/// Where to find one thing in the other system, such as a message. Only the connector knows what is in it. Assistants and
/// the console send it back, so anybody can change it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ItemRef(Value);

impl ItemRef {
    pub fn of(item: &impl Serialize) -> Result<Self, ConnectorError> {
        let json = serde_json::to_value(item).context("the reference has no JSON")?;
        Ok(Self(json))
    }

    pub fn read<T: DeserializeOwned>(&self) -> Result<T, ConnectorError> {
        T::deserialize(&self.0).map_err(|err| {
            ConnectorError::Invalid(format!(
                "This is not an item of this connected account: {err}."
            ))
        })
    }
}

/// What to list. The folder, the sender and the dates are only for a connector with [`crate::Items::can_filter`].
pub struct Query {
    pub folder: Option<SyncPart>,
    pub text: Option<SearchTerm>,
    pub from: Option<SearchTerm>,
    pub since: Option<Date>,
    pub before: Option<Date>,
    /// Go on after a page. This is its [`Page::next`], but anybody can change it on the way.
    pub after: Option<Value>,
    /// From 1 to [`Self::MAX_LIMIT`].
    pub limit: usize,
}

impl Query {
    /// The longest page of one connection.
    pub const MAX_LIMIT: usize = 50;
}

#[derive(Debug)]
pub struct Page {
    /// Newest first.
    pub items: Vec<ListedItem>,
    /// Where the next page starts. `None` at the end.
    pub next: Option<Value>,
}

/// One row of a list: a message, a conversation, or a scan. It has no text of the item.
#[derive(Debug, Clone)]
pub struct ListedItem {
    pub item: ItemRef,
    /// The import key, if the list shows enough to know it.
    pub key: Option<ExternalKey>,
    pub title: String,
    pub from: String,
    pub to: String,
    pub date: Option<Timestamp>,
    /// Of two items with the same date, the one with the higher number is newer.
    pub order: u64,
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_files: bool,
    /// If the row stands for several messages. The fields above are then those of the newest one.
    pub conversation: Option<Conversation>,
    /// If the item is a document in an archive.
    pub document: Option<DocumentDetails>,
}

#[derive(Debug, Clone)]
pub struct Conversation {
    /// The import key of the whole conversation.
    pub key: String,
    pub participants: Vec<String>,
    /// Oldest first.
    pub members: Vec<Member>,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub item: ItemRef,
    pub key: Option<ExternalKey>,
    pub from: String,
    pub title: String,
    pub date: Option<Timestamp>,
    pub has_files: bool,
    /// Whether a search found it, and not only its conversation. False if nobody searched.
    pub matched: bool,
}

#[derive(Debug, Clone)]
pub struct DocumentDetails {
    pub correspondent: Option<String>,
    pub document_type: Option<String>,
    pub tags: Vec<String>,
    pub original_file_name: Option<String>,
    pub external_uri: String,
    pub archive_serial_number: Option<i64>,
}

/// What somebody sees of one item without importing it.
#[derive(Debug, Clone)]
pub struct Preview {
    pub key: ExternalKey,
    /// See [`crate::Draft::saved_keys`].
    pub saved_keys: Vec<String>,
    pub title: String,
    pub from: String,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub reply_to: Option<String>,
    pub date: Option<Timestamp>,
    pub message_id: Option<String>,
    pub folder: Option<SyncPart>,
    pub text: String,
    /// Whether the text is what the file says. Then it needs the same rights as the file.
    pub text_of_file: bool,
    pub files: Vec<FileInfo>,
    pub document: Option<DocumentDetails>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
    pub is_inline: bool,
}

/// What a person wants to import as one document.
#[derive(Debug, Clone)]
pub enum Asked {
    One(ItemRef),
    Conversation(Vec<ItemRef>),
}

/// How a person wants the document of an import.
#[derive(Debug, Clone, Default)]
pub struct Wish {
    /// Instead of the title in the other system.
    pub title: Option<DocumentTitle>,
    /// Besides the tags of the settings.
    pub tags: Vec<String>,
    /// Whether to save files. Without it, the connector decides: it can use
    /// [`Settings::saves_files`](crate::Settings::saves_files) or save all of them.
    pub files: Option<bool>,
    /// Save only these files, by their place in [`Preview::files`].
    pub only_files: Option<Vec<usize>>,
}
