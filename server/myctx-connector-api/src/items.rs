use anyhow::Context as _;
use jiff::Timestamp;
use jiff::civil::Date;
use myctx_types::{ExternalKey, MailAddress, MailSubject, RecordText, SyncPart};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ConnectorError;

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
#[derive(Clone, Default)]
pub struct Query {
    pub folder: Option<SyncPart>,
    pub text: Option<String>,
    pub from: Option<String>,
    pub since: Option<Date>,
    pub before: Option<Date>,
    /// Go on after a page. This is its [`Page::next`], but anybody can change it on the way.
    pub after: Option<Value>,
    pub limit: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Page {
    /// Newest first.
    pub items: Vec<ListedItem>,
    /// Where the next page starts. `None` at the end.
    pub next: Option<Value>,
    pub folder: Option<SyncPart>,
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

/// One item with its text, before anybody imports it.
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

/// A mail that somebody wants to move.
#[derive(Debug, Clone)]
pub struct MailToFind {
    pub item: ItemRef,
    /// To move it back if it is not at `item`: what [`MailToMove::message_id`] said before it was archived.
    pub message_id: Option<String>,
    /// To move it back: the folder where it was. Missing for the inbox.
    pub back_to: Option<SyncPart>,
}

#[derive(Debug, Clone)]
pub struct MailToMove {
    pub plan: PlannedMove,
    pub preview: Preview,
    /// With this ID the server finds it again. Missing if it has none that a server can search for.
    pub message_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PlannedMove {
    /// Where the mail is now.
    pub item: ItemRef,
    pub from: SyncPart,
    pub to: SyncPart,
    /// The mail also stays in `from`, because that folder always has all mails.
    pub stays: bool,
}

#[derive(Debug)]
pub enum Moved {
    /// With its new place, if the server says it.
    Done(Option<ItemRef>),
    /// The mail is still where it was.
    Failed(ConnectorError),
    /// Nobody knows if the server did it.
    Unknown,
}

/// A new mail that somebody wrote.
#[derive(Debug, Clone)]
pub struct WrittenMail {
    /// Empty only for an answer. Then it goes where the other mail says.
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    /// If it is missing in an answer, it comes from the other mail.
    pub subject: Option<MailSubject>,
    pub text: RecordText,
    pub answers: Option<ItemRef>,
}

pub struct PreparedDraft {
    /// [`Preview::saved_keys`] of the mail that it answers.
    pub answered_keys: Vec<String>,
    /// An error says something about that mail. So first check if the caller may read it.
    pub mail: Result<ReadyMail, ConnectorError>,
}

/// It has everything that the other system gets.
pub struct ReadyMail {
    pub folder: SyncPart,
    /// Missing if the login is no address.
    pub from: Option<MailAddress>,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub subject: Option<MailSubject>,
    pub raw: Vec<u8>,
}

#[derive(Debug)]
pub enum SavedDraft {
    Done,
    /// There is no new draft.
    Failed(ConnectorError),
    /// Nobody knows if the server did it.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
    pub is_inline: bool,
}
