//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other connectors.
//!
//! The system is a mailbox. The caller gives the settings and the login of one mailbox, the private hosts that it may
//! call and the last message it saw. It gets messages, and the documents that they become.
//! `moves` moves mail to the archive and back or to the trash. The caller must get approval for trash first.
//! `drafts` saves drafts. Everything else only reads.
//!
//! It uses the network through `myctx-net-guard`, but no files. It logs what the answer to the caller cannot say, such as a
//! mail that it left out, or a connection that broke during a move. No log has the text of a mail.

mod client;
mod compose;
mod connection;
mod connector;
mod conversation;
mod drafts;
mod email;
mod explain;
#[cfg(test)]
mod fake_server;
mod fetch;
mod folder_pass;
mod group;
mod library_error;
mod login;
mod moves;
mod place;
mod search;
mod session;
mod settings;
pub mod submission;

pub use client::{ImapTransport, LiveImapTransport};
pub use compose::WrittenMail;
pub use connector::MailConnector;
pub use connector::drafts::PreparedDraft;
pub use connector::moves::{MailToFind, MailToMove, Moved, PlannedMove, TrashCheck};
pub use connector::news::{FIND_NEW_TIMEOUT, Found, NewItem, News};
pub use connector::submission::{OutgoingMail, PreparedSubmission};
pub use connector::thread::{Thread, ThreadMessage};
pub use conversation::FoundConversation;
pub use drafts::{DraftPlace, ReadyMail, SavedDraft};
pub use fetch::FetchedSingleMessage;
pub use folder_pass::{FetchedMessage, FolderFetchResult};
pub use login::validate as check_login;
pub use moves::{FindToMove, MailMove, MailMoved, MovableMail, WantedMail};
pub use place::{ImapMessageFetchRef, ImapUid, ImapUidValidity};
pub use search::{ImapSearchHit, ImapSearchRequest, ImapSearchResult};
pub use session::FoundMail;
pub use settings::{ImapCursor, settings_of, validate_and_normalize};
