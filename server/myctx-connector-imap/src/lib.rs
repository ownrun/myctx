//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other connectors.
//!
//! The system is a mailbox. The caller gives the settings and the login of one mailbox, the private hosts that it may
//! call and the last message it saw. It gets messages, and the documents that they become.

mod client;
mod connector;
mod conversation;
mod email;
mod explain;
mod group;
mod login;
mod settings;

pub use client::{
    FetchedMessage, FetchedSingleMessage, FolderFetchResult, ImapSearchHit, ImapSearchRequest,
    ImapSearchResult, ImapTransport, LiveImapTransport,
};
pub use connector::MailConnector;
pub use conversation::{FoundConversation, FoundMail};
pub use login::validate as check_login;
pub use settings::{ImapCursor, settings_of, validate_and_normalize};
