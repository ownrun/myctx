//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other plugins.
//!
//! The system is a mailbox. The caller gives the settings and the login of one mailbox, the private hosts that it may
//! call and the last message it saw. It gets messages, and the documents that they become.

mod client;
mod email;
mod explain;
mod group;
mod login;
mod plugin;
mod settings;

pub use client::{
    FetchedMessage, FetchedSingleMessage, FolderFetchResult, ImapSearchHit, ImapSearchRequest,
    ImapSearchResult, ImapTransport, LiveImapTransport,
};
pub use login::ImapCredentials;
pub use plugin::MailPlugin;
pub use settings::{ImapCursor, ImapSourceConfig, SenderRule};
