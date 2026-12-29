//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other plugins.
//!
//! The system is a mailbox. The caller gives the settings and the login of one mailbox, the private hosts that it may
//! call and the last message it saw. It gets messages, and the documents that they become.

mod client;
mod email;
mod login;
mod settings;

pub use client::{
    FetchedMessage, FetchedSingleMessage, FolderFetchResult, IMAP_SESSION_TIMEOUT,
    ImapMessageFetchRef, ImapSearchHit, ImapSearchRequest, ImapSearchResult, ImapTransport,
    LiveImapTransport,
};
pub use email::{
    EmailSource, PreparedEmailDocument, PreparedEmailThreadDocument, ThreadIdMember,
    compute_external_key, compute_external_key_from_message_id,
    compute_thread_id_for_sorted_members, keys_of_message, parse_thread_message_keys_from_header,
    prepare_email_document, prepare_email_document_for_import,
    prepare_email_thread_document_for_import,
};
pub use login::ImapCredentials;
pub use settings::{ImapCursor, ImapSourceConfig, SenderRule, parse_sender_rules_lines};
