mod document;
mod files;
mod mail;
#[cfg(test)]
mod tests;
mod thread;

pub use document::{
    compute_external_key, compute_external_key_from_message_id, prepare_email_document,
    prepare_email_document_for_import,
};
pub use files::{Files, list_files};
pub use mail::{Mail, MailHead, shown_id};
use myctx_types::ConnectedAccountUuid;
pub use thread::{
    ThreadIdMember, compute_thread_id_for_sorted_members, keys_of_message,
    normalize_message_id_token, normalize_thread_subject, prepare_email_thread_document_for_import,
    short_sender_name, subject_has_reply_or_forward_prefix,
};

/// Mailbox attribution shared by single-message and thread imports.
#[derive(Clone, Copy)]
pub struct EmailSource<'a> {
    pub id: ConnectedAccountUuid,
    pub name: &'a str,
    pub account_username: &'a str,
}
