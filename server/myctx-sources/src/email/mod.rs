mod document;
#[cfg(test)]
mod tests;
mod thread;

pub use document::{
    PreparedEmailDocument, compute_external_key, compute_external_key_from_message_id,
    prepare_email_document, prepare_email_document_for_import,
};
use myctx_types::SourceUuid;
pub use thread::{
    MAX_ATTACHMENTS_PER_THREAD, PreparedEmailThreadDocument, ThreadIdMember,
    compute_thread_external_key, compute_thread_id_for_sorted_members, keys_of_message,
    parse_thread_message_keys_from_header, prepare_email_thread_document_for_import,
};

/// Mailbox attribution shared by single-message and thread imports.
#[derive(Clone, Copy)]
pub struct EmailSource<'a> {
    pub id: SourceUuid,
    pub name: &'a str,
    pub account_username: &'a str,
}
