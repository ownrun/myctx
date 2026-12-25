mod html;
mod parse;
#[cfg(test)]
mod tests;
mod thread;

pub use html::html_to_plain_text;
use myctx_core::validated::SourceUuid;
pub use parse::{
    AttachmentSelection, EmailAttachment, EmailAttachmentMeta, EmailHeaderPreview,
    ParseEmailWithSelectionError, ParsedEmail, PreparedEmailDocument, compute_external_key,
    compute_external_key_from_message_id, parse_rfc5322, parse_rfc5322_header_preview,
    parse_rfc5322_with_selection, parse_rfc5322_with_summary, prepare_email_document,
    prepare_email_document_for_import,
};
pub use thread::{
    MAX_ATTACHMENTS_PER_THREAD, PreparedEmailThreadDocument, ThreadIdMember,
    compute_thread_external_key, compute_thread_id_for_sorted_members, normalize_message_id_token,
    normalize_thread_subject, parse_thread_message_keys_from_header,
    prepare_email_thread_document_for_import, short_sender_name,
    subject_has_reply_or_forward_prefix,
};

/// Mailbox attribution shared by single-message and thread imports.
#[derive(Clone, Copy)]
pub struct EmailSource<'a> {
    pub id: SourceUuid,
    pub name: &'a str,
    pub account_username: &'a str,
}
