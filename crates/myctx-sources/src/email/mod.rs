mod html;
mod parse;
#[cfg(test)]
mod tests;
mod thread;

pub use html::html_to_plain_text;
pub use parse::{
    AttachmentSelection, EmailAttachment, EmailAttachmentMeta, EmailHeaderPreview,
    ParseEmailWithSelectionError, ParsedEmail, PreparedEmailItem, compute_external_key,
    compute_external_key_from_message_id, parse_rfc5322, parse_rfc5322_header_preview,
    parse_rfc5322_with_selection, parse_rfc5322_with_summary, prepare_email_item,
    prepare_email_item_for_import,
};
pub use thread::{
    MAX_ATTACHMENTS_PER_THREAD, PreparedEmailThreadItem, ThreadIdMember,
    compute_thread_external_key, compute_thread_id_for_sorted_members, normalize_message_id_token,
    normalize_thread_subject, parse_thread_message_keys_from_header,
    prepare_email_thread_item_for_import, short_sender_name, subject_has_reply_or_forward_prefix,
};
