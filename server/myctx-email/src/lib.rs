//! What does this email say?
//!
//! Never knows: The network, the database, where a message comes from or what becomes of it.
//!
//! Turns the raw bytes of a message into plain values, so reading a strange email cannot load anything.

mod headers;
mod html;
mod message;

pub use headers::{
    normalize_message_id_token, normalize_thread_subject, short_sender_name,
    strip_subject_prefixes_preserve_case, subject_has_reply_or_forward_prefix,
};
pub use html::clean_single_line;
pub use message::{
    AttachmentSelection, EmailAttachment, EmailAttachmentMeta, EmailHeaderPreview,
    ParseEmailWithSelectionError, ParsedEmail, parse_rfc5322, parse_rfc5322_header_preview,
    parse_rfc5322_with_selection, parse_rfc5322_with_summary,
};
