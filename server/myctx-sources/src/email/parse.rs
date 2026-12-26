use jiff::Timestamp;
use mail_parser::{AddressList, MessageParser, PartRole};
use myctx_types::mime::{enforce_mime_extension, sanitize_filename, sniff_mime};
use myctx_types::{DocumentTitle, ExternalKey, SourceUuid, Tag, ValidationError};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use super::EmailSource;
use super::html::{
    MAX_PARSE_PART_BYTES, clean_single_line, html_to_plain_text, normalize_single_line,
    normalize_whitespace, truncate_utf8_bytes,
};
use super::thread::collect_normalized_message_ids;
use crate::store::{ImapSourceConfig, SenderRule};

// Part of the persisted fallback key format, independent of the displayed title.
pub const KEY_SUBJECT_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 80_000;
const MAX_ADDRESSES_PER_HEADER: usize = 50;
pub const MAX_ATTACHMENTS_PER_EMAIL: usize = 10;
const MAX_HEADER_REFERENCES: usize = 32;

/// Safe attachment extracted from a MIME email (already magic-byte sniffed against the 6-type allowlist).
#[derive(Debug, Clone)]
pub struct EmailAttachment {
    pub filename: String,
    pub mime_type: &'static str,
    pub bytes: Vec<u8>,
    pub is_inline: bool,
}

/// Read-only attachment summary returned by `get_email` preview (covers both importable and non-importable parts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EmailAttachmentMeta {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
    pub is_inline: bool,
}

/// Attachment extraction policy for RFC 5322 parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentSelection<'a> {
    /// Skip buffering attachment bytes (metadata summaries are still computed).
    None,
    /// Extract all safe/importable attachments up to `MAX_ATTACHMENTS_PER_EMAIL`.
    All,
    /// Extract only the safe/importable attachments at the specified 0-based summary indices
    /// (every index must be in range of the email's bounded attachment list, capped at
    /// `MAX_ATTACHMENTS_PER_EMAIL` extracted files).
    Indices(&'a [usize]),
}

/// Error returned by `parse_rfc5322_with_selection`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseEmailWithSelectionError {
    #[error("Malformed email message")]
    MalformedMessage,
    #[error("Attachment index {index} is invalid for {count} attachments")]
    InvalidAttachmentIndex { index: usize, count: usize },
}

/// Deterministic structured representation of a parsed RFC 5322 email (including reply & threading headers).
#[derive(Debug, Clone)]
pub struct ParsedEmail {
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub subject: String,
    pub from_display: String,
    pub from_address_haystack: String,
    pub from_display_haystack: String,
    pub reply_to_display: Option<String>,
    pub to_display: String,
    pub cc_display: Option<String>,
    pub list_id: Option<String>,
    pub date: Option<Timestamp>,
    pub body_text: String,
    pub attachments: Vec<EmailAttachment>,
}

/// Ready-to-upsert document derived from a `ParsedEmail` and source config.
#[derive(Debug, Clone)]
pub struct PreparedEmailDocument {
    pub external_key: ExternalKey,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub attachments: Vec<EmailAttachment>,
}

/// Parse raw RFC 5322 email bytes into a clean `ParsedEmail`.
pub fn parse_rfc5322(
    raw: &[u8],
    save_attachments: bool,
    max_attachment_bytes: u64,
) -> Option<ParsedEmail> {
    parse_rfc5322_with_summary(raw, save_attachments, max_attachment_bytes).map(|(p, _)| p)
}

/// Parse raw RFC 5322 email bytes and also collect metadata summaries for all attachment parts
/// (including non-importable formats/sizes so `get_email` previews are complete without buffering
/// raw bytes when `save_attachments == false`).
pub fn parse_rfc5322_with_summary(
    raw: &[u8],
    save_attachments: bool,
    max_attachment_bytes: u64,
) -> Option<(ParsedEmail, Vec<EmailAttachmentMeta>)> {
    let selection = if save_attachments {
        AttachmentSelection::All
    } else {
        AttachmentSelection::None
    };
    parse_rfc5322_with_selection(raw, selection, max_attachment_bytes).ok()
}

/// Parse raw RFC 5322 email bytes using an explicit `AttachmentSelection` policy.
///
/// The returned `Vec<EmailAttachmentMeta>` uses the exact same deterministic MIME part order
/// that `AttachmentSelection::Indices` indexes against, so `preview` and `import` always align.
pub fn parse_rfc5322_with_selection(
    raw: &[u8],
    selection: AttachmentSelection<'_>,
    max_attachment_bytes: u64,
) -> Result<(ParsedEmail, Vec<EmailAttachmentMeta>), ParseEmailWithSelectionError> {
    let message = MessageParser::default()
        .parse(raw)
        .ok_or(ParseEmailWithSelectionError::MalformedMessage)?;

    let subject = DocumentTitle::try_truncated(extract_subject(message.subject()))
        .map_err(|_invalid| ParseEmailWithSelectionError::MalformedMessage)?
        .into_inner();

    let (from_display, from_addr_haystack, from_name_haystack) =
        format_address_list(message.from(), true);
    let (reply_to_raw, _, _) = format_address_list(message.reply_to(), false);
    let reply_to_display = (!reply_to_raw.is_empty()).then_some(reply_to_raw);
    let (to_display, _, _) = format_address_list(message.to(), false);
    let (cc_raw, _, _) = format_address_list(message.cc(), false);
    let cc_display = (!cc_raw.is_empty()).then_some(cc_raw);
    let (list_id_raw, list_id_addr_haystack, list_id_name_haystack) =
        format_address_list(message.list_id(), false);
    let list_id = (!list_id_raw.is_empty()).then_some(list_id_raw);

    let from_address_haystack = if !list_id_addr_haystack.is_empty() {
        format!("{from_addr_haystack} {list_id_addr_haystack}")
    } else {
        from_addr_haystack
    };
    let from_display_haystack = if !list_id_name_haystack.is_empty() {
        format!("{from_name_haystack} {list_id_name_haystack}")
    } else {
        from_name_haystack
    };

    let message_id = extract_message_id(message.message_id());
    let in_reply_to = message
        .in_reply_to()
        .map(|list| collect_header_ids(list.iter(), 5))
        .unwrap_or_default();
    let references = message
        .references()
        .map(|list| collect_header_ids(list.iter(), 20))
        .unwrap_or_default();
    let date = extract_date(message.date());

    let body_text = extract_clean_body(&message);

    let parts: Vec<_> = message
        .parts()
        .filter(|part| matches!(part.role(), PartRole::Attachment | PartRole::MediaBody))
        .take(MAX_ATTACHMENTS_PER_EMAIL * 2)
        .collect();

    if let AttachmentSelection::Indices(indices) = selection {
        indices.iter().try_for_each(|&idx| {
            if idx >= parts.len() {
                return Err(ParseEmailWithSelectionError::InvalidAttachmentIndex {
                    index: idx,
                    count: parts.len(),
                });
            }
            Ok::<_, ParseEmailWithSelectionError>(())
        })?;
    }

    let mut attachments = Vec::new();
    let mut summaries = Vec::with_capacity(parts.len());
    let max_attachment_usize = usize::try_from(max_attachment_bytes).unwrap_or(usize::MAX);
    parts.into_iter().enumerate().for_each(|(idx, part)| {
        let is_inline = is_inline_part(&part);
        let decoded_len = part.decoded_len();
        let raw_name = part.attachment_name().unwrap_or("attachment");
        let declared_mime = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!(
                    "{}/{}",
                    ct.ctype().to_ascii_lowercase(),
                    sub.to_ascii_lowercase()
                ),
                None => ct.ctype().to_ascii_lowercase(),
            })
            .unwrap_or_else(|| "application/octet-stream".to_string());

        let should_save = match selection {
            AttachmentSelection::None => false,
            AttachmentSelection::All => true,
            AttachmentSelection::Indices(indices) => indices.contains(&idx),
        };

        let within_cap = decoded_len > 0 && decoded_len <= max_attachment_usize;
        let mut importable = false;
        let mut final_mime = declared_mime.clone();
        let mut final_name = sanitize_filename(raw_name, &declared_mime);
        let mut actual_size = decoded_len;

        if within_cap {
            let decoded = part.decoded();
            let bytes = decoded.as_ref();
            actual_size = bytes.len();
            if !bytes.is_empty()
                && (bytes.len() as u64) <= max_attachment_bytes
                && let Some(sniffed) = sniff_mime(bytes)
            {
                importable = true;
                final_mime = sniffed.mime.to_string();
                final_name = enforce_mime_extension(
                    &sanitize_filename(raw_name, sniffed.mime),
                    sniffed.mime,
                );
                if should_save && attachments.len() < MAX_ATTACHMENTS_PER_EMAIL {
                    attachments.push(EmailAttachment {
                        filename: final_name.clone(),
                        mime_type: sniffed.mime,
                        bytes: bytes.to_vec(),
                        is_inline,
                    });
                }
            }
        }

        summaries.push(EmailAttachmentMeta {
            filename: final_name,
            mime_type: final_mime,
            size_bytes: actual_size,
            importable,
            is_inline,
        });
    });

    Ok((
        ParsedEmail {
            message_id,
            in_reply_to,
            references,
            subject,
            from_display,
            from_address_haystack,
            from_display_haystack,
            reply_to_display,
            to_display,
            cc_display,
            list_id,
            date,
            body_text,
            attachments,
        },
        summaries,
    ))
}

/// Detect whether a MIME attachment part is an inline/embedded resource (such as a signature logo
/// or `cid:` HTML image) rather than a regular file attachment.
///
/// Explicit `Content-Disposition: inline` returns `true`; explicit `Content-Disposition: attachment`
/// returns `false`; parts without a disposition are inline when `mail_parser` classifies them as
/// inline (e.g. non-first `multipart/related` child) or when a non-empty `Content-ID` is present.
fn is_inline_part(part: &mail_parser::MessagePart<'_>) -> bool {
    if let Some(cd) = part.content_disposition() {
        if cd.is_inline() {
            return true;
        }
        if cd.is_attachment() {
            return false;
        }
    }
    part.is_inline() || part.content_id().is_some_and(|cid| !cid.trim().is_empty())
}

pub fn matching_rules<'a>(
    config: &'a ImapSourceConfig,
    parsed: &'a ParsedEmail,
) -> impl Iterator<Item = &'a SenderRule> {
    let subject_lower = parsed.subject.to_lowercase();
    config.sender_rules.iter().filter(move |rule| {
        let from_pattern = rule.from_contains.to_lowercase();
        let from_ok = if from_pattern.is_empty() {
            true
        } else if from_pattern.contains('@') || from_pattern.contains('.') {
            // Email/domain/List-Id patterns match ONLY parsed addresses (never untrusted From display names).
            parsed.from_address_haystack.contains(&from_pattern)
        } else {
            parsed.from_address_haystack.contains(&from_pattern)
                || parsed.from_display_haystack.contains(&from_pattern)
        };
        let subj_ok = match &rule.subject_contains {
            Some(s) => subject_lower.contains(&s.to_lowercase()),
            None => true,
        };
        from_ok && subj_ok
    })
}

pub fn merge_email_tags<'a>(
    config: &ImapSourceConfig,
    rules: impl Iterator<Item = &'a SenderRule>,
    extra_tags: &[String],
) -> Result<Vec<String>, ValidationError> {
    Tag::merge_list(
        config
            .default_tags
            .iter()
            .chain(rules.flat_map(|rule| &rule.tags))
            .chain(extra_tags)
            .map(String::as_str)
            .chain(["email"]),
        Tag::MAX_PER_DOCUMENT,
    )
}

/// Evaluate sender/subject rules and build the final Markdown document for `context.documents`.
/// Returns `None` when `config.only_matching_rules` is `true` and no rule matched.
pub fn prepare_email_document(
    source: EmailSource<'_>,
    folder: &str,
    config: &ImapSourceConfig,
    parsed: ParsedEmail,
) -> Result<Option<PreparedEmailDocument>, ValidationError> {
    let mut rules = matching_rules(config, &parsed).peekable();
    if config.only_matching_rules && rules.peek().is_none() {
        return Ok(None);
    }
    let tags = merge_email_tags(config, rules, &[])?;

    let external_key = ExternalKey::try_new(compute_external_key(source.id, &parsed))?;
    let body = format_email_markdown(source, folder, &parsed);

    Ok(Some(PreparedEmailDocument {
        external_key,
        title: parsed.subject,
        body,
        tags,
        starts_on: parsed.date,
        attachments: parsed.attachments,
    }))
}

/// Build a `PreparedEmailDocument` for explicit on-demand import (always imports regardless of
/// `config.only_matching_rules`, merging source `default_tags`, matching `sender_rules` tags,
/// `"email"`, and caller-provided `extra_tags`).
pub fn prepare_email_document_for_import(
    source: EmailSource<'_>,
    folder: &str,
    config: &ImapSourceConfig,
    parsed: ParsedEmail,
    title_override: Option<DocumentTitle>,
    extra_tags: &[String],
) -> Result<PreparedEmailDocument, ValidationError> {
    let tags = merge_email_tags(config, matching_rules(config, &parsed), extra_tags)?;

    let external_key = ExternalKey::try_new(compute_external_key(source.id, &parsed))?;
    let body = format_email_markdown(source, folder, &parsed);
    let title = title_override
        .map(DocumentTitle::into_inner)
        .unwrap_or(parsed.subject);

    Ok(PreparedEmailDocument {
        external_key,
        title,
        body,
        tags,
        starts_on: parsed.date,
        attachments: parsed.attachments,
    })
}

/// Compute a deterministic `external_key` directly from `(source_id, Message-ID)` so header-only
/// `search_emails` results produce the exact same key as full `parse_rfc5322` imports.
pub fn compute_external_key_from_message_id(
    source_id: SourceUuid,
    message_id: &str,
) -> Option<String> {
    let normalized = message_id
        .trim()
        .trim_matches(|c| c == '<' || c == '>')
        .trim();
    if normalized.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(source_id.as_uuid().as_bytes());
    hasher.update(b"\0");
    hasher.update(b"mid:");
    hasher.update(normalized.to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..12]);
    let src_hex = source_id.as_uuid().simple();
    Some(format!("email:{src_hex}:{hash_hex}"))
}

/// Compute a stable, lowercase `external_key` slug for idempotent upserts.
/// Scoped per source so each user's space stays deduplicated cleanly on re-sync.
pub fn compute_external_key(source_id: SourceUuid, parsed: &ParsedEmail) -> String {
    if let Some(ref mid) = parsed.message_id
        && let Some(key) = compute_external_key_from_message_id(source_id, mid)
    {
        return key;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(source_id.as_uuid().as_bytes());
    hasher.update(b"\0");
    hasher.update(b"fallback:");
    hasher.update(parsed.from_address_haystack.as_bytes());
    hasher.update(b"\0");
    let key_subject: String = parsed.subject.chars().take(KEY_SUBJECT_CHARS).collect();
    hasher.update(key_subject.to_lowercase().as_bytes());
    hasher.update(b"\0");
    if let Some(dt) = parsed.date {
        hasher.update(dt.as_second().to_string().as_bytes());
    }
    hasher.update(b"\0");
    let snippet: String = parsed.body_text.chars().take(256).collect();
    hasher.update(snippet.as_bytes());
    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..12]);
    let src_hex = source_id.as_uuid().simple();
    format!("email:{src_hex}:{hash_hex}")
}

/// Parse RFC 5322 header bytes (e.g. from IMAP `BODY.PEEK[HEADER]`) into compact preview metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailHeaderPreview {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<Timestamp>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub has_attachments: bool,
}

pub fn parse_rfc5322_header_preview(raw_headers: &[u8]) -> EmailHeaderPreview {
    let Some(msg) = MessageParser::default().parse_headers(raw_headers) else {
        return EmailHeaderPreview {
            from: "Unknown".to_string(),
            to: String::new(),
            subject: "(No subject)".to_string(),
            date: None,
            message_id: None,
            in_reply_to: None,
            references: Vec::new(),
            has_attachments: false,
        };
    };
    let subject: String = extract_subject(msg.subject())
        .chars()
        .take(DocumentTitle::MAX_CHARS)
        .collect();
    let subject = subject.trim_end().to_owned();
    let (from, _, _) = format_address_list(msg.from(), true);
    let (to, _, _) = format_address_list(msg.to(), false);
    let date = extract_date(msg.date());
    let message_id = extract_message_id(msg.message_id());
    let in_reply_to = msg.in_reply_to().and_then(|list| {
        collect_normalized_message_ids(list.iter(), 1)
            .into_iter()
            .next()
    });
    let references = msg
        .references()
        .map(|list| collect_normalized_message_ids(list.iter(), MAX_HEADER_REFERENCES))
        .unwrap_or_default();
    let has_attachments = msg.content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("multipart")
            && ct
                .subtype()
                .is_some_and(|sub| sub.eq_ignore_ascii_case("mixed"))
    });
    EmailHeaderPreview {
        from,
        to,
        subject,
        date,
        message_id,
        in_reply_to,
        references,
        has_attachments,
    }
}

fn extract_subject(raw: Option<&str>) -> String {
    let cleaned = normalize_single_line(raw.unwrap_or(""));
    if cleaned.is_empty() {
        "(No subject)".to_string()
    } else {
        cleaned
    }
}

fn extract_date(raw: Option<mail_parser::DateTime>) -> Option<Timestamp> {
    raw.and_then(|dt| Timestamp::from_second(dt.to_timestamp()).ok())
}

fn extract_message_id(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().trim_matches(|c| c == '<' || c == '>').to_string())
        .filter(|s| !s.is_empty())
}

fn collect_header_ids<I, S>(iter: I, cap: usize) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    iter.into_iter()
        .map(|s| {
            clean_single_line(
                s.as_ref().trim().trim_matches(|c| c == '<' || c == '>'),
                180,
            )
        })
        .filter(|s| !s.is_empty())
        .take(cap)
        .collect()
}

pub fn append_source_meta_lines(out: &mut String, source: EmailSource<'_>, folder_label: &str) {
    let EmailSource {
        id: source_id,
        name: source_name,
        account_username,
    } = source;
    out.push_str(&format!("- **Source:** {source_name} (`{folder_label}`)\n"));
    out.push_str(&format!("- **Source-ID:** `{source_id}`\n"));
    out.push_str(&format!(
        "- **Account:** `{}`\n",
        clean_single_line(account_username, 180)
    ));
}

pub fn append_address_meta_lines(out: &mut String, parsed: &ParsedEmail) {
    out.push_str(&format!("- **From:** {}\n", parsed.from_display));
    if let Some(ref reply_to) = parsed.reply_to_display {
        out.push_str(&format!("- **Reply-To:** {reply_to}\n"));
    }
    if !parsed.to_display.is_empty() {
        out.push_str(&format!("- **To:** {}\n", parsed.to_display));
    }
    if let Some(ref cc) = parsed.cc_display {
        out.push_str(&format!("- **Cc:** {cc}\n"));
    }
}

pub fn append_attachments_line(out: &mut String, attachments: &[EmailAttachment]) {
    if !attachments.is_empty() {
        // Note readers can search the body even when file access is disabled.
        out.push_str(&format!("- **Attachments:** {}\n", attachments.len()));
    }
}

fn format_email_markdown(source: EmailSource<'_>, folder: &str, parsed: &ParsedEmail) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Email from {} - {}\n\n",
        parsed.from_display, parsed.subject
    ));
    append_source_meta_lines(&mut out, source, folder);
    append_address_meta_lines(&mut out, parsed);
    if let Some(dt) = parsed.date {
        // Part of the stored text. Another format would make unchanged emails look edited.
        out.push_str(&format!(
            "- **Date:** {}\n",
            dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
        ));
    }
    if let Some(ref mid) = parsed.message_id {
        out.push_str(&format!(
            "- **Message-ID:** `<{}>`\n",
            clean_single_line(mid, 180)
        ));
    }
    if !parsed.in_reply_to.is_empty() {
        let formatted: Vec<String> = parsed
            .in_reply_to
            .iter()
            .map(|id| format!("<{id}>"))
            .collect();
        out.push_str(&format!("- **In-Reply-To:** `{}`\n", formatted.join(" ")));
    }
    if !parsed.references.is_empty() {
        let formatted: Vec<String> = parsed
            .references
            .iter()
            .map(|id| format!("<{id}>"))
            .collect();
        out.push_str(&format!("- **References:** `{}`\n", formatted.join(" ")));
    }
    append_attachments_line(&mut out, &parsed.attachments);

    let trimmed_body = parsed.body_text.trim();
    if !trimmed_body.is_empty() {
        out.push_str("\n---\n\n");
        let remaining = MAX_BODY_CHARS.saturating_sub(out.chars().count());
        if trimmed_body.chars().count() > remaining {
            let truncated: String = trimmed_body
                .chars()
                .take(remaining.saturating_sub(32))
                .collect();
            out.push_str(&truncated);
            out.push_str("\n\n[... truncated ...]");
        } else {
            out.push_str(trimmed_body);
        }
    }

    out
}

fn format_address_list(
    addr: Option<AddressList<'_>>,
    unknown_fallback: bool,
) -> (String, String, String) {
    let Some(addr) = addr else {
        let disp = if unknown_fallback {
            "Unknown".to_string()
        } else {
            String::new()
        };
        return (disp, String::new(), String::new());
    };
    let mut display_parts = Vec::new();
    let mut addr_haystack = Vec::new();
    let mut name_haystack = Vec::new();
    addr.mailboxes()
        .take(MAX_ADDRESSES_PER_HEADER)
        .for_each(|mailbox| {
            let name = mailbox
                .name()
                .map(|s| clean_single_line(s, 100))
                .filter(|s| !s.is_empty());
            let email = mailbox
                .address()
                .map(|s| clean_single_line(s, 180))
                .filter(|s| !s.is_empty());
            match (name, email) {
                (Some(n), Some(e)) => {
                    name_haystack.push(n.to_lowercase());
                    addr_haystack.push(e.to_lowercase());
                    display_parts.push(format!("{n} <{e}>"));
                }
                (None, Some(e)) => {
                    addr_haystack.push(e.to_lowercase());
                    display_parts.push(e);
                }
                (Some(n), None) => {
                    name_haystack.push(n.to_lowercase());
                    display_parts.push(n);
                }
                (None, None) => {}
            }
        });
    if display_parts.is_empty() {
        let disp = if unknown_fallback {
            "Unknown".to_string()
        } else {
            String::new()
        };
        (disp, String::new(), String::new())
    } else {
        (
            display_parts.join(", "),
            addr_haystack.join(" "),
            name_haystack.join(" "),
        )
    }
}

fn extract_clean_body(message: &mail_parser::Message<'_>) -> String {
    let text_parts: Vec<String> = message
        .text_bodies()
        .map(|part| normalize_whitespace(truncate_utf8_bytes(&part, MAX_PARSE_PART_BYTES)))
        .filter(|s| !s.is_empty())
        .collect();
    if !text_parts.is_empty() {
        return text_parts.join("\n\n");
    }

    let html_parts: Vec<String> = message
        .html_bodies()
        .map(|part| html_to_plain_text(truncate_utf8_bytes(&part, MAX_PARSE_PART_BYTES)))
        .filter(|s| !s.is_empty())
        .collect();
    if !html_parts.is_empty() {
        return html_parts.join("\n\n");
    }

    String::new()
}
