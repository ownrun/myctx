use std::collections::BTreeSet;

use chrono::{DateTime, TimeZone, Utc};
use lifecontext_files::security::{enforce_mime_extension, sanitize_filename, sniff_mime};
use mail_parser::{AddressList, MessageParser, PartRole};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::store::ImapSourceConfig;

const MAX_TITLE_CHARS: usize = 200;
const MAX_BODY_CHARS: usize = 80_000;
const MAX_PARSE_PART_BYTES: usize = 1024 * 1024;
const MAX_ADDRESSES_PER_HEADER: usize = 50;
const MAX_ATTACHMENTS_PER_EMAIL: usize = 10;

/// Safe attachment extracted from a MIME email (already magic-byte sniffed against the 6-type allowlist).
#[derive(Debug, Clone)]
pub struct EmailAttachment {
    pub filename: String,
    pub mime_type: &'static str,
    pub bytes: Vec<u8>,
    pub is_inline: bool,
}

/// Read-only attachment summary returned by `get_email` preview (covers both importable and non-importable parts).
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseEmailWithSelectionError {
    MalformedMessage,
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
    pub date: Option<DateTime<Utc>>,
    pub body_text: String,
    pub attachments: Vec<EmailAttachment>,
}

/// Ready-to-upsert item derived from a `ParsedEmail` and source config.
#[derive(Debug, Clone)]
pub struct PreparedEmailItem {
    pub external_key: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub starts_on: Option<DateTime<Utc>>,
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

    let cleaned_subject = clean_single_line(message.subject().unwrap_or(""), MAX_TITLE_CHARS);
    let subject = if cleaned_subject.is_empty() {
        "(No subject)".to_string()
    } else {
        cleaned_subject
    };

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

    let message_id = message
        .message_id()
        .map(|s| s.trim().trim_matches(|c| c == '<' || c == '>').to_string())
        .filter(|s| !s.is_empty());

    let in_reply_to: Vec<String> = message
        .in_reply_to()
        .map(|list| {
            list.iter()
                .map(|s| clean_single_line(s.trim().trim_matches(|c| c == '<' || c == '>'), 180))
                .filter(|s| !s.is_empty())
                .take(5)
                .collect()
        })
        .unwrap_or_default();

    let references: Vec<String> = message
        .references()
        .map(|list| {
            list.iter()
                .map(|s| clean_single_line(s.trim().trim_matches(|c| c == '<' || c == '>'), 180))
                .filter(|s| !s.is_empty())
                .take(20)
                .collect()
        })
        .unwrap_or_default();

    let date = message
        .date()
        .and_then(|dt| Utc.timestamp_opt(dt.to_timestamp(), 0).single());

    let body_text = extract_clean_body(&message);

    let parts: Vec<_> = message
        .parts()
        .filter(|part| matches!(part.role(), PartRole::Attachment | PartRole::MediaBody))
        .take(MAX_ATTACHMENTS_PER_EMAIL * 2)
        .collect();

    if let AttachmentSelection::Indices(indices) = selection {
        for &idx in indices {
            if idx >= parts.len() {
                return Err(ParseEmailWithSelectionError::InvalidAttachmentIndex {
                    index: idx,
                    count: parts.len(),
                });
            }
        }
    }

    let mut attachments = Vec::new();
    let mut summaries = Vec::with_capacity(parts.len());
    let max_attachment_usize = usize::try_from(max_attachment_bytes).unwrap_or(usize::MAX);
    for (idx, part) in parts.into_iter().enumerate() {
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
    }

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

/// Evaluate sender/subject rules and build the final Markdown item for `context.items`.
/// Returns `None` when `config.only_matching_rules` is `true` and no rule matched.
pub fn prepare_email_item(
    source_id: Uuid,
    source_name: &str,
    account_username: &str,
    folder: &str,
    config: &ImapSourceConfig,
    parsed: ParsedEmail,
) -> Option<PreparedEmailItem> {
    let mut tags: BTreeSet<String> = config
        .default_tags
        .iter()
        .map(|t| t.to_lowercase())
        .collect();
    tags.insert("email".to_string());

    let subject_lower = parsed.subject.to_lowercase();
    let mut any_rule_matched = false;

    for rule in &config.sender_rules {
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
        if from_ok && subj_ok {
            any_rule_matched = true;
            for tag in &rule.tags {
                if tags.len() < 30 {
                    tags.insert(tag.to_lowercase());
                }
            }
        }
    }

    if config.only_matching_rules && !any_rule_matched {
        return None;
    }

    let external_key = compute_external_key(source_id, &parsed);
    let body = format_email_markdown(source_id, source_name, account_username, folder, &parsed);

    Some(PreparedEmailItem {
        external_key,
        title: parsed.subject,
        body,
        tags: tags.into_iter().collect(),
        starts_on: parsed.date,
        attachments: parsed.attachments,
    })
}

/// Build a `PreparedEmailItem` for explicit on-demand import (always imports regardless of
/// `config.only_matching_rules`, merging source `default_tags`, matching `sender_rules` tags,
/// `"email"`, and caller-provided `extra_tags`).
#[allow(clippy::too_many_arguments)]
pub fn prepare_email_item_for_import(
    source_id: Uuid,
    source_name: &str,
    account_username: &str,
    folder: &str,
    config: &ImapSourceConfig,
    parsed: ParsedEmail,
    title_override: Option<&str>,
    extra_tags: &[String],
) -> PreparedEmailItem {
    let mut tags: BTreeSet<String> = config
        .default_tags
        .iter()
        .map(|t| t.to_lowercase())
        .collect();
    tags.insert("email".to_string());

    let subject_lower = parsed.subject.to_lowercase();
    for rule in &config.sender_rules {
        let from_pattern = rule.from_contains.to_lowercase();
        let from_ok = if from_pattern.is_empty() {
            true
        } else if from_pattern.contains('@') || from_pattern.contains('.') {
            parsed.from_address_haystack.contains(&from_pattern)
        } else {
            parsed.from_address_haystack.contains(&from_pattern)
                || parsed.from_display_haystack.contains(&from_pattern)
        };
        let subj_ok = match &rule.subject_contains {
            Some(s) => subject_lower.contains(&s.to_lowercase()),
            None => true,
        };
        if from_ok && subj_ok {
            for tag in &rule.tags {
                if tags.len() < 50 {
                    tags.insert(tag.to_lowercase());
                }
            }
        }
    }
    for tag in extra_tags {
        let cleaned = tag.trim().to_lowercase();
        if !cleaned.is_empty() && tags.len() < 50 {
            tags.insert(cleaned);
        }
    }

    let external_key = compute_external_key(source_id, &parsed);
    let body = format_email_markdown(source_id, source_name, account_username, folder, &parsed);
    let title = title_override
        .map(|t| clean_single_line(t, 300))
        .filter(|t| !t.is_empty())
        .unwrap_or(parsed.subject);

    PreparedEmailItem {
        external_key,
        title,
        body,
        tags: tags.into_iter().collect(),
        starts_on: parsed.date,
        attachments: parsed.attachments,
    }
}

/// Compute a deterministic `external_key` directly from `(source_id, Message-ID)` so header-only
/// `search_emails` results produce the exact same key as full `parse_rfc5322` imports.
pub fn compute_external_key_from_message_id(source_id: Uuid, message_id: &str) -> Option<String> {
    let normalized = message_id
        .trim()
        .trim_matches(|c| c == '<' || c == '>')
        .trim();
    if normalized.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(source_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(b"mid:");
    hasher.update(normalized.to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hash_hex = encode_hex(&digest[..12]);
    let src_hex = source_id.simple();
    Some(format!("email:{src_hex}:{hash_hex}"))
}

/// Compute a stable, lowercase `external_key` slug for idempotent upserts.
/// Scoped per source so each user's space stays deduplicated cleanly on re-sync.
pub fn compute_external_key(source_id: Uuid, parsed: &ParsedEmail) -> String {
    if let Some(ref mid) = parsed.message_id
        && let Some(key) = compute_external_key_from_message_id(source_id, mid)
    {
        return key;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(source_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(b"fallback:");
    hasher.update(parsed.from_address_haystack.as_bytes());
    hasher.update(b"\0");
    hasher.update(parsed.subject.to_lowercase().as_bytes());
    hasher.update(b"\0");
    if let Some(dt) = parsed.date {
        hasher.update(dt.timestamp().to_string().as_bytes());
    }
    hasher.update(b"\0");
    let snippet: String = parsed.body_text.chars().take(256).collect();
    hasher.update(snippet.as_bytes());
    let digest = hasher.finalize();
    let hash_hex = encode_hex(&digest[..12]);
    let src_hex = source_id.simple();
    format!("email:{src_hex}:{hash_hex}")
}

/// Parse RFC 5322 header bytes (e.g. from IMAP `BODY.PEEK[HEADER]`) into compact preview metadata.
pub(crate) struct HeaderPreview {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub message_id: Option<String>,
    pub has_attachments: bool,
}

pub(crate) fn parse_rfc5322_header_preview(raw_headers: &[u8]) -> HeaderPreview {
    let Some(msg) = MessageParser::default().parse_headers(raw_headers) else {
        return HeaderPreview {
            from: "Unknown".to_string(),
            to: String::new(),
            subject: "(No subject)".to_string(),
            date: None,
            message_id: None,
            has_attachments: false,
        };
    };
    let cleaned_subject = clean_single_line(msg.subject().unwrap_or(""), MAX_TITLE_CHARS);
    let subject = if cleaned_subject.is_empty() {
        "(No subject)".to_string()
    } else {
        cleaned_subject
    };
    let (from, _, _) = format_address_list(msg.from(), true);
    let (to, _, _) = format_address_list(msg.to(), false);
    let date = msg
        .date()
        .and_then(|dt| Utc.timestamp_opt(dt.to_timestamp(), 0).single());
    let message_id = msg
        .message_id()
        .map(|s| s.trim().trim_matches(|c| c == '<' || c == '>').to_string())
        .filter(|s| !s.is_empty());
    let has_attachments = msg.content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("multipart")
            && ct
                .subtype()
                .is_some_and(|sub| sub.eq_ignore_ascii_case("mixed"))
    });
    HeaderPreview {
        from,
        to,
        subject,
        date,
        message_id,
        has_attachments,
    }
}

fn format_email_markdown(
    source_id: Uuid,
    source_name: &str,
    account_username: &str,
    folder: &str,
    parsed: &ParsedEmail,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Email from {} - {}\n\n",
        parsed.from_display, parsed.subject
    ));
    out.push_str(&format!("- **Source:** {source_name} (`{folder}`)\n"));
    out.push_str(&format!("- **Source-ID:** `{source_id}`\n"));
    out.push_str(&format!(
        "- **Account:** `{}`\n",
        clean_single_line(account_username, 180)
    ));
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
    if let Some(dt) = parsed.date {
        out.push_str(&format!("- **Date:** {}\n", dt.to_rfc3339()));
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
    if !parsed.attachments.is_empty() {
        let names: Vec<&str> = parsed
            .attachments
            .iter()
            .map(|a| a.filename.as_str())
            .collect();
        out.push_str(&format!("- **Attachments:** {}\n", names.join(", ")));
    }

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
    for item in addr.mailboxes().take(MAX_ADDRESSES_PER_HEADER) {
        let name = item
            .name()
            .map(|s| clean_single_line(s, 100))
            .filter(|s| !s.is_empty());
        let email = item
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
    }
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

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xE0000..=0xE007F
    )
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

/// Deterministic, strictly O(N) HTML-to-text converter for HTML-only emails.
/// Strips `<head>`, `<style>`, `<script>`, `<template>`, `<noscript>`, and HTML comments,
/// converts block tags to newlines, decodes HTML entities, and removes invisible/BiDi chars.
pub fn html_to_plain_text(html: &str) -> String {
    let html = truncate_utf8_bytes(html, MAX_PARSE_PART_BYTES);
    let mut out = String::with_capacity((html.len() / 2).min(64 * 1024));
    let bytes = html.as_bytes();
    let mut i = 0;
    let mut skip_until: Option<&'static str> = None;
    let mut no_more_gt = false;

    while i < bytes.len() {
        if let Some(end_tag) = skip_until {
            if bytes[i] == b'<'
                && bytes[i..]
                    .get(..end_tag.len())
                    .is_some_and(|slice| slice.eq_ignore_ascii_case(end_tag.as_bytes()))
                && !no_more_gt
            {
                if let Some(close_rel) = bytes[i..].iter().position(|&b| b == b'>') {
                    i += close_rel + 1;
                    skip_until = None;
                    continue;
                }
                no_more_gt = true;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'<' && !no_more_gt {
            if let Some(close_rel) = html[i..].find('>') {
                let tag_raw = &html[i + 1..i + close_rel];
                if tag_raw.trim_start().starts_with("!--") {
                    if let Some(end_comment) = html[i..].find("-->") {
                        i += end_comment + 3;
                        continue;
                    }
                    // Unterminated comment: stop safely in O(1).
                    break;
                }

                let tag_name = tag_raw
                    .trim_start()
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                let is_self_closing = tag_raw.trim_end().ends_with('/');
                match tag_name.as_str() {
                    "script" if !is_self_closing => skip_until = Some("</script"),
                    "style" if !is_self_closing => skip_until = Some("</style"),
                    "head" if !is_self_closing => skip_until = Some("</head"),
                    "template" if !is_self_closing => skip_until = Some("</template"),
                    "noscript" if !is_self_closing => skip_until = Some("</noscript"),
                    "br" | "p" | "div" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                    | "blockquote" | "section" | "article" | "hr" => {
                        out.push('\n');
                    }
                    "li" => {
                        out.push_str("\n- ");
                    }
                    "td" | "th" => {
                        out.push(' ');
                    }
                    _ => {}
                }
                i += close_rel + 1;
                continue;
            }
            no_more_gt = true;
        }

        // Advance one UTF-8 char
        let ch = html[i..].chars().next().unwrap_or(' ');
        if !is_invisible_or_bidi(ch) {
            out.push(ch);
        }
        i += ch.len_utf8();
    }

    let decoded = decode_html_entities(&out);
    normalize_whitespace(&decoded)
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx + 1..];
        // Bound `;` search to at most 13 bytes so repeated `&` without `;` stays strictly O(N).
        let search_window = truncate_utf8_bytes(after, 13);
        if let Some(semi_idx) = search_window.find(';')
            && semi_idx <= 12
        {
            let entity = &after[..semi_idx];
            if let Some(replacement) = decode_entity(entity) {
                out.push_str(&replacement);
                rest = &after[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn decode_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" | "#39" | "#x27" | "#X27" => Some("'".to_string()),
        "nbsp" | "#160" => Some(" ".to_string()),
        "mdash" => Some("\u{2014}".to_string()),
        "ndash" => Some("\u{2013}".to_string()),
        "hellip" => Some("...".to_string()),
        s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
            .ok()
            .filter(|&code| code != 0)
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        s if s.starts_with('#') => s[1..]
            .parse::<u32>()
            .ok()
            .filter(|&code| code != 0)
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        _ => None,
    }
}

fn normalize_whitespace(input: &str) -> String {
    let sanitized = input
        .replace('\0', "")
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut out = String::with_capacity(sanitized.len());
    let mut consecutive_blank = 0usize;
    for line in sanitized.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            consecutive_blank += 1;
            if consecutive_blank <= 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            consecutive_blank = 0;
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
        }
    }
    out.trim().to_string()
}

fn clean_single_line(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;
    use crate::store::{ImapTlsMode, SenderRule};

    #[test]
    fn parses_plain_email_with_pdf_attachment_and_rules() -> anyhow::Result<()> {
        let raw = concat!(
            "From: Oakwood Elementary <notices@school-portal.example>\r\n",
            "Reply-To: Ms. Smith <smith@school.edu>\r\n",
            "To: Alice <alice@example.com>\r\n",
            "Cc: Bob <bob@example.com>\r\n",
            "Subject: Field Trip Permission Slip\r\n",
            "Date: Fri, 11 Dec 2026 14:30:00 +0000\r\n",
            "Message-ID: <trip-123@school-portal.example>\r\n",
            "In-Reply-To: <thread-root@school.edu>\r\n",
            "References: <thread-root@school.edu> <prior-1@school.edu>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n",
            "\r\n",
            "--BOUND\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Please sign the attached form by Friday.\r\n",
            "--BOUND\r\n",
            "Content-Type: application/pdf; name=\"permission.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"permission.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQKJSB0ZXN0IHBkZgo=\r\n",
            "--BOUND--\r\n"
        );

        let parsed =
            parse_rfc5322(raw.as_bytes(), true, 10_000_000).context("expected parsed email")?;
        assert_eq!(parsed.subject, "Field Trip Permission Slip");
        assert_eq!(
            parsed.message_id.as_deref(),
            Some("trip-123@school-portal.example")
        );
        assert_eq!(
            parsed.reply_to_display.as_deref(),
            Some("Ms. Smith <smith@school.edu>")
        );
        assert_eq!(parsed.cc_display.as_deref(), Some("Bob <bob@example.com>"));
        assert_eq!(parsed.in_reply_to, vec!["thread-root@school.edu"]);
        assert_eq!(
            parsed.references,
            vec!["thread-root@school.edu", "prior-1@school.edu"]
        );
        assert!(parsed.body_text.contains("Please sign the attached form"));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "permission.pdf");
        assert_eq!(parsed.attachments[0].mime_type, "application/pdf");

        let cfg = ImapSourceConfig {
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string(), "personal".to_string()],
            sender_rules: vec![SenderRule {
                from_contains: "school-portal.example".to_string(),
                subject_contains: None,
                tags: vec!["school".to_string()],
            }],
            only_matching_rules: true,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: crate::store::SyncMode::Auto,
        };

        let src_id = Uuid::now_v7();
        let item = prepare_email_item(
            src_id,
            "Personal Gmail",
            "alice@example.com",
            "INBOX",
            &cfg,
            parsed,
        )
        .context("expected prepared email item")?;
        assert!(item.tags.contains(&"school".to_string()));
        assert!(item.tags.contains(&"email".to_string()));
        assert!(item.tags.contains(&"personal".to_string()));
        assert!(item.external_key.starts_with("email:"));
        assert!(item.body.contains("permission.pdf"));
        assert!(
            item.body
                .contains("**Reply-To:** Ms. Smith <smith@school.edu>")
        );
        assert!(item.body.contains("**Cc:** Bob <bob@example.com>"));
        assert!(item.body.contains("**Account:** `alice@example.com`"));
        assert!(
            item.body
                .contains("**In-Reply-To:** `<thread-root@school.edu>`")
        );
        assert!(
            item.body
                .contains("**References:** `<thread-root@school.edu> <prior-1@school.edu>`")
        );
        Ok(())
    }

    #[test]
    fn html_to_plain_text_strips_scripts_styles_and_decodes_entities() {
        let html = "<html><head><style>body{color:red}</style></head><body>\
                    <h1>Hello &amp; Welcome</h1><script>alert(1)</script>\
                    <p>Early dismissal &mdash; Friday at 1:30pm.</p>\
                    <ul><li>Bring lunch</li><li>Wear sneakers</li></ul></body></html>";
        let text = html_to_plain_text(html);
        assert!(!text.contains("color:red"));
        assert!(!text.contains("alert(1)"));
        assert!(text.contains("Hello & Welcome"));
        assert!(text.contains("Early dismissal \u{2014} Friday at 1:30pm."));
        assert!(text.contains("- Bring lunch"));
        assert!(text.contains("- Wear sneakers"));
    }

    #[test]
    fn only_matching_rules_filters_out_non_matching_email() -> anyhow::Result<()> {
        let raw = concat!(
            "From: Promo <deals@shop.example>\r\n",
            "Subject: 50% off sale!\r\n",
            "\r\n",
            "Buy now.\r\n"
        );
        let parsed =
            parse_rfc5322(raw.as_bytes(), false, 1024).context("expected parsed promo email")?;
        let cfg = ImapSourceConfig {
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules: vec![SenderRule {
                from_contains: "school-portal.example".to_string(),
                subject_contains: None,
                tags: vec!["school".to_string()],
            }],
            only_matching_rules: true,
            save_attachments: false,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: crate::store::SyncMode::Auto,
        };
        assert!(
            prepare_email_item(
                Uuid::now_v7(),
                "Gmail",
                "alice@example.com",
                "INBOX",
                &cfg,
                parsed
            )
            .is_none()
        );
        Ok(())
    }

    #[test]
    fn html_to_plain_text_handles_multibyte_utf8_in_skipped_blocks_and_self_closing_tags() {
        // Multi-byte Cyrillic and emoji positioned so `i + end_tag.len()` lands mid-codepoint.
        let html = concat!(
            "<html><head><!-- П --><meta title=\"Привет\"/></head>",
            "<style>/* \u{1F680} */ <div data-x=\"Прив\">body{color:red}</style>",
            "<script>var s = \"<Привет мир\"; var e = \"<\u{1F389}\";</script>",
            "<script src=\"https://example.com/tracker.js\" />",
            "<style type=\"text/css\"/>",
            "<body><p>Visible body after tags: Привет \u{1F680}</p></body></html>"
        );
        let text = html_to_plain_text(html);
        assert!(!text.contains("color:red"));
        assert!(!text.contains("tracker.js"));
        assert!(!text.contains("Привет мир"));
        assert!(text.contains("Visible body after tags: Привет \u{1F680}"));
    }

    #[test]
    fn strips_nul_bytes_and_rejects_nul_html_entities_and_control_only_subject()
    -> anyhow::Result<()> {
        let html = "<p>Before\0After &#0; &#x0; &#X00; &#65;</p>";
        let text = html_to_plain_text(html);
        assert!(!text.contains('\0'));
        assert!(text.contains("BeforeAfter"));
        assert!(text.contains('A'));

        let raw = concat!(
            "From: sender@example.com\r\n",
            "Subject: \x07\x08\x1f\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Hello\0World\r\n"
        );
        let parsed = parse_rfc5322(raw.as_bytes(), false, 1024)
            .context("expected parsed control-char email")?;
        assert_eq!(parsed.subject, "(No subject)");
        assert!(!parsed.body_text.contains('\0'));
        assert_eq!(parsed.body_text, "HelloWorld");
        Ok(())
    }

    #[test]
    fn parses_html_only_and_multipart_inline_media_bodies() -> anyhow::Result<()> {
        let html_only = concat!(
            "From: newsletter@example.com\r\n",
            "Subject: Weekly Update\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<html><head><style>.x{display:none}</style></head><body>",
            "<h2>Highlights</h2><p>First item &mdash; done.</p></body></html>\r\n"
        );
        let parsed_html = parse_rfc5322(html_only.as_bytes(), false, 1024)
            .context("expected parsed HTML email")?;
        assert!(parsed_html.body_text.contains("Highlights"));
        assert!(parsed_html.body_text.contains("First item"));
        assert!(!parsed_html.body_text.contains("display:none"));

        // Multipart/mixed where part 0 is inline media and text spans multiple parts around it.
        let inline_media = concat!(
            "From: apple-mail@example.com\r\n",
            "Subject: Photos and notes\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"MIX\"\r\n",
            "\r\n",
            "--MIX\r\n",
            "Content-Type: image/png\r\n",
            "Content-Disposition: inline\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "iVBORw0KGgo=\r\n",
            "--MIX\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "First paragraph after inline image.\r\n",
            "--MIX\r\n",
            "Content-Type: image/jpeg\r\n",
            "Content-Disposition: inline\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "/9j/4AAQ\r\n",
            "--MIX\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Second paragraph at the end.\r\n",
            "--MIX--\r\n"
        );
        let parsed_multi = parse_rfc5322(inline_media.as_bytes(), false, 1024)
            .context("expected parsed multipart email")?;
        assert!(
            parsed_multi
                .body_text
                .contains("First paragraph after inline image."),
            "got body: {:?}",
            parsed_multi.body_text
        );
        assert!(
            parsed_multi
                .body_text
                .contains("Second paragraph at the end."),
            "got body: {:?}",
            parsed_multi.body_text
        );
        Ok(())
    }

    #[test]
    fn external_key_fallback_and_distinct_for_close_uuidv7_sources() -> anyhow::Result<()> {
        let raw_no_mid = concat!(
            "From: alerts@bank.example\r\n",
            "Subject: Statement Ready\r\n",
            "Date: Fri, 11 Dec 2026 10:00:00 +0000\r\n",
            "\r\n",
            "Your monthly statement is ready.\r\n"
        );
        let parsed = parse_rfc5322(raw_no_mid.as_bytes(), false, 1024)
            .context("expected parsed email without Message-ID")?;
        assert!(parsed.message_id.is_none());

        // Two UUIDv7 source IDs created back-to-back share the top timestamp prefix.
        let src_a = Uuid::now_v7();
        let src_b = Uuid::now_v7();
        assert_ne!(src_a, src_b);

        let key_a1 = compute_external_key(src_a, &parsed);
        let key_a2 = compute_external_key(src_a, &parsed);
        let key_b = compute_external_key(src_b, &parsed);

        assert_eq!(key_a1, key_a2, "fallback key must be deterministic");
        assert_ne!(
            key_a1, key_b,
            "two UUIDv7 sources created milliseconds apart must not collide"
        );

        // Also check with Message-ID present
        let raw_with_mid = concat!(
            "From: alerts@bank.example\r\n",
            "Subject: Statement Ready\r\n",
            "Message-ID: <same-id@bank.example>\r\n",
            "\r\n",
            "Body.\r\n"
        );
        let parsed_mid = parse_rfc5322(raw_with_mid.as_bytes(), false, 1024)
            .context("expected parsed email with Message-ID")?;
        assert_ne!(
            compute_external_key(src_a, &parsed_mid),
            compute_external_key(src_b, &parsed_mid),
            "identical Message-ID across two UUIDv7 sources must yield distinct external_keys"
        );
        Ok(())
    }

    #[test]
    fn matches_subject_only_cyrillic_and_list_id_rules() -> anyhow::Result<()> {
        let base_cfg = |rules: Vec<SenderRule>| ImapSourceConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules: rules,
            only_matching_rules: true,
            save_attachments: false,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: crate::store::SyncMode::Auto,
        };

        // 1. Subject-only rule (`|invoice=finance`)
        let raw_subj = concat!(
            "From: billing@vendor.example\r\n",
            "Subject: Monthly INVOICE #42\r\n",
            "\r\n",
            "Amount due.\r\n"
        );
        let parsed_subj = parse_rfc5322(raw_subj.as_bytes(), false, 1024)
            .context("expected parsed subject email")?;
        let cfg_subj = base_cfg(vec![SenderRule {
            from_contains: String::new(),
            subject_contains: Some("invoice".to_string()),
            tags: vec!["finance".to_string()],
        }]);
        let item_subj = prepare_email_item(
            Uuid::now_v7(),
            "Work",
            "u@example.com",
            "INBOX",
            &cfg_subj,
            parsed_subj,
        )
        .context("subject-only rule should match")?;
        assert!(item_subj.tags.contains(&"finance".to_string()));

        // 2. Cyrillic case-insensitive sender + subject rule and Unicode tag
        let raw_cyr = concat!(
            "From: =?UTF-8?B?0KjQutC+0LvQsCDihJYx?= <news@school.ru>\r\n",
            "Subject: =?UTF-8?B?0KDQsNGB0L/QuNGB0LDQvdC40LUg0LfQsNC90Y/RgtC40Lk=?=\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Новое расписание.\r\n"
        );
        let parsed_cyr = parse_rfc5322(raw_cyr.as_bytes(), false, 1024)
            .context("expected parsed Cyrillic email")?;
        let cfg_cyr = base_cfg(vec![SenderRule {
            from_contains: "школа".to_string(),
            subject_contains: Some("расписание".to_string()),
            tags: vec!["Школа".to_string()],
        }]);
        let item_cyr = prepare_email_item(
            Uuid::now_v7(),
            "Mail",
            "u@example.ru",
            "INBOX",
            &cfg_cyr,
            parsed_cyr,
        )
        .context("Cyrillic rule should match case-insensitively")?;
        assert!(item_cyr.tags.contains(&"школа".to_string()));

        // 3. List-Id matching
        let raw_list = concat!(
            "From: mailer@noreply.example\r\n",
            "List-Id: \"PTA Announcements\" <pta-news.school.example>\r\n",
            "Subject: Bake Sale\r\n",
            "\r\n",
            "Join us Friday.\r\n"
        );
        let parsed_list = parse_rfc5322(raw_list.as_bytes(), false, 1024)
            .context("expected parsed List-Id email")?;
        assert!(parsed_list.list_id.is_some());
        let cfg_list = base_cfg(vec![SenderRule {
            from_contains: "pta-news.school.example".to_string(),
            subject_contains: None,
            tags: vec!["pta".to_string()],
        }]);
        let item_list = prepare_email_item(
            Uuid::now_v7(),
            "Personal",
            "u@example.com",
            "INBOX",
            &cfg_list,
            parsed_list,
        )
        .context("List-Id rule should match")?;
        assert!(item_list.tags.contains(&"pta".to_string()));

        // 4. Untrusted From display-name spoofing a trusted domain MUST NOT bypass domain rules.
        let raw_spoof = concat!(
            "From: \"school-portal.example\" <attacker@evil.example>\r\n",
            "Subject: Urgent action\r\n",
            "\r\n",
            "Phishing payload.\r\n"
        );
        let parsed_spoof = parse_rfc5322(raw_spoof.as_bytes(), false, 1024)
            .context("expected parsed spoof email")?;
        let cfg_spoof = base_cfg(vec![SenderRule {
            from_contains: "school-portal.example".to_string(),
            subject_contains: None,
            tags: vec!["school".to_string()],
        }]);
        assert!(
            prepare_email_item(
                Uuid::now_v7(),
                "Personal",
                "u@example.com",
                "INBOX",
                &cfg_spoof,
                parsed_spoof,
            )
            .is_none(),
            "display-name domain spoofing must not match domain rule"
        );
        Ok(())
    }

    #[test]
    fn html_to_plain_text_stays_linear_on_adversarial_unclosed_delimiters() {
        let lt_flood = "<".repeat(200_000);
        assert_eq!(html_to_plain_text(&lt_flood).len(), 200_000);

        let amp_flood = "&".repeat(200_000);
        assert_eq!(html_to_plain_text(&amp_flood).len(), 200_000);

        let comment_flood = format!("Hello {}", "<!-->".repeat(50_000));
        assert_eq!(html_to_plain_text(&comment_flood), "Hello");
    }

    #[test]
    fn filters_oversized_disallowed_and_excess_attachments_and_truncates_80k_body()
    -> anyhow::Result<()> {
        // 1. Disallowed attachment (plain text/exe) & oversized PDF rejected; valid small PDF kept
        // Valid PDF header "%PDF-1.4\n% test\n" = 16 bytes -> base64 "JVBERi0xLjQKJSB0ZXN0Cg=="
        let raw_att = concat!(
            "From: sender@example.com\r\n",
            "Subject: Attachments test\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"ATT\"\r\n",
            "\r\n",
            "--ATT\r\n",
            "Content-Type: text/plain\r\n",
            "\r\n",
            "See attachments.\r\n",
            "--ATT\r\n",
            "Content-Type: application/octet-stream; name=\"malware.exe\"\r\n",
            "Content-Disposition: attachment; filename=\"malware.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "TVqQAAMAAAA=\r\n",
            "--ATT\r\n",
            "Content-Type: application/pdf; name=\"valid.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"valid.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
            "--ATT--\r\n"
        );
        // With max_attachment_bytes = 10, the 16-byte PDF is oversized and skipped
        let parsed_small_cap = parse_rfc5322(raw_att.as_bytes(), true, 10)
            .context("expected parsed email with small cap")?;
        assert!(parsed_small_cap.attachments.is_empty());

        // With max_attachment_bytes = 1024, only valid.pdf passes sniff_mime; malware.exe is rejected
        let parsed_ok = parse_rfc5322(raw_att.as_bytes(), true, 1024)
            .context("expected parsed email with 1024 cap")?;
        assert_eq!(parsed_ok.attachments.len(), 1);
        assert_eq!(parsed_ok.attachments[0].filename, "valid.pdf");
        assert_eq!(parsed_ok.attachments[0].mime_type, "application/pdf");

        // 2. Cap at MAX_ATTACHMENTS_PER_EMAIL (10)
        let mut many = String::from(
            "From: a@example.com\r\nSubject: Many\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n",
        );
        for idx in 0..12 {
            many.push_str(&format!(
                "--M\r\nContent-Type: application/pdf; name=\"doc{idx}.pdf\"\r\nContent-Disposition: attachment; filename=\"doc{idx}.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKJSB0ZXN0Cg==\r\n"
            ));
        }
        many.push_str("--M--\r\n");
        let parsed_many = parse_rfc5322(many.as_bytes(), true, 1024)
            .context("expected parsed email with many attachments")?;
        assert_eq!(parsed_many.attachments.len(), MAX_ATTACHMENTS_PER_EMAIL);

        // 3. 80k body truncation
        let long_body = "x".repeat(90_000);
        let raw_long = format!(
            "From: a@example.com\r\nSubject: Huge Email\r\nContent-Type: text/plain\r\n\r\n{long_body}\r\n"
        );
        let parsed_long = parse_rfc5322(raw_long.as_bytes(), false, 1024)
            .context("expected parsed long email")?;
        let cfg = ImapSourceConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules: vec![],
            only_matching_rules: false,
            save_attachments: false,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: crate::store::SyncMode::Auto,
        };
        let item = prepare_email_item(
            Uuid::now_v7(),
            "Gmail",
            "a@example.com",
            "INBOX",
            &cfg,
            parsed_long,
        )
        .context("expected prepared long email item")?;
        assert!(item.body.ends_with("\n\n[... truncated ...]"));
        assert!(item.body.chars().count() <= MAX_BODY_CHARS);
        Ok(())
    }

    #[test]
    fn external_key_from_message_id_matches_full_parse_and_summary_reports_importable()
    -> anyhow::Result<()> {
        let raw_att = concat!(
            "From: Alice <alice@example.com>\r\n",
            "To: Bob <bob@example.com>\r\n",
            "Subject: Tax Docs\r\n",
            "Message-ID: <Tax-2026@Example.COM>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"ATT\"\r\n",
            "\r\n",
            "--ATT\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "Attached.\r\n",
            "--ATT\r\n",
            "Content-Type: application/octet-stream; name=\"tool.exe\"\r\n",
            "Content-Disposition: attachment; filename=\"tool.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "TVqQAAMAAAA=\r\n",
            "--ATT\r\n",
            "Content-Type: application/pdf; name=\"t4.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"t4.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
            "--ATT--\r\n"
        );
        let src_id = Uuid::now_v7();
        let (parsed, summaries) = parse_rfc5322_with_summary(raw_att.as_bytes(), false, 1024)
            .context("expected parsed email with summary")?;
        assert!(
            parsed.attachments.is_empty(),
            "save_attachments=false skips byte buffering"
        );
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].filename, "tool.exe");
        assert!(!summaries[0].importable);
        assert_eq!(summaries[1].filename, "t4.pdf");
        assert_eq!(summaries[1].mime_type, "application/pdf");
        assert!(summaries[1].importable);

        assert_eq!(
            compute_external_key_from_message_id(src_id, "<Tax-2026@Example.COM>")
                .context("expected external key for angle-bracketed Message-ID")?,
            compute_external_key(src_id, &parsed)
        );
        assert_eq!(
            compute_external_key_from_message_id(src_id, "tax-2026@example.com")
                .context("expected external key for bare Message-ID")?,
            compute_external_key(src_id, &parsed)
        );
        assert!(compute_external_key_from_message_id(src_id, "  <>  ").is_none());

        // Header-only preview matches Message-ID and multipart/mixed attachment detection
        let hdr_preview = parse_rfc5322_header_preview(raw_att.as_bytes());
        assert_eq!(hdr_preview.subject, "Tax Docs");
        assert_eq!(
            hdr_preview.message_id.as_deref(),
            Some("Tax-2026@Example.COM")
        );
        assert!(hdr_preview.has_attachments);

        // Two back-to-back UUIDv7 sources created in the same millisecond/65s window must
        // produce distinct full 32-hex source prefixes (no 8-hex UUIDv7 timestamp collision).
        let src_a = Uuid::now_v7();
        let src_b = Uuid::now_v7();
        assert_ne!(src_a, src_b);
        let key_a = compute_external_key_from_message_id(src_a, "<same@example.com>")
            .context("expected external key for src_a")?;
        let key_b = compute_external_key_from_message_id(src_b, "<same@example.com>")
            .context("expected external key for src_b")?;
        let prefix_a = key_a
            .split(':')
            .nth(1)
            .context("expected source prefix in key_a")?;
        let prefix_b = key_b
            .split(':')
            .nth(1)
            .context("expected source prefix in key_b")?;
        assert_eq!(prefix_a.len(), 32);
        assert_eq!(prefix_b.len(), 32);
        assert_eq!(prefix_a, src_a.simple().to_string());
        assert_eq!(prefix_b, src_b.simple().to_string());
        assert_ne!(prefix_a, prefix_b);
        assert_eq!(key_a.len(), 6 + 32 + 1 + 24);
        Ok(())
    }

    #[test]
    fn detects_inline_vs_regular_attachments_and_aligns_preview_and_selection_indices()
    -> anyhow::Result<()> {
        let raw = concat!(
            "From: Billing <billing@vendor.example>\r\n",
            "To: Alice <alice@example.com>\r\n",
            "Subject: Monthly Invoice\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"MIX\"\r\n",
            "\r\n",
            "--MIX\r\n",
            "Content-Type: multipart/related; boundary=\"REL\"\r\n",
            "\r\n",
            "--REL\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<p>See invoice.<img src=\"cid:logo@vendor.example\"></p>\r\n",
            "--REL\r\n",
            "Content-Type: image/png; name=\"logo.png\"\r\n",
            "Content-ID: <logo@vendor.example>\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "iVBORw0KGgo=\r\n",
            "--REL--\r\n",
            "--MIX\r\n",
            "Content-Type: application/octet-stream; name=\"script.exe\"\r\n",
            "Content-Disposition: attachment; filename=\"script.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "TVqQAAMAAAA=\r\n",
            "--MIX\r\n",
            "Content-Type: image/jpeg; name=\"sig.jpg\"\r\n",
            "Content-Disposition: inline; filename=\"sig.jpg\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "/9j/4AAQ\r\n",
            "--MIX\r\n",
            "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
            "--MIX\r\n",
            "Content-Type: application/pdf; name=\"scan-with-cid.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"scan-with-cid.pdf\"\r\n",
            "Content-ID: <scan@vendor.example>\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
            "--MIX\r\n",
            "Content-Type: image/png; name=\"badge.png\"\r\n",
            "Content-ID: <badge@vendor.example>\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "iVBORw0KGgo=\r\n",
            "--MIX\r\n",
            "Content-Type: application/pdf; name=\"plain.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
            "--MIX--\r\n"
        );

        let (preview_parsed, summaries) = parse_rfc5322_with_summary(raw.as_bytes(), false, 1024)
            .context("expected parsed preview email")?;
        assert!(preview_parsed.attachments.is_empty());
        assert_eq!(summaries.len(), 7);

        // 0: multipart/related cid logo without Content-Disposition -> inline
        assert_eq!(summaries[0].filename, "logo.png");
        assert!(summaries[0].importable);
        assert!(summaries[0].is_inline);

        // 1: disallowed .exe attachment -> not importable, not inline
        assert_eq!(summaries[1].filename, "script.exe");
        assert!(!summaries[1].importable);
        assert!(!summaries[1].is_inline);

        // 2: explicit Content-Disposition: inline -> inline
        assert_eq!(summaries[2].filename, "sig.jpg");
        assert!(summaries[2].importable);
        assert!(summaries[2].is_inline);

        // 3: regular Content-Disposition: attachment -> not inline
        assert_eq!(summaries[3].filename, "invoice.pdf");
        assert!(summaries[3].importable);
        assert!(!summaries[3].is_inline);

        // 4: explicit Content-Disposition: attachment with Content-ID -> not inline
        assert_eq!(summaries[4].filename, "scan-with-cid.pdf");
        assert!(summaries[4].importable);
        assert!(!summaries[4].is_inline);

        // 5: multipart/mixed part with Content-ID and no Content-Disposition -> inline
        assert_eq!(summaries[5].filename, "badge.png");
        assert!(summaries[5].importable);
        assert!(summaries[5].is_inline);

        // 6: multipart/mixed PDF without Content-Disposition or Content-ID -> regular (not inline)
        assert_eq!(summaries[6].filename, "plain.pdf");
        assert!(summaries[6].importable);
        assert!(!summaries[6].is_inline);

        // Selective import aligns 1:1 with preview summary indices (even past non-importable index 1)
        let (selected_parsed, _) = parse_rfc5322_with_selection(
            raw.as_bytes(),
            AttachmentSelection::Indices(&[1, 3, 6]),
            1024,
        )
        .map_err(|e| anyhow::anyhow!("unexpected selection parse error: {e:?}"))?;
        let names: Vec<&str> = selected_parsed
            .attachments
            .iter()
            .map(|a| a.filename.as_str())
            .collect();
        // Index 1 (script.exe) is still blocked by sniff_mime safety guard!
        assert_eq!(names, vec!["invoice.pdf", "plain.pdf"]);
        assert!(selected_parsed.attachments.iter().all(|a| !a.is_inline));

        // Selecting inline index 2 populates is_inline == true on EmailAttachment
        let (inline_selected, _) =
            parse_rfc5322_with_selection(raw.as_bytes(), AttachmentSelection::Indices(&[2]), 1024)
                .map_err(|e| anyhow::anyhow!("unexpected inline selection error: {e:?}"))?;
        assert_eq!(inline_selected.attachments.len(), 1);
        assert_eq!(inline_selected.attachments[0].filename, "sig.jpg");
        assert!(inline_selected.attachments[0].is_inline);

        // Out-of-range index returns InvalidAttachmentIndex
        let Err(err) =
            parse_rfc5322_with_selection(raw.as_bytes(), AttachmentSelection::Indices(&[7]), 1024)
        else {
            anyhow::bail!("index 7 must be out of range");
        };
        assert_eq!(
            err,
            ParseEmailWithSelectionError::InvalidAttachmentIndex { index: 7, count: 7 }
        );
        Ok(())
    }
}
