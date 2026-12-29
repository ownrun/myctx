use jiff::Timestamp;
use myctx_email::{EmailAttachment, ParsedEmail, clean_single_line};
use myctx_types::{DocumentTitle, ExternalKey, SourceUuid, Tag, ValidationError};
use sha2::{Digest as _, Sha256};

use super::EmailSource;
use super::thread::keys_of_message;
use crate::settings::{ImapSourceConfig, SenderRule};

// Part of the persisted fallback key format, independent of the displayed title.
pub const KEY_SUBJECT_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 80_000;

/// Ready-to-upsert document derived from a `ParsedEmail` and source config.
#[derive(Debug, Clone)]
pub struct PreparedEmailDocument {
    pub external_key: ExternalKey,
    /// The keys under which its messages can be saved already. See `keys_of_message`.
    pub saved_keys: Vec<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub attachments: Vec<EmailAttachment>,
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

/// Evaluate sender/subject rules and build the final Markdown document for `context.records`.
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
        saved_keys: keys_of_message(source.id, &parsed),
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
    let saved_keys = keys_of_message(source.id, &parsed);
    let title = title_override
        .map(DocumentTitle::into_inner)
        .unwrap_or(parsed.subject);

    Ok(PreparedEmailDocument {
        external_key,
        saved_keys,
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
