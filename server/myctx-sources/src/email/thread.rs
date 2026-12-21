use std::collections::{BTreeSet, HashSet};

use chrono::SecondsFormat;
use myctx_types::validated::{DocumentTitle, ValidationError};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::html::clean_single_line;
use super::parse::{
    EmailAttachment, KEY_SUBJECT_CHARS, ParsedEmail, PreparedEmailDocument,
    append_address_meta_lines, append_attachments_line, append_source_meta_lines,
    compute_external_key, matching_rules, merge_email_tags,
};
use crate::store::ImapSourceConfig;

const MAX_THREAD_BODY_CHARS: usize = 150_000;
pub const MAX_ATTACHMENTS_PER_THREAD: usize = 20;

/// Ready-to-upsert document composed from a chronological thread of `ParsedEmail` messages.
#[derive(Debug, Clone)]
pub struct PreparedEmailThreadDocument {
    pub document: PreparedEmailDocument,
    pub member_external_keys: Vec<String>,
    pub message_count: usize,
}

/// Minimal threading metadata needed to derive a deterministic source-bound `thread_id`
/// identically from either IMAP header previews or full parsed RFC 5322 messages.
#[derive(Debug, Clone, Copy)]
pub struct ThreadIdMember<'a> {
    pub message_id: Option<&'a str>,
    pub in_reply_to: Option<&'a str>,
    pub references: &'a [String],
    pub external_key: Option<&'a str>,
    pub subject: &'a str,
    pub uid: u32,
}

/// Normalize an RFC 5322 `Message-ID` / `In-Reply-To` / `References` token:
/// remove control chars, trim whitespace & angle brackets, and lowercase.
pub fn normalize_message_id_token(raw: &str) -> Option<String> {
    let cleaned = clean_single_line(raw, 256);
    let stripped = cleaned.trim().trim_matches(|c| c == '<' || c == '>').trim();
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_lowercase())
    }
}

pub fn collect_normalized_message_ids<I, S>(iter: I, cap: usize) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in iter {
        for token in raw.as_ref().split_whitespace() {
            if let Some(norm) = normalize_message_id_token(token)
                && seen.insert(norm.clone())
            {
                out.push(norm);
                if out.len() >= cap {
                    return out;
                }
            }
        }
    }
    out
}

/// Strip leading reply/forward prefixes (`Re:`, `Fwd:`, `Fw:`, `Aw:`, `Sv:`, with optional
/// `[N]`/`(N)` counters) and `[tag]` list prefixes while preserving original casing.
/// Returns `(stripped_subject, had_reply_or_forward_prefix)`.
fn strip_subject_prefixes_preserve_case(subject: &str) -> (String, bool) {
    let cleaned = clean_single_line(subject, DocumentTitle::MAX_CHARS);
    let mut rest = cleaned.as_str();
    let mut had_reply_or_fwd = false;

    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }

        // Strip leading `[list-tag]` prefix when followed by a closing `]`.
        if let Some(after_open) = rest.strip_prefix('[')
            && let Some(close_idx) = after_open.find(']')
            && close_idx > 0
            && !after_open[..close_idx].contains('[')
        {
            rest = &after_open[close_idx + 1..];
            continue;
        }

        // Strip leading `Re:`, `Fwd:`, `Fw:`, `Aw:`, `Sv:` (case-insensitive, optional `[2]`/`(2)`).
        let mut stripped_prefix = false;
        for prefix in ["fwd", "fw", "re", "aw", "sv"] {
            if rest.len() > prefix.len()
                && rest.is_char_boundary(prefix.len())
                && rest[..prefix.len()].eq_ignore_ascii_case(prefix)
            {
                let mut after = &rest[prefix.len()..];
                if let Some(after_br) = after.strip_prefix('[')
                    && let Some(close_idx) = after_br.find(']')
                    && close_idx > 0
                    && after_br[..close_idx].bytes().all(|b| b.is_ascii_digit())
                {
                    after = &after_br[close_idx + 1..];
                } else if let Some(after_par) = after.strip_prefix('(')
                    && let Some(close_idx) = after_par.find(')')
                    && close_idx > 0
                    && after_par[..close_idx].bytes().all(|b| b.is_ascii_digit())
                {
                    after = &after_par[close_idx + 1..];
                }
                let after_ws = after.trim_start();
                if let Some(after_colon) = after_ws.strip_prefix(':') {
                    had_reply_or_fwd = true;
                    rest = after_colon;
                    stripped_prefix = true;
                    break;
                }
            }
        }
        if !stripped_prefix {
            break;
        }
    }

    (rest.trim().to_string(), had_reply_or_fwd)
}

/// Iteratively strip leading `Re:`, `Fwd:`, `Fw:`, `Aw:`, `Sv:`, and `[tag]` list prefixes,
/// collapse internal whitespace, trim, and lowercase for deterministic thread fallback matching.
pub fn normalize_thread_subject(subject: &str) -> String {
    strip_subject_prefixes_preserve_case(subject)
        .0
        .to_lowercase()
}

/// Returns `true` if `subject` contains a leading reply/forward prefix (`Re:`, `Fwd:`, `Fw:`,
/// `Aw:`, `Sv:`, optionally preceded by `[tag]` prefixes).
pub fn subject_has_reply_or_forward_prefix(subject: &str) -> bool {
    strip_subject_prefixes_preserve_case(subject).1
}

/// Extract a concise sender display label from an RFC 5322 `From` string
/// (e.g. `"Dr. Elena Rossi <elena@clinic.example>"` -> `"Dr. Elena Rossi"`).
pub fn short_sender_name(from: &str) -> String {
    let cleaned = clean_single_line(from, 160);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "Unknown".to_string();
    }
    if let Some(lt_idx) = trimmed.find('<') {
        let before = trimmed[..lt_idx]
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .trim();
        if !before.is_empty() {
            return before.to_string();
        }
        let after = &trimmed[lt_idx + 1..];
        if let Some(gt_idx) = after.find('>') {
            let addr = after[..gt_idx].trim();
            if !addr.is_empty() {
                return addr.to_string();
            }
        }
    }
    trimmed.to_string()
}

/// Compute a deterministic, source-bound thread identifier (`thread:<src32>:<hash24>`).
pub fn compute_thread_external_key(source_id: Uuid, root_seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(source_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(b"thread:");
    hasher.update(root_seed.trim().to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..12]);
    let src_hex = source_id.simple();
    format!("thread:{src_hex}:{hash_hex}")
}

/// Derive a deterministic source-bound `thread_id` (`thread:<src32>:<hash24>`) for a
/// chronologically sorted (`oldest -> newest`) slice of thread members.
pub fn compute_thread_id_for_sorted_members(
    source_id: Uuid,
    members_oldest_first: &[ThreadIdMember<'_>],
) -> String {
    let seed = members_oldest_first
        .first()
        .and_then(|first| {
            first
                .references
                .iter()
                .find_map(|r| normalize_message_id_token(r))
                .or_else(|| first.in_reply_to.and_then(normalize_message_id_token))
                .or_else(|| first.message_id.and_then(normalize_message_id_token))
        })
        .or_else(|| {
            members_oldest_first.iter().find_map(|m| {
                m.references
                    .iter()
                    .find_map(|r| normalize_message_id_token(r))
            })
        })
        .or_else(|| {
            members_oldest_first
                .iter()
                .find_map(|m| m.message_id.and_then(normalize_message_id_token))
        })
        .or_else(|| {
            members_oldest_first
                .first()
                .and_then(|m| m.external_key.map(str::to_string))
        })
        .unwrap_or_else(|| {
            let first = members_oldest_first.first();
            let subj = first
                .map(|m| normalize_thread_subject(&clean_single_line(m.subject, KEY_SUBJECT_CHARS)))
                .unwrap_or_default();
            let uid = first.map(|m| m.uid).unwrap_or(0);
            format!("fallback:{subj}:{uid}")
        });
    compute_thread_external_key(source_id, &seed)
}

/// Extract the covered individual member `external_key`s recorded in an imported thread
/// document's Markdown header (`- **Message-Keys:** ...`).
pub fn parse_thread_message_keys_from_header(header_snippet: &str) -> HashSet<String> {
    let mut keys = HashSet::new();
    for line in header_snippet.lines() {
        let Some(rest) = line.trim().strip_prefix("- **Message-Keys:**") else {
            continue;
        };
        for raw_token in rest.split([',', ' ', '\t']) {
            let token = raw_token.trim().trim_matches('`').trim();
            if token.starts_with("email:") && token.len() == 63 {
                keys.insert(token.to_string());
                if keys.len() >= 64 {
                    return keys;
                }
            }
        }
        break;
    }
    keys
}

/// Build a single `PreparedEmailThreadDocument` composing a chronological (`oldest -> newest`) email
/// chain into one clean Markdown document with deduplicated attachments (capped `<= 20`).
pub fn prepare_email_thread_document_for_import(
    source_id: Uuid,
    source_name: &str,
    account_username: &str,
    config: &ImapSourceConfig,
    messages_oldest_first: Vec<(String, u32, ParsedEmail)>,
    title_override: Option<DocumentTitle>,
    extra_tags: &[String],
) -> Result<PreparedEmailThreadDocument, ValidationError> {
    let rules = messages_oldest_first
        .iter()
        .flat_map(|(_, _, parsed)| matching_rules(config, parsed));
    let tags = merge_email_tags(config, rules, extra_tags)?;

    let member_external_keys: Vec<String> = messages_oldest_first
        .iter()
        .map(|(_, _, parsed)| compute_external_key(source_id, parsed))
        .collect();

    let id_members: Vec<ThreadIdMember<'_>> = messages_oldest_first
        .iter()
        .zip(member_external_keys.iter())
        .map(|((_, uid, parsed), ek)| ThreadIdMember {
            message_id: parsed.message_id.as_deref(),
            in_reply_to: parsed.in_reply_to.first().map(String::as_str),
            references: &parsed.references,
            external_key: Some(ek.as_str()),
            subject: &parsed.subject,
            uid: *uid,
        })
        .collect();
    let thread_external_key = compute_thread_id_for_sorted_members(source_id, &id_members);

    let mut participants = Vec::new();
    let mut seen_participants = HashSet::new();
    let mut folders = Vec::new();
    let mut seen_folders = HashSet::new();

    for (folder, _, parsed) in &messages_oldest_first {
        let sender = short_sender_name(&parsed.from_display);
        if seen_participants.insert(sender.to_lowercase()) && participants.len() < 25 {
            participants.push(sender);
        }
        if seen_folders.insert(folder.clone()) {
            folders.push(folder.clone());
        }
    }

    let default_title = messages_oldest_first
        .last()
        .or_else(|| messages_oldest_first.first())
        .map(|(_, _, p)| {
            let stripped = strip_subject_prefixes_preserve_case(&p.subject).0;
            if stripped.is_empty() {
                p.subject.clone()
            } else {
                stripped
            }
        })
        .unwrap_or_else(|| "(No subject)".to_string());

    let title = match title_override {
        Some(title) => title,
        None => DocumentTitle::try_truncated(default_title)?,
    }
    .into_inner();

    // Deduplicate safe attachments across replies by SHA-256 checksum, capped at <= 20 total.
    let mut deduped_attachments = Vec::new();
    let mut seen_checksums = HashSet::new();
    for (_, _, parsed) in &messages_oldest_first {
        for att in &parsed.attachments {
            if deduped_attachments.len() >= MAX_ATTACHMENTS_PER_THREAD {
                break;
            }
            let checksum = hex::encode(Sha256::digest(&att.bytes));
            if seen_checksums.insert(checksum) {
                deduped_attachments.push(att.clone());
            }
        }
        if deduped_attachments.len() >= MAX_ATTACHMENTS_PER_THREAD {
            break;
        }
    }

    let starts_on = messages_oldest_first
        .iter()
        .rev()
        .find_map(|(_, _, p)| p.date);
    let message_count = messages_oldest_first.len();
    let body = format_email_thread_markdown(
        source_id,
        source_name,
        account_username,
        &folders,
        &title,
        &thread_external_key,
        &participants,
        &member_external_keys,
        &deduped_attachments,
        &messages_oldest_first,
    );

    Ok(PreparedEmailThreadDocument {
        document: PreparedEmailDocument {
            external_key: thread_external_key,
            title,
            body,
            tags,
            starts_on,
            attachments: deduped_attachments,
        },
        member_external_keys,
        message_count,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "Borrow the thread fields and message list without copying them into a second model"
)]
fn format_email_thread_markdown(
    source_id: Uuid,
    source_name: &str,
    account_username: &str,
    folders: &[String],
    title: &str,
    thread_external_key: &str,
    participants: &[String],
    member_external_keys: &[String],
    deduped_attachments: &[EmailAttachment],
    messages_oldest_first: &[(String, u32, ParsedEmail)],
) -> String {
    let mut out = String::new();
    let count = messages_oldest_first.len();
    let participants_line = if participants.is_empty() {
        "Unknown".to_string()
    } else {
        participants.join(", ")
    };
    let msg_word = if count == 1 { "message" } else { "messages" };
    out.push_str(&format!(
        "Email thread ({count} {msg_word}) between {participants_line} - {title}\n\n"
    ));

    let folders_str = if folders.is_empty() {
        "INBOX".to_string()
    } else {
        folders.join(", ")
    };
    append_source_meta_lines(
        &mut out,
        source_id,
        source_name,
        account_username,
        &folders_str,
    );
    let earliest_date = messages_oldest_first.iter().find_map(|(_, _, p)| p.date);
    let latest_date = messages_oldest_first
        .iter()
        .rev()
        .find_map(|(_, _, p)| p.date);
    match (earliest_date, latest_date) {
        (Some(e), Some(l)) if e != l => {
            out.push_str(&format!(
                "- **Messages:** {count} ({} to {})\n",
                e.to_rfc3339_opts(SecondsFormat::Secs, true),
                l.to_rfc3339_opts(SecondsFormat::Secs, true)
            ));
        }
        (Some(d), _) | (_, Some(d)) => {
            out.push_str(&format!(
                "- **Messages:** {count} ({})\n",
                d.to_rfc3339_opts(SecondsFormat::Secs, true)
            ));
        }
        (None, None) => {
            out.push_str(&format!("- **Messages:** {count}\n"));
        }
    }
    out.push_str(&format!("- **Participants:** {participants_line}\n"));
    out.push_str(&format!("- **Thread-ID:** `{thread_external_key}`\n"));
    if !member_external_keys.is_empty() {
        let formatted_keys: Vec<String> = member_external_keys
            .iter()
            .map(|k| format!("`{k}`"))
            .collect();
        out.push_str(&format!(
            "- **Message-Keys:** {}\n",
            formatted_keys.join(", ")
        ));
    }
    append_attachments_line(&mut out, deduped_attachments);

    let mut used_chars = out.chars().count();
    for (idx, (_, _, parsed)) in messages_oldest_first.iter().enumerate() {
        let sender = short_sender_name(&parsed.from_display);
        let date_label = parsed
            .date
            .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_else(|| "Unknown date".to_string());

        let mut section = String::new();
        section.push_str("\n---\n\n");
        section.push_str(&format!("## {sender} ({date_label})\n\n"));
        append_address_meta_lines(&mut section, parsed);
        if let Some(dt) = parsed.date {
            section.push_str(&format!(
                "- **Date:** {}\n",
                dt.to_rfc3339_opts(SecondsFormat::Secs, true)
            ));
        }
        section.push_str(&format!("- **Subject:** {}\n", parsed.subject));
        if let Some(ref mid) = parsed.message_id {
            section.push_str(&format!(
                "- **Message-ID:** `<{}>`\n",
                clean_single_line(mid, 180)
            ));
        }
        append_attachments_line(&mut section, &parsed.attachments);

        let section_header_chars = section.chars().count();
        if used_chars.saturating_add(section_header_chars) >= MAX_THREAD_BODY_CHARS {
            out.push_str("\n\n[... remaining thread messages truncated ...]");
            break;
        }
        out.push_str(&section);
        used_chars = used_chars.saturating_add(section_header_chars);

        let trimmed_body = parsed.body_text.trim();
        if !trimmed_body.is_empty() {
            let remaining_messages = count.saturating_sub(idx);
            let remaining_budget = MAX_THREAD_BODY_CHARS.saturating_sub(used_chars);
            // Reserve space so earlier huge messages cannot crowd out later replies.
            let per_msg_budget = (remaining_budget / remaining_messages.max(1)).max(2_000);
            let allowed = remaining_budget.min(per_msg_budget);
            out.push('\n');
            used_chars = used_chars.saturating_add(1);
            let body_chars = trimmed_body.chars().count();
            if body_chars > allowed {
                let take = allowed.saturating_sub(32);
                let truncated: String = trimmed_body.chars().take(take).collect();
                out.push_str(&truncated);
                out.push_str("\n\n[... truncated ...]");
                used_chars = used_chars.saturating_add(take + 21);
            } else {
                out.push_str(trimmed_body);
                used_chars = used_chars.saturating_add(body_chars);
            }
            out.push('\n');
            used_chars = used_chars.saturating_add(1);
        }
    }

    out
}
