use std::collections::HashSet;
use std::ops::ControlFlow;

use jiff::Timestamp;
use myctx_email::{
    EmailAttachment, ParsedEmail, clean_single_line, normalize_message_id_token,
    normalize_thread_subject, short_sender_name, strip_subject_prefixes_preserve_case,
};
use myctx_types::{DocumentTitle, ExternalKey, ImapFolder, ImapUid, SourceUuid, ValidationError};
use sha2::{Digest as _, Sha256};

use super::EmailSource;
use super::document::{
    KEY_SUBJECT_CHARS, PreparedEmailDocument, append_address_meta_lines, append_attachments_line,
    append_source_meta_lines, compute_external_key, matching_rules, merge_email_tags,
};
use crate::settings::ImapSourceConfig;

const MAX_THREAD_BODY_CHARS: usize = 150_000;
pub const MAX_ATTACHMENTS_PER_THREAD: usize = 20;

fn whole_seconds(at: Timestamp) -> String {
    format!("{at:.0}")
}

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
    pub uid: ImapUid,
}

/// Compute a deterministic, source-bound thread identifier (`thread:<src32>:<hash24>`).
pub fn compute_thread_external_key(source_id: SourceUuid, root_seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(source_id.as_uuid().as_bytes());
    hasher.update(b"\0");
    hasher.update(b"thread:");
    hasher.update(root_seed.trim().to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..12]);
    let src_hex = source_id.as_uuid().simple();
    format!("thread:{src_hex}:{hash_hex}")
}

/// Derive a deterministic source-bound `thread_id` (`thread:<src32>:<hash24>`) for a
/// chronologically sorted (`oldest -> newest`) slice of thread members.
pub fn compute_thread_id_for_sorted_members(
    source_id: SourceUuid,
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
            let uid = first.map_or(0, |m| m.uid.get());
            format!("fallback:{subj}:{uid}")
        });
    compute_thread_external_key(source_id, &seed)
}

/// The import keys under which this message can be saved: its own, and the one of each conversation that its headers
/// name. `with_conversations` finds those that they do not name.
pub fn keys_of_message(source_id: SourceUuid, parsed: &ParsedEmail) -> Vec<String> {
    let own = compute_external_key(source_id, parsed);
    let ids = parsed
        .references
        .iter()
        .chain(&parsed.in_reply_to)
        .chain(&parsed.message_id)
        .filter_map(|id| normalize_message_id_token(id));
    ids.chain([own.clone()])
        .map(|seed| compute_thread_external_key(source_id, &seed))
        .chain([own])
        .collect()
}

/// Extract the covered individual member `external_key`s recorded in an imported thread
/// document's Markdown header (`- **Message-Keys:** ...`).
pub fn parse_thread_message_keys_from_header(header_snippet: &str) -> HashSet<String> {
    let mut seen = HashSet::new();
    header_snippet
        .lines()
        .find_map(|line| line.trim().strip_prefix("- **Message-Keys:**"))
        .into_iter()
        .flat_map(|rest| rest.split([',', ' ', '\t']))
        .map(|raw_token| raw_token.trim().trim_matches('`').trim())
        .filter(|token| token.starts_with("email:") && token.len() == 63 && seen.insert(*token))
        .take(64)
        .map(str::to_string)
        .collect()
}

/// Build a single `PreparedEmailThreadDocument` composing a chronological (`oldest -> newest`) email
/// chain into one clean Markdown document with deduplicated attachments (capped `<= 20`).
pub fn prepare_email_thread_document_for_import(
    source: EmailSource<'_>,
    config: &ImapSourceConfig,
    messages_oldest_first: Vec<(ImapFolder, ImapUid, ParsedEmail)>,
    title_override: Option<DocumentTitle>,
    extra_tags: &[String],
) -> Result<PreparedEmailThreadDocument, ValidationError> {
    let rules = messages_oldest_first
        .iter()
        .flat_map(|(_, _, parsed)| matching_rules(config, parsed));
    let tags = merge_email_tags(config, rules, extra_tags)?;

    let member_external_keys: Vec<String> = messages_oldest_first
        .iter()
        .map(|(_, _, parsed)| compute_external_key(source.id, parsed))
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
    let thread_external_key = compute_thread_id_for_sorted_members(source.id, &id_members);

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
    let mut seen_checksums = HashSet::new();
    let deduped_attachments: Vec<_> = messages_oldest_first
        .iter()
        .flat_map(|(_, _, parsed)| &parsed.attachments)
        .filter(|att| seen_checksums.insert(hex::encode(Sha256::digest(&att.bytes))))
        .take(MAX_ATTACHMENTS_PER_THREAD)
        .cloned()
        .collect();

    let starts_on = messages_oldest_first
        .iter()
        .rev()
        .find_map(|(_, _, p)| p.date);
    let message_count = messages_oldest_first.len();
    let body = format_email_thread_markdown(
        source,
        &title,
        &thread_external_key,
        &member_external_keys,
        &deduped_attachments,
        &messages_oldest_first,
    );

    Ok(PreparedEmailThreadDocument {
        document: PreparedEmailDocument {
            external_key: ExternalKey::try_new(thread_external_key)?,
            saved_keys: messages_oldest_first
                .iter()
                .flat_map(|(_, _, parsed)| keys_of_message(source.id, parsed))
                .collect(),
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

fn format_email_thread_markdown(
    source: EmailSource<'_>,
    title: &str,
    thread_external_key: &str,
    member_external_keys: &[String],
    deduped_attachments: &[EmailAttachment],
    messages_oldest_first: &[(ImapFolder, ImapUid, ParsedEmail)],
) -> String {
    let mut out = String::new();
    let count = messages_oldest_first.len();
    let mut participants = Vec::new();
    let mut seen_participants = HashSet::new();
    let mut folders = Vec::new();
    let mut seen_folders = HashSet::new();

    messages_oldest_first
        .iter()
        .for_each(|(folder, _, parsed)| {
            let sender = short_sender_name(&parsed.from_display);
            if seen_participants.insert(sender.to_lowercase()) && participants.len() < 25 {
                participants.push(sender);
            }
            if seen_folders.insert(folder) {
                folders.push(folder.as_str());
            }
        });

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
    append_source_meta_lines(&mut out, source, &folders_str);
    let earliest_date = messages_oldest_first.iter().find_map(|(_, _, p)| p.date);
    let latest_date = messages_oldest_first
        .iter()
        .rev()
        .find_map(|(_, _, p)| p.date);
    match (earliest_date, latest_date) {
        (Some(e), Some(l)) if e != l => {
            out.push_str(&format!(
                "- **Messages:** {count} ({} to {})\n",
                whole_seconds(e),
                whole_seconds(l)
            ));
        }
        (Some(d), _) | (_, Some(d)) => {
            out.push_str(&format!("- **Messages:** {count} ({})\n", whole_seconds(d)));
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
    let truncated = messages_oldest_first
        .iter()
        .enumerate()
        .try_for_each(|(idx, (_, _, parsed))| {
            let sender = short_sender_name(&parsed.from_display);
            let date_label = parsed
                .date
                .map(|dt| dt.strftime("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_else(|| "Unknown date".to_string());

            let mut section = String::new();
            section.push_str("\n---\n\n");
            section.push_str(&format!("## {sender} ({date_label})\n\n"));
            append_address_meta_lines(&mut section, parsed);
            if let Some(dt) = parsed.date {
                section.push_str(&format!("- **Date:** {}\n", whole_seconds(dt)));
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
                return ControlFlow::Break(());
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
            ControlFlow::Continue(())
        })
        .is_break();
    if truncated {
        out.push_str("\n\n[... remaining thread messages truncated ...]");
    }

    out
}
