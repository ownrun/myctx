use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use jiff::Timestamp;
use myctx_connector_api::{Draft, DraftFile};
use myctx_email::{MessageId, clean_single_line};
use myctx_types::{
    ConnectedAccountUuid, DocumentTitle, ExternalKey, ImapFolder, MailSettings, ValidationError,
};
use serde_json::Map;
use sha2::{Digest as _, Sha256};

use crate::email::EmailSource;
use crate::email::document::{
    KEY_SUBJECT_CHARS, MAX_IN_REPLY_TO, MAX_REFERENCES, append_address_meta_lines,
    append_attachments_line, append_source_meta_lines, compute_external_key, draft_file,
    draft_message, matching_rules, merge_email_tags,
};
use crate::email::mail::{Mail, shown_id};
use crate::place::ImapUid;

const MAX_THREAD_BODY_CHARS: usize = 150_000;
pub const MAX_ATTACHMENTS_PER_THREAD: usize = 20;

/// The form in which two message IDs are compared. It is a part of the format of the keys.
pub fn normalize_message_id_token(raw: &str) -> Option<String> {
    let cleaned = clean_single_line(raw, 256);
    let stripped = cleaned.trim().trim_matches(|c| c == '<' || c == '>').trim();
    (!stripped.is_empty()).then(|| stripped.to_lowercase())
}

/// Strip leading reply/forward prefixes (`Re:`, `Fwd:`, `Fw:`, `Aw:`, `Sv:`, with optional
/// `[N]`/`(N)` counters) and `[tag]` list prefixes while preserving original casing.
/// Returns `(stripped_subject, had_reply_or_forward_prefix)`.
pub fn strip_subject_prefixes_preserve_case(subject: &str) -> (String, bool) {
    let cleaned = clean_single_line(subject, DocumentTitle::MAX_CHARS);
    let (rest, had_reply_or_fwd) = std::iter::successors(
        Some((cleaned.as_str(), false)),
        |&(rest, had_reply_or_fwd)| {
            let (rest, reply_or_fwd) = strip_subject_prefix(rest)?;
            Some((rest, had_reply_or_fwd || reply_or_fwd))
        },
    )
    .last()
    .unwrap_or((cleaned.as_str(), false));

    (rest.trim().to_string(), had_reply_or_fwd)
}

/// Strip one leading prefix. Returns the rest and whether it was a reply or forward prefix.
fn strip_subject_prefix(subject: &str) -> Option<(&str, bool)> {
    let rest = subject.trim_start();

    // Strip leading `[list-tag]` prefix when followed by a closing `]`.
    if let Some(after_open) = rest.strip_prefix('[')
        && let Some(close_idx) = after_open.find(']')
        && close_idx > 0
        && !after_open[..close_idx].contains('[')
    {
        return Some((&after_open[close_idx + 1..], false));
    }

    // Strip leading `Re:`, `Fwd:`, `Fw:`, `Aw:`, `Sv:` (case-insensitive, optional `[2]`/`(2)`).
    let after_colon = ["fwd", "fw", "re", "aw", "sv"]
        .into_iter()
        .find_map(|prefix| {
            let (head, mut after) = rest.split_at_checked(prefix.len())?;
            if !head.eq_ignore_ascii_case(prefix) {
                return None;
            }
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
            after.trim_start().strip_prefix(':')
        })?;
    Some((after_colon, true))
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

fn whole_seconds(at: Timestamp) -> String {
    format!("{at:.0}")
}

/// Minimal threading metadata needed to derive a deterministic connected-account-bound `thread_id`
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

/// Compute a deterministic, connected-account-bound thread identifier (`thread:<src32>:<hash24>`).
pub fn compute_thread_external_key(
    connected_account_id: ConnectedAccountUuid,
    root_seed: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(connected_account_id.as_uuid().as_bytes());
    hasher.update(b"\0");
    hasher.update(b"thread:");
    hasher.update(root_seed.trim().to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..12]);
    let src_hex = connected_account_id.as_uuid().simple();
    format!("thread:{src_hex}:{hash_hex}")
}

/// Derive a deterministic connected-account-bound `thread_id` (`thread:<src32>:<hash24>`) for a
/// chronologically sorted (`oldest -> newest`) slice of thread members.
pub fn compute_thread_id_for_sorted_members(
    connected_account_id: ConnectedAccountUuid,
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
    compute_thread_external_key(connected_account_id, &seed)
}

/// The import keys under which this message can be saved: its own, and the one of each conversation that its headers
/// name.
pub fn keys_of_message(connected_account_id: ConnectedAccountUuid, parsed: &Mail) -> Vec<String> {
    let own = compute_external_key(connected_account_id, parsed);
    let head = &parsed.head;
    let ids = (head.references.iter().take(MAX_REFERENCES))
        .chain(head.in_reply_to.iter().take(MAX_IN_REPLY_TO))
        .map(String::as_str)
        .chain(head.message_id.as_ref().map(MessageId::as_ref))
        .filter_map(normalize_message_id_token);
    ids.chain([own.clone()])
        .map(|seed| compute_thread_external_key(connected_account_id, &seed))
        .chain([own])
        .collect()
}

/// Build one document composing a chronological (`oldest -> newest`) email
/// chain into one clean Markdown document with deduplicated attachments (capped `<= 20`).
pub fn prepare_email_thread_document_for_import(
    source: EmailSource<'_>,
    config: &MailSettings,
    messages_oldest_first: Vec<(ImapFolder, ImapUid, Mail)>,
    title_override: Option<DocumentTitle>,
    extra_tags: &[String],
) -> Result<Draft<'static>, ValidationError> {
    let rules = messages_oldest_first
        .iter()
        .flat_map(|(_, _, parsed)| matching_rules(config, parsed));
    let tags = merge_email_tags(config, rules, extra_tags)?;

    let messages = messages_oldest_first
        .iter()
        .map(|(_, _, parsed)| {
            let key = ExternalKey::try_new(compute_external_key(source.id, parsed))?;
            Ok(draft_message(key, parsed))
        })
        .collect::<Result<Vec<_>, ValidationError>>()?;

    let id_members: Vec<ThreadIdMember<'_>> = messages_oldest_first
        .iter()
        .zip(&messages)
        .map(|((_, uid, parsed), message)| ThreadIdMember {
            message_id: parsed.head.message_id.as_ref().map(MessageId::as_ref),
            in_reply_to: parsed.head.in_reply_to.first().map(String::as_str),
            references: &parsed.head.references,
            external_key: Some(message.key.as_str()),
            subject: &parsed.head.raw_subject,
            uid: *uid,
        })
        .collect();
    let thread_external_key = compute_thread_id_for_sorted_members(source.id, &id_members);

    let default_title = messages_oldest_first
        .last()
        .or_else(|| messages_oldest_first.first())
        .map(|(_, _, p)| {
            let stripped = strip_subject_prefixes_preserve_case(&p.head.subject).0;
            if stripped.is_empty() {
                p.head.subject.clone()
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

    // The same file can come with several messages. It is saved once, and at most 20 are.
    let mut seen_checksums: HashMap<[u8; 32], usize> = HashMap::new();
    let mut deduped_attachments: Vec<DraftFile<'static>> = Vec::new();
    messages_oldest_first
        .iter()
        .enumerate()
        .flat_map(|(message, (_, _, parsed))| {
            parsed.attachments.iter().map(move |att| (message, att))
        })
        .for_each(
            |(message, att)| match seen_checksums.entry(Sha256::digest(&att.bytes).into()) {
                Entry::Occupied(seen) => {
                    if let Some(file) = deduped_attachments.get_mut(*seen.get()) {
                        file.messages.push(message);
                    }
                }
                Entry::Vacant(new) => {
                    if deduped_attachments.len() < MAX_ATTACHMENTS_PER_THREAD {
                        new.insert(deduped_attachments.len());
                        deduped_attachments.push(draft_file(vec![message], att.clone()));
                    }
                }
            },
        );

    let starts_on = messages_oldest_first
        .iter()
        .rev()
        .find_map(|(_, _, p)| p.head.date);
    let body = format_email_thread_markdown(
        source,
        &title,
        deduped_attachments.len(),
        &messages_oldest_first,
    );

    Ok(Draft {
        external_key: ExternalKey::try_new(thread_external_key)?,
        label: "email thread",
        messages,
        is_conversation: true,
        saved_keys: messages_oldest_first
            .iter()
            .flat_map(|(_, _, parsed)| keys_of_message(source.id, parsed))
            .collect(),
        external_uri: None,
        title,
        body,
        tags,
        starts_on,
        files: deduped_attachments,
        noted: Map::from_iter([("kind".to_owned(), "email_thread".into())]),
    })
}

fn format_email_thread_markdown(
    source: EmailSource<'_>,
    title: &str,
    file_count: usize,
    messages_oldest_first: &[(ImapFolder, ImapUid, Mail)],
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
            let sender = short_sender_name(&parsed.head.from_display);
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
    let earliest_date = messages_oldest_first
        .iter()
        .find_map(|(_, _, p)| p.head.date);
    let latest_date = messages_oldest_first
        .iter()
        .rev()
        .find_map(|(_, _, p)| p.head.date);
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
    append_attachments_line(&mut out, file_count);

    let mut used_chars = out.chars().count();
    let truncated = messages_oldest_first
        .iter()
        .enumerate()
        .try_for_each(|(idx, (_, _, parsed))| {
            let sender = short_sender_name(&parsed.head.from_display);
            let date_label = parsed
                .head
                .date
                .map(|dt| dt.strftime("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_else(|| "Unknown date".to_string());

            let mut section = String::new();
            section.push_str("\n---\n\n");
            section.push_str(&format!("## {sender} ({date_label})\n\n"));
            append_address_meta_lines(&mut section, &parsed.head);
            if let Some(dt) = parsed.head.date {
                section.push_str(&format!("- **Date:** {}\n", whole_seconds(dt)));
            }
            section.push_str(&format!("- **Subject:** {}\n", parsed.head.subject));
            if let Some(ref mid) = parsed.head.message_id {
                section.push_str(&format!(
                    "- **Message-ID:** `<{}>`\n",
                    shown_id(mid.as_ref())
                ));
            }
            append_attachments_line(&mut section, parsed.attachments.len());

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_thread_subject_strips_reply_forward_and_list_prefixes() {
        assert_eq!(
            normalize_thread_subject("Re: Annual Pediatric Well-Visit"),
            "annual pediatric well-visit"
        );
        assert_eq!(
            normalize_thread_subject("RE: Fwd: [School-List] Re:  Field   Trip  "),
            "field trip"
        );
        assert_eq!(
            normalize_thread_subject("AW: SV: Fw: Re[2]: Tax Return 2025"),
            "tax return 2025"
        );
        assert_eq!(
            normalize_thread_subject("[Family] [2026] Summer Trip"),
            "summer trip"
        );
        // Must NOT strip regular words starting with re/fw/aw/sv when not followed by ':'.
        assert_eq!(
            normalize_thread_subject("Receipt for your order"),
            "receipt for your order"
        );
        assert_eq!(
            normalize_thread_subject("Awning quote estimate"),
            "awning quote estimate"
        );
        assert!(subject_has_reply_or_forward_prefix(
            "[School] Re: Permission Slip"
        ));
        assert!(subject_has_reply_or_forward_prefix("Fwd: Flight details"));
        assert!(!subject_has_reply_or_forward_prefix(
            "[School] Permission Slip"
        ));
        assert!(!subject_has_reply_or_forward_prefix(
            "Receipt for your order"
        ));

        assert_eq!(
            short_sender_name("Dr. Elena Rossi <elena@clinic.example>"),
            "Dr. Elena Rossi"
        );
        assert_eq!(short_sender_name("\"Lee M.\" <lee@example.com>"), "Lee M.");
        assert_eq!(
            short_sender_name("<alice@example.com>"),
            "alice@example.com"
        );
        assert_eq!(short_sender_name("alice@example.com"), "alice@example.com");
    }
}
