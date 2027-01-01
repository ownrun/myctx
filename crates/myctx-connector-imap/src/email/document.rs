use myctx_connector_api::{Content, Draft, DraftFile, DraftMessage};
use myctx_email::{MessageId, clean_single_line};
use myctx_types::{
    ConnectedAccountUuid, DocumentTitle, ExternalKey, MailSettings, SenderRule, Tag,
    ValidationError,
};
use serde_json::Map;
use sha2::{Digest as _, Sha256};

use crate::email::EmailSource;
use crate::email::files::MailFile;
use crate::email::mail::{Mail, MailHead, shown_id};
use crate::email::thread::keys_of_message;

// Part of the persisted fallback key format, independent of the displayed title.
pub const KEY_SUBJECT_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 80_000;
// So many IDs count for the keys and the text of a document.
pub const MAX_IN_REPLY_TO: usize = 5;
pub const MAX_REFERENCES: usize = 20;

pub fn matching_rules<'a>(
    config: &'a MailSettings,
    parsed: &'a Mail,
) -> impl Iterator<Item = &'a SenderRule> {
    let subject_lower = parsed.head.raw_subject.to_lowercase();
    config.sender_rules.iter().filter(move |rule| {
        let from_pattern = rule.from_contains.to_lowercase();
        let from_ok = if from_pattern.is_empty() {
            true
        } else if from_pattern.contains('@') || from_pattern.contains('.') {
            // Email/domain/List-Id patterns match ONLY parsed addresses (never untrusted From display names).
            parsed.head.from_address_haystack.contains(&from_pattern)
        } else {
            parsed.head.from_address_haystack.contains(&from_pattern)
                || parsed.head.from_display_haystack.contains(&from_pattern)
        };
        let subj_ok = match &rule.subject_contains {
            Some(s) => subject_lower.contains(&s.to_lowercase()),
            None => true,
        };
        from_ok && subj_ok
    })
}

pub fn merge_email_tags<'a>(
    config: &MailSettings,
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

/// The document that a sync saves. `None` if the settings only want mails that match a rule, and none matches.
pub fn prepare_email_document(
    source: EmailSource<'_>,
    folder: &str,
    config: &MailSettings,
    parsed: Mail,
) -> Result<Option<Draft<'static>>, ValidationError> {
    if config.only_matching_rules && matching_rules(config, &parsed).next().is_none() {
        return Ok(None);
    }
    prepare_email_document_for_import(source, folder, config, parsed, None, &[]).map(Some)
}

/// The document that a person or an assistant asked for. It needs no matching rule.
pub fn prepare_email_document_for_import(
    source: EmailSource<'_>,
    folder: &str,
    config: &MailSettings,
    parsed: Mail,
    title_override: Option<DocumentTitle>,
    extra_tags: &[String],
) -> Result<Draft<'static>, ValidationError> {
    let tags = merge_email_tags(config, matching_rules(config, &parsed), extra_tags)?;
    let external_key = ExternalKey::try_new(compute_external_key(source.id, &parsed))?;
    let body = format_email_markdown(source, folder, &parsed);
    let title = title_override
        .map(DocumentTitle::into_inner)
        .unwrap_or_else(|| parsed.head.subject.clone());

    Ok(Draft {
        external_key: external_key.clone(),
        label: "email",
        saved_keys: keys_of_message(source.id, &parsed),
        is_conversation: false,
        external_uri: None,
        title,
        body,
        tags,
        starts_on: parsed.head.date,
        messages: vec![draft_message(external_key, &parsed)],
        files: parsed
            .attachments
            .into_iter()
            .map(|attachment| draft_file(vec![0], attachment))
            .collect(),
        noted: Map::new(),
    })
}

pub fn draft_message(key: ExternalKey, parsed: &Mail) -> DraftMessage {
    DraftMessage {
        key,
        sender: (!parsed.head.from_display.is_empty()).then(|| parsed.head.from_display.clone()),
        date: parsed.head.date,
    }
}

pub fn draft_file(messages: Vec<usize>, attachment: MailFile) -> DraftFile<'static> {
    DraftFile {
        filename: attachment.filename,
        mime_type: attachment.mime_type,
        description: "Email attachment",
        messages,
        text: String::new(),
        content: Content::Bytes(attachment.bytes),
    }
}

/// The key of a mail that has an ID. A list knows only the headers, and gets the same key as the import.
pub fn compute_external_key_from_message_id(
    connected_account_id: ConnectedAccountUuid,
    message_id: &MessageId,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(connected_account_id.as_uuid().as_bytes());
    hasher.update(b"\0");
    hasher.update(b"mid:");
    hasher.update(message_id.as_ref().to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..12]);
    let src_hex = connected_account_id.as_uuid().simple();
    format!("email:{src_hex}:{hash_hex}")
}

/// Compute a stable, lowercase `external_key` slug for idempotent upserts.
/// Scoped per connected account so each user's space stays deduplicated cleanly on re-sync.
pub fn compute_external_key(connected_account_id: ConnectedAccountUuid, parsed: &Mail) -> String {
    if let Some(id) = &parsed.head.message_id {
        return compute_external_key_from_message_id(connected_account_id, id);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"src:");
    hasher.update(connected_account_id.as_uuid().as_bytes());
    hasher.update(b"\0");
    hasher.update(b"fallback:");
    hasher.update(parsed.head.from_address_haystack.as_bytes());
    hasher.update(b"\0");
    let key_subject: String = parsed
        .head
        .raw_subject
        .chars()
        .take(KEY_SUBJECT_CHARS)
        .collect();
    hasher.update(key_subject.to_lowercase().as_bytes());
    hasher.update(b"\0");
    if let Some(dt) = parsed.head.date {
        hasher.update(dt.as_second().to_string().as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(parsed.key_text.as_bytes());
    let digest = hasher.finalize();
    let hash_hex = hex::encode(&digest[..12]);
    let src_hex = connected_account_id.as_uuid().simple();
    format!("email:{src_hex}:{hash_hex}")
}

pub fn append_source_meta_lines(out: &mut String, source: EmailSource<'_>, folder_label: &str) {
    let EmailSource {
        name: connected_account_name,
        account_username,
        ..
    } = source;
    out.push_str(&format!(
        "- **Source:** {connected_account_name} (`{folder_label}`)\n"
    ));
    out.push_str(&format!(
        "- **Account:** `{}`\n",
        clean_single_line(account_username, 180)
    ));
}

pub fn append_address_meta_lines(out: &mut String, head: &MailHead) {
    out.push_str(&format!("- **From:** {}\n", head.from_display));
    if let Some(ref reply_to) = head.reply_to_display {
        out.push_str(&format!("- **Reply-To:** {reply_to}\n"));
    }
    if !head.to_display.is_empty() {
        out.push_str(&format!("- **To:** {}\n", head.to_display));
    }
    if let Some(ref cc) = head.cc_display {
        out.push_str(&format!("- **Cc:** {cc}\n"));
    }
}

pub fn append_attachments_line(out: &mut String, count: usize) {
    if count > 0 {
        // Note readers can search the body even when file access is disabled.
        out.push_str(&format!("- **Attachments:** {count}\n"));
    }
}

fn format_email_markdown(source: EmailSource<'_>, folder: &str, parsed: &Mail) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Email from {} - {}\n\n",
        parsed.head.from_display, parsed.head.subject
    ));
    append_source_meta_lines(&mut out, source, folder);
    append_address_meta_lines(&mut out, &parsed.head);
    if let Some(dt) = parsed.head.date {
        // Part of the stored text. Another format would make unchanged emails look edited.
        out.push_str(&format!(
            "- **Date:** {}\n",
            dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
        ));
    }
    if let Some(ref mid) = parsed.head.message_id {
        out.push_str(&format!(
            "- **Message-ID:** `<{}>`\n",
            shown_id(mid.as_ref())
        ));
    }
    if !parsed.head.in_reply_to.is_empty() {
        let formatted: Vec<String> = parsed
            .head
            .in_reply_to
            .iter()
            .take(MAX_IN_REPLY_TO)
            .map(|id| format!("<{}>", shown_id(id)))
            .collect();
        out.push_str(&format!("- **In-Reply-To:** `{}`\n", formatted.join(" ")));
    }
    if !parsed.head.references.is_empty() {
        let formatted: Vec<String> = parsed
            .head
            .references
            .iter()
            .take(MAX_REFERENCES)
            .map(|id| format!("<{}>", shown_id(id)))
            .collect();
        out.push_str(&format!("- **References:** `{}`\n", formatted.join(" ")));
    }
    append_attachments_line(&mut out, parsed.attachments.len());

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
