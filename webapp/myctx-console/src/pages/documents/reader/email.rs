use std::collections::BTreeMap;

/// What the text says about the mail. The server has the sender and the date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailEnvelope {
    pub to: Option<String>,
    pub cc: Option<String>,
    pub reply_to: Option<String>,
    pub subject: Option<String>,
    pub source: Option<String>,
    pub source_id: Option<String>,
    pub account: Option<String>,
    pub folder: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEmailBody {
    pub envelope: Option<EmailEnvelope>,
    pub body: String,
}

const KNOWN_KEYS: &[&str] = &[
    "source",
    "source-id",
    "account",
    "from",
    "reply-to",
    "to",
    "cc",
    "date",
    "subject",
    "folder",
    "message-id",
    "in-reply-to",
    "references",
    "attachments",
];

fn strip_ticks(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('`') && t.ends_with('`') {
        t[1..t.len() - 1].trim().to_string()
    } else {
        t.to_string()
    }
}

fn match_meta_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("- **")?;
    let close_idx = rest.find(":**")?;
    let key = rest[..close_idx].trim().to_ascii_lowercase();
    if !KNOWN_KEYS.contains(&key.as_str()) {
        return None;
    }
    let value = rest[close_idx + 3..].trim().to_string();
    Some((key, value))
}

fn parse_source_and_folder(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim();
    if let Some(open_idx) = trimmed.rfind("(`")
        && let Some(rest) = trimmed.get(open_idx + 2..)
        && let Some(folder_raw) = rest.strip_suffix("`)")
        && !folder_raw.contains('`')
    {
        let src = trimmed[..open_idx].trim();
        let src_opt = (!src.is_empty()).then(|| src.to_string());
        let folder = folder_raw.trim();
        let folder_opt = (!folder.is_empty()).then(|| folder.to_string());
        return (src_opt, folder_opt);
    }
    let stripped = strip_ticks(trimmed);
    let src_opt = (!stripped.is_empty()).then_some(stripped);
    (src_opt, None)
}

/// Extract auto-generated email metadata header bullets from imported email documents,
/// returning structured envelope headers and the clean message body. Only if the server knows the mail (`is_email`),
/// because the reader shows sender and date from there.
pub fn extract_email_envelope(raw_body: &str, is_email: bool) -> ParsedEmailBody {
    if !is_email {
        return ParsedEmailBody {
            envelope: None,
            body: raw_body.to_string(),
        };
    }

    let normalized = raw_body.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();

    let skip_blank = |from: usize| {
        from + lines[from..]
            .iter()
            .take_while(|line| line.trim().is_empty())
            .count()
    };

    let idx = skip_blank(0);

    let mut lead_end = idx;
    let lead_candidate = lines.get(idx).copied();
    if let Some(candidate) = lead_candidate
        && match_meta_line(candidate).is_none()
    {
        let first_line = candidate.trim();
        let looks_auto_lead =
            first_line.starts_with("Email from ") || first_line.chars().count() <= 240;
        if looks_auto_lead {
            let probe = skip_blank(idx + 1);
            if let Some(probed) = lines.get(probe)
                && match_meta_line(probed).is_some()
            {
                lead_end = probe;
            }
        }
    }

    let matched: Vec<(String, String)> = lines[lead_end..]
        .iter()
        .map_while(|line| match_meta_line(line))
        .collect();
    let matched_count = matched.len();
    let mut cursor = lead_end + matched_count;
    let fields: BTreeMap<String, String> = matched.into_iter().collect();

    let has_from = fields.contains_key("from");
    if matched_count == 0 || (!has_from && matched_count < 2) {
        return ParsedEmailBody {
            envelope: None,
            body: raw_body.to_string(),
        };
    }

    cursor = skip_blank(cursor);
    if let Some(sep_line) = lines.get(cursor) {
        let sep_trimmed = sep_line.trim();
        if sep_trimmed.len() >= 3 && sep_trimmed.chars().all(|c| c == '-') {
            cursor = skip_blank(cursor + 1);
        }
    }

    let mut folder = fields.get("folder").map(|v| strip_ticks(v));
    let mut source = None;
    if let Some(raw_source) = fields.get("source") {
        let (parsed_src, parsed_folder) = parse_source_and_folder(raw_source);
        source = parsed_src;
        if folder.is_none() {
            folder = parsed_folder;
        }
    }

    let envelope = EmailEnvelope {
        to: fields.get("to").cloned(),
        cc: fields.get("cc").cloned(),
        reply_to: fields.get("reply-to").cloned(),
        subject: fields.get("subject").cloned(),
        source,
        source_id: fields.get("source-id").map(|v| strip_ticks(v)),
        account: fields.get("account").map(|v| strip_ticks(v)),
        folder,
        message_id: fields.get("message-id").map(|v| strip_ticks(v)),
        in_reply_to: fields.get("in-reply-to").map(|v| strip_ticks(v)),
        references: fields.get("references").map(|v| strip_ticks(v)),
    };

    let remaining = lines[cursor..].join("\n");
    let remaining_trimmed = remaining.trim_start();
    let lead_trimmed = lead_candidate.map(str::trim).unwrap_or("");
    let body = if lead_end > idx && !lead_trimmed.starts_with("Email from ") {
        if remaining_trimmed.is_empty() {
            lead_trimmed.to_string()
        } else {
            format!("{lead_trimmed}\n\n{remaining_trimmed}")
                .trim()
                .to_string()
        }
    } else {
        remaining_trimmed.to_string()
    };

    ParsedEmailBody {
        envelope: Some(envelope),
        body,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;

    use super::*;

    #[test]
    fn extracts_email_envelope_and_strips_auto_lead() -> anyhow::Result<()> {
        let raw = "\
Email from Lee <lee@example.com> - Dental receipt

- **From:** Lee <lee@example.com>
- **To:** alice@example.com
- **Date:** 2026-12-20T09:00:00Z
- **Source:** Personal Mail (`INBOX`)
- **Message-ID:** `<m1@example.com>`

---

Here is the receipt body.
";
        let parsed = extract_email_envelope(raw, true);
        let env = parsed.envelope.context("expected parsed email envelope")?;
        assert_eq!(env.to.as_deref(), Some("alice@example.com"));
        assert_eq!(env.source.as_deref(), Some("Personal Mail"));
        assert_eq!(env.folder.as_deref(), Some("INBOX"));
        assert_eq!(env.message_id.as_deref(), Some("<m1@example.com>"));
        assert_eq!(parsed.body, "Here is the receipt body.\n");
        Ok(())
    }

    #[test]
    fn leaves_plain_notes_untouched_and_preserves_custom_intro() {
        let plain = "# Policy\n\nNo headers here.";
        let parsed = extract_email_envelope(plain, true);
        assert!(parsed.envelope.is_none());
        assert_eq!(parsed.body, plain);

        // The server does not know who sent it, so the text stays whole.
        let unknown = "Email from Lee\n\n- **From:** Lee\n- **Date:** 2026-12-20\n\n---\n\nHello";
        let shown = extract_email_envelope(unknown, false);
        assert!(shown.envelope.is_none());
        assert_eq!(shown.body, unknown);

        let with_custom = "Summary note\n\n- **From:** bob@example.com\n\nActual message";
        let parsed2 = extract_email_envelope(with_custom, true);
        assert!(parsed2.envelope.is_some());
        assert_eq!(parsed2.body, "Summary note\n\nActual message");
    }

    #[test]
    fn handles_crlf_folder_override_long_lead_and_missing_from_with_email_key() -> anyhow::Result<()>
    {
        let crlf_raw = "\
- **To:** alice@example.com\r\n\
- **Date:** 2026-12-20T09:00:00Z\r\n\
- **Source:** Personal Mail (`INBOX`)\r\n\
- **Folder:** Receipts\r\n\
\r\n\
Body without separator";
        let parsed = extract_email_envelope(crlf_raw, true);
        let env = parsed.envelope.context("expected parsed email envelope")?;
        assert_eq!(env.to.as_deref(), Some("alice@example.com"));
        assert_eq!(env.source.as_deref(), Some("Personal Mail"));
        assert_eq!(env.folder.as_deref(), Some("Receipts"));
        assert_eq!(parsed.body, "Body without separator");

        // A lead line exceeding 240 chars is not treated as an email intro block.
        let long_lead = format!("{}\n\n- **From:** lee@example.com\n\nBody", "x".repeat(250));
        let parsed_long = extract_email_envelope(&long_lead, true);
        assert!(parsed_long.envelope.is_none());
        assert_eq!(parsed_long.body, long_lead);
        Ok(())
    }
}
