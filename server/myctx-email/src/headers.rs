use std::collections::BTreeSet;

use myctx_types::DocumentTitle;

use crate::html::clean_single_line;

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
    let mut seen = BTreeSet::new();
    iter.into_iter()
        .flat_map(|raw| {
            raw.as_ref()
                .split_whitespace()
                .filter_map(normalize_message_id_token)
                .collect::<Vec<_>>()
        })
        .filter(|id| seen.insert(id.clone()))
        .take(cap)
        .collect()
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
