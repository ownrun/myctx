//! Searches a folder.

use std::collections::HashSet;

use jiff::civil::Date;
use myctx_connector_api::ConnectorError;
use myctx_types::{ImapFolder, ImapUid, ImapUidValidity};

pub(crate) const MAX_SEARCH_LIMIT: usize = 50;

pub(crate) const DEFAULT_SEARCH_LIMIT: usize = 15;

const MAX_SEARCH_TERM_CHARS: usize = 500;

/// Read-only on-demand IMAP search criteria.
#[derive(Debug, Clone, Default)]
pub struct ImapSearchRequest {
    /// Mailbox folder to open read-only via `EXAMINE` (defaults to `"INBOX"` when `None`).
    pub folder: Option<ImapFolder>,
    /// Full-text search (`IMAP TEXT`).
    pub query: Option<String>,
    /// Sender filter (`IMAP FROM`).
    pub from: Option<String>,
    /// Inclusive lower date bound (`IMAP SINCE DD-Mon-YYYY`).
    pub since: Option<Date>,
    /// Exclusive upper date bound (`IMAP BEFORE DD-Mon-YYYY`).
    pub before: Option<Date>,
    /// Only messages with a lower UID, to go on after a page. Pages are cut by UID, not by date.
    pub before_uid: Option<ImapUid>,
    /// Maximum newest matching messages to return (`1..=50`, default `15`).
    pub limit: usize,
}

/// One message with only its headers, returned by `ImapTransport::search_messages`.
#[derive(Debug, Clone)]
pub struct ImapSearchHit {
    pub uid: ImapUid,
    pub raw_headers: Vec<u8>,
    pub size_bytes: u32,
    pub unseen: bool,
}

/// Result of an on-demand read-only IMAP search.
#[derive(Debug, Clone)]
pub struct ImapSearchResult {
    pub folder: ImapFolder,
    pub uidvalidity: Option<ImapUidValidity>,
    pub total_matches: usize,
    pub messages: Vec<ImapSearchHit>,
}

/// Build an injection-proof RFC 3501 IMAP `UID SEARCH` criteria string from `ImapSearchRequest`.
/// Rejects CR, LF, NUL, and all Unicode control characters; escapes ASCII strings as quoted
/// strings and non-ASCII UTF-8 strings via `CHARSET UTF-8` + non-synchronizing literals.
pub(crate) fn build_imap_search_query(
    req: &ImapSearchRequest,
    supports_utf8_literal: bool,
) -> Result<String, ConnectorError> {
    let mut parts: Vec<String> = Vec::new();
    let mut needs_utf8_charset = false;

    [
        ("FROM", "from", req.from.as_deref()),
        ("TEXT", "query", req.query.as_deref()),
    ]
    .into_iter()
    .try_for_each(|(keyword, label, opt)| {
        if let Some(raw) = opt
            && let Some(term) = validate_search_term(label, raw)?
        {
            if !term.is_ascii() {
                needs_utf8_charset = true;
            }
            let encoded = encode_imap_search_string(term, supports_utf8_literal)?;
            parts.push(format!("{keyword} {encoded}"));
        }
        Ok::<_, ConnectorError>(())
    })?;

    if let Some(since) = req.since {
        parts.push(format!("SINCE {}", format_imap_date(since)));
    }
    if let Some(before) = req.before {
        parts.push(format!("BEFORE {}", format_imap_date(before)));
    }

    if parts.is_empty() {
        return Ok("ALL".to_string());
    }
    if needs_utf8_charset {
        Ok(format!("CHARSET UTF-8 {}", parts.join(" ")))
    } else {
        Ok(parts.join(" "))
    }
}

/// Checks all terms, also after one that is not ASCII.
pub(crate) fn request_has_non_ascii_term(req: &ImapSearchRequest) -> Result<bool, ConnectorError> {
    [
        ("query", req.query.as_deref()),
        ("from", req.from.as_deref()),
    ]
    .into_iter()
    .filter_map(|(label, opt)| Some((label, opt?)))
    .try_fold(false, |found, (label, raw)| {
        let term = validate_search_term(label, raw)?;
        Ok(found || term.is_some_and(|term| !term.is_ascii()))
    })
}

fn validate_search_term<'a>(label: &str, raw: &'a str) -> Result<Option<&'a str>, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SEARCH_TERM_CHARS {
        return Err(ConnectorError::Invalid(format!(
            "IMAP search {label} exceeds maximum length of {MAX_SEARCH_TERM_CHARS} characters."
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ConnectorError::Invalid(format!(
            "IMAP search {label} must not contain CR, LF, NUL, or control characters."
        )));
    }
    Ok(Some(trimmed))
}

pub(crate) fn encode_imap_search_string(
    term: &str,
    supports_utf8_literal: bool,
) -> Result<String, ConnectorError> {
    if term.is_ascii() {
        let mut out = String::with_capacity(term.len() + 2);
        out.push('"');
        term.chars().for_each(|ch| {
            if matches!(ch, '"' | '\\') {
                out.push('\\');
            }
            out.push(ch);
        });
        out.push('"');
        Ok(out)
    } else if supports_utf8_literal {
        // Non-synchronizing RFC 7888 literal (`LITERAL+` / `LITERAL-`, safe because control chars
        // including CR/LF/NUL were already rejected and byte length is bounded <= 2000 bytes).
        Ok(format!("{{{}+}}\r\n{term}", term.len()))
    } else {
        Err(ConnectorError::Invalid(
            "This IMAP server does not advertise UTF-8 search literals (LITERAL+); use ASCII search terms or filter by sender/date."
                .to_string(),
        ))
    }
}

/// Format a `Date` as RFC 3501 `date-text` (`DD-Mon-YYYY`, locale-independent English months).
fn format_imap_date(date: Date) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon = MONTHS[usize::from(date.month().unsigned_abs() - 1)];
    format!("{:02}-{mon}-{:04}", date.day(), date.year())
}

/// Newest first. A response with only flags can come before the one with the header.
pub(crate) fn search_hits(
    fetches: &[async_imap::types::Fetch],
    wanted: &[ImapUid],
) -> Vec<ImapSearchHit> {
    let mut seen_uids = HashSet::with_capacity(wanted.len());
    let mut hits: Vec<ImapSearchHit> = fetches
        .iter()
        .filter_map(|f| {
            let uid = f.uid.and_then(ImapUid::new)?;
            let raw_headers = f.header()?;
            if !wanted.contains(&uid) || !seen_uids.insert(uid) {
                return None;
            }
            let is_seen = f
                .flags()
                .any(|fl| matches!(fl, async_imap::types::Flag::Seen));
            Some(ImapSearchHit {
                uid,
                raw_headers: raw_headers.to_vec(),
                size_bytes: f.size.unwrap_or(0),
                unseen: !is_seen,
            })
        })
        .collect();
    hits.sort_by_key(|hit| std::cmp::Reverse(hit.uid));
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_imap_search_query_quotes_escapes_dates_and_blocks_injection() -> anyhow::Result<()> {
        // 1. Empty criteria -> ALL
        assert_eq!(
            build_imap_search_query(&ImapSearchRequest::default(), false)?,
            "ALL"
        );

        // 2. Full ASCII query with quotes, backslashes and dates
        let req = ImapSearchRequest {
            folder: Some(ImapFolder::try_new("INBOX")?),
            query: Some(r#"quote "here" \ slash"#.to_string()),
            from: Some("billing@irs.gov".to_string()),
            since: Some(jiff::civil::date(2026, 1, 5)),
            before: Some(jiff::civil::date(2026, 12, 31)),
            before_uid: None,
            limit: 15,
        };
        assert_eq!(
            build_imap_search_query(&req, false)?,
            r#"FROM "billing@irs.gov" TEXT "quote \"here\" \\ slash" SINCE 05-Jan-2026 BEFORE 31-Dec-2026"#
        );

        // 3. UTF-8 non-ASCII query uses CHARSET UTF-8 + LITERAL+ when supported, errors when not
        let ru_req = ImapSearchRequest {
            query: Some("налоговая".to_string()),
            ..Default::default()
        };
        let ru_query = build_imap_search_query(&ru_req, true)?;
        assert_eq!(
            ru_query,
            format!("CHARSET UTF-8 TEXT {{{}+}}\r\nналоговая", "налоговая".len())
        );
        assert!(build_imap_search_query(&ru_req, false).is_err());

        // 4. IMAP command injection attempts (CR, LF, NUL, ESC) are strictly rejected
        [
            "foo\r\nA002 DELETE INBOX",
            "foo\nLOGOUT",
            "foo\rbar",
            "foo\0bar",
            "foo\x1bbar",
        ]
        .into_iter()
        .for_each(|bad| {
            let inj = ImapSearchRequest {
                query: Some(bad.to_string()),
                ..Default::default()
            };
            assert!(
                matches!(
                    build_imap_search_query(&inj, true),
                    Err(ConnectorError::Invalid(_))
                ),
                "injection payload must be rejected: {bad:?}"
            );
        });

        // 5. Folder normalization & injection guard
        assert_eq!(ImapFolder::parse_or_inbox("")?, "INBOX");
        assert_eq!(ImapFolder::parse_or_inbox("  inbox  ")?, "INBOX");
        assert_eq!(ImapFolder::parse_or_inbox("Archive/2026")?, "Archive/2026");
        assert!(ImapFolder::parse_or_inbox("INBOX\r\nLOGOUT").is_err());
        Ok(())
    }

    #[test]
    fn a_wrong_term_is_refused_also_after_one_that_is_not_ascii() -> anyhow::Result<()> {
        let request = |query: &str, from: &str| ImapSearchRequest {
            query: Some(query.to_owned()),
            from: Some(from.to_owned()),
            ..Default::default()
        };
        assert!(request_has_non_ascii_term(&request("caf\u{e9}", "alice"))?);
        assert!(!request_has_non_ascii_term(&request("coffee", "alice"))?);
        let wrong = request_has_non_ascii_term(&request("caf\u{e9}", "alice\r\nLOGOUT"));
        assert!(matches!(wrong, Err(ConnectorError::Invalid(_))));
        Ok(())
    }
}
