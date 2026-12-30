use std::collections::HashMap;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use myctx_plugin_api::{PluginError, Reason};
use myctx_types::PaperlessDocId;
use serde::{Deserialize, Serialize};

/// Summary of one Paperless-ngx document returned by `list_documents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessDocumentSummary {
    pub doc_id: PaperlessDocId,
    pub title: String,
    pub correspondent: Option<String>,
    pub document_type: Option<String>,
    pub tags: Vec<String>,
    pub created: Option<Timestamp>,
    pub archive_serial_number: Option<i64>,
    pub original_file_name: Option<String>,
}

/// Full Paperless-ngx document returned by `PaperlessTransport::get_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessDocumentDetail {
    pub doc_id: PaperlessDocId,
    pub title: String,
    pub correspondent: Option<String>,
    pub document_type: Option<String>,
    pub tags: Vec<String>,
    pub created: Option<Timestamp>,
    pub archive_serial_number: Option<i64>,
    pub original_file_name: Option<String>,
    pub content: String,
}

#[derive(Debug, Deserialize)]
pub struct PaperlessPage<T> {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub next: Option<String>,
    #[serde(default = "Vec::new")]
    pub results: Vec<T>,
}

#[derive(Debug, Deserialize)]
pub struct RawNamedObject {
    pub id: u64,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct RawPaperlessDoc {
    pub id: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub correspondent: Option<u64>,
    #[serde(default)]
    pub document_type: Option<u64>,
    #[serde(default)]
    pub tags: Vec<u64>,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub created_date: Option<String>,
    #[serde(default)]
    pub archive_serial_number: Option<i64>,
    #[serde(default)]
    pub original_file_name: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
}

/// Parse Paperless-ngx `created` / `created_date` timestamps (RFC 3339, naive datetime, or YYYY-MM-DD).
pub fn parse_paperless_datetime(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // A civil date and time, or a date alone, has no offset and counts as UTC.
    trimmed.parse().ok().or_else(|| {
        TimeZone::UTC
            .to_timestamp(trimmed.parse::<DateTime>().ok()?)
            .ok()
    })
}

pub fn resolve_tag_names(tag_ids: &[u64], tags_map: &HashMap<u64, String>) -> Vec<String> {
    let mut names: Vec<String> = tag_ids
        .iter()
        .filter_map(|id| tags_map.get(id).cloned())
        .collect();
    names.sort();
    names.dedup();
    names
}

pub fn clean_opt_string(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn map_raw_summary(
    raw: RawPaperlessDoc,
    corr_map: &HashMap<u64, String>,
    types_map: &HashMap<u64, String>,
    tags_map: &HashMap<u64, String>,
) -> Result<PaperlessDocumentSummary, PluginError> {
    let doc_id = PaperlessDocId::try_new(raw.id).map_err(|_out_of_range| {
        PluginError::unavailable(
            Reason::Other,
            "Paperless-ngx returned an invalid document ID outside 1..=999999999999.",
        )
    })?;
    let title = {
        let t = raw.title.trim();
        if t.is_empty() {
            format!("Paperless document #{doc_id}")
        } else {
            t.to_string()
        }
    };
    let created = raw
        .created
        .as_deref()
        .and_then(parse_paperless_datetime)
        .or_else(|| {
            raw.created_date
                .as_deref()
                .and_then(parse_paperless_datetime)
        });
    Ok(PaperlessDocumentSummary {
        doc_id,
        title,
        correspondent: raw.correspondent.and_then(|id| corr_map.get(&id).cloned()),
        document_type: raw.document_type.and_then(|id| types_map.get(&id).cloned()),
        tags: resolve_tag_names(&raw.tags, tags_map),
        created,
        archive_serial_number: raw.archive_serial_number,
        original_file_name: clean_opt_string(raw.original_file_name),
    })
}

pub fn map_raw_detail(
    raw: RawPaperlessDoc,
    corr_map: &HashMap<u64, String>,
    types_map: &HashMap<u64, String>,
    tags_map: &HashMap<u64, String>,
) -> Result<PaperlessDocumentDetail, PluginError> {
    let content = raw.content.clone().unwrap_or_default();
    let summary = map_raw_summary(raw, corr_map, types_map, tags_map)?;
    Ok(PaperlessDocumentDetail {
        doc_id: summary.doc_id,
        title: summary.title,
        correspondent: summary.correspondent,
        document_type: summary.document_type,
        tags: summary.tags,
        created: summary.created,
        archive_serial_number: summary.archive_serial_number,
        original_file_name: summary.original_file_name,
        content,
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn parse_paperless_datetime_handles_rfc3339_and_date_only() -> anyhow::Result<()> {
        let dt1 = parse_paperless_datetime("2026-03-15T14:30:00Z").context("rfc3339")?;
        assert_eq!(
            dt1.strftime("%Y-%m-%d %H:%M").to_string(),
            "2026-03-15 14:30"
        );

        let dt2 = parse_paperless_datetime("2026-03-15").context("date-only")?;
        assert_eq!(dt2.strftime("%Y-%m-%d").to_string(), "2026-03-15");

        let dt3 = parse_paperless_datetime("2026-03-15T08:15:22").context("naive")?;
        assert_eq!(
            dt3.strftime("%Y-%m-%d %H:%M").to_string(),
            "2026-03-15 08:15"
        );

        assert!(parse_paperless_datetime("").is_none());
        assert!(parse_paperless_datetime("not-a-date").is_none());
        Ok(())
    }
}
