use std::collections::BTreeMap;
use std::time::Duration;

use myctx_console_api::Timestamp;
use myctx_console_api::search::{ContentDocumentSummary, RecordsQuery};
use myctx_types::{ArchivedFilter, DocumentSortOrder, RecordKind, RecordUuid, Tag};

use crate::routes::ListFilter;
use crate::ui::format_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UploadTargetMode {
    Alone,
    Attach,
}

pub(super) const INLINE_DEBOUNCE: Duration = Duration::from_millis(180);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum DocTableKey {
    Group(&'static str),
    Doc {
        id: RecordUuid,
        revision: i32,
        archived: bool,
        is_search: bool,
        search_gen: u64,
    },
}

#[derive(Clone)]
pub(super) enum DocTableEntry {
    Group(&'static str),
    Doc {
        doc: Box<ContentDocumentSummary>,
        is_search: bool,
        search_gen: u64,
    },
}

impl DocTableEntry {
    pub(super) fn key(&self) -> DocTableKey {
        match self {
            Self::Group(label) => DocTableKey::Group(label),
            Self::Doc {
                doc,
                is_search,
                search_gen,
            } => DocTableKey::Doc {
                id: doc.id,
                revision: doc.revision,
                archived: doc.archived_at.is_some(),
                is_search: *is_search,
                search_gen: *search_gen,
            },
        }
    }
}

pub(super) fn build_doc_table_entries_with(
    items: Vec<ContentDocumentSummary>,
    sort: DocumentSortOrder,
    is_search: bool,
    result_gen: u64,
    date_label: impl Fn(Timestamp) -> &'static str,
) -> Vec<DocTableEntry> {
    let search_gen = if is_search { result_gen } else { 0 };
    // A row does not know when it was created.
    let group_by_date = sort == DocumentSortOrder::Updated;
    let group_by_expiry = sort == DocumentSortOrder::Expiring;
    if !group_by_date && !group_by_expiry {
        return items
            .into_iter()
            .map(|doc| DocTableEntry::Doc {
                doc: Box::new(doc),
                is_search,
                search_gen,
            })
            .collect();
    }

    let order: &[&'static str] = if group_by_expiry {
        &["Expired", "Next 30 days", "Later", "No expiry"]
    } else {
        &["Today", "This Week", "This Month", "Earlier"]
    };

    let mut buckets: BTreeMap<&'static str, Vec<ContentDocumentSummary>> = BTreeMap::new();
    items.into_iter().for_each(|doc| {
        let key = if group_by_expiry {
            expiry_group_label(doc.days_left)
        } else {
            date_label(doc.updated_at)
        };
        buckets.entry(key).or_default().push(doc);
    });

    let mut flat = Vec::new();
    order.iter().for_each(|&lbl| {
        if let Some(docs) = buckets.remove(lbl) {
            flat.push(DocTableEntry::Group(lbl));
            docs.into_iter().for_each(|doc| {
                flat.push(DocTableEntry::Doc {
                    doc: Box::new(doc),
                    is_search,
                    search_gen,
                });
            });
        }
    });
    flat
}

pub(super) fn build_doc_table_entries(
    items: Vec<ContentDocumentSummary>,
    sort: DocumentSortOrder,
    is_search: bool,
    result_gen: u64,
    now_ms: f64,
) -> Vec<DocTableEntry> {
    build_doc_table_entries_with(items, sort, is_search, result_gen, |ts| {
        date_group_label(ts, now_ms)
    })
}

pub(super) fn is_archivable_row(doc: &ContentDocumentSummary) -> bool {
    doc.archived_at.is_none() && doc.my_access.is_owner()
}

/// Such as `1 file`, or `3 records` for both kinds.
pub(super) fn count_label(kind: Option<RecordKind>, count: usize) -> String {
    let noun = match kind {
        None => "record",
        Some(RecordKind::Document) => "document",
        Some(RecordKind::File) => "file",
    };
    let end = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{end}")
}

pub(super) fn is_searching(now: &ListFilter) -> bool {
    now.query.as_deref().is_some_and(|q| !q.trim().is_empty())
}

/// All of a space, or all of one kind. The overview knows how much that is.
pub(super) fn is_whole(now: &ListFilter) -> bool {
    *now == ListFilter {
        kind: now.kind,
        space: now.space.clone(),
        sort: now.sort,
        ..ListFilter::default()
    }
}

pub(super) fn sort_in_use(now: &ListFilter) -> DocumentSortOrder {
    resolve_effective_sort(is_searching(now), now.expiring, now.sort)
}

pub(super) fn into_request(now: ListFilter, cursor: Option<String>) -> RecordsQuery {
    let sort = Some(sort_in_use(&now));
    let searching = is_searching(&now);
    // Without `..`, so a new filter cannot be forgotten here.
    let ListFilter {
        kind,
        file_type,
        unattached,
        sensitive,
        space,
        prefix,
        query,
        tags,
        origin,
        connected_account_prefix,
        sort: _,
        expiring,
        archived,
    } = now;
    RecordsQuery {
        sort,
        expiring_within_days: (expiring && !searching).then_some(90),
        kind,
        file_type,
        attached: unattached.then_some(false),
        sensitive: sensitive.then_some(true),
        space,
        prefix,
        query,
        tags: (!tags.is_empty()).then(|| tags.join("\n")),
        origin,
        connected_account_prefix,
        archived: (archived != ArchivedFilter::Exclude).then_some(archived),
        cursor,
        ..RecordsQuery::default()
    }
}

pub(super) fn date_group_label_from_ms(ts_ms: f64, today_start_ms: f64) -> &'static str {
    if !ts_ms.is_finite() || !today_start_ms.is_finite() {
        return "Earlier";
    }
    if ts_ms >= today_start_ms {
        "Today"
    } else if ts_ms >= today_start_ms - 6.0 * 86_400_000.0 {
        "This Week"
    } else if ts_ms >= today_start_ms - 29.0 * 86_400_000.0 {
        "This Month"
    } else {
        "Earlier"
    }
}

pub(super) fn date_group_label(ts: Timestamp, now_ms: f64) -> &'static str {
    let ts_ms = ts.as_millisecond() as f64;
    let now_date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(now_ms));
    let today_start = js_sys::Date::new_with_year_month_day(
        now_date.get_full_year(),
        now_date.get_month() as i32,
        now_date.get_date() as i32,
    )
    .get_time();
    date_group_label_from_ms(ts_ms, today_start)
}

pub(super) fn expiry_group_label(days_left: Option<i32>) -> &'static str {
    match days_left {
        Some(d) if d < 0 => "Expired",
        Some(d) if d <= 30 => "Next 30 days",
        Some(_) => "Later",
        None => "No expiry",
    }
}

pub(super) fn default_sort_for_view(searching: bool, expiring: bool) -> DocumentSortOrder {
    if searching {
        DocumentSortOrder::Relevance
    } else if expiring {
        DocumentSortOrder::Expiring
    } else {
        DocumentSortOrder::Updated
    }
}

pub(super) fn resolve_effective_sort(
    searching: bool,
    expiring: bool,
    chosen: Option<DocumentSortOrder>,
) -> DocumentSortOrder {
    if let Some(sort) = chosen
        && (searching || sort != DocumentSortOrder::Relevance)
    {
        return sort;
    }
    default_sort_for_view(searching, expiring)
}

/// Toggle `tag_val` in `current`. Returns `None` when adding would exceed `Tag::MAX_PER_DOCUMENT`.
pub(super) fn toggle_tag_list(mut current: Vec<String>, tag_val: String) -> Option<Vec<String>> {
    if let Some(pos) = current.iter().position(|t| t == &tag_val) {
        current.remove(pos);
        Some(current)
    } else if current.len() < Tag::MAX_PER_DOCUMENT {
        current.push(tag_val);
        Some(current)
    } else {
        None
    }
}

/// Validate a staged file's byte length against `max_blob_bytes` (0 means unspecified limit).
/// Returns an error message when invalid, or `None` when acceptable.
pub(super) fn validate_staged_file_size(size_bytes: u64, max_blob_bytes: u64) -> Option<String> {
    if size_bytes == 0 || (max_blob_bytes > 0 && size_bytes > max_blob_bytes) {
        if max_blob_bytes > 0 {
            Some(format!(
                "Choose a non-empty file up to {}.",
                format_bytes(max_blob_bytes)
            ))
        } else {
            Some("Choose a non-empty file within the upload limit.".to_string())
        }
    } else {
        None
    }
}
