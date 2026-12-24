use myctx_wire::content::ContentDocumentSummary;

pub(super) const INLINE_DEBOUNCE_MS: u64 = 180;
pub(super) const MAX_FILTER_TAGS: usize = 10;
pub(super) const MAX_BULK_SELECT: usize = 100;

pub(super) fn is_archivable_row(doc: &ContentDocumentSummary) -> bool {
    doc.archived_at.is_none() && doc.my_access == "owner"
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

pub(super) fn date_group_label(iso: &str, now_ms: f64) -> &'static str {
    let ts = js_sys::Date::parse(iso);
    if !ts.is_finite() {
        return "Earlier";
    }
    let now_date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(now_ms));
    let today_start = js_sys::Date::new_with_year_month_day(
        now_date.get_full_year(),
        now_date.get_month() as i32,
        now_date.get_date() as i32,
    )
    .get_time();
    date_group_label_from_ms(ts, today_start)
}

pub(super) fn expiry_group_label(days_left: Option<i32>) -> &'static str {
    match days_left {
        Some(d) if d < 0 => "Expired",
        Some(d) if d <= 30 => "Next 30 days",
        Some(_) => "Later",
        None => "No expiry",
    }
}

pub(super) fn default_sort_for_view(searching: bool, expiring: bool) -> &'static str {
    if searching {
        "relevance"
    } else if expiring {
        "expiring"
    } else {
        "updated"
    }
}

pub(super) fn resolve_effective_sort(
    searching: bool,
    expiring: bool,
    chosen: Option<String>,
) -> String {
    if let Some(sort) = chosen
        && (searching || sort != "relevance")
    {
        return sort;
    }
    default_sort_for_view(searching, expiring).to_string()
}

/// Toggle `tag_val` in `current`. Returns `None` when adding would exceed `MAX_FILTER_TAGS`.
pub(super) fn toggle_tag_list(mut current: Vec<String>, tag_val: String) -> Option<Vec<String>> {
    if let Some(pos) = current.iter().position(|t| t == &tag_val) {
        current.remove(pos);
        Some(current)
    } else if current.len() < MAX_FILTER_TAGS {
        current.push(tag_val);
        Some(current)
    } else {
        None
    }
}
