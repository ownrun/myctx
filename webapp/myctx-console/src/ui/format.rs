use myctx_console_api::Timestamp;
use myctx_types::{RecordLevel, RecordPrefix, SpaceName};

pub const fn record_level_label(level: RecordLevel) -> &'static str {
    match level {
        RecordLevel::Find => "Find",
        RecordLevel::Read => "Read",
        RecordLevel::Edit => "Edit",
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MB {
        format!("{:.1} KB", bytes as f64 / KB)
    } else if (bytes as f64) < GB {
        format!("{:.1} MB", bytes as f64 / MB)
    } else {
        format!("{:.1} GB", bytes as f64 / GB)
    }
}

/// Who made a change. The server sends no name when it was not a person.
pub fn format_person(name: &str) -> &str {
    if name.is_empty() {
        "administrator or server"
    } else {
        name
    }
}

pub const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Local midnight (00:00:00.000) of today in milliseconds since the Unix epoch.
#[cfg(target_arch = "wasm32")]
pub fn start_of_today_ms() -> f64 {
    let now = js_sys::Date::new_0();
    js_sys::Date::new_with_year_month_day(
        now.get_full_year(),
        now.get_month() as i32,
        now.get_date() as i32,
    )
    .get_time()
}

/// Where a record is, such as `alice / Travel/2026`.
pub fn format_place(space: &SpaceName, prefix: &RecordPrefix) -> String {
    if prefix.is_empty() {
        return space.to_string();
    }
    format!("{space} / {prefix}")
}

/// Format an ISO-8601 date prefix (`YYYY-MM-DD...`) as `"Jan 5"` or `"Jan 5, 2025"` when in a different year.
pub fn format_short_date_with_year(iso: &str, current_year: Option<i32>) -> String {
    let trimmed = iso.trim();
    let Some(prefix) = trimmed.get(..10) else {
        return trimmed.to_string();
    };
    let bytes = prefix.as_bytes();
    if !prefix.is_ascii() || bytes[4] != b'-' || bytes[7] != b'-' {
        return trimmed.to_string();
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        prefix[0..4].parse::<i32>(),
        prefix[5..7].parse::<usize>(),
        prefix[8..10].parse::<u32>(),
    ) else {
        return trimmed.to_string();
    };
    let Some(month_name) = month.checked_sub(1).and_then(|idx| SHORT_MONTHS.get(idx)) else {
        return trimmed.to_string();
    };
    if current_year == Some(year) {
        format!("{month_name} {day}")
    } else {
        format!("{month_name} {day}, {year}")
    }
}

/// Pure relative-past helper for human-readable timestamps (`just now`, `5m ago`, `Jan 5`).
pub fn format_relative_past_from_ms(
    ts_ms: f64,
    now_ms: f64,
    iso: &str,
    current_year: Option<i32>,
) -> String {
    if !ts_ms.is_finite() || !now_ms.is_finite() {
        return iso.to_string();
    }
    let diff_sec = ((now_ms - ts_ms) / 1000.0).floor() as i64;
    if (0..60).contains(&diff_sec) {
        return "just now".to_string();
    }
    if (60..3600).contains(&diff_sec) {
        return format!("{}m ago", diff_sec / 60);
    }
    if (3600..86_400).contains(&diff_sec) {
        return format!("{}h ago", diff_sec / 3600);
    }
    if (86_400..604_800).contains(&diff_sec) {
        return format!("{}d ago", diff_sec / 86_400);
    }
    format_short_date_with_year(iso, current_year)
}

/// Pure relative-future helper for expiry countdowns (`in 3m`, `in 2d`, `expired`).
pub fn format_relative_future_from_ms(ts_ms: f64, now_ms: f64, iso: &str) -> String {
    if !ts_ms.is_finite() || !now_ms.is_finite() {
        return iso.to_string();
    }
    let diff_sec = ((ts_ms - now_ms) / 1000.0).floor() as i64;
    if diff_sec <= 0 {
        return "expired".to_string();
    }
    if diff_sec < 3600 {
        return format!("in {}m", (diff_sec / 60).max(1));
    }
    if diff_sec < 86_400 {
        return format!("in {}h", diff_sec / 3600);
    }
    format!("in {}d", diff_sec / 86_400)
}

/// Canonical UTC RFC 3339 string without fractional seconds (`2026-12-20T12:00:00Z`).
pub fn format_ts_iso(ts: Timestamp) -> String {
    format!("{ts:.0}")
}

/// Format a typed timestamp as `"Jan 5"` or `"Jan 5, 2025"` when in a different year.
pub fn format_short_date_ts(ts: Timestamp, current_year: Option<i32>) -> String {
    format_short_date_with_year(&format_ts_iso(ts), current_year)
}

#[cfg(target_arch = "wasm32")]
pub fn format_relative_past_ts(ts: Timestamp) -> String {
    let iso = format_ts_iso(ts);
    let now = js_sys::Date::new_0();
    let now_ms = now.get_time();
    let current_year = i32::try_from(now.get_full_year()).ok();
    format_relative_past_from_ms(ts.as_millisecond() as f64, now_ms, &iso, current_year)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn format_relative_past_ts(ts: Timestamp) -> String {
    format_short_date_ts(ts, None)
}

pub fn format_opt_relative_past_ts(ts: Option<Timestamp>, empty_label: &str) -> String {
    match ts {
        Some(ts) => format_relative_past_ts(ts),
        None => empty_label.to_string(),
    }
}

#[cfg(target_arch = "wasm32")]
pub fn format_relative_future_ts(ts: Timestamp) -> String {
    let iso = format_ts_iso(ts);
    format_relative_future_from_ms(ts.as_millisecond() as f64, js_sys::Date::now(), &iso)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn format_relative_future_ts(ts: Timestamp) -> String {
    format_ts_iso(ts)
}

/// `today, 14:18`, `tomorrow, 14:18` or `Dec 29, 14:18`, in the time zone of the browser.
pub fn format_day_time(ts_ms: f64) -> String {
    let (date, now) = (js_sys::Date::new(&ts_ms.into()), js_sys::Date::new_0());
    let midnight = |day: &js_sys::Date| {
        let (month, date) = (day.get_month() as i32, day.get_date() as i32);
        js_sys::Date::new_with_year_month_day(day.get_full_year(), month, date).get_time()
    };
    let opts = js_sys::Object::new();
    [("hour", "numeric"), ("minute", "2-digit")]
        .into_iter()
        .for_each(|(key, val)| {
            crate::ui::report_browser_error(
                js_sys::Reflect::set(&opts, &key.into(), &val.into()),
                "format time option",
            );
        });
    let time = String::from(date.to_locale_string("default", &opts));
    // A day with a clock change has 23 or 25 hours.
    let days = ((midnight(&date) - midnight(&now)) / 86_400_000.0).round() as i64;
    let day = match days {
        -1 => "yesterday".to_string(),
        0 => "today".to_string(),
        1 => "tomorrow".to_string(),
        _ => {
            let month = SHORT_MONTHS.get(date.get_month() as usize).unwrap_or(&"");
            let (day, year) = (date.get_date(), date.get_full_year());
            if year == now.get_full_year() {
                format!("{month} {day}")
            } else {
                format!("{month} {day}, {year}")
            }
        }
    };
    format!("{day}, {time}")
}

pub fn format_day_time_ts(ts: Timestamp) -> String {
    format_day_time(ts.as_millisecond() as f64)
}

pub fn format_email_date_ts(ts: Timestamp) -> String {
    format_email_date(&format_ts_iso(ts))
}

#[cfg(target_arch = "wasm32")]
pub fn format_relative_past(iso: Option<&str>, empty_label: &str) -> String {
    let Some(raw) = iso.map(str::trim).filter(|s| !s.is_empty()) else {
        return empty_label.to_string();
    };
    let ts_ms = js_sys::Date::parse(raw);
    if ts_ms.is_nan() {
        return raw.to_string();
    }
    let now = js_sys::Date::new_0();
    let now_ms = now.get_time();
    let current_year = i32::try_from(now.get_full_year()).ok();
    format_relative_past_from_ms(ts_ms, now_ms, raw, current_year)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn format_relative_past(iso: Option<&str>, empty_label: &str) -> String {
    let Some(raw) = iso.map(str::trim).filter(|s| !s.is_empty()) else {
        return empty_label.to_string();
    };
    format_short_date_with_year(raw, None)
}

/// Format an email timestamp (`Date` header or ISO-8601 string) cleanly for display,
/// returning invalid strings verbatim.
#[cfg(target_arch = "wasm32")]
fn format_email_date(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let ms = js_sys::Date::parse(trimmed);
    if !ms.is_finite() {
        return trimmed.to_string();
    }
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms));
    let now = js_sys::Date::new_0();
    let opts = js_sys::Object::new();
    [
        ("month", "short"),
        ("day", "numeric"),
        ("hour", "numeric"),
        ("minute", "2-digit"),
    ]
    .into_iter()
    .for_each(|(key, val)| {
        crate::ui::report_browser_error(
            js_sys::Reflect::set(&opts, &key.into(), &val.into()),
            "format email date option",
        );
    });
    if date.get_full_year() != now.get_full_year() {
        crate::ui::report_browser_error(
            js_sys::Reflect::set(&opts, &"year".into(), &"numeric".into()),
            "format email date option",
        );
    }
    date.to_locale_string("default", &opts)
        .as_string()
        .unwrap_or_else(|| trimmed.to_string())
}

#[cfg(not(target_arch = "wasm32"))]
fn format_email_date(raw: &str) -> String {
    raw.trim().to_string()
}

/// Concise human-readable file type pill label (`PDF`, `JPEG`, `MD`, `LINK`, `FILE`).
pub fn format_file_type_label(
    mime_type: &str,
    filename: &str,
    downloadable: bool,
    has_external_uri: bool,
) -> String {
    let mime = mime_type.trim().to_ascii_lowercase();
    match mime.as_str() {
        "application/pdf" => return "PDF".to_string(),
        "image/jpeg" | "image/jpg" => return "JPEG".to_string(),
        "image/png" => return "PNG".to_string(),
        "image/webp" => return "WEBP".to_string(),
        "image/gif" => return "GIF".to_string(),
        "image/heic" | "image/heif" => return "HEIC".to_string(),
        "text/markdown" => return "MD".to_string(),
        "text/csv" => return "CSV".to_string(),
        "application/json" => return "JSON".to_string(),
        _ if mime.starts_with("text/") => return "TEXT".to_string(),
        _ => {}
    }
    if has_external_uri && !downloadable {
        return "LINK".to_string();
    }
    if let Some((_, ext)) = filename.rsplit_once('.') {
        let ext_clean = ext.trim();
        if !ext_clean.is_empty() && ext_clean.len() <= 6 && !filename.starts_with('.') {
            return ext_clean.to_ascii_uppercase();
        }
    }
    "FILE".to_string()
}

/// Truncate long filenames in the middle so the extension stays readable.
pub fn middle_truncate_filename(name: &str, max_len: usize) -> String {
    let trimmed = name.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= max_len || max_len < 10 {
        return trimmed.to_string();
    }
    let last_dot = chars.iter().rposition(|&c| c == '.');
    let has_ext = last_dot.is_some_and(|d| d > 0 && d < chars.len() - 1 && chars.len() - d <= 10);
    let (stem, ext): (&[char], &[char]) = match last_dot.filter(|_| has_ext) {
        Some(d) => (&chars[..d], &chars[d..]),
        None => (&chars[..], &[]),
    };
    let Some(budget) = max_len.checked_sub(ext.len() + 3) else {
        let take = max_len.saturating_sub(3).max(4);
        let head: String = chars.iter().take(take).collect();
        return format!("{head}...");
    };
    if budget <= 4 {
        let take = max_len.saturating_sub(3).max(4);
        let head: String = chars.iter().take(take).collect();
        return format!("{head}...");
    }
    let head_len = ((budget as f64) * 0.65).ceil() as usize;
    let head_len = head_len.min(stem.len());
    let tail_len = budget.saturating_sub(head_len).max(1).min(stem.len());
    let head: String = stem.iter().take(head_len).collect();
    let tail: String = stem[stem.len().saturating_sub(tail_len)..].iter().collect();
    let ext_str: String = ext.iter().collect();
    format!("{head}...{tail}{ext_str}")
}

/// Strip light Markdown punctuation from browse/search snippets so compact previews stay readable.
pub fn clean_browse_snippet(raw: &str) -> String {
    // Replace inline markdown links `[label](url)` with `label`.
    let mut rest = Some(raw);
    let unlinked: String = std::iter::from_fn(|| {
        let text = rest?;
        let Some((before, after)) = text.split_once('[') else {
            rest = None;
            return Some([text, ""]);
        };
        let link = after
            .split_once("](")
            .and_then(|(label, url)| Some((label, url.split_once(')')?.1)));
        let (shown, next) = link.unwrap_or(("[", after));
        rest = Some(next);
        Some([before, shown])
    })
    .flatten()
    .collect();

    let out = unlinked
        .split_whitespace()
        .map(|token| token.trim_matches(|c| matches!(c, '#' | '*' | '_' | '`' | '~' | '|')))
        .filter(|token| {
            !token
                .chars()
                .all(|c| matches!(c, '-' | ':' | '=' | '_' | '|'))
        })
        .collect::<Vec<_>>()
        .join(" ")
        .replace(['`', '*', '~'], "")
        .replace('|', " ");
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What a secret of a password manager is, by its key and by the name of a field that the person added.
pub fn format_secret(key: &str, label: Option<&str>) -> String {
    let known = match key {
        "totp" => "one-time code",
        "card.cardholderName" => "name on the card",
        "card.number" => "card number",
        "card.expMonth" => "expiry month of the card",
        "card.expYear" => "expiry year of the card",
        "card.code" => "security code of the card",
        "identity.ssn" => "social security number",
        _ => "",
    };
    match key.split_once('.') {
        _ if !known.is_empty() => known.to_string(),
        Some(("custom", number)) => match label {
            // Two fields can have the same name.
            Some(label) => format!("field {number} \"{label}\""),
            None => format!("field {number}"),
        },
        // `passportNumber` is the passport number.
        Some((_, name)) => name
            .chars()
            .flat_map(|c| {
                let space = c.is_ascii_uppercase().then_some(' ');
                space.into_iter().chain([c.to_ascii_lowercase()])
            })
            .collect(),
        None => key.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_sizes_across_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GB");
    }

    #[test]
    fn names_the_secrets_of_a_password_manager() {
        [
            ("password", None, "password"),
            ("card.code", None, "security code of the card"),
            ("identity.passportNumber", None, "passport number"),
            ("custom.2", Some("PIN"), "field 2 \"PIN\""),
            ("custom.2", None, "field 2"),
        ]
        .into_iter()
        .for_each(|(key, label, expected)| assert_eq!(format_secret(key, label), expected));
    }

    #[test]
    fn handles_non_finite_and_invalid_date_boundaries() {
        assert_eq!(
            format_relative_past_from_ms(f64::NAN, 1_700_000_000_000.0, "bad", Some(2026)),
            "bad"
        );
        assert_eq!(
            format_relative_future_from_ms(f64::INFINITY, 1_700_000_000_000.0, "bad"),
            "bad"
        );
        assert_eq!(
            format_relative_future_from_ms(1_700_000_010_000.0, 1_700_000_000_000.0, ""),
            "in 1m"
        );
        assert_eq!(
            format_short_date_with_year("not-a-date", Some(2026)),
            "not-a-date"
        );
        assert_eq!(
            format_short_date_with_year("2026-13-01", Some(2026)),
            "2026-13-01"
        );
        assert_eq!(
            format_short_date_with_year("2026-00-01", Some(2026)),
            "2026-00-01"
        );
        assert_eq!(format_short_date_with_year("short", Some(2026)), "short");
    }

    #[test]
    fn formats_relative_past_and_future_and_short_dates() {
        let now = 1_700_000_000_000.0;
        assert_eq!(
            format_relative_past_from_ms(now - 25_000.0, now, "2026-12-20T00:00:00Z", Some(2026)),
            "just now"
        );
        assert_eq!(
            format_relative_past_from_ms(now - 300_000.0, now, "2026-12-20T00:00:00Z", Some(2026)),
            "5m ago"
        );
        assert_eq!(
            format_relative_past_from_ms(
                now - 7_200_000.0,
                now,
                "2026-12-20T00:00:00Z",
                Some(2026)
            ),
            "2h ago"
        );
        assert_eq!(
            format_relative_past_from_ms(
                now - 172_800_000.0,
                now,
                "2026-12-18T00:00:00Z",
                Some(2026)
            ),
            "2d ago"
        );
        assert_eq!(
            format_relative_past_from_ms(
                now - 900_000_000.0,
                now,
                "2026-01-05T10:05:00Z",
                Some(2026)
            ),
            "Jan 5"
        );
        assert_eq!(
            format_short_date_with_year("2025-01-05T10:05:00Z", Some(2026)),
            "Jan 5, 2025"
        );
        assert_eq!(
            format_relative_future_from_ms(now - 1000.0, now, ""),
            "expired"
        );
        assert_eq!(
            format_relative_future_from_ms(now + 180_000.0, now, ""),
            "in 3m"
        );
        assert_eq!(
            format_relative_future_from_ms(now + 7_200_000.0, now, ""),
            "in 2h"
        );
        assert_eq!(
            format_relative_future_from_ms(now + 172_800_000.0, now, ""),
            "in 2d"
        );
    }

    #[test]
    fn formats_file_type_labels_and_middle_truncates() {
        assert_eq!(
            format_file_type_label("application/pdf", "policy.pdf", true, false),
            "PDF"
        );
        assert_eq!(
            format_file_type_label("image/jpeg", "scan.jpg", true, false),
            "JPEG"
        );
        assert_eq!(
            format_file_type_label("text/plain", "notes.txt", true, false),
            "TEXT"
        );
        assert_eq!(
            format_file_type_label("application/octet-stream", "paperless", false, true),
            "LINK"
        );
        assert_eq!(
            format_file_type_label("application/octet-stream", "archive.zip", true, false),
            "ZIP"
        );
        let trunc = middle_truncate_filename("very-long-home-insurance-declarations-2026.pdf", 24);
        assert!(trunc.ends_with(".pdf"));
        assert!(trunc.contains("..."));
        assert!(trunc.chars().count() <= 24);
    }

    #[test]
    fn cleans_markdown_from_browse_snippets() {
        assert_eq!(
            clean_browse_snippet("## **Policy** [details](https://example.com) | --- | `active`"),
            "Policy details active"
        );
        assert_eq!(clean_browse_snippet("  plain   text  "), "plain text");
    }
}
