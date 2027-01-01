use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;
use http_range_header::{RangeInvalid, RangeRejected, RangeUnsatisfiableError};
use myctx_types::UploadFilename;
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};

/// RFC 5987 `attr-char` complement (percent-encode everything except
/// ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~").
const RFC5987_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'%')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'{')
    .add(b'}');

/// Percent-decode a raw `X-Filename` header value when it contains valid UTF-8 percent escapes,
/// falling back to the raw string if percent-decoding produces invalid UTF-8.
pub fn decode_header_filename(raw: &str) -> String {
    match percent_decode_str(raw).decode_utf8() {
        Ok(decoded) => decoded.into_owned(),
        Err(_) => raw.to_string(),
    }
}

/// Build an RFC 6266 / RFC 5987 `Content-Disposition` header value with both an ASCII fallback
/// `filename="..."` and UTF-8 `filename*=UTF-8''...` (supporting bilingual EN/RU filenames safely).
pub fn build_content_disposition(filename: &str, inline: bool) -> String {
    let disposition = if inline { "inline" } else { "attachment" };
    let clean = UploadFilename::for_download(filename).unwrap_or_else(|| "upload.bin".to_owned());

    let ascii: String = clean
        .chars()
        .map(|ch| match ch {
            '"' | '\\' | ';' | '/' | '<' | '>' => '_',
            _ if ch == ' ' || ch.is_ascii_graphic() => ch,
            _ => '_',
        })
        .collect();
    let ascii = ascii.trim();
    let ascii_fallback = if ascii.is_empty() || ascii.chars().all(|c| c == '_') {
        "download"
    } else {
        ascii
    };

    let encoded = utf8_percent_encode(&clean, RFC5987_ENCODE_SET);
    format!("{disposition}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}")
}

/// Verify same-origin for browser POST endpoints such as `/u/{tok}`.
/// Accepts if `Origin` matches `public_base_url` (exact trimmed match), OR if `Origin` is absent
/// and `Sec-Fetch-Site: same-origin` is present. Rejects cross-origin, `Origin: null`, or missing both.
pub fn verify_same_origin(headers: &HeaderMap, public_base_url: &str) -> bool {
    let expected = public_base_url.trim_end_matches('/');
    let mut origin_iter = headers.get_all(header::ORIGIN).iter();
    if let Some(origin_val) = origin_iter.next() {
        // Reject duplicate Origin headers (ambiguous proxy/client behavior).
        if origin_iter.next().is_some() {
            return false;
        }
        let Ok(origin) = origin_val.to_str() else {
            return false;
        };
        let origin = origin.trim().trim_end_matches('/');
        if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
            return false;
        }
        return origin.eq_ignore_ascii_case(expected);
    }
    if let Some(sfs_val) = headers.get("sec-fetch-site")
        && let Ok(sfs) = sfs_val.to_str()
    {
        return sfs.trim().eq_ignore_ascii_case("same-origin");
    }
    false
}

/// Result of parsing an HTTP `Range` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedRange {
    /// No `Range` header present (or ignored non-single-range syntax fallback).
    None,
    /// Single satisfiable inclusive byte range `[start, end_inclusive]`.
    Satisfiable { start: u64, end_inclusive: u64 },
    /// Range header present with `bytes=` syntax that cannot be satisfied for `total_size`.
    Unsatisfiable,
}

/// Parse a single HTTP `Range: bytes=...` header against `total_size`.
/// - Multi-range headers (`bytes=0-1, 4-5`) return `ParsedRange::None` so the server responds
///   cleanly with `200 OK` (RFC 9110 Section 14.2 permits ignoring unsupported multi-ranges).
/// - Any incoming `If-Range` header is treated as non-matching (returning `ParsedRange::None`)
///   because download routes intentionally omit strong `ETag`/`Last-Modified` validators
///   (`Cache-Control: private, no-store`, RFC 9110 Section 13.1.5).
/// - On a 0-byte resource, explicit ranges (`bytes=0-0`) and zero suffix (`bytes=-0`) are
///   `Unsatisfiable` (`416`), while a nonzero suffix range (`bytes=-100`) selects the entire
///   empty representation per RFC 9110 Section 14.1.2 and returns `ParsedRange::None` so the
///   server serves an authenticated empty `200 OK` (RFC 9110 Section 14.2).
pub fn parse_byte_range(headers: &HeaderMap, total_size: u64) -> ParsedRange {
    let Some(raw) = headers.get(header::RANGE) else {
        return ParsedRange::None;
    };
    if headers.contains_key(header::IF_RANGE) {
        return ParsedRange::None;
    }
    let Ok(spec) = raw.to_str() else {
        return ParsedRange::Unsatisfiable;
    };
    let parsed = match http_range_header::parse_range_header(spec.trim()) {
        Ok(parsed) => parsed,
        Err(
            RangeUnsatisfiableError::Invalid(RangeInvalid::DoesNotStartWithToken)
            | RangeUnsatisfiableError::Rejected(RangeRejected::TooMany),
        ) => {
            return ParsedRange::None;
        }
        Err(_) => return ParsedRange::Unsatisfiable,
    };
    if parsed.len() != 1 {
        return ParsedRange::None;
    }
    match parsed.validate(total_size) {
        Ok(valid) => match valid.as_slice() {
            [range] => ParsedRange::Satisfiable {
                start: *range.start(),
                end_inclusive: *range.end(),
            },
            // Nonzero suffix range on a 0-byte resource returns an empty vec: serve empty 200 OK.
            _ => ParsedRange::None,
        },
        Err(_) => ParsedRange::Unsatisfiable,
    }
}

/// Apply standard no-store, nosniff, and no-referrer security headers to JSON/API/redirect responses.
pub fn apply_json_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

/// Apply strict no-store, no-cache, nosniff, and no-referrer headers to a response.
pub fn add_no_store_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    apply_json_security_headers(headers);
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use rstest::rstest;

    use super::*;

    #[test]
    fn content_disposition_encodes_rfc5987_and_blocks_header_injection() {
        let cd = build_content_disposition("загран \"2026\"\r\nX-Bad: 1.pdf", true);
        assert!(cd.starts_with("inline; filename=\""));
        assert!(!cd.contains('\r'));
        assert!(!cd.contains('\n'));
        assert!(cd.contains("filename*=UTF-8''%D0%B7%D0%B0%D0%B3%D1%80%D0%B0%D0%BD"));

        let att = build_content_disposition("evil.html", false);
        assert_eq!(
            att,
            "attachment; filename=\"evil.html\"; filename*=UTF-8''evil.html"
        );
        assert_eq!(
            build_content_disposition(&format!("{}.pdf", "a".repeat(1000)), false),
            format!(
                "attachment; filename=\"{0}.pdf\"; filename*=UTF-8''{0}.pdf",
                "a".repeat(251)
            )
        );
    }

    #[rstest]
    #[case::missing_headers(None, None, false)]
    #[case::matching_origin(Some("https://ctx.example.com"), None, true)]
    #[case::evil_origin(Some("https://evil.example"), None, false)]
    #[case::null_origin(Some("null"), None, false)]
    #[case::sec_fetch_same_origin(None, Some("same-origin"), true)]
    #[case::sec_fetch_cross_site(None, Some("cross-site"), false)]
    fn verify_same_origin_cases(
        #[case] origin: Option<&'static str>,
        #[case] sec_fetch_site: Option<&'static str>,
        #[case] expected: bool,
    ) {
        let mut h = HeaderMap::new();
        if let Some(val) = origin {
            h.insert(header::ORIGIN, HeaderValue::from_static(val));
        }
        if let Some(val) = sec_fetch_site {
            h.insert("sec-fetch-site", HeaderValue::from_static(val));
        }
        assert_eq!(verify_same_origin(&h, "https://ctx.example.com/"), expected);
    }

    #[test]
    fn verify_same_origin_rejects_duplicate_origin_headers() {
        let mut h = HeaderMap::new();
        h.append(
            header::ORIGIN,
            HeaderValue::from_static("https://ctx.example.com"),
        );
        h.append(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!verify_same_origin(&h, "https://ctx.example.com"));
    }

    #[rstest]
    #[case::missing_header(None, 100, ParsedRange::None)]
    #[case::standard_range(Some("bytes=0-1"), 100, ParsedRange::Satisfiable { start: 0, end_inclusive: 1 })]
    #[case::open_ended_range(Some("bytes=50-"), 100, ParsedRange::Satisfiable { start: 50, end_inclusive: 99 })]
    #[case::clamped_end(Some("bytes=90-999"), 100, ParsedRange::Satisfiable { start: 90, end_inclusive: 99 })]
    #[case::suffix_range(Some("bytes=-10"), 100, ParsedRange::Satisfiable { start: 90, end_inclusive: 99 })]
    #[case::suffix_larger_than_file(Some("bytes=-500"), 100, ParsedRange::Satisfiable { start: 0, end_inclusive: 99 })]
    #[case::out_of_bounds(Some("bytes=100-110"), 100, ParsedRange::Unsatisfiable)]
    #[case::reversed_bounds(Some("bytes=50-10"), 100, ParsedRange::Unsatisfiable)]
    #[case::zero_suffix(Some("bytes=-0"), 100, ParsedRange::Unsatisfiable)]
    #[case::empty_file_explicit(Some("bytes=0-0"), 0, ParsedRange::Unsatisfiable)]
    #[case::empty_file_zero_suffix(Some("bytes=-0"), 0, ParsedRange::Unsatisfiable)]
    #[case::empty_file_nonzero_suffix(Some("bytes=-100"), 0, ParsedRange::None)]
    #[case::multi_range_ignored(Some("bytes=0-1, 4-5"), 100, ParsedRange::None)]
    #[case::non_bytes_unit_ignored(Some("documents=0-5"), 100, ParsedRange::None)]
    fn parse_byte_range_cases(
        #[case] raw_range: Option<&'static str>,
        #[case] total_len: u64,
        #[case] expected: ParsedRange,
    ) {
        let mut h = HeaderMap::new();
        if let Some(val) = raw_range {
            h.insert(header::RANGE, HeaderValue::from_static(val));
        }
        assert_eq!(parse_byte_range(&h, total_len), expected);
    }

    #[test]
    fn parse_byte_range_ignores_range_when_if_range_present() {
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=0-10"));
        h.insert(header::IF_RANGE, HeaderValue::from_static("\"etag-1\""));
        assert_eq!(parse_byte_range(&h, 100), ParsedRange::None);
    }

    #[test]
    fn decode_header_filename_decodes_utf8_percent_and_preserves_raw_utf8() {
        assert_eq!(
            decode_header_filename("%D0%BF%D0%B0%D1%81%D0%BF%D0%BE%D1%80%D1%82%202026.pdf"),
            "паспорт 2026.pdf"
        );
        assert_eq!(
            decode_header_filename("паспорт 2026.pdf"),
            "паспорт 2026.pdf"
        );
        assert_eq!(decode_header_filename("100% done.pdf"), "100% done.pdf");
    }

    #[test]
    fn apply_json_security_headers_sets_expected_values() {
        let mut headers = HeaderMap::new();
        apply_json_security_headers(&mut headers);
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert!(headers.get(header::PRAGMA).is_none());
    }

    #[test]
    fn add_no_store_headers_includes_pragma() {
        let mut resp = StatusCode::OK.into_response();
        add_no_store_headers(&mut resp);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers()
                .get(header::PRAGMA)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
    }
}
