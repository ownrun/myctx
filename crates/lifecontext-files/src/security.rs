use axum::http::{HeaderMap, header};
use lifecontext_core::error::AppError;
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};

/// Strict 6-type allowlist permitted for `Content-Disposition: inline` previews.
/// Every other MIME type (including `text/plain`, `text/html`, `image/svg+xml`,
/// `application/octet-stream`) MUST be forced to `attachment` + sandboxed CSP.
pub const INLINE_PREVIEW_MIMES: &[&str] = &[
    "application/pdf",
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "image/heic",
];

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

/// Result of magic-byte sniffing against the strict 6-format upload allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SniffedMime {
    pub mime: &'static str,
    /// True when `migrations/20261213000001_init.sql`'s `trg_vault_files_before_write`
    /// can auto-detect this exact header if `mime_type = ''` is passed for inline `BYTEA`.
    pub db_auto_detectable: bool,
}

/// Sniff the first >=12 bytes of a file against the strict safe allowlist
/// matching `migrations/20261213000001_init.sql` (PDF, JPEG, PNG, GIF, WebP, HEIC).
/// Returns `None` for HTML, SVG, scripts, ZIPs, executables, or unknown formats.
pub fn sniff_mime(head: &[u8]) -> Option<SniffedMime> {
    if head.len() >= 5 && &head[0..5] == b"%PDF-" {
        return Some(SniffedMime {
            mime: "application/pdf",
            db_auto_detectable: true,
        });
    }
    if head.len() >= 3 && &head[0..3] == b"\xff\xd8\xff" {
        return Some(SniffedMime {
            mime: "image/jpeg",
            db_auto_detectable: true,
        });
    }
    if head.len() >= 8 && &head[0..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(SniffedMime {
            mime: "image/png",
            db_auto_detectable: true,
        });
    }
    if head.len() >= 6 && (&head[0..6] == b"GIF87a" || &head[0..6] == b"GIF89a") {
        return Some(SniffedMime {
            mime: "image/gif",
            db_auto_detectable: true,
        });
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(SniffedMime {
            mime: "image/webp",
            db_auto_detectable: true,
        });
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let brand = &head[8..12];
        if matches!(brand, b"heic" | b"heix" | b"mif1") {
            return Some(SniffedMime {
                mime: "image/heic",
                db_auto_detectable: true,
            });
        }
        if brand == b"msf1" {
            return Some(SniffedMime {
                mime: "image/heic",
                db_auto_detectable: false,
            });
        }
    }
    None
}

/// Returns `true` ONLY for the 6 safe binary preview types (`PDF`, `JPEG`, `PNG`, `GIF`, `WebP`, `HEIC`).
/// Everything else (`text/plain`, `text/html`, `image/svg+xml`, etc.) MUST be forced to `attachment`.
pub fn is_inline_preview_allowed(mime_type: &str) -> bool {
    let normalized = mime_type.trim().to_ascii_lowercase();
    INLINE_PREVIEW_MIMES.contains(&normalized.as_str())
}

/// Maximum length accepted for a normalized `type/subtype` MIME string.
const MAX_MIME_TYPE_LEN: usize = 128;

/// Normalize and validate a MIME type string against `vault.files`'s PostgreSQL CHECK regex:
/// `^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$`.
/// Strips parameters (`; charset=utf-8`), trims whitespace, and lowercases.
pub fn normalize_and_validate_mime_type(raw: &str) -> Option<String> {
    let media_type = raw.split(';').next()?.trim().to_ascii_lowercase();
    if media_type.is_empty() || media_type.len() > MAX_MIME_TYPE_LEN {
        return None;
    }
    let (ty, sub) = media_type.split_once('/')?;
    if sub.contains('/') {
        return None;
    }
    let valid_part = |part: &str| -> bool {
        let mut bytes = part.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return false;
        }
        bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'_' | b'-')
        })
    };
    if valid_part(ty) && valid_part(sub) {
        Some(media_type)
    } else {
        None
    }
}

/// Resolve the stored `mime_type` for programmatic raw/direct uploads:
/// - If `explicit_mime` is provided (and non-blank), normalize and validate it against the
///   PostgreSQL `vault.files.mime_type` regex (rejecting malformed values with `400 Bad Request`).
///   When a generic transport MIME (`application/octet-stream` or `application/x-www-form-urlencoded`,
///   e.g. `curl --data-binary`) is sent for bytes whose magic header matches a known binary format
///   (PDF/JPEG/PNG/GIF/WebP/HEIC), upgrade to the sniffed MIME type.
/// - Otherwise fall back to magic-byte `sniff_mime(head)`, then `text/plain` when `is_text`,
///   else `application/octet-stream`.
pub fn resolve_upload_mime(
    explicit_mime: Option<&str>,
    head: &[u8],
    is_text: bool,
) -> Result<String, AppError> {
    let sniffed = sniff_mime(head).map(|s| s.mime);
    if let Some(raw) = explicit_mime {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let normalized = normalize_and_validate_mime_type(trimmed).ok_or_else(|| {
                AppError::BadRequest(
                    "Invalid mime_type format (expected lowercase type/subtype such as application/pdf or text/plain)."
                        .to_string(),
                )
            })?;
            if let Some(detected) = sniffed
                && matches!(
                    normalized.as_str(),
                    "application/octet-stream" | "application/x-www-form-urlencoded"
                )
            {
                return Ok(detected.to_string());
            }
            return Ok(normalized);
        }
    }

    if let Some(detected) = sniffed {
        return Ok(detected.to_string());
    }
    if is_text {
        return Ok("text/plain".to_string());
    }
    Ok("application/octet-stream".to_string())
}

/// Default file extension for fallback filenames when user input is empty or invalid.
pub fn default_extension_for_mime(mime_type: &str) -> &'static str {
    match mime_type.trim().to_ascii_lowercase().as_str() {
        "application/pdf" => ".pdf",
        "image/jpeg" => ".jpg",
        "image/png" => ".png",
        "image/gif" => ".gif",
        "image/webp" => ".webp",
        "image/heic" => ".heic",
        "text/plain" => ".txt",
        "text/markdown" => ".md",
        "text/csv" => ".csv",
        "application/json" => ".json",
        _ => ".bin",
    }
}

/// Percent-decode a raw `X-Filename` header value when it contains valid UTF-8 percent escapes,
/// falling back to the raw string if percent-decoding produces invalid UTF-8.
pub fn decode_header_filename(raw: &str) -> String {
    match percent_decode_str(raw).decode_utf8() {
        Ok(decoded) => decoded.into_owned(),
        Err(_) => raw.to_string(),
    }
}

/// Sanitize a required caller-supplied filename (`X-Filename`, `?filename=`, or `upload_file`),
/// rejecting empty or traversal/control-only inputs with `400 Bad Request` instead of silently
/// fabricating `upload.<ext>`.
pub fn extract_and_validate_filename(raw: &str) -> Result<String, AppError> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    let bounded: String = trimmed.chars().take(200).collect();
    let final_name = bounded.trim();
    if final_name.is_empty() {
        return Err(AppError::BadRequest(
            "Filename is required and must not be empty.".to_string(),
        ));
    }
    Ok(final_name.to_string())
}

/// Sanitize a user-supplied filename for database storage and HTTP headers:
/// - Strips directory traversal components (`/` and `\`)
/// - Removes CR, LF, NUL, and all Unicode control characters
/// - Strips leading dots/spaces so hidden/relative names like `..` or `.env` cannot slip through
/// - Caps length at 200 Unicode scalar values
/// - Falls back to `upload.<ext>` if empty
pub fn sanitize_filename(raw: &str, fallback_mime: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    let bounded: String = trimmed.chars().take(200).collect();
    let final_name = bounded.trim();
    if final_name.is_empty() {
        format!("upload{}", default_extension_for_mime(fallback_mime))
    } else {
        final_name.to_string()
    }
}

/// Ensure a sanitized filename ends with a safe extension matching the sniffed MIME type
/// (prevents GIF/PDF polyglots from being saved locally with `.html`, `.svg`, `.command`, etc.).
pub fn enforce_mime_extension(sanitized_filename: &str, sniffed_mime: &str) -> String {
    let allowed_exts: &[&str] = match sniffed_mime {
        "application/pdf" => &[".pdf"],
        "image/jpeg" => &[".jpg", ".jpeg"],
        "image/png" => &[".png"],
        "image/gif" => &[".gif"],
        "image/webp" => &[".webp"],
        "image/heic" => &[".heic", ".heif"],
        _ => return sanitized_filename.to_string(),
    };
    let lower = sanitized_filename.to_ascii_lowercase();
    if allowed_exts.iter().any(|ext| lower.ends_with(ext)) {
        sanitized_filename.to_string()
    } else {
        let ext = default_extension_for_mime(sniffed_mime);
        let max_stem = 200usize.saturating_sub(ext.len());
        let stem: String = sanitized_filename.chars().take(max_stem).collect();
        format!("{stem}{ext}")
    }
}

/// Build an RFC 6266 / RFC 5987 `Content-Disposition` header value with both an ASCII fallback
/// `filename="..."` and UTF-8 `filename*=UTF-8''...` (supporting bilingual EN/RU filenames safely).
pub fn build_content_disposition(filename: &str, inline: bool) -> String {
    let disposition = if inline { "inline" } else { "attachment" };
    let clean = sanitize_filename(filename, "application/octet-stream");

    let mut ascii = String::with_capacity(clean.len());
    for ch in clean.chars() {
        if ch.is_ascii_graphic() && !matches!(ch, '"' | '\\' | ';' | '/' | '<' | '>') {
            ascii.push(ch);
        } else if ch == ' ' {
            ascii.push(' ');
        } else {
            ascii.push('_');
        }
    }
    let ascii = ascii.trim();
    let ascii_fallback = if ascii.is_empty() || ascii.chars().all(|c| c == '_') {
        "download"
    } else {
        ascii
    };

    let encoded = utf8_percent_encode(&clean, RFC5987_ENCODE_SET);
    format!("{disposition}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}")
}

/// Strict HTML entity escaper for all DB-sourced and dynamic strings interpolated into HTML.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Verify same-origin for browser POST endpoints (`/f/{tok}`, `/u/{tok}`).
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
    let Some(rest) = spec.trim().strip_prefix("bytes=") else {
        return ParsedRange::None;
    };
    let rest = rest.trim();
    if rest.contains(',') {
        return ParsedRange::None;
    }
    let Some((start_s, end_s)) = rest.split_once('-') else {
        return ParsedRange::Unsatisfiable;
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let Ok(suffix) = end_s.parse::<u64>() else {
            return ParsedRange::Unsatisfiable;
        };
        if suffix == 0 {
            return ParsedRange::Unsatisfiable;
        }
        if total_size == 0 {
            // Nonzero suffix range on 0-byte resource: ignore range and serve empty 200 OK.
            return ParsedRange::None;
        }
        let start = total_size.saturating_sub(suffix);
        return ParsedRange::Satisfiable {
            start,
            end_inclusive: total_size - 1,
        };
    }

    if total_size == 0 {
        return ParsedRange::Unsatisfiable;
    }

    let Ok(start) = start_s.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };
    if start >= total_size {
        return ParsedRange::Unsatisfiable;
    }

    let end_inclusive = if end_s.is_empty() {
        total_size - 1
    } else {
        let Ok(end) = end_s.parse::<u64>() else {
            return ParsedRange::Unsatisfiable;
        };
        if end < start {
            return ParsedRange::Unsatisfiable;
        }
        end.min(total_size - 1)
    };

    ParsedRange::Satisfiable {
        start,
        end_inclusive,
    }
}

/// Extract a named cookie value from the HTTP `Cookie` request header.
pub fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

/// Apply upload MIME & canonical filename extension policy to an ALREADY-validated filename:
/// 1. Resolve MIME via [`resolve_upload_mime`] (`is_text = false`).
/// 2. When `strict_mime_allowlist` is `true`, require magic-byte sniff match AND
///    [`is_inline_preview_allowed`] (failing closed with `415 Unsupported Media Type`).
/// 3. Enforce the canonical file extension via [`enforce_mime_extension`].
///
/// Use this when the filename was already sanitized by [`extract_and_validate_filename`] (e.g.,
/// multipart part-1 upload against `session.filename`) so non-idempotent leading-dot stripping
/// does not run twice.
///
/// Returns `(adjusted_filename, resolved_mime)`.
pub fn enforce_upload_mime_policy(
    sanitized_filename: &str,
    declared_mime: Option<&str>,
    prefix: &[u8],
    strict_mime_allowlist: bool,
) -> Result<(String, String), AppError> {
    let resolved_mime = resolve_upload_mime(declared_mime, prefix, false)?;
    if strict_mime_allowlist {
        let sniff_ok = sniff_mime(prefix).is_some_and(|s| s.mime == resolved_mime)
            && is_inline_preview_allowed(&resolved_mime);
        if !sniff_ok {
            return Err(AppError::UnsupportedMediaType(
                "Unsupported file type. Allowed formats: PDF, JPEG, PNG, GIF, WebP, HEIC."
                    .to_string(),
            ));
        }
    }
    let adjusted_filename = enforce_mime_extension(sanitized_filename, &resolved_mime);
    Ok((adjusted_filename, resolved_mime))
}

/// Apply the complete upload MIME & filename policy:
/// 1. Validate `raw_filename` via [`extract_and_validate_filename`].
/// 2. Enforce MIME allowlist & canonical extension via [`enforce_upload_mime_policy`].
///
/// Returns `(adjusted_filename, resolved_mime)`.
pub fn resolve_and_enforce_upload_policy(
    raw_filename: &str,
    declared_mime: Option<&str>,
    prefix: &[u8],
    strict_mime_allowlist: bool,
) -> Result<(String, String), AppError> {
    let validated_filename = extract_and_validate_filename(raw_filename)?;
    enforce_upload_mime_policy(
        &validated_filename,
        declared_mime,
        prefix,
        strict_mime_allowlist,
    )
}

/// Format a byte count into a short human-readable string for mobile HTML UIs.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use rstest::rstest;

    #[rstest]
    #[case::pdf(b"%PDF-1.7\n...", Some(SniffedMime { mime: "application/pdf", db_auto_detectable: true }))]
    #[case::jpeg(b"\xff\xd8\xff\xe0\x00\x10JFIF", Some(SniffedMime { mime: "image/jpeg", db_auto_detectable: true }))]
    #[case::png(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", Some(SniffedMime { mime: "image/png", db_auto_detectable: true }))]
    #[case::gif89a(b"GIF89a\x01\x00\x01\x00", Some(SniffedMime { mime: "image/gif", db_auto_detectable: true }))]
    #[case::gif87a(b"GIF87a\x01\x00\x01\x00", Some(SniffedMime { mime: "image/gif", db_auto_detectable: true }))]
    #[case::webp(b"RIFF\x24\x00\x00\x00WEBP", Some(SniffedMime { mime: "image/webp", db_auto_detectable: true }))]
    #[case::heic_brand(b"\x00\x00\x00\x18ftypheic\x00\x00", Some(SniffedMime { mime: "image/heic", db_auto_detectable: true }))]
    #[case::heic_mif1(b"\x00\x00\x00\x18ftypmif1\x00\x00", Some(SniffedMime { mime: "image/heic", db_auto_detectable: true }))]
    #[case::heic_msf1(b"\x00\x00\x00\x18ftypmsf1\x00\x00", Some(SniffedMime { mime: "image/heic", db_auto_detectable: false }))]
    #[case::rejects_html(b"<!DOCTYPE html><html>", None)]
    #[case::rejects_svg(b"<svg xmlns='http://www.w3.org/2000/svg'>", None)]
    #[case::rejects_xml_svg(b"<?xml version=\"1.0\"?><svg/>", None)]
    #[case::rejects_js(b"console.log(1)", None)]
    #[case::rejects_zip(b"PK\x03\x04\x14\x00", None)]
    #[case::rejects_truncated_pdf(b"%PDF", None)]
    #[case::rejects_empty(b"", None)]
    fn sniff_mime_cases(#[case] bytes: &[u8], #[case] expected: Option<SniffedMime>) {
        assert_eq!(sniff_mime(bytes), expected);
    }

    #[rstest]
    #[case::pdf("application/pdf", true)]
    #[case::jpeg_upper("IMAGE/JPEG", true)]
    #[case::png("image/png", true)]
    #[case::gif("image/gif", true)]
    #[case::webp("image/webp", true)]
    #[case::rejects_text_plain("text/plain", false)]
    #[case::rejects_text_html("text/html", false)]
    #[case::rejects_svg("image/svg+xml", false)]
    #[case::rejects_js("application/javascript", false)]
    #[case::rejects_octet_stream("application/octet-stream", false)]
    fn inline_preview_allowlist_cases(#[case] mime: &str, #[case] allowed: bool) {
        assert_eq!(is_inline_preview_allowed(mime), allowed);
    }

    #[rstest]
    #[case::unix_traversal("../../etc/passwd", "application/pdf", "passwd")]
    #[case::windows_and_crlf(
        "C:\\Users\\alice\\scan\r\nSet-Cookie: bad.pdf",
        "application/pdf",
        "scanSet-Cookie: bad.pdf"
    )]
    #[case::leading_dots_and_nul("..hidden\0name.jpg", "image/jpeg", "hiddenname.jpg")]
    #[case::dot_only_fallback_png("   ...  ", "image/png", "upload.png")]
    #[case::empty_fallback_pdf("", "application/pdf", "upload.pdf")]
    #[case::preserves_unicode(
        "загранпаспорт 2026.pdf",
        "application/pdf",
        "загранпаспорт 2026.pdf"
    )]
    fn sanitize_filename_cases(#[case] raw: &str, #[case] mime: &str, #[case] expected: &str) {
        assert_eq!(sanitize_filename(raw, mime), expected);
    }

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
    }

    #[test]
    fn escape_html_escapes_all_five_metacharacters() {
        assert_eq!(
            escape_html(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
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
    #[case::pdf_ok("passport.pdf", "application/pdf", "passport.pdf")]
    #[case::jpeg_ok("photo.JPEG", "image/jpeg", "photo.JPEG")]
    #[case::polyglot_html_renamed("invoice.html", "application/pdf", "invoice.html.pdf")]
    #[case::polyglot_svg_renamed("scan.svg", "image/gif", "scan.svg.gif")]
    #[case::no_ext_appended("receipt", "image/png", "receipt.png")]
    fn enforce_mime_extension_cases(
        #[case] name: &str,
        #[case] mime: &str,
        #[case] expected: &str,
    ) {
        assert_eq!(enforce_mime_extension(name, mime), expected);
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
    #[case::non_bytes_unit_ignored(Some("items=0-5"), 100, ParsedRange::None)]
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

    #[rstest]
    #[case::simple_pdf("application/pdf", Some("application/pdf"))]
    #[case::uppercase_with_charset("TEXT/PLAIN; charset=utf-8", Some("text/plain"))]
    #[case::vendor_mime(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    )]
    #[case::plus_and_underscore("image/svg+xml; foo=bar", Some("image/svg+xml"))]
    #[case::rejects_empty("", None)]
    #[case::rejects_no_slash("application", None)]
    #[case::rejects_double_slash("text/plain/extra", None)]
    #[case::rejects_leading_dot(".text/plain", None)]
    #[case::rejects_space("text/pl ain", None)]
    #[case::rejects_control("text/plain\r\nX-Bad: 1", None)]
    fn normalize_and_validate_mime_type_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(normalize_and_validate_mime_type(raw).as_deref(), expected);
    }

    #[test]
    fn resolve_upload_mime_handles_explicit_sniff_curl_default_and_text_fallback()
    -> anyhow::Result<()> {
        let pdf = b"%PDF-1.7\n1 0 obj";
        let plain = b"hello world notes";

        // Explicit valid MIME preserved for text/custom types
        assert_eq!(
            resolve_upload_mime(Some("TEXT/CSV; charset=utf-8"), plain, false)?,
            "text/csv"
        );
        // Generic curl --data-binary MIME upgraded when PDF magic bytes are detected
        assert_eq!(
            resolve_upload_mime(Some("application/x-www-form-urlencoded"), pdf, false)?,
            "application/pdf"
        );
        assert_eq!(
            resolve_upload_mime(Some("application/octet-stream"), pdf, false)?,
            "application/pdf"
        );
        // Omitted MIME sniffs binary magic bytes, falls back to text/plain if is_text, else octet-stream
        assert_eq!(resolve_upload_mime(None, pdf, false)?, "application/pdf");
        assert_eq!(resolve_upload_mime(None, plain, true)?, "text/plain");
        assert_eq!(
            resolve_upload_mime(None, plain, false)?,
            "application/octet-stream"
        );
        // Malformed explicit MIME rejected with BadRequest
        assert!(matches!(
            resolve_upload_mime(Some("not a mime"), plain, false),
            Err(AppError::BadRequest(_))
        ));
        Ok(())
    }

    #[rstest]
    #[case::normal("scan-2026.pdf", Ok("scan-2026.pdf"))]
    #[case::traversal("../../etc/report.csv", Ok("report.csv"))]
    #[case::unicode_ru("паспорт 2026.pdf", Ok("паспорт 2026.pdf"))]
    #[case::rejects_empty("", Err(()))]
    #[case::rejects_whitespace("   \t  ", Err(()))]
    #[case::rejects_dots_only("...", Err(()))]
    #[case::rejects_traversal_only("../../..", Err(()))]
    #[case::rejects_control_only("\r\n\0", Err(()))]
    fn extract_and_validate_filename_cases(
        #[case] raw: &str,
        #[case] expected: Result<&str, ()>,
    ) -> anyhow::Result<()> {
        match expected {
            Ok(name) => assert_eq!(extract_and_validate_filename(raw)?, name),
            Err(()) => assert!(matches!(
                extract_and_validate_filename(raw),
                Err(AppError::BadRequest(_))
            )),
        }
        Ok(())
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
    fn resolve_and_enforce_upload_policy_enforces_strict_allowlist_and_extension()
    -> anyhow::Result<()> {
        let pdf_prefix = b"%PDF-1.7\nhello world";
        let (fname, mime) = resolve_and_enforce_upload_policy(
            "report.txt",
            Some("application/pdf"),
            pdf_prefix,
            true,
        )?;
        assert_eq!(mime, "application/pdf");
        assert_eq!(fname, "report.txt.pdf");

        let plain_prefix = b"just plain text without magic";
        assert!(matches!(
            resolve_and_enforce_upload_policy("notes.txt", Some("text/plain"), plain_prefix, true),
            Err(AppError::UnsupportedMediaType(_))
        ));
        let (txt_name, txt_mime) = resolve_and_enforce_upload_policy(
            "notes.txt",
            Some("text/plain"),
            plain_prefix,
            false,
        )?;
        assert_eq!(txt_name, "notes.txt");
        assert_eq!(txt_mime, "text/plain");
        Ok(())
    }

    #[test]
    fn enforce_upload_mime_policy_does_not_double_sanitize_filename() -> anyhow::Result<()> {
        let pdf_prefix = b"%PDF-1.7\nhello world";

        // First pass at init sanitizes `. .report.pdf` -> `.report.pdf`.
        let init_name = extract_and_validate_filename(". .report.pdf")?;
        assert_eq!(init_name, ".report.pdf");

        // Part-1 MIME policy enforcement MUST preserve `.report.pdf` instead of stripping the
        // leading dot a second time into `report.pdf`.
        let (part1_name, part1_mime) =
            enforce_upload_mime_policy(&init_name, Some("application/pdf"), pdf_prefix, true)?;
        assert_eq!(part1_name, ".report.pdf");
        assert_eq!(part1_mime, "application/pdf");

        // Similarly, `. .` -> `.` on init must NOT be rejected as empty on part-1 MIME enforcement.
        let dot_init = extract_and_validate_filename(". .")?;
        assert_eq!(dot_init, ".");
        let (dot_name, dot_mime) = enforce_upload_mime_policy(&dot_init, None, pdf_prefix, true)?;
        assert_eq!(dot_name, "..pdf");
        assert_eq!(dot_mime, "application/pdf");
        Ok(())
    }
}
