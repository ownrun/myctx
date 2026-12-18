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

/// Maximum length accepted for a normalized `type/subtype` MIME string.
const MAX_MIME_TYPE_LEN: usize = 128;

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

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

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
}
