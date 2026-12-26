use myctx_core::error::AppError;
use myctx_types::UploadFilename;
pub use myctx_types::mime::{
    INLINE_PREVIEW_MIMES, SniffedMime, default_extension_for_mime, is_inline_preview_allowed,
    normalize_and_validate_mime_type, sanitize_filename, sniff_mime,
};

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

/// Sanitize a required caller-supplied filename (`X-Filename`, `?filename=`, or `upload_file`),
/// rejecting empty or traversal/control-only inputs with `400 Bad Request` instead of silently
/// fabricating `upload.<ext>`.
pub fn extract_and_validate_filename(raw: &str) -> Result<UploadFilename, AppError> {
    Ok(UploadFilename::try_from_path(raw)?)
}

/// Apply upload MIME & canonical filename extension policy to an ALREADY-validated filename:
/// 1. Resolve MIME via [`resolve_upload_mime`] (`is_text = false`).
/// 2. When `strict_mime_allowlist` is `true`, require magic-byte sniff match AND
///    [`is_inline_preview_allowed`] (failing closed with `415 Unsupported Media Type`).
/// 3. Enforce the canonical file extension via [`UploadFilename::try_with_mime`].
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
) -> Result<(UploadFilename, String), AppError> {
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
    let adjusted_filename = UploadFilename::try_with_mime(sanitized_filename, &resolved_mime)?;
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
) -> Result<(UploadFilename, String), AppError> {
    let validated_filename = extract_and_validate_filename(raw_filename)?;
    enforce_upload_mime_policy(
        validated_filename.as_str(),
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
    use rstest::rstest;

    use super::*;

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
    #[case::normal("scan-2026.pdf", Some("scan-2026.pdf"))]
    #[case::traversal("../../etc/report.csv", Some("report.csv"))]
    #[case::unicode_ru("паспорт 2026.pdf", Some("паспорт 2026.pdf"))]
    #[case::rejects_empty("", None)]
    #[case::rejects_whitespace("   \t  ", None)]
    #[case::rejects_dots_only("...", None)]
    #[case::rejects_traversal_only("../../..", None)]
    #[case::rejects_control_only("\r\n\0", None)]
    fn extract_and_validate_filename_cases(
        #[case] raw: &str,
        #[case] expected: Option<&str>,
    ) -> anyhow::Result<()> {
        match expected {
            Some(name) => assert_eq!(extract_and_validate_filename(raw)?, name),
            None => assert!(matches!(
                extract_and_validate_filename(raw),
                Err(AppError::Validation(_))
            )),
        }
        Ok(())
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
        let (part1_name, part1_mime) = enforce_upload_mime_policy(
            init_name.as_str(),
            Some("application/pdf"),
            pdf_prefix,
            true,
        )?;
        assert_eq!(part1_name, ".report.pdf");
        assert_eq!(part1_mime, "application/pdf");

        // Similarly, `. .` -> `.` on init must NOT be rejected as empty on part-1 MIME enforcement.
        let dot_init = extract_and_validate_filename(". .")?;
        assert_eq!(dot_init, ".");
        let (dot_name, dot_mime) =
            enforce_upload_mime_policy(dot_init.as_str(), None, pdf_prefix, true)?;
        assert_eq!(dot_name, "..pdf");
        assert_eq!(dot_mime, "application/pdf");
        Ok(())
    }
}
