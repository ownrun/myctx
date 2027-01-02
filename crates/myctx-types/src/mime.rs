use nutype::nutype;

use crate::storage::{UploadFilename, UploadFilenameError};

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

/// Result of magic-byte sniffing against the strict 6-format upload allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SniffedMime {
    pub mime: &'static str,
}

/// Sniff the first >=12 bytes of a file against the strict safe allowlist (PDF, JPEG, PNG, GIF, WebP, HEIC).
/// Returns `None` for HTML, SVG, scripts, ZIPs, executables, or unknown formats.
pub fn sniff_mime(head: &[u8]) -> Option<SniffedMime> {
    if head.len() >= 5 && &head[0..5] == b"%PDF-" {
        return Some(SniffedMime::PDF);
    }
    if head.len() >= 3 && &head[0..3] == b"\xff\xd8\xff" {
        return Some(SniffedMime::JPEG);
    }
    if head.len() >= 8 && &head[0..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(SniffedMime::PNG);
    }
    if head.len() >= 6 && (&head[0..6] == b"GIF87a" || &head[0..6] == b"GIF89a") {
        return Some(SniffedMime::GIF);
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(SniffedMime::WEBP);
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let brand = &head[8..12];
        if matches!(brand, b"heic" | b"heix" | b"mif1" | b"msf1") {
            return Some(SniffedMime::HEIC);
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

impl SniffedMime {
    const PDF: Self = Self {
        mime: "application/pdf",
    };
    const JPEG: Self = Self { mime: "image/jpeg" };
    const PNG: Self = Self { mime: "image/png" };
    const GIF: Self = Self { mime: "image/gif" };
    const WEBP: Self = Self { mime: "image/webp" };
    const HEIC: Self = Self { mime: "image/heic" };

    /// Every type that the first bytes of a file can identify.
    pub fn formats() -> impl Iterator<Item = (Self, &'static str)> {
        [
            (Self::PDF, "PDF"),
            (Self::JPEG, "JPEG"),
            (Self::PNG, "PNG"),
            (Self::GIF, "GIF"),
            (Self::WEBP, "WebP"),
            (Self::HEIC, "HEIC"),
        ]
        .into_iter()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MimeTypeError {
    #[error("MIME type exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("MIME type must be a lowercase type/subtype such as application/pdf")]
    InvalidFormat,
}

/// Lowercase `type/subtype` without parameters.
#[nutype(
    sanitize(trim, lowercase),
    validate(with = MimeType::validate, error = MimeTypeError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        Hash,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct MimeType(String);

impl MimeType {
    const MAX_CHARS: usize = 128;

    /// Drop parameters such as `; charset=utf-8`.
    pub fn from_header(raw: &str) -> Result<Self, MimeTypeError> {
        Self::try_new(
            raw.split_once(';')
                .map_or(raw, |(media_type, _)| media_type),
        )
    }

    fn validate(s: &str) -> Result<(), MimeTypeError> {
        let actual = s.chars().count();
        if actual > Self::MAX_CHARS {
            return Err(MimeTypeError::TooLong {
                max: Self::MAX_CHARS,
                actual,
            });
        }
        let Some((kind, subtype)) = s.split_once('/') else {
            return Err(MimeTypeError::InvalidFormat);
        };
        Self::validate_part(kind)?;
        Self::validate_part(subtype)?;
        Ok(())
    }

    fn validate_part(part: &str) -> Result<(), MimeTypeError> {
        let mut chars = part.chars();
        let Some(first) = chars.next() else {
            return Err(MimeTypeError::InvalidFormat);
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit())
            || !chars.all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '+' | '_' | '-')
            })
        {
            return Err(MimeTypeError::InvalidFormat);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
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

/// Best-effort cleanup for external attachments.
/// User uploads use the strict UploadFilename constructors instead.
pub fn sanitize_filename(raw: &str, fallback_mime: &str) -> String {
    UploadFilename::sanitize_truncated(raw)
        .unwrap_or_else(|| format!("upload{}", default_extension_for_mime(fallback_mime)))
}

fn required_extension(filename: &str, sniffed_mime: &str) -> &'static str {
    let allowed_exts: &[&str] = match sniffed_mime {
        "application/pdf" => &[".pdf"],
        "image/jpeg" => &[".jpg", ".jpeg"],
        "image/png" => &[".png"],
        "image/gif" => &[".gif"],
        "image/webp" => &[".webp"],
        "image/heic" => &[".heic", ".heif"],
        _ => return "",
    };
    let lower = filename.to_ascii_lowercase();
    if allowed_exts.iter().any(|ext| lower.ends_with(ext)) {
        ""
    } else {
        default_extension_for_mime(sniffed_mime)
    }
}

impl UploadFilename {
    /// Apply the MIME suffix to an already cleaned basename without silently shortening it.
    pub fn try_with_mime(name: &str, mime: &str) -> Result<Self, UploadFilenameError> {
        let suffix = required_extension(name, mime);
        Self::try_new(format!("{name}{suffix}"))
    }

    /// The name of a file that gets contents of another type: the old ending goes, and the new one comes.
    pub fn for_contents(name: &str, mime: &str) -> Result<Self, UploadFilenameError> {
        const BINARY: &[&str] = &[
            ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".heif",
        ];
        const TEXT: &[&str] = &[".txt", ".md", ".csv", ".json"];
        let lower = name.to_ascii_lowercase();
        let stem = |endings: &[&str]| {
            endings
                .iter()
                .find(|ending| lower.len() > ending.len() && lower.ends_with(**ending))
                .and_then(|ending| name.get(..name.len() - ending.len()))
        };
        // Text can have any ending, except that of a picture or PDF.
        let is_binary = !required_extension("", mime).is_empty();
        let renamed = match default_extension_for_mime(mime) {
            ".bin" => None,
            _ if is_binary && required_extension(name, mime).is_empty() => None,
            ending if is_binary => {
                Some((stem(BINARY).or_else(|| stem(TEXT)).unwrap_or(name), ending))
            }
            ending => stem(BINARY).map(|stem| (stem, ending)),
        };
        Self::try_new(renamed.map_or_else(
            || name.to_string(),
            |(stem, ending)| format!("{stem}{ending}"),
        ))
    }
}

/// For external attachments, shorten the stem to leave room for the required extension.
pub fn enforce_mime_extension(sanitized_filename: &str, sniffed_mime: &str) -> String {
    let suffix = required_extension(sanitized_filename, sniffed_mime);
    let max_stem = UploadFilename::MAX_CHARS.saturating_sub(suffix.len());
    let stem: String = sanitized_filename.chars().take(max_stem).collect();
    format!("{stem}{suffix}")
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::same_type("lease.PDF", "application/pdf", "lease.PDF")]
    #[case::picture_becomes_pdf("lease.png", "application/pdf", "lease.pdf")]
    #[case::text_becomes_picture("lease.txt", "image/jpeg", "lease.jpg")]
    #[case::pdf_becomes_text("lease.pdf", "text/plain", "lease.txt")]
    #[case::text_keeps_any_ending("lease.log", "text/plain", "lease.log")]
    #[case::unknown_ending_stays("lease.v2", "application/pdf", "lease.v2.pdf")]
    #[case::unknown_type("lease.pdf", "application/zip", "lease.pdf")]
    #[case::only_an_ending(".pdf", "image/png", ".pdf.png")]
    fn the_ending_follows_the_contents(
        #[case] name: &str,
        #[case] mime: &str,
        #[case] expected: &str,
    ) -> Result<(), UploadFilenameError> {
        assert_eq!(UploadFilename::for_contents(name, mime)?.as_str(), expected);
        Ok(())
    }

    #[rstest]
    #[case::pdf(b"%PDF-1.7\n...", Some(SniffedMime { mime: "application/pdf" }))]
    #[case::jpeg(b"\xff\xd8\xff\xe0\x00\x10JFIF", Some(SniffedMime { mime: "image/jpeg" }))]
    #[case::png(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", Some(SniffedMime { mime: "image/png" }))]
    #[case::gif89a(b"GIF89a\x01\x00\x01\x00", Some(SniffedMime { mime: "image/gif" }))]
    #[case::gif87a(b"GIF87a\x01\x00\x01\x00", Some(SniffedMime { mime: "image/gif" }))]
    #[case::webp(b"RIFF\x24\x00\x00\x00WEBP", Some(SniffedMime { mime: "image/webp" }))]
    #[case::heic_brand(b"\x00\x00\x00\x18ftypheic\x00\x00", Some(SniffedMime { mime: "image/heic" }))]
    #[case::heic_mif1(b"\x00\x00\x00\x18ftypmif1\x00\x00", Some(SniffedMime { mime: "image/heic" }))]
    #[case::heic_msf1(b"\x00\x00\x00\x18ftypmsf1\x00\x00", Some(SniffedMime { mime: "image/heic" }))]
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
    #[case::turned_around("invoice\u{202E}fdp.\u{202D}exe", "application/pdf", "invoicefdp.exe")]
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
    #[case::fits(1019, ".docx", 1019, ".docx")]
    #[case::too_long(1020, ".docx", 1019, ".docx")]
    #[case::last_extension(1100, ".tar.gz", 1021, ".gz")]
    #[case::no_extension(1100, "", 1024, "")]
    #[case::sentence_is_no_extension(1019, ". See the notes", 1019, ". See")]
    #[case::too_long_to_be_an_extension(1100, ".abcdefghijklmnopq", 1024, "")]
    fn shortened_filenames_keep_their_extension(
        #[case] stem: usize,
        #[case] end: &str,
        #[case] kept: usize,
        #[case] kept_end: &str,
    ) {
        assert_eq!(
            sanitize_filename(&format!("{}{end}", "界".repeat(stem)), "text/plain"),
            format!("{}{kept_end}", "界".repeat(kept))
        );
    }

    #[rstest]
    #[case::fits(83, ".docx", 83, ".docx")]
    #[case::too_long(84, ".docx", 83, ".docx")]
    #[case::no_extension(1024, "", 85, "")]
    fn download_names_fit_in_255_bytes(
        #[case] stem: usize,
        #[case] end: &str,
        #[case] kept: usize,
        #[case] kept_end: &str,
    ) {
        assert_eq!(
            UploadFilename::for_download(&format!("{}{end}", "界".repeat(stem))),
            Some(format!("{}{kept_end}", "界".repeat(kept)))
        );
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
    fn an_upload_is_named_after_the_last_part_of_its_path(
        #[case] raw: &str,
        #[case] expected: Option<&str>,
    ) {
        let name = UploadFilename::try_from_path(raw).ok();
        assert_eq!(name.as_ref().map(UploadFilename::as_str), expected);
    }

    #[test]
    fn upload_filename_validates_the_final_unicode_basename() -> Result<(), UploadFilenameError> {
        let stem = "界".repeat(UploadFilename::MAX_CHARS - 4);
        let full = format!("{stem}.pdf");
        assert_eq!(
            UploadFilename::try_from_path(&format!("dir/{full}"))?.as_str(),
            full
        );
        assert_eq!(
            UploadFilename::try_with_mime(&stem, "application/pdf")?.as_str(),
            full
        );
        assert_eq!(
            UploadFilename::try_with_mime(&full, "application/pdf")?.as_str(),
            full
        );
        assert!(matches!(
            UploadFilename::try_with_mime(&full, "image/png"),
            Err(UploadFilenameError::TooLong { .. })
        ));
        assert!(UploadFilename::try_from_path(&format!("{full}x")).is_err());
        assert_eq!(
            UploadFilename::try_from_path("bad\nname"),
            Err(UploadFilenameError::ControlCharacters)
        );
        Ok(())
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
    fn mime_type_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(
            MimeType::from_header(raw)
                .ok()
                .as_deref()
                .map(String::as_str),
            expected
        );
    }
}
