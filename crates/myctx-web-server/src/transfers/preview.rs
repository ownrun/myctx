use myctx_types::PreviewKind;
use myctx_types::mime::is_inline_preview_allowed;

/// Files that the console shows as text.
const TEXT_PREVIEW_MIMES: &[&str] = &[
    "text/plain",
    "text/markdown",
    "text/csv",
    "application/json",
    "text/xml",
    "application/xml",
    "text/yaml",
    "application/yaml",
    "application/x-yaml",
];

fn normalize_mime_essence(mime_type: &str) -> String {
    mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn is_text_preview_allowed(mime_type: &str) -> bool {
    let essence = normalize_mime_essence(mime_type);
    TEXT_PREVIEW_MIMES.contains(&essence.as_str())
}

pub fn classify_preview_kind(downloadable: bool, mime_type: &str) -> Option<PreviewKind> {
    if !downloadable {
        return None;
    }
    if is_inline_preview_allowed(mime_type) {
        if mime_type.trim().eq_ignore_ascii_case("application/pdf") {
            return Some(PreviewKind::Pdf);
        }
        return Some(PreviewKind::Image);
    }
    if is_text_preview_allowed(mime_type) {
        return Some(PreviewKind::Text);
    }
    None
}

#[cfg(test)]
mod tests;
