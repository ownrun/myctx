use myctx_console_api::records::{ContentFileView, PreviewKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachmentKind {
    Pdf,
    Image,
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AttachmentKindCounts {
    pub(crate) total: usize,
    pub(crate) pdf: usize,
    pub(crate) image: usize,
    pub(crate) other: usize,
}

pub(crate) fn classify_attachment_kind(file: &ContentFileView) -> AttachmentKind {
    let mime = file.mime_type.to_ascii_lowercase();
    if file.preview_kind == Some(PreviewKind::Pdf)
        || mime == "application/pdf"
        || file.filename.to_ascii_lowercase().ends_with(".pdf")
    {
        AttachmentKind::Pdf
    } else if file.preview_kind == Some(PreviewKind::Image) || mime.starts_with("image/") {
        AttachmentKind::Image
    } else {
        AttachmentKind::Other
    }
}

pub(crate) fn count_attachment_kinds(files: &[ContentFileView]) -> AttachmentKindCounts {
    files
        .iter()
        .fold(AttachmentKindCounts::default(), |mut acc, f| {
            acc.total += 1;
            match classify_attachment_kind(f) {
                AttachmentKind::Pdf => acc.pdf += 1,
                AttachmentKind::Image => acc.image += 1,
                AttachmentKind::Other => acc.other += 1,
            }
            acc
        })
}

pub(crate) fn filter_attachments(
    files: Vec<ContentFileView>,
    kind_filter: Option<AttachmentKind>,
    raw_query: &str,
) -> Vec<ContentFileView> {
    let needle = raw_query.trim().to_ascii_lowercase();
    files
        .into_iter()
        .filter(|f| {
            if let Some(expected) = kind_filter
                && classify_attachment_kind(f) != expected
            {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            f.filename.to_ascii_lowercase().contains(&needle)
                || f.description.to_ascii_lowercase().contains(&needle)
                || f.mime_type.to_ascii_lowercase().contains(&needle)
        })
        .collect()
}
