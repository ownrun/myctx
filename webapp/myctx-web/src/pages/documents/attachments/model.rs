use myctx_types::{DocumentUuid, FileUuid, UploadUuid};
use myctx_wire::content::{ContentFileView, PreviewKind};

use crate::api::upload::{PendingInitAction, SessionIdentity, StoredMultipartSession, UploadPhase};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ActiveUploadKind {
    SingleShot,
    Multipart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UploadAbortReason {
    Pause,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingChoiceMeta {
    pub(super) filename: String,
    pub(super) size_bytes: u64,
    pub(super) replace_file_id: Option<FileUuid>,
    pub(super) replace_filename: Option<String>,
    pub(super) resuming_session_id: Option<UploadUuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActiveFileMeta {
    pub(super) filename: String,
    pub(super) size_bytes: u64,
    pub(super) last_modified: i64,
    pub(super) mime_type: String,
    pub(super) replace_file_id: Option<FileUuid>,
    pub(super) replace_filename: Option<String>,
    pub(super) is_secret: bool,
    pub(super) description: String,
}

impl ActiveFileMeta {
    pub(super) fn identity<'a>(
        &'a self,
        user_id: &'a str,
        document_id: DocumentUuid,
    ) -> SessionIdentity<'a> {
        SessionIdentity {
            user_id,
            document_id,
            filename: &self.filename,
            size: self.size_bytes,
            last_modified: self.last_modified,
            replace_file_id: self.replace_file_id,
            is_secret: self.is_secret,
            description: &self.description,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UploadUiState {
    pub(super) phase: UploadPhase,
    pub(super) pending_init_action: PendingInitAction,
    pub(super) active_file: Option<ActiveFileMeta>,
    pub(super) active_session: Option<StoredMultipartSession>,
    pub(super) uploaded_bytes: u64,
    pub(super) next_part_number: u32,
    pub(super) status_note: Option<String>,
    pub(super) error_text: Option<String>,
    pub(super) saved_sessions: Vec<StoredMultipartSession>,
}

impl UploadUiState {
    pub(super) fn idle(saved_sessions: Vec<StoredMultipartSession>) -> Self {
        Self {
            phase: UploadPhase::Idle,
            pending_init_action: PendingInitAction::None,
            active_file: None,
            active_session: None,
            uploaded_bytes: 0,
            next_part_number: 1,
            status_note: None,
            error_text: None,
            saved_sessions,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AttachmentKind {
    Pdf,
    Image,
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct AttachmentKindCounts {
    pub(super) total: usize,
    pub(super) pdf: usize,
    pub(super) image: usize,
    pub(super) other: usize,
}

pub(super) fn classify_attachment_kind(file: &ContentFileView) -> AttachmentKind {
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

pub(super) fn count_attachment_kinds(files: &[ContentFileView]) -> AttachmentKindCounts {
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

pub(super) fn filter_attachments(
    files: Vec<ContentFileView>,
    kind_filter: &str,
    raw_query: &str,
) -> Vec<ContentFileView> {
    let needle = raw_query.trim().to_ascii_lowercase();
    files
        .into_iter()
        .filter(|f| {
            let kind = classify_attachment_kind(f);
            match kind_filter {
                "pdf" if kind != AttachmentKind::Pdf => return false,
                "image" if kind != AttachmentKind::Image => return false,
                "other" if kind != AttachmentKind::Other => return false,
                _ => {}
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
