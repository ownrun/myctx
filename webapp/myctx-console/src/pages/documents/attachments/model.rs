use myctx_console_api::content::{ContentFileView, PreviewKind};
use myctx_types::{RecordUuid, UserId};

use crate::api::upload::{
    PendingInitAction, SessionIdentity, StoredMultipartSession, UploadPhase, UploadTarget,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveUploadKind {
    SingleShot,
    Multipart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadAbortReason {
    Pause,
    Cancel,
}

/// The file that gets a new version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReplaceTarget {
    pub(crate) id: RecordUuid,
    pub(crate) filename: String,
    pub(crate) revision: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingChoiceMeta {
    pub(crate) filename: String,
    pub(crate) size_bytes: u64,
    pub(crate) replaces: Option<ReplaceTarget>,
    pub(crate) resumes: Option<StoredMultipartSession>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveFileMeta {
    pub(crate) filename: String,
    pub(crate) size_bytes: u64,
    pub(crate) last_modified: i64,
    pub(crate) mime_type: String,
    pub(crate) target: UploadTarget,
    pub(crate) replace_filename: Option<String>,
    pub(crate) description: String,
}

impl ActiveFileMeta {
    pub(crate) fn identity<'a>(
        &'a self,
        user_id: UserId,
        record_id: Option<RecordUuid>,
    ) -> SessionIdentity<'a> {
        SessionIdentity {
            user_id,
            record_id,
            filename: &self.filename,
            size: self.size_bytes,
            last_modified: self.last_modified,
            target: &self.target,
            description: &self.description,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UploadUiState {
    pub(crate) phase: UploadPhase,
    pub(crate) pending_init_action: PendingInitAction,
    pub(crate) active_file: Option<ActiveFileMeta>,
    pub(crate) active_session: Option<StoredMultipartSession>,
    pub(crate) uploaded_bytes: u64,
    pub(crate) next_part_number: u32,
    pub(crate) status_note: Option<String>,
    pub(crate) error_text: Option<String>,
    pub(crate) saved_sessions: Vec<StoredMultipartSession>,
}

impl UploadUiState {
    pub(crate) fn idle(saved_sessions: Vec<StoredMultipartSession>) -> Self {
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
