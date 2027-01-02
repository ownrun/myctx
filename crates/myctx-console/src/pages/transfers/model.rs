use myctx_types::{RecordText, RecordUuid, UserId};

use crate::api::transfers::upload::{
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
    pub(crate) description: RecordText,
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

    /// An upload runs, or it was paused before the server knew it, so nothing of it is saved yet.
    pub(crate) fn would_be_lost(&self) -> bool {
        self.phase.is_busy() || self.phase == UploadPhase::Paused && self.active_session.is_none()
    }
}
