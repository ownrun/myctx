use std::time::Duration;

use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::transfers::{MultipartInitRequest, NewFileDetails};
use myctx_types::{
    RecordPrefix, RecordText, RecordUuid, SpaceName, UploadFilename, UploadUuid, UserId,
};
use serde::{Deserialize, Serialize};

use crate::components::Place;

pub const MULTIPART_STORAGE_KEY: &str = "myctx.multipart.uploads.v2";
pub const MAX_STORED_SESSIONS: usize = 16;
pub const MAX_PART_RETRIES: u32 = 5;

pub const SINGLE_SHOT_CANCEL_WARNING: &str = "Upload cancelled. Cancelling an in-flight upload may not roll back an already-committed server write; reload to verify.";
pub const COMPLETION_ABORT_CONFLICT_WARNING: &str = "Upload finalization is already in progress or committed on the server. Reloaded attachments to reflect current state.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentUploadMode {
    Multipart,
    SingleShot,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusFailureAction {
    Discard,
    Pause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadPhase {
    Idle,
    Initializing,
    Uploading,
    Completing,
    Paused,
    Error,
}

impl UploadPhase {
    pub fn is_busy(self) -> bool {
        matches!(
            self,
            Self::Initializing | Self::Uploading | Self::Completing
        )
    }

    pub fn can_cancel(self) -> bool {
        !matches!(self, Self::Idle | Self::Completing)
    }

    pub fn can_pause(self, is_single_shot: bool) -> bool {
        !is_single_shot && matches!(self, Self::Initializing | Self::Uploading)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PendingInitAction {
    #[default]
    None,
    Pause,
    Cancel,
}

/// What an upload becomes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadTarget {
    /// A new file. Without a name, it is called like the chosen one.
    New {
        filename: Option<UploadFilename>,
        space: SpaceName,
        prefix: RecordPrefix,
        attach_to: Option<RecordUuid>,
        sensitive: bool,
        #[serde(default)]
        details: NewFileDetails,
    },
    /// A new version of a file, based on this revision.
    Replace { file_id: RecordUuid, revision: i32 },
}

impl UploadTarget {
    pub const fn attach_to(&self) -> Option<RecordUuid> {
        match self {
            Self::New { attach_to, .. } => *attach_to,
            Self::Replace { .. } => None,
        }
    }

    /// Where a new file goes.
    pub fn place(&self) -> Option<Place> {
        match self {
            Self::New { space, prefix, .. } => Some(Place {
                space: space.clone(),
                prefix: prefix.clone(),
            }),
            Self::Replace { .. } => None,
        }
    }

    /// The name that the person gave the new file.
    pub const fn filename(&self) -> Option<&UploadFilename> {
        match self {
            Self::New { filename, .. } => filename.as_ref(),
            Self::Replace { .. } => None,
        }
    }

    pub const fn details(&self) -> Option<&NewFileDetails> {
        match self {
            Self::New { details, .. } => Some(details),
            Self::Replace { .. } => None,
        }
    }

    pub const fn sensitive(&self) -> bool {
        matches!(
            self,
            Self::New {
                sensitive: true,
                ..
            }
        )
    }

    pub fn init_request(
        &self,
        filename: UploadFilename,
        total_size_bytes: u64,
        description: Option<RecordText>,
        mime_type: Option<String>,
    ) -> MultipartInitRequest {
        let (space, prefix, replace_file_id, expected_revision) = match self {
            Self::New { space, prefix, .. } => {
                (Some(space.clone()), Some(prefix.clone()), None, None)
            }
            Self::Replace { file_id, revision } => (None, None, Some(*file_id), Some(*revision)),
        };
        MultipartInitRequest {
            space,
            prefix,
            attach_to: self.attach_to(),
            replace_file_id,
            expected_revision,
            sensitive: self.sensitive(),
            filename: self.filename().cloned().unwrap_or(filename),
            total_size_bytes,
            description,
            details: self.details().cloned().unwrap_or_default(),
            mime_type,
            expected_sha256: None,
            reason: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMultipartSession {
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "userId")]
    pub user_id: Option<UserId>,
    pub target: UploadTarget,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "replaceFilename"
    )]
    pub replace_filename: Option<String>,
    #[serde(default, serialize_with = "myctx_secret::expose_in_json")]
    pub description: RecordText,
    pub upload_id: UploadUuid,
    /// The document or file whose page started the upload. Missing for the list of files.
    pub record_id: Option<RecordUuid>,
    pub filename: String,
    pub size: u64,
    #[serde(rename = "lastModified")]
    pub last_modified: i64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdentity<'a> {
    pub user_id: UserId,
    pub record_id: Option<RecordUuid>,
    pub filename: &'a str,
    pub size: u64,
    pub last_modified: i64,
    pub target: &'a UploadTarget,
    pub description: &'a RecordText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadProgressSnapshot {
    pub percent: u8,
    pub uploaded_bytes: u64,
    pub total_bytes: u64,
    pub current_part: u32,
    pub total_parts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeasePollErrorClass {
    Unauthorized,
    MissingSession,
    Transient,
}

pub fn resolve_attachment_upload_mode(
    uploads: Option<&UploadCapabilitiesView>,
) -> AttachmentUploadMode {
    let Some(caps) = uploads else {
        return AttachmentUploadMode::None;
    };
    if caps.multipart_enabled {
        AttachmentUploadMode::Multipart
    } else if caps.single_shot_enabled {
        AttachmentUploadMode::SingleShot
    } else {
        AttachmentUploadMode::None
    }
}

pub fn can_upload_attachment(can_write: bool, uploads: Option<&UploadCapabilitiesView>) -> bool {
    can_write && resolve_attachment_upload_mode(uploads) != AttachmentUploadMode::None
}

pub fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 502 | 503 | 504)
}

pub fn classify_status_failure(status: u16) -> StatusFailureAction {
    if status == 404 || status == 410 {
        StatusFailureAction::Discard
    } else {
        StatusFailureAction::Pause
    }
}

pub fn classify_lease_poll_error(status: u16, has_reauth_url: bool) -> LeasePollErrorClass {
    if status == 401 || has_reauth_url {
        LeasePollErrorClass::Unauthorized
    } else if status == 404 || status == 410 {
        LeasePollErrorClass::MissingSession
    } else {
        LeasePollErrorClass::Transient
    }
}

pub fn is_completion_abort_conflict(status: u16, code: Option<&str>) -> bool {
    status == 409 && matches!(code, Some("COMPLETION_IN_PROGRESS" | "ALREADY_COMMITTED"))
}

pub fn is_lease_retry_code(status: u16, code: Option<&str>) -> bool {
    status == 408
        || (status == 409
            && matches!(
                code,
                Some("PART_IN_FLIGHT" | "LEASE_EXPIRED" | "COMPLETION_IN_PROGRESS")
            ))
}

pub fn is_terminal_upload_http_status(status: u16, code: Option<&str>) -> bool {
    if !(400..500).contains(&status) {
        return false;
    }
    if is_retryable_http_status(status) || is_lease_retry_code(status, code) {
        return false;
    }
    if status == 409 && code == Some("PART_ALREADY_UPLOADED") {
        return false;
    }
    true
}

/// Compute exponential backoff delay (or `Retry-After` seconds, clamped to 30s) plus up to 500ms
/// jitter from `jitter_unit` in `[0.0, 1.0]`.
pub fn compute_retry_delay(
    attempt: u32,
    retry_after_header: Option<&str>,
    jitter_unit: f64,
) -> Duration {
    let clamped_jitter = if jitter_unit.is_finite() {
        jitter_unit.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let jitter = Duration::from_millis((clamped_jitter * 500.0).floor() as u64);
    if let Some(raw) = retry_after_header
        && let Ok(secs) = raw.trim().parse::<f64>()
        && secs.is_finite()
        && secs >= 0.0
    {
        let clamped_ms = ((secs * 1000.0).round() as u64).min(30_000);
        return Duration::from_millis(clamped_ms).saturating_add(jitter);
    }
    let exp_ms = 1000u64
        .saturating_mul(1u64.checked_shl(attempt.min(4)).unwrap_or(16))
        .min(16_000);
    Duration::from_millis(exp_ms).saturating_add(jitter)
}

pub fn slice_part_range(total_size: u64, part_number: u32, part_size_bytes: u64) -> (u64, u64) {
    let idx = u64::from(part_number.saturating_sub(1));
    let start = idx.saturating_mul(part_size_bytes).min(total_size);
    let end = start.saturating_add(part_size_bytes).min(total_size);
    (start, end)
}

pub fn calculate_upload_progress(
    uploaded_bytes: u64,
    total_bytes: u64,
    next_part_number: u32,
    total_parts: u32,
) -> UploadProgressSnapshot {
    let safe_total = total_bytes.max(1);
    let clamped_uploaded = uploaded_bytes.min(safe_total);
    let percent = ((clamped_uploaded as f64 / safe_total as f64) * 100.0)
        .round()
        .clamp(0.0, 100.0) as u8;
    let safe_total_parts = total_parts.max(1);
    let current_part = next_part_number.clamp(1, safe_total_parts);
    UploadProgressSnapshot {
        percent,
        uploaded_bytes: clamped_uploaded,
        total_bytes: safe_total,
        current_part,
        total_parts: safe_total_parts,
    }
}

pub fn session_matches_identity(
    session: &StoredMultipartSession,
    identity: &SessionIdentity<'_>,
) -> bool {
    session.user_id == Some(identity.user_id)
        && session.record_id == identity.record_id
        && session.target == *identity.target
        && session.description == *identity.description
        && session.filename == identity.filename
        && session.size == identity.size
        && session.last_modified == identity.last_modified
}

/// Validate an explicit manual-resume session candidate or fall back to a matching stored session.
/// Rejects any session whose full identity (user, record, filename, size, last_modified,
/// target, and description) does not match `identity`.
pub fn resolve_resumable_session(
    manual_candidate: Option<StoredMultipartSession>,
    stored_sessions: &[StoredMultipartSession],
    identity: &SessionIdentity<'_>,
) -> Option<StoredMultipartSession> {
    if let Some(candidate) = manual_candidate
        && session_matches_identity(&candidate, identity)
    {
        return Some(candidate);
    }
    // The browser does not store the description of a sensitive file, so it cannot see that this one is another.
    if identity.target.sensitive() {
        return None;
    }
    find_matching_session(stored_sessions, identity)
}

/// Parse stored multipart sessions JSON without invalid or malformed entries.
pub fn parse_stored_sessions_json(raw: &str) -> Vec<StoredMultipartSession> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<StoredMultipartSession>(item).ok())
        .filter(|session| {
            session.size > 0
                && session.part_size_bytes > 0
                && session.total_parts >= 1
                && !session.filename.is_empty()
        })
        .collect()
}

pub fn serialize_stored_sessions(sessions: &[StoredMultipartSession]) -> Option<String> {
    if sessions.is_empty() {
        return None;
    }
    let start = sessions.len().saturating_sub(MAX_STORED_SESSIONS);
    serde_json::to_string(&sessions[start..]).ok()
}

pub fn upsert_session(
    mut sessions: Vec<StoredMultipartSession>,
    mut session: StoredMultipartSession,
) -> Vec<StoredMultipartSession> {
    // The browser stores no text of a sensitive file. The server has it since the upload began.
    if session.target.sensitive() {
        session.description = RecordText::default();
    }
    sessions.retain(|s| {
        s.upload_id != session.upload_id
            && !(s.user_id == session.user_id
                && s.record_id == session.record_id
                && s.target == session.target
                && s.description == session.description
                && s.filename == session.filename
                && s.size == session.size
                && s.last_modified == session.last_modified)
    });
    sessions.push(session);
    if sessions.len() > MAX_STORED_SESSIONS {
        let drop_n = sessions.len() - MAX_STORED_SESSIONS;
        sessions.drain(0..drop_n);
    }
    sessions
}

pub fn find_matching_session(
    sessions: &[StoredMultipartSession],
    identity: &SessionIdentity<'_>,
) -> Option<StoredMultipartSession> {
    sessions
        .iter()
        .rev()
        .find(|s| session_matches_identity(s, identity))
        .cloned()
}

pub fn filter_sessions_for_user_record(
    sessions: Vec<StoredMultipartSession>,
    user_id: UserId,
    record_id: Option<RecordUuid>,
) -> Vec<StoredMultipartSession> {
    sessions
        .into_iter()
        .filter(|s| s.user_id == Some(user_id) && s.record_id == record_id)
        .collect()
}

fn browser_session_storage() -> Option<web_sys::Storage> {
    web_sys::window().and_then(|w| w.session_storage().ok().flatten())
}

pub fn load_stored_sessions() -> Vec<StoredMultipartSession> {
    let Some(storage) = browser_session_storage() else {
        return Vec::new();
    };
    let Ok(Some(raw)) = storage.get_item(MULTIPART_STORAGE_KEY) else {
        return Vec::new();
    };
    parse_stored_sessions_json(&raw)
}

fn write_stored_sessions(sessions: &[StoredMultipartSession]) {
    let Some(storage) = browser_session_storage() else {
        return;
    };
    match serialize_stored_sessions(sessions) {
        Some(json) => {
            if storage.set_item(MULTIPART_STORAGE_KEY, &json).is_err() {
                web_sys::console::warn_1(&"Failed to save resumable uploads.".into());
            }
        }
        None => {
            if storage.remove_item(MULTIPART_STORAGE_KEY).is_err() {
                web_sys::console::warn_1(&"Failed to clear resumable uploads.".into());
            }
        }
    }
}

pub fn save_stored_session(session: StoredMultipartSession) {
    let next = upsert_session(load_stored_sessions(), session);
    write_stored_sessions(&next);
}

pub fn remove_stored_session(upload_id: UploadUuid) {
    let mut sessions = load_stored_sessions();
    sessions.retain(|s| s.upload_id != upload_id);
    write_stored_sessions(&sessions);
}

pub fn clear_stored_sessions() {
    if let Some(storage) = browser_session_storage()
        && storage.remove_item(MULTIPART_STORAGE_KEY).is_err()
    {
        web_sys::console::warn_1(&"Failed to clear resumable uploads.".into());
    }
}

pub fn list_stored_sessions_for_record(
    user_id: UserId,
    record_id: Option<RecordUuid>,
) -> Vec<StoredMultipartSession> {
    filter_sessions_for_user_record(load_stored_sessions(), user_id, record_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_caps(multipart_enabled: bool, single_shot_enabled: bool) -> UploadCapabilitiesView {
        UploadCapabilitiesView {
            multipart_enabled,
            single_shot_enabled,
            upload_cutoff_bytes: 5 * 1024 * 1024,
            max_blob_bytes: 100 * 1024 * 1024,
        }
    }

    fn attached(document: RecordUuid, sensitive: bool) -> anyhow::Result<UploadTarget> {
        Ok(UploadTarget::New {
            filename: None,
            space: SpaceName::try_new("alice")?,
            prefix: RecordPrefix::default(),
            attach_to: Some(document),
            sensitive,
            details: NewFileDetails::default(),
        })
    }

    fn sample_session(
        user_id: Option<UserId>,
        doc_id: RecordUuid,
        upload_id: UploadUuid,
        filename: &str,
        size: u64,
        last_modified: i64,
    ) -> anyhow::Result<StoredMultipartSession> {
        Ok(StoredMultipartSession {
            user_id,
            target: attached(doc_id, false)?,
            replace_filename: None,
            description: RecordText::default(),
            upload_id,
            record_id: Some(doc_id),
            filename: filename.to_string(),
            size,
            last_modified,
            part_size_bytes: 5 * 1024 * 1024,
            total_parts: 2,
        })
    }

    #[test]
    fn resolves_upload_modes_capabilities_and_chunk_threshold() {
        assert_eq!(
            resolve_attachment_upload_mode(None),
            AttachmentUploadMode::None
        );
        let both = sample_caps(true, true);
        assert!(can_upload_attachment(true, Some(&both)));
        assert!(!can_upload_attachment(false, Some(&both)));

        let multipart_only = sample_caps(true, false);
        assert!(can_upload_attachment(true, Some(&multipart_only)));

        let single_only = sample_caps(false, true);
        assert_eq!(
            resolve_attachment_upload_mode(Some(&single_only)),
            AttachmentUploadMode::SingleShot
        );
    }

    #[test]
    fn phase_guards_forbid_cancel_during_completing_and_allow_deferred_init_pause() {
        assert!(!UploadPhase::Idle.can_cancel());
        assert!(UploadPhase::Initializing.can_cancel());
        assert!(UploadPhase::Uploading.can_cancel());
        assert!(!UploadPhase::Completing.can_cancel());
        assert!(UploadPhase::Paused.can_cancel());
        assert!(UploadPhase::Error.can_cancel());

        assert!(UploadPhase::Initializing.can_pause(false));
        assert!(UploadPhase::Uploading.can_pause(false));
        assert!(!UploadPhase::Completing.can_pause(false));
        assert!(!UploadPhase::Uploading.can_pause(true));
    }

    #[test]
    fn manual_resume_rejects_mismatched_file_session_across_pause_switch() -> anyhow::Result<()> {
        let user_1 = UserId::from_non_nil(uuid::Uuid::from_u128(101))?;
        let doc_id = RecordUuid::from_non_nil(uuid::Uuid::from_u128(10))?;
        let attached = attached(doc_id, false)?;
        let session_a = sample_session(
            Some(user_1),
            doc_id,
            UploadUuid::from_non_nil(uuid::Uuid::from_u128(1))?,
            "file-a.bin",
            10_000_000,
            1000,
        )?;
        let identity_b = SessionIdentity {
            user_id: user_1,
            record_id: Some(doc_id),
            filename: "file-b.bin",
            size: 10_000_000,
            last_modified: 2000,
            target: &attached,
            description: &RecordText::default(),
        };
        assert_eq!(
            resolve_resumable_session(
                Some(session_a.clone()),
                std::slice::from_ref(&session_a),
                &identity_b
            ),
            None
        );

        let identity_a_changed_desc = SessionIdentity {
            user_id: user_1,
            record_id: Some(doc_id),
            filename: "file-a.bin",
            size: 10_000_000,
            last_modified: 1000,
            target: &attached,
            description: &RecordText::try_new("updated description".into())?,
        };
        assert_eq!(
            resolve_resumable_session(
                Some(session_a.clone()),
                std::slice::from_ref(&session_a),
                &identity_a_changed_desc
            ),
            None
        );

        let identity_a_exact = SessionIdentity {
            user_id: user_1,
            record_id: Some(doc_id),
            filename: "file-a.bin",
            size: 10_000_000,
            last_modified: 1000,
            target: &attached,
            description: &RecordText::default(),
        };
        assert_eq!(
            resolve_resumable_session(Some(session_a.clone()), &[], &identity_a_exact),
            Some(session_a)
        );

        // A session that was saved with a description that is too long now still resumes with its upload_id.
        let long_desc = RecordText::try_new("x".repeat(501).into())?;
        let long_upload_id = UploadUuid::from_non_nil(uuid::Uuid::from_u128(99))?;
        let mut long_session = sample_session(
            Some(user_1),
            doc_id,
            long_upload_id,
            "report.pdf",
            12_000_000,
            2000,
        )?;
        long_session.description = long_desc.clone();
        let long_identity = SessionIdentity {
            user_id: user_1,
            record_id: Some(doc_id),
            filename: "report.pdf",
            size: 12_000_000,
            last_modified: 2000,
            target: &attached,
            description: &long_desc,
        };
        let resumed = resolve_resumable_session(
            Some(long_session.clone()),
            std::slice::from_ref(&long_session),
            &long_identity,
        );
        assert_eq!(resumed.map(|s| s.upload_id), Some(long_upload_id));
        Ok(())
    }

    #[test]
    fn scopes_stored_sessions_to_authenticated_user_and_isolates_legacy_entries()
    -> anyhow::Result<()> {
        let user_alice = UserId::from_non_nil(uuid::Uuid::from_u128(201))?;
        let user_bob = UserId::from_non_nil(uuid::Uuid::from_u128(202))?;
        let doc_id = RecordUuid::from_non_nil(uuid::Uuid::from_u128(42))?;
        let s1 = sample_session(
            Some(user_alice),
            doc_id,
            UploadUuid::from_non_nil(uuid::Uuid::from_u128(1))?,
            "tax.pdf",
            2048,
            10,
        )?;
        let s2 = sample_session(
            Some(user_bob),
            doc_id,
            UploadUuid::from_non_nil(uuid::Uuid::from_u128(2))?,
            "bob.pdf",
            2048,
            10,
        )?;
        let legacy = sample_session(
            None,
            doc_id,
            UploadUuid::from_non_nil(uuid::Uuid::from_u128(3))?,
            "legacy.pdf",
            2048,
            10,
        )?;

        let all = vec![s1.clone(), s2.clone(), legacy];
        let alice_list = filter_sessions_for_user_record(all.clone(), user_alice, Some(doc_id));
        assert_eq!(alice_list, vec![s1]);

        let bob_list = filter_sessions_for_user_record(all, user_bob, Some(doc_id));
        assert_eq!(bob_list, vec![s2]);
        Ok(())
    }

    #[test]
    fn classifies_retry_lease_abort_conflict_and_poll_errors() {
        assert_eq!(classify_status_failure(404), StatusFailureAction::Discard);
        assert_eq!(classify_status_failure(410), StatusFailureAction::Discard);
        assert_eq!(classify_status_failure(503), StatusFailureAction::Pause);
        assert_eq!(classify_status_failure(429), StatusFailureAction::Pause);

        assert_eq!(
            classify_lease_poll_error(401, false),
            LeasePollErrorClass::Unauthorized
        );
        assert_eq!(
            classify_lease_poll_error(403, true),
            LeasePollErrorClass::Unauthorized
        );
        assert_eq!(
            classify_lease_poll_error(404, false),
            LeasePollErrorClass::MissingSession
        );
        assert_eq!(
            classify_lease_poll_error(503, false),
            LeasePollErrorClass::Transient
        );

        assert!(is_completion_abort_conflict(
            409,
            Some("COMPLETION_IN_PROGRESS")
        ));
        assert!(is_completion_abort_conflict(409, Some("ALREADY_COMMITTED")));
        assert!(!is_completion_abort_conflict(409, Some("PART_IN_FLIGHT")));

        assert!(is_retryable_http_status(429));
        assert!(is_retryable_http_status(503));
        assert!(!is_retryable_http_status(400));

        assert!(is_lease_retry_code(409, Some("PART_IN_FLIGHT")));
        assert!(is_lease_retry_code(409, Some("COMPLETION_IN_PROGRESS")));
        assert!(!is_lease_retry_code(409, Some("PART_ALREADY_UPLOADED")));

        assert!(!is_terminal_upload_http_status(
            409,
            Some("PART_ALREADY_UPLOADED")
        ));
        assert!(!is_terminal_upload_http_status(409, Some("LEASE_EXPIRED")));
        assert!(is_terminal_upload_http_status(413, None));
        assert!(is_terminal_upload_http_status(403, None));
        assert!(!is_terminal_upload_http_status(500, None));
    }

    #[test]
    fn computes_retry_delay_and_part_ranges() {
        assert_eq!(
            compute_retry_delay(0, None, 0.0),
            Duration::from_millis(1000)
        );
        assert_eq!(
            compute_retry_delay(2, None, 0.5),
            Duration::from_millis(4250)
        );
        assert_eq!(
            compute_retry_delay(10, None, 0.0),
            Duration::from_millis(16_000)
        );
        assert_eq!(
            compute_retry_delay(0, Some("3"), 0.0),
            Duration::from_millis(3000)
        );
        assert_eq!(
            compute_retry_delay(0, Some("120"), 0.0),
            Duration::from_millis(30_000)
        );

        assert_eq!(slice_part_range(12_000_000, 1, 5_000_000), (0, 5_000_000));
        assert_eq!(
            slice_part_range(12_000_000, 3, 5_000_000),
            (10_000_000, 12_000_000)
        );

        let snap = calculate_upload_progress(5_000_000, 12_000_000, 2, 3);
        assert_eq!(snap.percent, 42);
        assert_eq!(snap.current_part, 2);
        assert_eq!(snap.total_parts, 3);
    }

    #[test]
    fn parses_and_matches_stored_sessions() -> anyhow::Result<()> {
        let user_1 = UserId::from_non_nil(uuid::Uuid::from_u128(101))?;
        let user_2 = UserId::from_non_nil(uuid::Uuid::from_u128(102))?;
        let upload_id = UploadUuid::from_non_nil(uuid::Uuid::from_u128(7))?;
        let doc_id = RecordUuid::from_non_nil(uuid::Uuid::from_u128(42))?;
        let on_document = attached(doc_id, false)?;
        let stored = sample_session(Some(user_1), doc_id, upload_id, "a.pdf", 1024, 99)?;
        let raw = serialize_stored_sessions(std::slice::from_ref(&stored))
            .ok_or_else(|| anyhow::anyhow!("a session was stored"))?;
        let sessions = parse_stored_sessions_json(&raw);
        assert_eq!(sessions, [stored]);

        // Entries with a nil UUID are dropped cleanly.
        let nil_raw = raw.replace(&upload_id.to_string(), &uuid::Uuid::nil().to_string());
        assert!(parse_stored_sessions_json(&nil_raw).is_empty());

        // The browser keeps the description of an ordinary file only.
        let described = |sensitive| -> anyhow::Result<String> {
            let mut session = sessions[0].clone();
            session.target = attached(doc_id, sensitive)?;
            session.description = RecordText::try_new("PIN 4711".into())?;
            let saved = &upsert_session(Vec::new(), session)[0].description;
            Ok(saved.as_ref().expose().to_owned())
        };
        assert_eq!(described(false)?, "PIN 4711");
        assert_eq!(described(true)?, "");

        let match_id = SessionIdentity {
            user_id: user_1,
            record_id: Some(doc_id),
            filename: "a.pdf",
            size: 1024,
            last_modified: 99,
            target: &on_document,
            description: &RecordText::default(),
        };
        assert!(find_matching_session(&sessions, &match_id).is_some());

        // Without this, a file could lose its mark, or end up in another place.
        let sensitive = attached(doc_id, true)?;
        let replaced = UploadTarget::Replace {
            file_id: doc_id,
            revision: 1,
        };
        let elsewhere = UploadTarget::New {
            filename: None,
            space: SpaceName::try_new("household")?,
            prefix: RecordPrefix::default(),
            attach_to: Some(doc_id),
            sensitive: false,
            details: NewFileDetails::default(),
        };
        [sensitive, replaced, elsewhere].iter().for_each(|target| {
            let other = SessionIdentity { target, ..match_id };
            assert!(find_matching_session(&sessions, &other).is_none());
        });

        let other_page = SessionIdentity {
            record_id: None,
            ..match_id
        };
        assert!(find_matching_session(&sessions, &other_page).is_none());

        // Sessions from before files had a place of their own. The server ended them, too.
        let old = r#"[{"userId":"00000000-0000-0000-0000-000000000065","documentId":"00000000-0000-0000-0000-00000000002a",
            "isSecret":true,"description":"","uploadId":"00000000-0000-0000-0000-000000000007","filename":"a.pdf",
            "size":1024,"lastModified":99,"partSizeBytes":5242880,"totalParts":1}]"#;
        assert!(parse_stored_sessions_json(old).is_empty());

        let wrong_user = SessionIdentity {
            user_id: user_2,
            ..match_id
        };
        assert!(find_matching_session(&sessions, &wrong_user).is_none());
        Ok(())
    }
}
