use myctx_wire::auth::UploadCapabilitiesView;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MULTIPART_STORAGE_KEY: &str = "myctx.multipart.uploads.v1";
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMultipartSession {
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "userId")]
    pub user_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "replaceFileId"
    )]
    pub replace_file_id: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "replaceFilename"
    )]
    pub replace_filename: Option<String>,
    #[serde(default, rename = "isSecret")]
    pub is_secret: bool,
    #[serde(default)]
    pub description: String,
    pub upload_id: Uuid,
    pub document_id: Uuid,
    pub filename: String,
    pub size: u64,
    #[serde(rename = "lastModified")]
    pub last_modified: i64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdentity<'a> {
    pub user_id: &'a str,
    pub document_id: Uuid,
    pub filename: &'a str,
    pub size: u64,
    pub last_modified: i64,
    pub replace_file_id: Option<Uuid>,
    pub is_secret: bool,
    pub description: &'a str,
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivateBatchOutcome {
    pub uploaded_count: usize,
    pub cancelled: bool,
    pub ambiguous_failure: bool,
    pub failures: Vec<String>,
}

impl PrivateBatchOutcome {
    /// Produce a single consolidated flash banner so a partial success never overwrites
    /// cancellation or ambiguous-outcome warnings.
    pub fn summary_message(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.uploaded_count > 0 {
            parts.push(format!("Uploaded {} private file(s).", self.uploaded_count));
        }
        if self.cancelled {
            parts.push(SINGLE_SHOT_CANCEL_WARNING.to_string());
        }
        if !self.failures.is_empty() {
            parts.push(self.failures.join(" "));
        }
        if self.ambiguous_failure {
            parts.push("Reload files before retrying to avoid duplicates.".to_string());
        }
        (!parts.is_empty()).then(|| parts.join(" "))
    }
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

pub fn can_upload_attachment(
    can_write: bool,
    can_access_vault: bool,
    uploads: Option<&UploadCapabilitiesView>,
) -> bool {
    can_write
        && can_access_vault
        && resolve_attachment_upload_mode(uploads) != AttachmentUploadMode::None
}

pub fn can_upload_private_file(
    can_access_vault: bool,
    uploads: Option<&UploadCapabilitiesView>,
) -> bool {
    can_access_vault && uploads.is_some_and(|u| u.single_shot_enabled)
}

pub fn should_use_chunked_multipart(
    uploads: Option<&UploadCapabilitiesView>,
    file_size: u64,
) -> bool {
    uploads.is_some_and(|caps| caps.multipart_enabled && file_size > caps.upload_cutoff_bytes)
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
pub fn compute_retry_delay_ms(
    attempt: u32,
    retry_after_header: Option<&str>,
    jitter_unit: f64,
) -> u32 {
    let clamped_jitter = if jitter_unit.is_finite() {
        jitter_unit.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let jitter_ms = (clamped_jitter * 500.0).floor() as u32;
    if let Some(raw) = retry_after_header
        && let Ok(secs) = raw.trim().parse::<f64>()
        && secs.is_finite()
        && secs >= 0.0
    {
        let clamped_ms = ((secs * 1000.0).round() as u64).min(30_000) as u32;
        return clamped_ms.saturating_add(jitter_ms);
    }
    let exp_ms = 1000u32
        .saturating_mul(1u32.checked_shl(attempt.min(4)).unwrap_or(16))
        .min(16_000);
    exp_ms.saturating_add(jitter_ms)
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
    session.user_id.as_deref() == Some(identity.user_id)
        && session.document_id == identity.document_id
        && session.replace_file_id == identity.replace_file_id
        && session.is_secret == identity.is_secret
        && session.description.trim() == identity.description.trim()
        && session.filename == identity.filename
        && session.size == identity.size
        && session.last_modified == identity.last_modified
}

/// Validate an explicit manual-resume session candidate or fall back to a matching stored session.
/// Rejects any session whose full identity (user, document, filename, size, last_modified,
/// replacement target, secret flag, and description) does not match `identity`.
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
    find_matching_session(stored_sessions, identity)
}

/// Parse stored multipart sessions JSON, upgrading legacy `item_id` keys to `document_id`
/// and dropping invalid or malformed entries.
pub fn parse_stored_sessions_json(raw: &str) -> (Vec<StoredMultipartSession>, bool) {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (Vec::new(), false);
    };
    let mut migrated = false;
    let out = items
        .into_iter()
        .filter_map(|mut item| {
            if let Some(obj) = item.as_object_mut()
                && !obj.contains_key("document_id")
                && let Some(item_id) = obj.remove("item_id")
            {
                obj.insert("document_id".to_string(), item_id);
                migrated = true;
            }
            serde_json::from_value::<StoredMultipartSession>(item).ok()
        })
        .filter(|session| {
            session.size > 0
                && session.part_size_bytes > 0
                && session.total_parts >= 1
                && !session.filename.is_empty()
        })
        .collect();
    (out, migrated)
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
    session: StoredMultipartSession,
) -> Vec<StoredMultipartSession> {
    sessions.retain(|s| {
        s.upload_id != session.upload_id
            && !(s.user_id == session.user_id
                && s.document_id == session.document_id
                && s.replace_file_id == session.replace_file_id
                && s.is_secret == session.is_secret
                && s.description.trim() == session.description.trim()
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

pub fn filter_sessions_for_user_document(
    sessions: Vec<StoredMultipartSession>,
    user_id: &str,
    document_id: Uuid,
) -> Vec<StoredMultipartSession> {
    sessions
        .into_iter()
        .filter(|s| s.user_id.as_deref() == Some(user_id) && s.document_id == document_id)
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
    let (sessions, migrated) = parse_stored_sessions_json(&raw);
    if migrated {
        write_stored_sessions(&sessions);
    }
    sessions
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

pub fn remove_stored_session(upload_id: Uuid) {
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

pub fn list_stored_sessions_for_document(
    user_id: &str,
    document_id: Uuid,
) -> Vec<StoredMultipartSession> {
    filter_sessions_for_user_document(load_stored_sessions(), user_id, document_id)
}

pub fn find_stored_session_for_file(
    identity: &SessionIdentity<'_>,
) -> Option<StoredMultipartSession> {
    find_matching_session(&load_stored_sessions(), identity)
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

    fn sample_session(
        user_id: Option<&str>,
        doc_id: Uuid,
        upload_id: Uuid,
        filename: &str,
        size: u64,
        last_modified: i64,
    ) -> StoredMultipartSession {
        StoredMultipartSession {
            user_id: user_id.map(str::to_owned),
            replace_file_id: None,
            replace_filename: None,
            is_secret: false,
            description: String::new(),
            upload_id,
            document_id: doc_id,
            filename: filename.to_string(),
            size,
            last_modified,
            part_size_bytes: 5 * 1024 * 1024,
            total_parts: 2,
        }
    }

    #[test]
    fn resolves_upload_modes_capabilities_and_chunk_threshold() {
        assert_eq!(
            resolve_attachment_upload_mode(None),
            AttachmentUploadMode::None
        );
        let both = sample_caps(true, true);
        assert!(can_upload_attachment(true, true, Some(&both)));
        assert!(!can_upload_attachment(true, false, Some(&both)));
        assert!(!can_upload_attachment(false, true, Some(&both)));
        assert!(can_upload_private_file(true, Some(&both)));
        assert!(!can_upload_private_file(false, Some(&both)));

        let multipart_only = sample_caps(true, false);
        assert!(can_upload_attachment(true, true, Some(&multipart_only)));
        assert!(!can_upload_private_file(true, Some(&multipart_only)));

        assert!(!should_use_chunked_multipart(Some(&both), 5 * 1024 * 1024));
        assert!(should_use_chunked_multipart(
            Some(&both),
            5 * 1024 * 1024 + 1
        ));

        let single_only = sample_caps(false, true);
        assert_eq!(
            resolve_attachment_upload_mode(Some(&single_only)),
            AttachmentUploadMode::SingleShot
        );
        assert!(can_upload_private_file(true, Some(&single_only)));
        assert!(!should_use_chunked_multipart(
            Some(&single_only),
            20 * 1024 * 1024
        ));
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
    fn manual_resume_rejects_mismatched_file_session_across_pause_switch() {
        let doc_id = Uuid::from_u128(10);
        let session_a = sample_session(
            Some("user-1"),
            doc_id,
            Uuid::from_u128(1),
            "file-a.bin",
            10_000_000,
            1000,
        );
        let identity_b = SessionIdentity {
            user_id: "user-1",
            document_id: doc_id,
            filename: "file-b.bin",
            size: 10_000_000,
            last_modified: 2000,
            replace_file_id: None,
            is_secret: false,
            description: "",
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
            user_id: "user-1",
            document_id: doc_id,
            filename: "file-a.bin",
            size: 10_000_000,
            last_modified: 1000,
            replace_file_id: None,
            is_secret: false,
            description: "updated description",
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
            user_id: "user-1",
            document_id: doc_id,
            filename: "file-a.bin",
            size: 10_000_000,
            last_modified: 1000,
            replace_file_id: None,
            is_secret: false,
            description: "",
        };
        assert_eq!(
            resolve_resumable_session(Some(session_a.clone()), &[], &identity_a_exact),
            Some(session_a)
        );

        // Existing saved session with a 501-character description resumes with its original upload_id
        // and new uploads truncate consistently with server ShortDescription::try_truncated.
        let long_desc = "x".repeat(501);
        let mut long_session = sample_session(
            Some("user-1"),
            doc_id,
            Uuid::from_u128(99),
            "report.pdf",
            12_000_000,
            2000,
        );
        long_session.description = long_desc.clone();
        let long_identity = SessionIdentity {
            user_id: "user-1",
            document_id: doc_id,
            filename: "report.pdf",
            size: 12_000_000,
            last_modified: 2000,
            replace_file_id: None,
            is_secret: false,
            description: &long_desc,
        };
        let resumed = resolve_resumable_session(
            Some(long_session.clone()),
            std::slice::from_ref(&long_session),
            &long_identity,
        );
        assert_eq!(resumed.map(|s| s.upload_id), Some(Uuid::from_u128(99)));
        let truncated = myctx_types::ShortDescription::try_truncated(&long_desc);
        assert_eq!(truncated.map(|d| d.as_str().len()), Ok(500));
    }

    #[test]
    fn scopes_stored_sessions_to_authenticated_user_and_isolates_legacy_entries() {
        let doc_id = Uuid::from_u128(42);
        let s1 = sample_session(
            Some("user-alice"),
            doc_id,
            Uuid::from_u128(1),
            "secret.pdf",
            2048,
            10,
        );
        let s2 = sample_session(
            Some("user-bob"),
            doc_id,
            Uuid::from_u128(2),
            "bob.pdf",
            2048,
            10,
        );
        let legacy = sample_session(None, doc_id, Uuid::from_u128(3), "legacy.pdf", 2048, 10);

        let all = vec![s1.clone(), s2.clone(), legacy];
        let alice_list = filter_sessions_for_user_document(all.clone(), "user-alice", doc_id);
        assert_eq!(alice_list, vec![s1]);

        let bob_list = filter_sessions_for_user_document(all, "user-bob", doc_id);
        assert_eq!(bob_list, vec![s2]);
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
    fn private_batch_summary_preserves_cancel_and_ambiguous_warnings_after_partial_success() {
        let outcome = PrivateBatchOutcome {
            uploaded_count: 1,
            cancelled: true,
            ambiguous_failure: true,
            failures: vec!["Upload failed for 'b.pdf': Network error.".to_string()],
        };
        let msg = outcome.summary_message().unwrap_or_default();
        assert!(msg.contains("Uploaded 1 private file(s)."));
        assert!(msg.contains(SINGLE_SHOT_CANCEL_WARNING));
        assert!(msg.contains("Upload failed for 'b.pdf'"));
        assert!(msg.contains("Reload files before retrying"));
    }

    #[test]
    fn computes_retry_delay_and_part_ranges() {
        assert_eq!(compute_retry_delay_ms(0, None, 0.0), 1000);
        assert_eq!(compute_retry_delay_ms(2, None, 0.5), 4250);
        assert_eq!(compute_retry_delay_ms(10, None, 0.0), 16_000);
        assert_eq!(compute_retry_delay_ms(0, Some("3"), 0.0), 3000);
        assert_eq!(compute_retry_delay_ms(0, Some("120"), 0.0), 30_000);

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
    fn parses_migrates_and_matches_stored_sessions() {
        let upload_id = Uuid::nil();
        let doc_id = Uuid::from_u128(42);
        let raw = format!(
            r#"[{{"userId":"user-1","item_id":"{doc_id}","upload_id":"{upload_id}","filename":"a.pdf","size":1024,"lastModified":99,"part_size_bytes":512,"total_parts":2}}]"#
        );
        let (sessions, migrated) = parse_stored_sessions_json(&raw);
        assert!(migrated);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].document_id, doc_id);
        assert_eq!(sessions[0].user_id.as_deref(), Some("user-1"));

        let match_id = SessionIdentity {
            user_id: "user-1",
            document_id: doc_id,
            filename: "a.pdf",
            size: 1024,
            last_modified: 99,
            replace_file_id: None,
            is_secret: false,
            description: "",
        };
        assert!(find_matching_session(&sessions, &match_id).is_some());

        let wrong_secret = SessionIdentity {
            is_secret: true,
            ..match_id
        };
        assert!(find_matching_session(&sessions, &wrong_secret).is_none());

        let wrong_user = SessionIdentity {
            user_id: "user-2",
            ..match_id
        };
        assert!(find_matching_session(&sessions, &wrong_user).is_none());
    }
}
