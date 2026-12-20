use myctx_wire::auth::UploadCapabilitiesView;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MULTIPART_STORAGE_KEY: &str = "myctx.multipart.uploads.v1";
pub const MAX_STORED_SESSIONS: usize = 16;
pub const MAX_PART_RETRIES: u32 = 5;

pub const SINGLE_SHOT_CANCEL_WARNING: &str = "Upload cancelled. Cancelling an in-flight upload may not roll back an already-committed server write; reload to verify.";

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMultipartSession {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "replaceFileId"
    )]
    pub replace_file_id: Option<Uuid>,
    #[serde(default, rename = "isSecret")]
    pub is_secret: bool,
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
pub struct UploadProgressSnapshot {
    pub percent: u8,
    pub uploaded_bytes: u64,
    pub total_bytes: u64,
    pub current_part: u32,
    pub total_parts: u32,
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

/// Parse stored multipart sessions JSON, upgrading legacy `item_id` keys to `document_id`
/// and dropping invalid or malformed entries.
pub fn parse_stored_sessions_json(raw: &str) -> (Vec<StoredMultipartSession>, bool) {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (Vec::new(), false);
    };
    let mut migrated = false;
    let mut out = Vec::new();
    for mut item in items {
        if let Some(obj) = item.as_object_mut()
            && !obj.contains_key("document_id")
            && let Some(item_id) = obj.remove("item_id")
        {
            obj.insert("document_id".to_string(), item_id);
            migrated = true;
        }
        if let Ok(session) = serde_json::from_value::<StoredMultipartSession>(item)
            && session.size > 0
            && session.part_size_bytes > 0
            && session.total_parts >= 1
            && !session.filename.is_empty()
        {
            out.push(session);
        }
    }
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
            && !(s.document_id == session.document_id
                && s.replace_file_id == session.replace_file_id
                && s.is_secret == session.is_secret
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
    document_id: Uuid,
    filename: &str,
    size: u64,
    last_modified: i64,
    replace_file_id: Option<Uuid>,
    is_secret: bool,
) -> Option<StoredMultipartSession> {
    sessions
        .iter()
        .rev()
        .find(|s| {
            s.document_id == document_id
                && s.replace_file_id == replace_file_id
                && s.is_secret == is_secret
                && s.filename == filename
                && s.size == size
                && s.last_modified == last_modified
        })
        .cloned()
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
            let _ = storage.set_item(MULTIPART_STORAGE_KEY, &json);
        }
        None => {
            let _ = storage.remove_item(MULTIPART_STORAGE_KEY);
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

pub fn list_stored_sessions_for_document(document_id: Uuid) -> Vec<StoredMultipartSession> {
    load_stored_sessions()
        .into_iter()
        .filter(|s| s.document_id == document_id)
        .collect()
}

pub fn find_stored_session_for_file(
    document_id: Uuid,
    filename: &str,
    size: u64,
    last_modified: i64,
    replace_file_id: Option<Uuid>,
    is_secret: bool,
) -> Option<StoredMultipartSession> {
    find_matching_session(
        &load_stored_sessions(),
        document_id,
        filename,
        size,
        last_modified,
        replace_file_id,
        is_secret,
    )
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

    #[test]
    fn resolves_upload_modes_and_chunk_threshold() {
        assert_eq!(
            resolve_attachment_upload_mode(None),
            AttachmentUploadMode::None
        );
        let both = sample_caps(true, true);
        assert_eq!(
            resolve_attachment_upload_mode(Some(&both)),
            AttachmentUploadMode::Multipart
        );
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
        assert!(!should_use_chunked_multipart(
            Some(&single_only),
            20 * 1024 * 1024
        ));
    }

    #[test]
    fn classifies_retry_lease_and_terminal_statuses() {
        assert_eq!(classify_status_failure(404), StatusFailureAction::Discard);
        assert_eq!(classify_status_failure(410), StatusFailureAction::Discard);
        assert_eq!(classify_status_failure(503), StatusFailureAction::Pause);
        assert_eq!(classify_status_failure(429), StatusFailureAction::Pause);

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
            r#"[{{"item_id":"{doc_id}","upload_id":"{upload_id}","filename":"a.pdf","size":1024,"lastModified":99,"part_size_bytes":512,"total_parts":2}}]"#
        );
        let (sessions, migrated) = parse_stored_sessions_json(&raw);
        assert!(migrated);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].document_id, doc_id);

        assert!(find_matching_session(&sessions, doc_id, "a.pdf", 1024, 99, None, false).is_some());
        assert!(find_matching_session(&sessions, doc_id, "a.pdf", 1024, 99, None, true).is_none());
    }
}
