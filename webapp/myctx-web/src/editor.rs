use myctx_types::{DocumentTitle, Tag};
use myctx_wire::content::{ContentDocumentDetailResponse, UpdateContentDocumentRequest};

#[derive(Debug, Clone, PartialEq)]
pub struct LocalDraftBackup {
    pub version: i32,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub tags_modified: bool,
    pub saved_at_ms: f64,
}

impl LocalDraftBackup {
    pub fn to_json_string(&self) -> Option<String> {
        let obj = serde_json::json!({
            "version": self.version,
            "title": self.title,
            "body": self.body,
            "tags": self.tags,
            "tags_modified": self.tags_modified,
            "saved_at_ms": self.saved_at_ms,
        });
        serde_json::to_string(&obj).ok()
    }

    pub fn from_json_str(raw: &str) -> Option<Self> {
        let val: serde_json::Value = serde_json::from_str(raw).ok()?;
        let obj = val.as_object()?;
        let version = i32::try_from(obj.get("version")?.as_i64()?).ok()?;
        let title = obj.get("title")?.as_str()?.to_string();
        let body = obj.get("body")?.as_str()?.to_string();
        let tags = obj
            .get("tags")?
            .as_array()?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let tags_modified = obj.get("tags_modified")?.as_bool()?;
        let saved_at_ms = obj.get("saved_at_ms")?.as_f64().unwrap_or(0.0);
        Some(Self {
            version,
            title,
            body,
            tags,
            tags_modified,
            saved_at_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveBanner {
    Idle,
    Dirty,
    Saving,
    Saved,
    ValidationError(String),
    Conflict { message: String },
    Error { message: String, ambiguous: bool },
}

impl SaveBanner {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Idle => "Ready",
            Self::Dirty => "Unsaved...",
            Self::Saving => "Saving...",
            Self::Saved => "Saved",
            Self::ValidationError(_) => "Fix validation",
            Self::Conflict { .. } => "Conflict",
            Self::Error { .. } => "Save failed",
        }
    }
}

/// Pure, independently testable state machine for in-place document editing.
///
/// Guarantees:
/// - At most one in-flight `PATCH` per document at any time.
/// - Minimal `PATCH` payloads: untouched fields are sent as `None`.
/// - Body edits are blocked unless the complete (non-truncated) body was loaded.
/// - Untouched legacy tags are preserved verbatim instead of being silently dropped.
/// - `Done` stays in edit mode if validation fails, a save fails, or a conflict occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorState {
    pub editing: bool,
    pub body_editable: bool,
    pub acked_version: i32,
    pub acked_title: String,
    pub acked_body: String,
    pub acked_tags: Vec<String>,
    pub draft_title: String,
    pub draft_body: String,
    pub draft_tags: Vec<String>,
    pub tags_modified: bool,
    pub draft_rev: u64,
    pub acked_rev: u64,
    pub in_flight_rev: Option<u64>,
    pub pending_close: bool,
    pub unresolved_ambiguous: bool,
    pub banner: SaveBanner,
}

impl EditorState {
    pub fn from_document(doc: &ContentDocumentDetailResponse) -> Self {
        Self {
            editing: false,
            body_editable: !doc.body_truncated,
            acked_version: doc.version,
            acked_title: doc.title.clone(),
            acked_body: doc.body.clone(),
            acked_tags: doc.tags.clone(),
            draft_title: doc.title.clone(),
            draft_body: doc.body.clone(),
            draft_tags: doc.tags.clone(),
            tags_modified: false,
            draft_rev: 0,
            acked_rev: 0,
            in_flight_rev: None,
            pending_close: false,
            unresolved_ambiguous: false,
            banner: SaveBanner::Idle,
        }
    }

    pub fn enter_edit(&mut self, doc: &ContentDocumentDetailResponse) {
        self.editing = true;
        self.body_editable = !doc.body_truncated;
        self.acked_version = doc.version;
        self.acked_title = doc.title.clone();
        self.acked_body = doc.body.clone();
        self.acked_tags = doc.tags.clone();
        self.draft_title = doc.title.clone();
        self.draft_body = doc.body.clone();
        self.draft_tags = doc.tags.clone();
        self.tags_modified = false;
        self.draft_rev = 0;
        self.acked_rev = 0;
        self.in_flight_rev = None;
        self.pending_close = false;
        self.unresolved_ambiguous = false;
        self.banner = SaveBanner::Idle;
    }

    pub fn is_dirty(&self) -> bool {
        self.unresolved_ambiguous
            || self.draft_rev > self.acked_rev
            || self.draft_title.trim() != self.acked_title
            || (self.body_editable && self.draft_body != self.acked_body)
            || (self.tags_modified && !same_tag_set(&self.draft_tags, &self.acked_tags))
    }

    pub fn is_busy(&self) -> bool {
        self.in_flight_rev.is_some()
    }

    pub fn set_title(&mut self, value: String) {
        self.draft_title = value;
        self.mark_dirty();
    }

    pub fn set_body(&mut self, value: String) {
        if !self.body_editable {
            return;
        }
        self.draft_body = value;
        self.mark_dirty();
    }

    pub fn add_tag(&mut self, raw: &str) -> Result<(), String> {
        if self.draft_tags.len() >= Tag::MAX_PER_DOCUMENT {
            return Err(format!(
                "Maximum {} tags per document",
                Tag::MAX_PER_DOCUMENT
            ));
        }
        let valid = Tag::try_new(raw).map_err(|e| e.to_string())?.into_inner();
        if !self.draft_tags.iter().any(|t| t == &valid) {
            self.draft_tags.push(valid);
            self.tags_modified = true;
            self.mark_dirty();
        }
        Ok(())
    }

    pub fn remove_tag(&mut self, tag: &str) {
        let before = self.draft_tags.len();
        self.draft_tags.retain(|t| t != tag);
        if self.draft_tags.len() != before {
            self.tags_modified = true;
            self.mark_dirty();
        }
    }

    fn mark_dirty(&mut self) {
        self.draft_rev = self.draft_rev.saturating_add(1);
        self.pending_close = false;
        if self.in_flight_rev.is_none() {
            self.banner = SaveBanner::Dirty;
        }
    }

    /// Build a minimal `PATCH` payload for only the changed fields, validating inputs.
    /// Returns `Ok(None)` when nothing changed relative to the acknowledged server state.
    pub fn build_patch(&self) -> Result<Option<UpdateContentDocumentRequest>, String> {
        let valid_title = DocumentTitle::try_new(&self.draft_title)
            .map_err(|e| e.to_string())?
            .into_inner();
        let title_change = (valid_title != self.acked_title).then_some(valid_title);

        let body_change = if self.body_editable && self.draft_body != self.acked_body {
            Some(self.draft_body.clone())
        } else {
            None
        };

        let tags_change = if self.tags_modified && !same_tag_set(&self.draft_tags, &self.acked_tags)
        {
            let mut normalized = Vec::with_capacity(self.draft_tags.len());
            for raw in &self.draft_tags {
                let valid = Tag::try_new(raw).map_err(|e| e.to_string())?.into_inner();
                if !normalized.contains(&valid) {
                    normalized.push(valid);
                }
            }
            Some(normalized)
        } else {
            None
        };

        if title_change.is_none() && body_change.is_none() && tags_change.is_none() {
            return Ok(None);
        }

        let mut parts: Vec<&'static str> = Vec::with_capacity(3);
        if title_change.is_some() {
            parts.push("title");
        }
        if body_change.is_some() {
            parts.push("body");
        }
        if tags_change.is_some() {
            parts.push("tags");
        }
        let reason_text = match parts.as_slice() {
            [a] => format!("Updated {a}"),
            [a, b] => format!("Updated {a} and {b}"),
            [a, b, c] => format!("Updated {a}, {b}, and {c}"),
            _ => "Updated document".to_string(),
        };

        Ok(Some(UpdateContentDocumentRequest {
            expected_version: self.acked_version,
            title: title_change,
            body: body_change,
            tags: tags_change,
            reason: Some(reason_text),
        }))
    }

    /// Attempt to start a save if no PATCH is currently in flight.
    /// Returns `Some((sent_rev, request))` when the caller should issue a PATCH.
    pub fn begin_save(&mut self) -> Option<(u64, UpdateContentDocumentRequest)> {
        if !self.editing || self.in_flight_rev.is_some() {
            return None;
        }
        match self.build_patch() {
            Ok(Some(req)) => {
                let rev = self.draft_rev;
                self.in_flight_rev = Some(rev);
                self.banner = SaveBanner::Saving;
                Some((rev, req))
            }
            Ok(None) => {
                if self.unresolved_ambiguous {
                    self.pending_close = false;
                    self.banner = SaveBanner::Error {
                        message: "Previous save outcome is uncertain. Reload the latest version before closing or saving.".to_string(),
                        ambiguous: true,
                    };
                    return None;
                }
                self.acked_rev = self.draft_rev;
                self.banner = SaveBanner::Saved;
                if self.pending_close {
                    self.pending_close = false;
                    self.editing = false;
                }
                None
            }
            Err(msg) => {
                self.pending_close = false;
                self.banner = SaveBanner::ValidationError(msg);
                None
            }
        }
    }

    /// Request closing edit mode (`Done` button).
    /// Closes immediately if clean; otherwise flushes a save (or waits for the active save).
    pub fn request_done(&mut self) -> Option<(u64, UpdateContentDocumentRequest)> {
        if !self.editing {
            return None;
        }
        self.pending_close = true;
        if self.in_flight_rev.is_some() {
            return None;
        }
        self.begin_save()
    }

    /// Record a successful PATCH response.
    /// Returns a follow-up `(rev, request)` immediately if newer edits arrived while in flight.
    pub fn on_save_ok(
        &mut self,
        sent_rev: u64,
        updated: &ContentDocumentDetailResponse,
    ) -> Option<(u64, UpdateContentDocumentRequest)> {
        self.in_flight_rev = None;
        self.unresolved_ambiguous = false;
        self.acked_version = updated.version;
        self.acked_title = updated.title.clone();
        if !updated.body_truncated {
            self.acked_body = updated.body.clone();
            self.body_editable = true;
        }
        self.acked_tags = updated.tags.clone();
        self.acked_rev = self.acked_rev.max(sent_rev);

        if self.draft_rev > self.acked_rev {
            // Newer edits arrived while this PATCH was in flight; serialize the next PATCH.
            return self.begin_save();
        }

        // Everything in the draft is now acknowledged.
        self.tags_modified = false;
        self.banner = SaveBanner::Saved;
        if self.pending_close {
            self.pending_close = false;
            self.editing = false;
        }
        None
    }

    /// Record a failed PATCH response. Preserves the user's draft and keeps edit mode open.
    pub fn on_save_err(&mut self, is_conflict: bool, message: String, ambiguous: bool) {
        self.in_flight_rev = None;
        self.pending_close = false;
        if ambiguous {
            self.unresolved_ambiguous = true;
        }
        self.banner = if is_conflict {
            SaveBanner::Conflict { message }
        } else {
            SaveBanner::Error { message, ambiguous }
        };
    }

    /// Discard unsaved edits and sync to a freshly fetched document.
    pub fn reload_from_document(&mut self, doc: &ContentDocumentDetailResponse) {
        self.enter_edit(doc);
    }

    pub fn to_backup(&self, now_ms: f64) -> LocalDraftBackup {
        LocalDraftBackup {
            version: self.acked_version,
            title: self.draft_title.clone(),
            body: self.draft_body.clone(),
            tags: self.draft_tags.clone(),
            tags_modified: self.tags_modified,
            saved_at_ms: now_ms,
        }
    }

    pub fn restore_backup(&mut self, backup: &LocalDraftBackup) {
        self.draft_title = backup.title.clone();
        if self.body_editable {
            self.draft_body = backup.body.clone();
        }
        if backup.tags_modified {
            self.draft_tags = backup.tags.clone();
            self.tags_modified = true;
        }
        self.mark_dirty();
    }
}

fn same_tag_set(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().all(|item| b.contains(item))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn sample_doc(version: i32, truncated: bool) -> ContentDocumentDetailResponse {
        ContentDocumentDetailResponse {
            id: Uuid::now_v7(),
            space: "personal".to_string(),
            title: "Original title".to_string(),
            body: "First 50000 chars".to_string(),
            body_total_chars: if truncated { 70_000 } else { 17 },
            body_offset: 0,
            body_truncated: truncated,
            next_body_offset: truncated.then_some(50_000),
            tags: vec!["review".to_string()],
            external_key: None,
            starts_on: None,
            ends_on: None,
            days_left: None,
            version,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            archived_at: None,
            has_secret: false,
            secret_version: None,
            can_reveal_secret: false,
            can_manage_secret: false,
            my_access: "owner".to_string(),
            members: Vec::new(),
            circles: Vec::new(),
            files: Vec::new(),
        }
    }

    #[test]
    fn title_only_edit_on_truncated_document_never_sends_body() {
        let doc = sample_doc(3, true);
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        assert!(!ed.body_editable);

        ed.set_title("Updated title".to_string());
        let saved = ed.begin_save();
        assert!(saved.is_some());
        if let Some((_, req)) = saved {
            assert_eq!(req.expected_version, 3);
            assert_eq!(req.title.as_deref(), Some("Updated title"));
            assert_eq!(req.body, None);
            assert_eq!(req.tags, None);
        }
    }

    #[test]
    fn edit_then_done_without_changes_sends_no_patch() {
        let doc = sample_doc(4, true);
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        assert!(ed.request_done().is_none());
        assert!(!ed.editing);
    }

    #[test]
    fn concurrent_edit_while_patch_in_flight_serializes_against_new_version() {
        let doc = sample_doc(7, false);
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        ed.set_body("Draft 1".to_string());
        let first = ed.begin_save();
        assert!(first.is_some());
        let Some((rev1, req1)) = first else {
            return;
        };
        assert_eq!(req1.expected_version, 7);
        assert_eq!(ed.banner, SaveBanner::Saving);

        // User keeps typing while PATCH 1 is still in flight.
        ed.set_body("Draft 2".to_string());
        assert!(ed.begin_save().is_none());
        assert!(ed.is_busy());

        // PATCH 1 succeeds and advances server to v8 -> immediately emits PATCH 2 at v8.
        let mut v8 = doc.clone();
        v8.version = 8;
        v8.body = "Draft 1".to_string();
        let second = ed.on_save_ok(rev1, &v8);
        assert!(second.is_some());
        assert_eq!(ed.banner, SaveBanner::Saving);
        let Some((rev2, req2)) = second else {
            return;
        };
        assert_eq!(req2.expected_version, 8);
        assert_eq!(req2.body.as_deref(), Some("Draft 2"));

        // PATCH 2 completes -> now transitions to Saved.
        let mut v9 = v8;
        v9.version = 9;
        v9.body = "Draft 2".to_string();
        assert!(ed.on_save_ok(rev2, &v9).is_none());
        assert_eq!(ed.banner, SaveBanner::Saved);
        assert_eq!(ed.acked_version, 9);
    }

    #[test]
    fn done_stays_in_edit_mode_on_validation_failure_or_conflict() {
        let doc = sample_doc(2, false);
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        // Invalid empty title blocks Done and preserves edit mode.
        ed.set_title("   ".to_string());
        assert!(ed.request_done().is_none());
        assert!(ed.editing);
        assert!(matches!(ed.banner, SaveBanner::ValidationError(_)));

        // Valid title + conflict keeps draft and stays in edit mode.
        ed.set_title("Recovered title".to_string());
        assert!(ed.request_done().is_some());
        assert!(ed.editing);
        ed.on_save_err(true, "Version conflict".to_string(), false);
        assert!(ed.editing);
        assert_eq!(ed.draft_title, "Recovered title");
        assert!(matches!(ed.banner, SaveBanner::Conflict { .. }));
    }

    #[test]
    fn untouched_legacy_tags_are_preserved_when_editing_title() {
        let mut doc = sample_doc(1, false);
        doc.tags = vec!["Legacy Bad Tag!".to_string()];
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        ed.set_title("New title".to_string());
        let saved = ed.begin_save();
        assert!(saved.is_some());
        if let Some((_, req)) = saved {
            assert_eq!(req.title.as_deref(), Some("New title"));
            assert_eq!(req.tags, None);
        }
    }

    #[test]
    fn ambiguous_save_followed_by_reverting_draft_blocks_silent_close() {
        let doc = sample_doc(3, false);
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        // Edit A -> B and start PATCH, which times out ambiguously while user reverts draft to A.
        ed.set_body("Body B".to_string());
        assert!(ed.begin_save().is_some());
        ed.set_body(doc.body.clone());
        ed.on_save_err(false, "Request timed out".to_string(), true);

        assert!(ed.unresolved_ambiguous);
        assert!(ed.is_dirty());

        // Done / Retry must NOT declare Saved or close edit mode as a no-op.
        assert!(ed.request_done().is_none());
        assert!(ed.editing);
        assert!(matches!(
            ed.banner,
            SaveBanner::Error {
                ambiguous: true,
                ..
            }
        ));

        // Reloading authoritative server state clears the unresolved ambiguous flag.
        let mut server_doc = doc.clone();
        server_doc.version = 4;
        server_doc.body = "Body B".to_string();
        ed.reload_from_document(&server_doc);
        assert!(!ed.unresolved_ambiguous);
        assert!(!ed.is_dirty());
        assert_eq!(ed.draft_body, "Body B");
    }
}
