use myctx_console_api::Timestamp;
use myctx_console_api::records::{ContentDocumentDetailResponse, UpdateContentDocumentRequest};
use myctx_markdown::{BlockNode, plain_text};
use myctx_types::{
    AuditReason, ExternalKey, RecordPrefix, RecordText, RecordTitle, Tag, ValidationError,
};
use serde::{Deserialize, Serialize};

use crate::ui::{date_text, image_text, read_without_links};

/// The prefix, external key and dates as the fields show them. A date is `2026-12-31`, or empty if there is none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceAndDates {
    pub prefix: String,
    /// Missing in a draft from an earlier version. Only an explicit empty string clears a key.
    #[serde(default)]
    pub external_key: Option<String>,
    pub starts_on: String,
    pub ends_on: String,
}

impl PlaceAndDates {
    fn of(doc: &ContentDocumentDetailResponse) -> Self {
        Self {
            prefix: doc.prefix.to_string(),
            external_key: doc.external_key.clone(),
            starts_on: date_text(doc.starts_on),
            ends_on: date_text(doc.ends_on),
        }
    }

    fn key_change(&self, saved: &Self) -> Result<Option<Option<ExternalKey>>, ValidationError> {
        if self.external_key == saved.external_key {
            return Ok(None);
        }
        let Some(value) = self.external_key.as_deref() else {
            return Ok(None);
        };
        if value.is_empty() {
            return Ok(saved.external_key.is_some().then_some(None));
        }
        let key = ExternalKey::try_new(value)?;
        Ok((Some(key.as_str()) != saved.external_key.as_deref()).then_some(Some(key)))
    }
}

/// One on each line, because an alias can have a comma. As the server keeps them: small, sorted and each one once.
pub(crate) fn alias_lines(text: &str) -> Vec<String> {
    let found: std::collections::BTreeSet<String> = text
        .lines()
        .map(|line| line.trim().to_lowercase())
        .filter(|line| !line.is_empty())
        .collect();
    found.into_iter().collect()
}

/// The change of a date, if there is one. The day begins at midnight UTC, as everywhere else.
pub(crate) fn date_change(
    draft: &str,
    acked: &str,
) -> Result<Option<Option<Timestamp>>, EditorInputError> {
    if draft == acked {
        return Ok(None);
    }
    if draft.is_empty() {
        return Ok(Some(None));
    }
    match format!("{draft}T00:00:00Z").parse() {
        Ok(day) => Ok(Some(Some(day))),
        Err(_) => Err(EditorInputError::Date),
    }
}

/// Why the editor cannot send what was typed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditorInputError {
    #[error(transparent)]
    Invalid(#[from] ValidationError),
    #[error("A date needs a day, a month and a year.")]
    Date,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LocalDraftBackup {
    pub revision: i32,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub tags_modified: bool,
    pub saved_at_ms: f64,
    /// Missing in a draft of an earlier release.
    pub place_and_dates: Option<PlaceAndDates>,
    /// Missing if the person did not change them.
    pub search_aliases: Option<String>,
}

impl LocalDraftBackup {
    pub fn to_json_string(&self) -> Option<String> {
        let obj = serde_json::json!({
            "revision": self.revision,
            "title": self.title,
            "body": self.body,
            "tags": self.tags,
            "tags_modified": self.tags_modified,
            "saved_at_ms": self.saved_at_ms,
            "place_and_dates": self.place_and_dates,
            "search_aliases": self.search_aliases,
        });
        serde_json::to_string(&obj).ok()
    }

    pub fn from_json_str(raw: &str) -> Option<Self> {
        let val: serde_json::Value = serde_json::from_str(raw).ok()?;
        let obj = val.as_object()?;
        let revision = i32::try_from(obj.get("revision")?.as_i64()?).ok()?;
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
        let place_and_dates = obj
            .get("place_and_dates")
            .and_then(|found| PlaceAndDates::deserialize(found).ok());
        let search_aliases = obj
            .get("search_aliases")
            .and_then(|found| found.as_str().map(str::to_string));
        Some(Self {
            revision,
            title,
            body,
            tags,
            tags_modified,
            saved_at_ms,
            place_and_dates,
            search_aliases,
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
            Self::Dirty => "Auto-saving...",
            Self::Saving => "Saving...",
            Self::Saved => "Saved",
            Self::ValidationError(_) => "Check the fields",
            Self::Conflict { .. } | Self::Error { .. } => "Not saved",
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
    /// Neither a reason nor a draft in the browser may keep parts of the text.
    pub sensitive: bool,
    pub body_editable: bool,
    pub acked_revision: i32,
    pub acked_title: String,
    pub acked_body: String,
    pub acked_tags: Vec<String>,
    pub acked_place_and_dates: PlaceAndDates,
    pub draft_title: String,
    pub draft_body: String,
    pub draft_tags: Vec<String>,
    pub draft_place_and_dates: PlaceAndDates,
    /// Last key edit in this draft. A person can change the key back during a save.
    external_key_rev: u64,
    pub acked_search_aliases: Vec<String>,
    /// The text of the field, with one on each line.
    pub search_aliases: String,
    /// The `draft_rev` of the last change by the person that is not saved. Without one, those of the server count.
    pub search_aliases_rev: Option<u64>,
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
        let aliases = doc.search_aliases.clone().unwrap_or_default();
        Self {
            editing: false,
            sensitive: doc.sensitive,
            body_editable: !doc.text_truncated,
            acked_revision: doc.revision,
            acked_title: doc.title.clone(),
            acked_body: doc.text.clone(),
            acked_tags: doc.tags.clone(),
            acked_place_and_dates: PlaceAndDates::of(doc),
            draft_title: doc.title.clone(),
            draft_body: doc.text.clone(),
            draft_tags: doc.tags.clone(),
            draft_place_and_dates: PlaceAndDates::of(doc),
            external_key_rev: 0,
            search_aliases: aliases.join("\n"),
            acked_search_aliases: aliases,
            search_aliases_rev: None,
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
        self.sensitive = doc.sensitive;
        self.body_editable = !doc.text_truncated;
        self.acked_revision = doc.revision;
        self.acked_title = doc.title.clone();
        self.acked_body = doc.text.clone();
        self.acked_tags = doc.tags.clone();
        self.draft_title = doc.title.clone();
        self.draft_body = doc.text.clone();
        self.draft_tags = doc.tags.clone();
        self.acked_place_and_dates = PlaceAndDates::of(doc);
        self.draft_place_and_dates = self.acked_place_and_dates.clone();
        self.acked_search_aliases = doc.search_aliases.clone().unwrap_or_default();
        self.search_aliases = self.acked_search_aliases.join("\n");
        self.search_aliases_rev = None;
        self.tags_modified = false;
        self.draft_rev = 0;
        self.external_key_rev = 0;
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
            || self.place_or_dates_changed()
            || self.search_aliases_change().is_some()
    }

    /// The same prefix can be typed in another way, such as with a slash at the end.
    fn place_or_dates_changed(&self) -> bool {
        let (draft, acked) = (&self.draft_place_and_dates, &self.acked_place_and_dates);
        draft.starts_on != acked.starts_on
            || draft.ends_on != acked.ends_on
            || !matches!(draft.key_change(acked), Ok(None))
            || !RecordPrefix::try_new(&draft.prefix)
                .is_ok_and(|prefix| prefix.as_str() == acked.prefix)
    }

    fn search_aliases_change(&self) -> Option<Vec<String>> {
        self.search_aliases_rev?;
        let typed = alias_lines(&self.search_aliases);
        (typed != self.acked_search_aliases).then_some(typed)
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

    pub fn set_place_and_dates(&mut self, value: PlaceAndDates) {
        self.mark_dirty();
        if value.external_key != self.draft_place_and_dates.external_key {
            self.external_key_rev = self.draft_rev;
        }
        self.draft_place_and_dates = value;
    }

    pub fn set_search_aliases(&mut self, value: String) {
        self.search_aliases = value;
        self.mark_dirty();
        self.search_aliases_rev = Some(self.draft_rev);
    }

    pub fn add_tag(&mut self, raw: &str) -> Result<(), ValidationError> {
        let cleaned = normalize_tag_input(raw);
        if cleaned.is_empty() {
            return Ok(());
        }
        let valid = Tag::try_new(&cleaned)?.into_inner();
        if self
            .draft_tags
            .iter()
            .any(|t| normalize_tag_input(t) == valid)
        {
            return Ok(());
        }
        if self.draft_tags.len() >= Tag::MAX_PER_DOCUMENT {
            return Err(ValidationError::TooManyTags {
                max_count: Tag::MAX_PER_DOCUMENT,
            });
        }
        self.draft_tags.push(valid);
        self.tags_modified = true;
        self.mark_dirty();
        Ok(())
    }

    pub fn remove_tag(&mut self, tag: &str) {
        let target = normalize_tag_input(tag);
        let before = self.draft_tags.len();
        self.draft_tags.retain(|t| normalize_tag_input(t) != target);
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
    pub fn build_patch(&self) -> Result<Option<UpdateContentDocumentRequest>, EditorInputError> {
        let valid_title = RecordTitle::try_new(&self.draft_title).map_err(ValidationError::from)?;
        let title_change = (valid_title.as_str() != self.acked_title).then_some(valid_title);

        let body_change = if self.body_editable && self.draft_body != self.acked_body {
            let body = RecordText::try_entered(self.draft_body.as_str());
            Some(body.map_err(ValidationError::from)?)
        } else {
            None
        };

        let tags_change = if self.tags_modified && !same_tag_set(&self.draft_tags, &self.acked_tags)
        {
            let mut normalized = Vec::with_capacity(self.draft_tags.len());
            self.draft_tags.iter().try_for_each(|raw| {
                let cleaned = normalize_tag_input(raw);
                if cleaned.is_empty() {
                    return Ok::<_, ValidationError>(());
                }
                let valid = Tag::try_new(&cleaned)?.into_inner();
                if !normalized.contains(&valid) {
                    normalized.push(valid);
                }
                Ok(())
            })?;
            Some(normalized)
        } else {
            None
        };

        let (draft, acked) = (&self.draft_place_and_dates, &self.acked_place_and_dates);
        let prefix = RecordPrefix::try_new(&draft.prefix).map_err(ValidationError::from)?;
        let prefix_change = (prefix.as_str() != acked.prefix).then_some(prefix);
        let external_key = draft.key_change(acked)?;
        let starts_on = date_change(&draft.starts_on, &acked.starts_on)?;
        let ends_on = date_change(&draft.ends_on, &acked.ends_on)?;
        let search_aliases = self.search_aliases_change();

        if title_change.is_none()
            && body_change.is_none()
            && tags_change.is_none()
            && prefix_change.is_none()
            && external_key.is_none()
            && starts_on.is_none()
            && ends_on.is_none()
            && search_aliases.is_none()
        {
            return Ok(None);
        }

        let dates_change = starts_on.is_some() || ends_on.is_some();
        let others: Vec<_> = [
            (prefix_change.is_some(), "prefix"),
            (dates_change, "dates"),
            (external_key.is_some(), "external key"),
        ]
        .into_iter()
        .filter_map(|(changed, part)| changed.then_some(part))
        .collect();
        let reason_text = if self.sensitive {
            "Edited in the console".to_string()
        } else {
            build_auto_edit_reason(
                title_change.as_ref().map(RecordTitle::as_str),
                &self.acked_body,
                body_change.as_ref().map(|text| text.as_ref().expose()),
                &self.acked_tags,
                tags_change.as_deref(),
                &others,
            )
        };

        Ok(Some(UpdateContentDocumentRequest {
            expected_revision: self.acked_revision,
            title: title_change,
            text: body_change,
            tags: tags_change,
            prefix: prefix_change,
            external_key,
            starts_on,
            ends_on,
            search_aliases,
            reason: AuditReason::try_new(reason_text).ok(),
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
                self.search_aliases_rev = None;
                self.banner = SaveBanner::Saved;
                if self.pending_close {
                    self.pending_close = false;
                    self.editing = false;
                }
                None
            }
            Err(msg) => {
                self.pending_close = false;
                self.banner = SaveBanner::ValidationError(msg.to_string());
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
        self.sensitive = updated.sensitive;
        self.acked_revision = updated.revision;
        self.acked_title = updated.title.clone();
        if !updated.text_truncated {
            self.acked_body = updated.text.clone();
            self.body_editable = true;
        }
        self.acked_tags = updated.tags.clone();
        // A personal key can change without changing the record's revision. Do not send an
        // earlier key back with a title or text typed while the save was in flight.
        if self.external_key_rev <= sent_rev {
            self.draft_place_and_dates
                .external_key
                .clone_from(&updated.external_key);
        }
        self.acked_place_and_dates = PlaceAndDates::of(updated);
        let aliases = updated.search_aliases.clone().unwrap_or_default();
        if self.search_aliases_rev.is_none_or(|rev| rev <= sent_rev) {
            // What the person typed stays as it is. Those of somebody else replace it.
            if self.search_aliases_change().is_none() && aliases != self.acked_search_aliases {
                self.search_aliases = aliases.join("\n");
            }
            self.search_aliases_rev = None;
        }
        self.acked_search_aliases = aliases;
        self.acked_rev = self.acked_rev.max(sent_rev);

        if self.draft_rev > self.acked_rev {
            // Newer edits arrived while this PATCH was in flight; serialize the next PATCH.
            return self.begin_save();
        }

        // Everything in the draft is now acknowledged.
        self.tags_modified = false;
        self.draft_place_and_dates = self.acked_place_and_dates.clone();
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

    /// A draft for the storage of the browser, which never holds a sensitive text.
    pub fn to_backup(&self, now_ms: f64) -> Option<LocalDraftBackup> {
        (!self.sensitive).then(|| LocalDraftBackup {
            revision: self.acked_revision,
            title: self.draft_title.clone(),
            body: self.draft_body.clone(),
            tags: self.draft_tags.clone(),
            tags_modified: self.tags_modified,
            saved_at_ms: now_ms,
            place_and_dates: Some({
                let mut typed = self.draft_place_and_dates.clone();
                if self
                    .in_flight_rev
                    .is_none_or(|sent| self.external_key_rev <= sent)
                    && matches!(typed.key_change(&self.acked_place_and_dates), Ok(None))
                {
                    typed.external_key = None;
                }
                typed
            }),
            search_aliases: self.search_aliases_rev.map(|_| self.search_aliases.clone()),
        })
    }

    /// The draft belongs to the revision that it began with. If the document is newer now, the save is refused.
    pub fn restore_backup(&mut self, backup: &LocalDraftBackup) {
        self.acked_revision = backup.revision;
        self.draft_title = backup.title.clone();
        if self.body_editable {
            self.draft_body = backup.body.clone();
        }
        if backup.tags_modified {
            self.draft_tags = backup.tags.clone();
            self.tags_modified = true;
        }
        if let Some(typed) = &backup.place_and_dates {
            self.draft_place_and_dates = typed.clone();
            if typed.external_key.is_none() {
                self.draft_place_and_dates
                    .external_key
                    .clone_from(&self.acked_place_and_dates.external_key);
            }
        }
        self.mark_dirty();
        if let Some(typed) = &backup.search_aliases {
            self.set_search_aliases(typed.clone());
        }
    }
}

pub fn normalize_tag_input(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('#')
        .trim()
        .to_ascii_lowercase()
}

fn summarize_body_change(old_body: &str, new_body: &str) -> String {
    if new_body.is_empty() {
        return "Cleared body".to_string();
    }
    let old_norm = old_body.replace("\r\n", "\n");
    let new_norm = new_body.replace("\r\n", "\n");
    let old_lines: Vec<&str> = if old_norm.is_empty() {
        Vec::new()
    } else {
        old_norm.split('\n').collect()
    };
    let new_lines: Vec<&str> = new_norm.split('\n').collect();

    let prefix = old_lines
        .iter()
        .zip(&new_lines)
        .take_while(|(old, new)| old == new)
        .count();
    let suffix = old_lines[prefix..]
        .iter()
        .rev()
        .zip(new_lines[prefix..].iter().rev())
        .take_while(|(old, new)| old == new)
        .count();

    let removed_count = old_lines.len() - prefix - suffix;
    let added_slice = &new_lines[prefix..new_lines.len() - suffix];
    let added_count = added_slice.len();

    let headings = |body: &str| -> Vec<String> {
        read_without_links(body)
            .iter()
            .filter_map(|block| match block {
                BlockNode::Heading { inlines, .. } => Some(plain_text(inlines, image_text)),
                _ => None,
            })
            .filter(|heading| !heading.trim().is_empty())
            .collect()
    };
    let old_headings: std::collections::BTreeSet<String> =
        headings(&old_norm).into_iter().collect();
    let new_heading = headings(&new_norm)
        .into_iter()
        .find(|heading| added_count > 0 && !old_headings.contains(heading))
        .map(|heading| {
            if heading.chars().count() > 48 {
                let clipped: String = heading.chars().take(45).collect();
                format!("{}...", clipped.trim_end())
            } else {
                heading
            }
        })
        .unwrap_or_default();

    let delta = if added_count > 0 && removed_count > 0 {
        format!("+{added_count}, -{removed_count} lines")
    } else if added_count > 0 {
        format!(
            "+{added_count} {}",
            if added_count == 1 { "line" } else { "lines" }
        )
    } else if removed_count > 0 {
        format!(
            "-{removed_count} {}",
            if removed_count == 1 { "line" } else { "lines" }
        )
    } else {
        String::new()
    };

    let mut details = Vec::new();
    if !delta.is_empty() {
        details.push(delta);
    }
    if !new_heading.is_empty() {
        details.push(format!("added \"{new_heading}\""));
    }
    if details.is_empty() {
        "Updated body".to_string()
    } else {
        format!("Updated body ({})", details.join("; "))
    }
}

fn build_auto_edit_reason(
    title_change: Option<&str>,
    old_body: &str,
    body_change: Option<&str>,
    old_tags: &[String],
    tags_change: Option<&[String]>,
    others: &[&'static str],
) -> String {
    let mut parts: Vec<&'static str> = Vec::with_capacity(5);
    if title_change.is_some() {
        parts.push("title");
    }
    if body_change.is_some() {
        parts.push("body");
    }
    if tags_change.is_some() {
        parts.push("tags");
    }
    parts.extend(others);
    if parts.is_empty() {
        return "Edited in web console".to_string();
    }
    if parts.len() == 1
        && let Some(new_title) = title_change
    {
        let clean: String = new_title.split_whitespace().collect::<Vec<_>>().join(" ");
        if !clean.is_empty() {
            let clipped = if clean.chars().count() > 60 {
                let head: String = clean.chars().take(57).collect();
                format!("{}...", head.trim_end())
            } else {
                clean
            };
            return format!("Renamed to \"{clipped}\"");
        }
        return "Updated title".to_string();
    }
    if parts.len() == 1
        && let Some(next_tags) = tags_change
    {
        let orig_set: std::collections::BTreeSet<String> = old_tags
            .iter()
            .map(|t| normalize_tag_input(t))
            .filter(|t| !t.is_empty())
            .collect();
        let next_set: std::collections::BTreeSet<String> = next_tags.iter().cloned().collect();
        let mut changes = Vec::new();
        next_tags.iter().for_each(|t| {
            if !orig_set.contains(t) {
                changes.push(format!("+{t}"));
            }
        });
        orig_set.iter().for_each(|t| {
            if !next_set.contains(t) {
                changes.push(format!("-{t}"));
            }
        });
        if !changes.is_empty() && changes.len() <= 4 {
            let detail = format!("Updated tags ({})", changes.join(", "));
            if detail.chars().count() <= AuditReason::MAX_CHARS {
                return detail;
            }
        }
        return "Updated tags".to_string();
    }
    if parts.len() == 1
        && let Some(new_body) = body_change
    {
        let summary = summarize_body_change(old_body, new_body);
        return summary.chars().take(AuditReason::MAX_CHARS).collect();
    }
    let label = match parts.as_slice() {
        [only] => format!("Updated {only}"),
        [a, b] => format!("Updated {a} and {b}"),
        [first @ .., last] => format!("Updated {}, and {last}", first.join(", ")),
        [] => "Updated document".to_string(),
    };
    label.chars().take(AuditReason::MAX_CHARS).collect()
}

fn same_tag_set(a: &[String], b: &[String]) -> bool {
    let norm_a: std::collections::BTreeSet<String> = a
        .iter()
        .map(|t| normalize_tag_input(t))
        .filter(|t| !t.is_empty())
        .collect();
    let norm_b: std::collections::BTreeSet<String> = b
        .iter()
        .map(|t| normalize_tag_input(t))
        .filter(|t| !t.is_empty())
        .collect();
    norm_a == norm_b
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use myctx_console_api::Timestamp;
    use myctx_types::RecordUuid;

    use super::*;

    fn sample_doc(revision: i32, truncated: bool) -> anyhow::Result<ContentDocumentDetailResponse> {
        Ok(ContentDocumentDetailResponse {
            id: RecordUuid::now_v7(),
            kind: myctx_types::RecordKind::Document,
            space: myctx_types::SpaceName::try_new("personal")?,
            prefix: myctx_types::RecordPrefix::default(),
            title: "Original title".to_string(),
            text: "First 50000 chars".to_string(),
            text_of: None,
            text_truncated: truncated,
            next_text_offset: truncated.then_some(50_000),
            tags: vec!["review".to_string()],
            external_key: None,
            starts_on: None,
            ends_on: None,
            search_aliases: Some(Vec::new()),
            days_left: None,
            version: 1,
            change: None,
            revision,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
            archived_at: None,
            sensitive: false,
            my_access: myctx_console_api::access::AclRole::Owner,
            members: Vec::new(),
            circles: Vec::new(),
            files: Vec::new(),
            contents: None,
            attached_to: Vec::new(),
            mail: None,
        })
    }

    #[test]
    fn title_only_edit_on_truncated_document_never_sends_body() -> anyhow::Result<()> {
        let doc = sample_doc(3, true)?;
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        assert!(!ed.body_editable);

        ed.set_title("Updated title".to_string());
        let (_, req) = ed.begin_save().context("expected save request")?;
        assert_eq!(req.expected_revision, 3);
        assert_eq!(
            req.title.as_ref().map(RecordTitle::as_str),
            Some("Updated title")
        );
        assert_eq!(req.text, None);
        assert_eq!(req.tags, None);
        Ok(())
    }

    #[test]
    fn edit_then_done_without_changes_sends_no_patch() -> anyhow::Result<()> {
        let doc = sample_doc(4, true)?;
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        assert!(ed.request_done().is_none());
        assert!(!ed.editing);
        Ok(())
    }

    #[test]
    fn concurrent_edit_while_patch_in_flight_serializes_against_new_version() -> anyhow::Result<()>
    {
        let doc = sample_doc(7, false)?;
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        ed.set_body("Draft 1".to_string());
        let first = ed.begin_save();
        assert!(first.is_some());
        let Some((rev1, req1)) = first else {
            return Ok(());
        };
        assert_eq!(req1.expected_revision, 7);
        assert_eq!(ed.banner, SaveBanner::Saving);

        // User keeps typing while PATCH 1 is still in flight.
        ed.set_body("Draft 2".to_string());
        assert!(ed.begin_save().is_none());
        assert!(ed.is_busy());

        // PATCH 1 succeeds and advances server to v8 -> immediately emits PATCH 2 at v8.
        let mut v8 = doc.clone();
        v8.revision = 8;
        v8.text = "Draft 1".to_string();
        let second = ed.on_save_ok(rev1, &v8);
        assert!(second.is_some());
        assert_eq!(ed.banner, SaveBanner::Saving);
        let Some((rev2, req2)) = second else {
            return Ok(());
        };
        assert_eq!(req2.expected_revision, 8);
        assert_eq!(
            req2.text.as_ref().map(|text| text.as_ref().expose()),
            Some("Draft 2")
        );

        // PATCH 2 completes -> now transitions to Saved.
        let mut v9 = v8;
        v9.revision = 9;
        v9.text = "Draft 2".to_string();
        assert!(ed.on_save_ok(rev2, &v9).is_none());
        assert_eq!(ed.banner, SaveBanner::Saved);
        assert_eq!(ed.acked_revision, 9);
        Ok(())
    }

    #[test]
    fn done_stays_in_edit_mode_on_validation_failure_or_conflict() -> anyhow::Result<()> {
        let doc = sample_doc(2, false)?;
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
        Ok(())
    }

    #[test]
    fn untouched_legacy_tags_are_preserved_when_editing_title() -> anyhow::Result<()> {
        let mut doc = sample_doc(1, false)?;
        doc.tags = vec!["Legacy Bad Tag!".to_string()];
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        ed.set_title("New title".to_string());
        let (_, req) = ed.begin_save().context("expected save request")?;
        assert_eq!(
            req.title.as_ref().map(RecordTitle::as_str),
            Some("New title")
        );
        assert_eq!(req.tags, None);
        Ok(())
    }

    #[test]
    fn ambiguous_save_followed_by_reverting_draft_blocks_silent_close() -> anyhow::Result<()> {
        let doc = sample_doc(3, false)?;
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        // Edit A -> B and start PATCH, which times out ambiguously while user reverts draft to A.
        ed.set_body("Body B".to_string());
        assert!(ed.begin_save().is_some());
        ed.set_body(doc.text.clone());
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
        server_doc.revision = 4;
        server_doc.text = "Body B".to_string();
        ed.reload_from_document(&server_doc);
        assert!(!ed.unresolved_ambiguous);
        assert!(!ed.is_dirty());
        assert_eq!(ed.draft_body, "Body B");
        Ok(())
    }

    #[test]
    fn normalizes_hash_tags_and_builds_descriptive_auto_reasons() -> anyhow::Result<()> {
        let doc = sample_doc(1, false)?;
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        assert!(ed.add_tag("  #Taxes  ").is_ok());
        assert!(ed.add_tag("##taxes").is_ok());
        assert_eq!(ed.draft_tags, vec!["review", "taxes"]);
        ed.remove_tag("#TAXES");
        assert_eq!(ed.draft_tags, vec!["review"]);

        assert!(ed.add_tag("new-tag").is_ok());
        ed.remove_tag("review");
        let patch = ed.build_patch().ok().flatten();
        assert_eq!(
            patch
                .as_ref()
                .and_then(|p| p.reason.as_ref().map(AuditReason::as_str)),
            Some("Updated tags (+new-tag, -review)")
        );

        let mut ed_title = EditorState::from_document(&doc);
        ed_title.enter_edit(&doc);
        ed_title.set_title("Renamed Doc".to_string());
        let patch = ed_title.build_patch().ok().flatten();
        assert_eq!(
            patch
                .as_ref()
                .and_then(|p| p.reason.as_ref().map(AuditReason::as_str)),
            Some("Renamed to \"Renamed Doc\"")
        );

        let mut ed_body = EditorState::from_document(&doc);
        ed_body.enter_edit(&doc);
        ed_body.set_body(String::new());
        let patch = ed_body.build_patch().ok().flatten();
        assert_eq!(
            patch
                .as_ref()
                .and_then(|p| p.reason.as_ref().map(AuditReason::as_str)),
            Some("Cleared body")
        );

        ed_body.set_body("First 50000 chars\n\n## Action items\n- Call carrier".to_string());
        let patch = ed_body.build_patch().ok().flatten();
        assert_eq!(
            patch
                .as_ref()
                .and_then(|p| p.reason.as_ref().map(AuditReason::as_str)),
            Some("Updated body (+3 lines; added \"Action items\")")
        );
        Ok(())
    }

    #[test]
    fn a_sensitive_text_reaches_neither_the_reason_nor_the_browser_storage() -> anyhow::Result<()> {
        let mut doc = sample_doc(3, false)?;
        let mut reason_and_draft = |sensitive: bool| -> anyhow::Result<(String, bool)> {
            doc.sensitive = sensitive;
            let mut ed = EditorState::from_document(&doc);
            ed.enter_edit(&doc);
            ed.set_body("Original body\n# Code 4321".to_string());
            let draft = ed.to_backup(0.0);
            let (_, req) = ed.begin_save().context("expected save request")?;
            let reason = req.reason.context("expected a reason")?;
            Ok((reason.as_str().to_string(), draft.is_some()))
        };
        assert_eq!(
            reason_and_draft(true)?,
            ("Edited in the console".to_string(), false)
        );
        let (reason, kept) = reason_and_draft(false)?;
        assert!(reason.contains("Code 4321") && kept, "{reason}");
        Ok(())
    }

    #[test]
    fn local_draft_backup_round_trips_and_rejects_malformed_json() -> anyhow::Result<()> {
        let original = LocalDraftBackup {
            revision: 12,
            title: "Family travel plan".to_string(),
            body: "# Flights\n\nConfirmed.".to_string(),
            tags: vec!["travel".to_string(), "family".to_string()],
            tags_modified: true,
            saved_at_ms: 1_760_000_000_000.5,
            place_and_dates: None,
            search_aliases: None,
        };
        let raw = original
            .to_json_string()
            .context("expected encoded draft backup JSON")?;
        let decoded = LocalDraftBackup::from_json_str(&raw);
        assert_eq!(decoded, Some(original));

        // Malformed and missing-field inputs return None.
        let malformed_cases = [
            "{not valid json",
            "[]",
            "null",
            "42",
            r#"{"title":"a","body":"b","tags":[],"tags_modified":false,"saved_at_ms":1}"#,
            r#"{"revision":"not-int","title":"a","body":"b","tags":[],"tags_modified":false,"saved_at_ms":1}"#,
            r#"{"revision":9999999999999,"title":"a","body":"b","tags":[],"tags_modified":false,"saved_at_ms":1}"#,
            r#"{"revision":1,"body":"b","tags":[],"tags_modified":false,"saved_at_ms":1}"#,
            r#"{"revision":1,"title":"a","tags":[],"tags_modified":false,"saved_at_ms":1}"#,
            r#"{"revision":1,"title":"a","body":"b","tags":"not-array","tags_modified":false,"saved_at_ms":1}"#,
            r#"{"revision":1,"title":"a","body":"b","tags":[],"tags_modified":"yes","saved_at_ms":1}"#,
            r#"{"revision":1,"title":"a","body":"b","tags":[],"tags_modified":false}"#,
        ];
        malformed_cases.iter().for_each(|raw| {
            assert_eq!(
                LocalDraftBackup::from_json_str(raw),
                None,
                "expected None for {raw}"
            );
        });

        // Non-string entries in tags are skipped and null saved_at_ms defaults to 0.0.
        let partial = LocalDraftBackup::from_json_str(
            r#"{"revision":2,"title":"T","body":"B","tags":["ok",123,null],"tags_modified":false,"saved_at_ms":null}"#,
        );
        assert_eq!(
            partial,
            Some(LocalDraftBackup {
                revision: 2,
                title: "T".to_string(),
                body: "B".to_string(),
                tags: vec!["ok".to_string()],
                tags_modified: false,
                saved_at_ms: 0.0,
                place_and_dates: None,
                search_aliases: None,
            })
        );
        Ok(())
    }

    #[test]
    fn editor_to_backup_and_restore_backup_respect_body_editable_and_tags_modified()
    -> anyhow::Result<()> {
        let doc = sample_doc(5, false)?;
        let mut src = EditorState::from_document(&doc);
        src.enter_edit(&doc);
        src.set_title("Draft title".to_string());
        src.set_body("Draft body".to_string());
        assert!(src.add_tag("urgent").is_ok());
        let typed = PlaceAndDates {
            prefix: "Travel".to_string(),
            ends_on: "2027-03-01".to_string(),
            ..PlaceAndDates::default()
        };
        src.set_place_and_dates(typed.clone());

        let backup = src.to_backup(123_456.0).context("expected a draft")?;
        assert_eq!(backup.revision, 5);
        assert_eq!(backup.title, "Draft title");
        assert_eq!(backup.body, "Draft body");
        assert_eq!(backup.tags, vec!["review", "urgent"]);
        assert!(backup.tags_modified);
        assert_eq!(backup.saved_at_ms, 123_456.0);

        // Full restore on editable document restores title, body, and modified tags.
        let mut restored = EditorState::from_document(&doc);
        restored.enter_edit(&doc);
        restored.restore_backup(&backup);
        assert_eq!(restored.draft_title, "Draft title");
        assert_eq!(restored.draft_body, "Draft body");
        assert_eq!(restored.draft_tags, vec!["review", "urgent"]);
        assert!(restored.tags_modified);
        assert_eq!(restored.draft_place_and_dates, typed);
        assert!(restored.is_dirty());
        assert_eq!(restored.banner, SaveBanner::Dirty);

        // Truncated document (`body_editable == false`) ignores backup body.
        let truncated_doc = sample_doc(5, true)?;
        let mut truncated_ed = EditorState::from_document(&truncated_doc);
        truncated_ed.enter_edit(&truncated_doc);
        assert!(!truncated_ed.body_editable);
        truncated_ed.restore_backup(&backup);
        assert_eq!(truncated_ed.draft_title, "Draft title");
        assert_eq!(truncated_ed.draft_body, truncated_doc.text);
        assert_eq!(truncated_ed.draft_tags, vec!["review", "urgent"]);

        // Backup with `tags_modified == false` preserves existing draft tags and leaves flag false.
        let mut doc_legacy = sample_doc(5, false)?;
        doc_legacy.tags = vec!["Legacy Tag!".to_string()];
        let mut legacy_ed = EditorState::from_document(&doc_legacy);
        legacy_ed.enter_edit(&doc_legacy);
        let unmodified_tags_backup = LocalDraftBackup {
            revision: 5,
            title: "Recovered title".to_string(),
            body: "Recovered body".to_string(),
            tags: vec!["different".to_string()],
            tags_modified: false,
            saved_at_ms: 999.0,
            place_and_dates: None,
            search_aliases: None,
        };
        legacy_ed.restore_backup(&unmodified_tags_backup);
        assert_eq!(legacy_ed.draft_title, "Recovered title");
        assert_eq!(legacy_ed.draft_body, "Recovered body");
        assert_eq!(legacy_ed.draft_tags, vec!["Legacy Tag!"]);
        assert!(!legacy_ed.tags_modified);
        Ok(())
    }

    #[test]
    fn add_tag_enforces_max_per_document_and_rejects_invalid_characters() -> anyhow::Result<()> {
        let mut doc = sample_doc(1, false)?;
        doc.tags.clear();
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);

        // Blank or hash-only input is ignored cleanly.
        assert!(ed.add_tag("   ").is_ok());
        assert!(ed.add_tag("###").is_ok());
        assert!(ed.draft_tags.is_empty());
        assert!(!ed.tags_modified);

        // Invalid tag characters (control characters) and oversized tags fail without mutating state.
        assert!(ed.add_tag("bad\ntag").is_err());
        assert!(ed.add_tag("bad\rtag").is_err());
        assert!(ed.add_tag("bad\0tag").is_err());
        assert!(ed.add_tag(&"t".repeat(Tag::MAX_CHARS + 1)).is_err());
        assert!(ed.draft_tags.is_empty());
        assert!(!ed.tags_modified);

        // Fill up to Tag::MAX_PER_DOCUMENT.
        let fill_res = (0..Tag::MAX_PER_DOCUMENT).try_for_each(|i| ed.add_tag(&format!("tag-{i}")));
        assert!(fill_res.is_ok());
        assert_eq!(ed.draft_tags.len(), Tag::MAX_PER_DOCUMENT);

        // Re-adding an existing tag when at capacity is a no-op.
        assert!(ed.add_tag("#TAG-0").is_ok());
        assert_eq!(ed.draft_tags.len(), Tag::MAX_PER_DOCUMENT);

        // Adding one more distinct valid tag returns TooManyTags.
        let overflow = ed.add_tag("one-too-many");
        assert_eq!(
            overflow,
            Err(ValidationError::TooManyTags {
                max_count: Tag::MAX_PER_DOCUMENT,
            })
        );
        Ok(())
    }

    #[test]
    fn summarize_body_change_handles_crlf_deltas_heading_clipping_and_dedup() {
        // Clearing body.
        assert_eq!(summarize_body_change("hello", ""), "Cleared body");

        // CRLF vs LF only change produces no spurious line delta.
        assert_eq!(
            summarize_body_change("line1\r\nline2", "line1\nline2"),
            "Updated body"
        );

        // Pure single & multi-line deletions.
        assert_eq!(
            summarize_body_change("a\nb\nc", "a\nc"),
            "Updated body (-1 line)"
        );
        assert_eq!(
            summarize_body_change("a\nb\nc\nd", "a\nd"),
            "Updated body (-2 lines)"
        );

        // Mixed additions and deletions.
        assert_eq!(
            summarize_body_change("a\nold1\nold2\nz", "a\nnew1\nnew2\nnew3\nz"),
            "Updated body (+3, -2 lines)"
        );

        // Exact 48-char heading is not clipped; >48-char heading is clipped to 45 chars + "...".
        let exact_48 = "H".repeat(48);
        assert_eq!(
            summarize_body_change("intro", &format!("intro\n## {exact_48}")),
            format!("Updated body (+1 line; added \"{exact_48}\")")
        );

        let long_heading = format!("{}   extra words", "A".repeat(44));
        assert_eq!(
            summarize_body_change("intro", &format!("intro\n### {long_heading}")),
            format!("Updated body (+1 line; added \"{}...\")", "A".repeat(44))
        );

        // Existing heading dedup: skips headings already present in old_body and picks a new one.
        let old_with_heading = "# Summary\nOld line";
        let new_with_dup = "# Summary\nOld line\n# Summary\n## Follow up";
        assert_eq!(
            summarize_body_change(old_with_heading, new_with_dup),
            "Updated body (+2 lines; added \"Follow up\")"
        );

        // Duplicate heading only -> omits added heading clause.
        let new_only_dup = "# Summary\nOld line\n## Summary";
        assert_eq!(
            summarize_body_change(old_with_heading, new_only_dup),
            "Updated body (+1 line)"
        );

        // Malformed markdown headings (#no-space, ####### seven hashes, empty #) are ignored.
        assert_eq!(
            summarize_body_change("a", "a\n#nospace\n####### seven\n###   "),
            "Updated body (+3 lines)"
        );

        // Without the empty line, `Notes` is a heading, but nobody added it.
        assert_eq!(
            summarize_body_change("Notes\n\n---", "Notes\n---"),
            "Updated body (-1 line)"
        );

        // A comment in code is no heading, and the reason has no formatting.
        assert_eq!(
            summarize_body_change("a", "a\n```\n# comment\n```\n# **Next** `step`"),
            "Updated body (+4 lines; added \"Next step\")"
        );
    }

    #[test]
    fn build_auto_edit_reason_formats_multi_field_and_long_single_field_changes() {
        let no_tags: Vec<String> = Vec::new();
        assert_eq!(
            build_auto_edit_reason(None, "a", None, &no_tags, None, &[]),
            "Edited in web console"
        );
        assert_eq!(
            build_auto_edit_reason(Some("New"), "a", Some("b"), &no_tags, None, &[]),
            "Updated title and body"
        );
        assert_eq!(
            build_auto_edit_reason(
                Some("New"),
                "a",
                None,
                &no_tags,
                Some(&["home".to_string()]),
                &[]
            ),
            "Updated title and tags"
        );
        assert_eq!(
            build_auto_edit_reason(
                None,
                "a",
                Some("b"),
                &no_tags,
                Some(&["home".to_string()]),
                &[]
            ),
            "Updated body and tags"
        );
        assert_eq!(
            build_auto_edit_reason(
                Some("New"),
                "a",
                Some("b"),
                &no_tags,
                Some(&["home".to_string()]),
                &[]
            ),
            "Updated title, body, and tags"
        );

        // Title >60 chars clips cleanly at 57 chars + "...".
        let long_title = format!("{} tail", "T".repeat(58));
        assert_eq!(
            build_auto_edit_reason(Some(&long_title), "a", None, &no_tags, None, &[]),
            format!("Renamed to \"{}...\"", "T".repeat(57))
        );

        // More than 4 tag changes collapses to generic "Updated tags".
        let many_tags: Vec<String> = (0..5).map(|i| format!("t{i}")).collect();
        assert_eq!(
            build_auto_edit_reason(None, "a", None, &no_tags, Some(&many_tags), &[]),
            "Updated tags"
        );
    }

    #[test]
    fn only_a_deliberate_edit_changes_the_external_key() -> anyhow::Result<()> {
        let mut doc = sample_doc(5, false)?;
        doc.external_key = Some("journal".into());
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        let mut draft = ed.to_backup(0.0).context("draft")?;
        draft.place_and_dates = Some(PlaceAndDates::default());
        ed.restore_backup(&draft);
        assert_eq!(ed.draft_place_and_dates.external_key, doc.external_key);
        assert_eq!(ed.build_patch()?, None);

        let mut typed = ed.draft_place_and_dates.clone();
        typed.external_key = Some(" journal  ".into());
        ed.set_place_and_dates(typed.clone());
        assert_eq!(ed.build_patch()?, None);
        typed.external_key = Some("bad\0key".into());
        ed.set_place_and_dates(typed.clone());
        assert!(matches!(
            ed.build_patch(),
            Err(EditorInputError::Invalid(ValidationError::ExternalKey(_)))
        ));
        typed.external_key = Some(" note ".into());
        ed.set_place_and_dates(typed.clone());
        let (rev, first) = ed.begin_save().context("set key")?;
        assert_eq!(first.expected_revision, 5);
        assert_eq!(
            first.external_key,
            Some(Some(ExternalKey::try_new("note")?))
        );
        assert_eq!(
            first.reason.as_ref().map(AuditReason::as_str),
            Some("Updated external key")
        );
        typed.external_key = Some(String::new());
        ed.set_place_and_dates(typed);
        doc.external_key = Some("note".into());
        doc.revision = 6;
        let (_, next) = ed.on_save_ok(rev, &doc).context("clear key")?;
        assert_eq!(next.expected_revision, 6);
        assert_eq!(next.external_key, Some(None));
        Ok(())
    }

    #[test]
    fn changing_a_key_back_while_saving_survives_the_reply_and_a_reload() -> anyhow::Result<()> {
        let mut doc = sample_doc(5, false)?;
        doc.external_key = Some("journal".into());
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        let original = ed.draft_place_and_dates.clone();
        let mut changed = original.clone();
        changed.external_key = Some("note".into());
        ed.set_place_and_dates(changed);
        let (rev, _) = ed.begin_save().context("set key")?;
        ed.set_place_and_dates(original);
        let draft = ed.to_backup(0.0).context("draft")?;

        doc.external_key = Some("note".into());
        let (_, retry) = ed.on_save_ok(rev, &doc).context("restore key")?;
        assert_eq!(
            retry.external_key,
            Some(Some(ExternalKey::try_new("journal")?))
        );
        let mut restored = EditorState::from_document(&doc);
        restored.enter_edit(&doc);
        restored.restore_backup(&draft);
        assert_eq!(restored.build_patch()?.context("restored key")?, retry);
        Ok(())
    }

    #[test]
    fn a_title_draft_does_not_put_back_an_old_personal_key() -> anyhow::Result<()> {
        let mut doc = sample_doc(5, false)?;
        doc.external_key = Some("old".into());
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        ed.set_title("March".into());
        let draft = ed.to_backup(0.0).context("draft")?;
        let (rev, _) = ed.begin_save().context("save title")?;
        ed.set_title("April".into());
        doc.external_key = Some("new".into());
        let mut restored = EditorState::from_document(&doc);
        restored.enter_edit(&doc);
        restored.restore_backup(&draft);
        assert_eq!(
            restored.build_patch()?.context("saved draft")?.external_key,
            None
        );
        doc.title = "March".into();
        doc.revision += 1;
        let (_, req) = ed.on_save_ok(rev, &doc).context("second title")?;
        assert_eq!(req.external_key, None);
        assert_eq!(ed.draft_place_and_dates.external_key, doc.external_key);
        Ok(())
    }

    #[test]
    fn prefix_and_dates_are_sent_only_when_they_change() -> anyhow::Result<()> {
        let mut doc = sample_doc(5, false)?;
        // A time of day that the field does not show must survive.
        doc.starts_on = Some("2026-12-01T10:30:00Z".parse()?);
        doc.ends_on = Some("2026-12-31T00:00:00Z".parse()?);
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        assert_eq!(ed.draft_place_and_dates.starts_on, "2026-12-01");
        assert_eq!(ed.build_patch(), Ok(None));

        let mut typed = ed.draft_place_and_dates.clone();
        typed.prefix = "Travel/2026".to_string();
        typed.ends_on = String::new();
        ed.set_place_and_dates(typed.clone());
        let (rev, req) = ed.begin_save().context("expected save request")?;
        assert_eq!(req.prefix, Some(RecordPrefix::try_new("Travel/2026")?));
        assert_eq!(req.starts_on, None);
        assert_eq!(req.ends_on, Some(None));
        assert_eq!(
            req.reason.as_ref().map(AuditReason::as_str),
            Some("Updated prefix and dates")
        );

        doc.prefix = RecordPrefix::try_new("Travel/2026")?;
        doc.ends_on = None;
        doc.revision = 6;
        assert!(ed.on_save_ok(rev, &doc).is_none());
        assert!(!ed.is_dirty());

        typed.ends_on = "2027-01-15".to_string();
        ed.set_place_and_dates(typed);
        let (_, req) = ed.begin_save().context("expected save request")?;
        assert_eq!(req.prefix, None);
        assert_eq!(req.ends_on, Some(Some("2027-01-15T00:00:00Z".parse()?)));
        Ok(())
    }

    #[test]
    fn other_words_stay_as_they_are_typed() -> anyhow::Result<()> {
        let mut doc = sample_doc(3, false)?;
        doc.search_aliases = Some(vec!["washington, dc".into()]);
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        assert_eq!(ed.search_aliases, "washington, dc");

        // The person begins a new line and waits.
        ed.set_search_aliases("washington, dc\n".into());
        assert!(ed.begin_save().is_none());
        assert_eq!(ed.search_aliases, "washington, dc\n");
        assert!(!ed.is_dirty());

        ed.set_search_aliases("washington, dc\nThe Capital\n".into());
        let (rev, req) = ed.begin_save().context("expected a save")?;
        assert_eq!(
            req.search_aliases,
            Some(vec!["the capital".into(), "washington, dc".into()])
        );
        doc.search_aliases = Some(vec!["the capital".into(), "washington, dc".into()]);
        assert!(ed.on_save_ok(rev, &doc).is_none());
        assert_eq!(ed.search_aliases, "washington, dc\nThe Capital\n");
        assert!(!ed.is_dirty());

        let mut typed = ed.draft_place_and_dates.clone();
        typed.prefix = "home/".into();
        ed.acked_place_and_dates.prefix = "home".into();
        ed.set_place_and_dates(typed);
        assert!(ed.begin_save().is_none());
        assert_eq!(ed.draft_place_and_dates.prefix, "home/");
        assert!(!ed.is_dirty());

        ed.set_search_aliases(String::new());
        let (_, req) = ed.begin_save().context("expected a save")?;
        assert_eq!(req.search_aliases, Some(Vec::new()));
        Ok(())
    }

    #[test]
    fn a_save_keeps_the_other_words_that_somebody_else_added() -> anyhow::Result<()> {
        let mut doc = sample_doc(3, false)?;
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        ed.set_title("New title".into());
        let (rev, _) = ed.begin_save().context("expected a save")?;
        ed.set_body("New text".into());
        doc.search_aliases = Some(vec!["rent".into()]);
        let (rev, req) = ed.on_save_ok(rev, &doc).context("expected a save")?;
        assert_eq!(req.search_aliases, None);
        assert_eq!(ed.search_aliases, "rent");

        // What the person typed while a save ran is sent with the next one.
        ed.set_search_aliases("rent\nflat".into());
        doc.text = "New text".into();
        let (_, req) = ed.on_save_ok(rev, &doc).context("expected a save")?;
        assert_eq!(req.search_aliases, Some(vec!["flat".into(), "rent".into()]));
        Ok(())
    }

    #[test]
    fn a_draft_has_the_other_words_only_if_the_person_changed_them() -> anyhow::Result<()> {
        let mut doc = sample_doc(3, false)?;
        let restored = |doc: &ContentDocumentDetailResponse, backup: &LocalDraftBackup| {
            let raw = backup.to_json_string().context("expected a draft")?;
            let backup = LocalDraftBackup::from_json_str(&raw).context("expected a draft")?;
            let mut ed = EditorState::from_document(doc);
            ed.enter_edit(doc);
            ed.restore_backup(&backup);
            let (_, req) = ed.begin_save().context("expected a save")?;
            anyhow::Ok(req.search_aliases)
        };
        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        ed.set_body("New text".into());
        let untouched = ed.to_backup(0.0).context("expected a draft")?;
        // Somebody adds one while the draft waits.
        doc.search_aliases = Some(vec!["rent".into()]);
        assert_eq!(restored(&doc, &untouched)?, None);

        let mut ed = EditorState::from_document(&doc);
        ed.enter_edit(&doc);
        ed.set_search_aliases(String::new());
        let cleared = ed.to_backup(0.0).context("expected a draft")?;
        assert_eq!(restored(&doc, &cleared)?, Some(Vec::new()));
        Ok(())
    }
}
