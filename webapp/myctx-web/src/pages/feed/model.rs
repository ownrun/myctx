use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;

use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{
    DocumentTitle, DocumentTitleError, ExternalKey, LinkRelation, LinkRelationError,
    ShortDescription, ShortDescriptionError, SpaceName, SpaceNameError,
};
use myctx_wire::sources::{
    EmailFeedCountsView, EmailFeedHitView, EmailImportStatusWire, EmailPreviewPayload,
    EmailThreadMemberView, EmailTriagePayload, GetEmailOutcomeView, PaperlessPreviewOutcomeView,
    PaperlessTriagePayload, SourceKindWire,
};
use uuid::Uuid;

use crate::pages::settings::sources::parse_csv_list;
use crate::routes::FeedStatusFilter;

pub const MAX_THREAD_IMPORT_MESSAGES: usize = 25;
pub const MAX_BATCH_SELECT: usize = 50;
pub(super) const DEFAULT_PREVIEW_BODY_CHARS: usize = 20_000;

pub(super) fn default_attachment_selection(
    attachments: &[myctx_wire::sources::EmailAttachmentMetaView],
) -> HashSet<usize> {
    attachments
        .iter()
        .enumerate()
        .filter(|(_, a)| a.importable && !a.is_inline)
        .map(|(idx, _)| idx)
        .collect()
}

pub(super) fn next_triage_candidate(
    visible: &[EmailFeedHitView],
    current_key: &FeedItemKey,
) -> Option<EmailFeedHitView> {
    let pos = visible.iter().position(|h| &hit_key(h) == current_key)?;
    visible
        .get(pos + 1)
        .or_else(|| pos.checked_sub(1).and_then(|prev| visible.get(prev)))
        .cloned()
}

pub(super) fn feed_date_group_label_from_ms(ts_ms: f64, start_of_today_ms: f64) -> &'static str {
    if !ts_ms.is_finite() || !start_of_today_ms.is_finite() {
        return "EARLIER";
    }
    if ts_ms >= start_of_today_ms {
        "TODAY"
    } else if ts_ms >= start_of_today_ms - 6.0 * 86_400_000.0 {
        "THIS WEEK"
    } else {
        "EARLIER"
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn format_thread_member_date(iso: Option<&str>) -> String {
    let Some(raw) = iso.map(str::trim).filter(|s| !s.is_empty()) else {
        return "Unknown".to_string();
    };
    let ts_ms = js_sys::Date::parse(raw);
    if ts_ms.is_nan() {
        return raw.to_string();
    }
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts_ms));
    let mon = myctx_ui::SHORT_MONTHS
        .get(d.get_month() as usize)
        .copied()
        .unwrap_or("");
    let day = d.get_date();
    let hour24 = d.get_hours();
    let min = d.get_minutes();
    let ampm = if hour24 >= 12 { "PM" } else { "AM" };
    let hour12 = match hour24 % 12 {
        0 => 12,
        h => h,
    };
    format!("{mon} {day} \u{00B7} {hour12}:{min:02} {ampm}")
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn format_thread_member_date(iso: Option<&str>) -> String {
    iso.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Unknown")
        .to_string()
}

#[cfg(target_arch = "wasm32")]
pub(super) fn feed_date_group_label(iso: Option<&str>) -> &'static str {
    let Some(raw) = iso.map(str::trim).filter(|s| !s.is_empty()) else {
        return "EARLIER";
    };
    let ts_ms = js_sys::Date::parse(raw);
    feed_date_group_label_from_ms(ts_ms, myctx_ui::start_of_today_ms())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn feed_date_group_label(_iso: Option<&str>) -> &'static str {
    "EARLIER"
}

pub(super) fn feed_table_group_label(split_label: &'static str) -> &'static str {
    match split_label {
        "TODAY" => "Today",
        "THIS WEEK" => "This Week",
        _ => "Earlier",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum FeedListKey {
    Group(&'static str, usize),
    Hit {
        key: FeedItemKey,
        status: &'static str,
        thread_count: usize,
        thread_status_counts: (usize, usize, usize),
    },
}

#[derive(Clone)]
pub(super) enum FeedListEntry {
    Group(&'static str, usize),
    Hit(Box<EmailFeedHitView>),
}

impl FeedListEntry {
    pub(super) fn key(&self) -> FeedListKey {
        match self {
            Self::Group(lbl, occ) => FeedListKey::Group(lbl, *occ),
            Self::Hit(hit) => {
                let (mut new_n, mut imported_n, mut dismissed_n) = (0usize, 0usize, 0usize);
                hit.thread_messages
                    .iter()
                    .for_each(|m| match m.import_status {
                        EmailImportStatusWire::New => new_n += 1,
                        EmailImportStatusWire::Imported => imported_n += 1,
                        EmailImportStatusWire::Dismissed => dismissed_n += 1,
                        EmailImportStatusWire::Archived => {}
                    });
                FeedListKey::Hit {
                    key: hit_key(hit),
                    status: match hit.import_status {
                        EmailImportStatusWire::New => "new",
                        EmailImportStatusWire::Imported => "imported",
                        EmailImportStatusWire::Dismissed => "dismissed",
                        EmailImportStatusWire::Archived => "archived",
                    },
                    thread_count: chain_count(hit),
                    thread_status_counts: (new_n, imported_n, dismissed_n),
                }
            }
        }
    }
}

pub(super) fn build_feed_list_entries_with(
    rows: Vec<EmailFeedHitView>,
    group_for_date: impl Fn(Option<&str>) -> &'static str,
) -> Vec<FeedListEntry> {
    let mut last_group: Option<&'static str> = None;
    let mut group_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut out = Vec::with_capacity(rows.len() + 3);
    rows.into_iter().for_each(|hit| {
        let grp = group_for_date(hit.date.as_deref());
        if last_group != Some(grp) {
            last_group = Some(grp);
            let occ = group_counts.entry(grp).or_insert(0);
            let idx = *occ;
            *occ += 1;
            out.push(FeedListEntry::Group(grp, idx));
        }
        out.push(FeedListEntry::Hit(Box::new(hit)));
    });
    out
}

/// Typed validation errors for Feed import customization options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedImportError {
    Space(SpaceNameError),
    Title(DocumentTitleError),
    LinkRelation(LinkRelationError),
    LinkNote(ShortDescriptionError),
}

impl fmt::Display for FeedImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Space(err) => write!(f, "{err}"),
            Self::Title(err) => write!(f, "{err}"),
            Self::LinkRelation(err) => write!(f, "{err}"),
            Self::LinkNote(err) => write!(f, "{err}"),
        }
    }
}

impl Error for FeedImportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Space(err) => Some(err),
            Self::Title(err) => Some(err),
            Self::LinkRelation(err) => Some(err),
            Self::LinkNote(err) => Some(err),
        }
    }
}

/// Complete, folder-scoped feed item identity matching server IMAP and Paperless keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FeedItemKey {
    Imap {
        source_id: Uuid,
        folder: String,
        uidvalidity: u32,
        uid: u32,
    },
    Paperless {
        source_id: Uuid,
        doc_id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedUndoEntry {
    Imap {
        hit_key: FeedItemKey,
        member_key: Option<FeedItemKey>,
        source_id: Uuid,
        external_key: ExternalKey,
    },
    Paperless {
        hit_key: FeedItemKey,
        source_id: Uuid,
        doc_id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FeedToast {
    pub(super) text: String,
    pub(super) undo_items: Vec<FeedUndoEntry>,
    pub(super) open_document_id: Option<Uuid>,
}

pub fn hit_doc_id(hit: &EmailFeedHitView) -> u64 {
    hit.doc_id.unwrap_or(u64::from(hit.uid))
}

pub fn hit_key(hit: &EmailFeedHitView) -> FeedItemKey {
    if hit.kind == SourceKindWire::Paperless {
        FeedItemKey::Paperless {
            source_id: hit.source_id,
            doc_id: hit_doc_id(hit),
        }
    } else {
        FeedItemKey::Imap {
            source_id: hit.source_id,
            folder: hit.folder.clone(),
            uidvalidity: hit.uidvalidity,
            uid: hit.uid,
        }
    }
}

pub fn member_preview_key(source_id: Uuid, member: &EmailThreadMemberView) -> FeedItemKey {
    FeedItemKey::Imap {
        source_id,
        folder: member.folder.clone(),
        uidvalidity: member.uidvalidity,
        uid: member.uid,
    }
}

pub fn email_preview_key(preview: &GetEmailOutcomeView) -> FeedItemKey {
    FeedItemKey::Imap {
        source_id: preview.source_id,
        folder: preview.folder.clone(),
        uidvalidity: preview.uidvalidity,
        uid: preview.uid,
    }
}

pub fn paperless_preview_key(preview: &PaperlessPreviewOutcomeView) -> FeedItemKey {
    FeedItemKey::Paperless {
        source_id: preview.source_id,
        doc_id: preview.doc_id,
    }
}

/// Look up an email's external key only from the hit itself or a preview/cache entry whose full
/// `(source_id, folder, uidvalidity, uid)` identity matches the hit.
pub fn resolve_cached_external_key(
    hit: &EmailFeedHitView,
    active_preview: Option<&GetEmailOutcomeView>,
    cache: &HashMap<FeedItemKey, GetEmailOutcomeView>,
) -> Option<String> {
    if let Some(ext) = hit
        .external_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(ext.to_string());
    }
    let expected = hit_key(hit);
    if let Some(prev) = active_preview
        && email_preview_key(prev) == expected
        && !prev.external_key.trim().is_empty()
    {
        return Some(prev.external_key.clone());
    }
    cache
        .get(&expected)
        .map(|p| p.external_key.clone())
        .filter(|s| !s.trim().is_empty())
}

pub fn is_email_chain(hit: &EmailFeedHitView) -> bool {
    hit.kind != SourceKindWire::Paperless
        && (hit.thread_count >= 2 || hit.thread_messages.len() >= 2)
}

pub fn chain_count(hit: &EmailFeedHitView) -> usize {
    if !is_email_chain(hit) {
        1
    } else {
        hit.thread_count.max(hit.thread_messages.len()).max(1)
    }
}

pub fn is_batch_selectable(hit: &EmailFeedHitView) -> bool {
    matches!(
        hit.import_status,
        EmailImportStatusWire::New | EmailImportStatusWire::Dismissed
    )
}

pub fn extract_sender_display(from: &str) -> String {
    let trimmed = from.trim();
    if trimmed.is_empty() {
        return "(Unknown sender)".to_string();
    }
    if let Some((before_lt, _)) = trimmed.split_once('<') {
        let name = before_lt.trim().trim_matches(|c| c == '"' || c == '\'');
        if !name.is_empty() {
            return name.to_string();
        }
    }
    trimmed.trim_matches(|c| c == '<' || c == '>').to_string()
}

pub fn hit_sender_label(hit: &EmailFeedHitView) -> String {
    if hit.kind == SourceKindWire::Paperless {
        return hit
            .correspondent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Paperless")
            .to_string();
    }
    if is_email_chain(hit) {
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        let raw_list: Vec<String> = if !hit.thread_participants.is_empty() {
            hit.thread_participants.clone()
        } else {
            hit.thread_messages
                .iter()
                .map(|m| extract_sender_display(&m.from))
                .collect()
        };
        raw_list.into_iter().for_each(|p| {
            let clean = p.trim();
            if clean.is_empty() {
                return;
            }
            if seen.insert(clean.to_ascii_lowercase()) {
                names.push(clean.to_string());
            }
        });
        if names.is_empty() {
            return extract_sender_display(&hit.from);
        }
        if names.len() <= 3 {
            return names.join(", ");
        }
        return format!("{}, {}, +{}", names[0], names[1], names.len() - 2);
    }
    extract_sender_display(&hit.from)
}

pub fn compute_thread_status(members: &[EmailThreadMemberView]) -> EmailImportStatusWire {
    if members
        .iter()
        .any(|m| m.import_status == EmailImportStatusWire::New)
    {
        return EmailImportStatusWire::New;
    }
    if members
        .iter()
        .any(|m| m.import_status == EmailImportStatusWire::Imported)
    {
        return EmailImportStatusWire::Imported;
    }
    if !members.is_empty()
        && members
            .iter()
            .all(|m| m.import_status == EmailImportStatusWire::Dismissed)
    {
        return EmailImportStatusWire::Dismissed;
    }
    EmailImportStatusWire::Archived
}

pub(super) fn recompute_thread_aggregate(msg: &mut EmailFeedHitView) {
    if msg.thread_messages.is_empty() {
        return;
    }
    msg.import_status = compute_thread_status(&msg.thread_messages);
    if let Some(imported) = msg
        .thread_messages
        .iter()
        .rev()
        .find(|m| m.existing_document_id.is_some())
    {
        msg.existing_document_id = imported.existing_document_id;
        msg.existing_space = imported.existing_space.clone();
    }
}

/// Apply a bounded thread import result strictly to the submitted member keys while preserving
/// existing independently imported member associations and keeping uncovered members untouched.
pub fn apply_thread_import_result(
    msg: &mut EmailFeedHitView,
    covered_keys: &HashSet<FeedItemKey>,
    next_status: EmailImportStatusWire,
    doc_id: Uuid,
    space: &str,
) {
    let src_id = msg.source_id;
    msg.thread_messages.iter_mut().for_each(|m| {
        let mk = member_preview_key(src_id, m);
        if !covered_keys.contains(&mk) {
            return;
        }
        // Preserve already-imported member associations instead of overwriting them.
        if m.existing_document_id.is_none() {
            m.import_status = next_status;
            m.existing_document_id = Some(doc_id);
            m.existing_space = Some(space.to_string());
        }
    });
    recompute_thread_aggregate(msg);
    if msg.existing_document_id.is_none() {
        msg.existing_document_id = Some(doc_id);
        msg.existing_space = Some(space.to_string());
    }
}

pub fn filter_visible_hits(
    messages: &[EmailFeedHitView],
    status: FeedStatusFilter,
    has_attachments_only: bool,
) -> Vec<EmailFeedHitView> {
    messages
        .iter()
        .filter(|m| {
            let status_ok = match status {
                FeedStatusFilter::All => true,
                FeedStatusFilter::New => m.import_status == EmailImportStatusWire::New,
                FeedStatusFilter::Imported => matches!(
                    m.import_status,
                    EmailImportStatusWire::Imported | EmailImportStatusWire::Archived
                ),
                FeedStatusFilter::Dismissed => m.import_status == EmailImportStatusWire::Dismissed,
            };
            let att_ok = !has_attachments_only || m.has_attachments;
            status_ok && att_ok
        })
        .cloned()
        .collect()
}

pub fn compute_status_counts(messages: &[EmailFeedHitView]) -> EmailFeedCountsView {
    let mut counts = EmailFeedCountsView {
        total: messages.len(),
        ..EmailFeedCountsView::default()
    };
    messages.iter().for_each(|m| match m.import_status {
        EmailImportStatusWire::New => counts.new += 1,
        EmailImportStatusWire::Imported => counts.imported += 1,
        EmailImportStatusWire::Dismissed => counts.dismissed += 1,
        EmailImportStatusWire::Archived => counts.archived += 1,
    });
    counts
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedRouteParams {
    pub source: Option<Uuid>,
    pub status: FeedStatusFilter,
    pub query: Option<String>,
    pub link: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub(super) struct CustomImportInput<'a> {
    pub(super) target_space: &'a str,
    pub(super) base_title: &'a str,
    pub(super) use_custom: bool,
    pub(super) custom_title_raw: &'a str,
    pub(super) custom_tags_csv: &'a str,
    pub(super) link_to_id: Option<Uuid>,
    pub(super) link_relation_raw: &'a str,
    pub(super) link_note_raw: &'a str,
}

#[derive(Debug, Clone)]
pub(super) struct CustomImportFields {
    pub(super) space: Option<String>,
    pub(super) title: Option<String>,
    pub(super) tags: Vec<String>,
    pub(super) link_to_id: Option<Uuid>,
    pub(super) link_relation: Option<String>,
    pub(super) link_note: Option<String>,
}

pub(super) fn build_custom_import_fields(
    input: &CustomImportInput<'_>,
) -> Result<CustomImportFields, FeedImportError> {
    let space = if !input.target_space.trim().is_empty() {
        Some(
            SpaceName::try_new(input.target_space.trim())
                .map_err(FeedImportError::Space)?
                .into_inner(),
        )
    } else {
        None
    };

    let title = if input.use_custom {
        let trimmed = input.custom_title_raw.trim();
        if !trimmed.is_empty() && trimmed != input.base_title.trim() {
            Some(
                DocumentTitle::try_new(trimmed)
                    .map_err(FeedImportError::Title)?
                    .into_inner(),
            )
        } else {
            None
        }
    } else {
        None
    };

    let tags = if input.use_custom {
        parse_csv_list(input.custom_tags_csv, true)
    } else {
        Vec::new()
    };

    let (link_relation, link_note) = if input.link_to_id.is_some() {
        let rel = if input.use_custom {
            LinkRelation::try_new(input.link_relation_raw.trim())
                .map_err(FeedImportError::LinkRelation)?
                .into_inner()
        } else {
            "evidence_for".to_string()
        };
        let note = if input.use_custom {
            let trimmed = input.link_note_raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(
                    ShortDescription::try_new(trimmed)
                        .map_err(FeedImportError::LinkNote)?
                        .into_inner(),
                )
            }
        } else {
            None
        };
        (Some(rel), note)
    } else {
        (None, None)
    };

    Ok(CustomImportFields {
        space,
        title,
        tags,
        link_to_id: input.link_to_id,
        link_relation,
        link_note,
    })
}

pub(super) struct DismissOutcome {
    pub(super) undo_entries: Vec<FeedUndoEntry>,
    pub(super) member_updates: Vec<(FeedItemKey, EmailImportStatusWire)>,
    pub(super) whole_hit_status: Option<EmailImportStatusWire>,
    pub(super) fetched_previews: Vec<(FeedItemKey, GetEmailOutcomeView)>,
    pub(super) error: Option<ApiClientError>,
}

/// Shared thread-aware dismissal helper used by both single-item Skip and batch Skip.
/// When an IMAP message lacks `external_key` in the feed list (e.g. missing `Message-ID`),
/// fetches that exact message's preview first rather than falling back to an unrelated preview.
pub(super) async fn dismiss_hit_on_server(
    client: &ConsoleApi,
    hit: &EmailFeedHitView,
    active_preview: Option<&GetEmailOutcomeView>,
    cache: &HashMap<FeedItemKey, GetEmailOutcomeView>,
) -> DismissOutcome {
    let key = hit_key(hit);
    let mut out = DismissOutcome {
        undo_entries: Vec::new(),
        member_updates: Vec::new(),
        whole_hit_status: None,
        fetched_previews: Vec::new(),
        error: None,
    };

    if hit.kind == SourceKindWire::Paperless {
        let doc_id = hit_doc_id(hit);
        match client
            .dismiss_paperless(hit.source_id, &PaperlessTriagePayload { doc_id })
            .await
        {
            Ok(resp) => {
                out.whole_hit_status = Some(resp.import_status);
                out.undo_entries.push(FeedUndoEntry::Paperless {
                    hit_key: key,
                    source_id: hit.source_id,
                    doc_id,
                });
            }
            Err(err) => out.error = Some(err),
        }
        return out;
    }

    if is_email_chain(hit) && hit.thread_messages.len() >= 2 {
        for m in &hit.thread_messages {
            if m.import_status != EmailImportStatusWire::New {
                continue;
            }
            let m_key = member_preview_key(hit.source_id, m);
            let ext_key = match m
                .external_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(k) => k.to_string(),
                None => match cache
                    .get(&m_key)
                    .map(|p| p.external_key.clone())
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(k) => k,
                    None => {
                        let prev_req = EmailPreviewPayload {
                            folder: m.folder.clone(),
                            uid: m.uid,
                            uidvalidity: m.uidvalidity,
                            max_body_chars: Some(256),
                        };
                        match client.preview_source_email(hit.source_id, &prev_req).await {
                            Ok(prev) => {
                                let k = prev.external_key.clone();
                                out.fetched_previews.push((m_key.clone(), prev));
                                k
                            }
                            Err(err) => {
                                out.error = Some(err);
                                break;
                            }
                        }
                    }
                },
            };

            let ext_key = match ExternalKey::try_new(ext_key) {
                Ok(k) => k,
                Err(err) => {
                    out.error = Some(ApiClientError::local(err.to_string()));
                    break;
                }
            };

            match client
                .dismiss_source_email(
                    hit.source_id,
                    &EmailTriagePayload {
                        external_key: ext_key.clone(),
                    },
                )
                .await
            {
                Ok(resp) => {
                    out.member_updates.push((m_key.clone(), resp.import_status));
                    out.undo_entries.push(FeedUndoEntry::Imap {
                        hit_key: key.clone(),
                        member_key: Some(m_key),
                        source_id: hit.source_id,
                        external_key: ext_key,
                    });
                }
                Err(err) => {
                    out.error = Some(err);
                    break;
                }
            }
        }
        return out;
    }

    let ext_key = match resolve_cached_external_key(hit, active_preview, cache) {
        Some(k) => k,
        None => {
            let prev_req = EmailPreviewPayload {
                folder: hit.folder.clone(),
                uid: hit.uid,
                uidvalidity: hit.uidvalidity,
                max_body_chars: Some(256),
            };
            match client.preview_source_email(hit.source_id, &prev_req).await {
                Ok(prev) => {
                    let k = prev.external_key.clone();
                    out.fetched_previews.push((key.clone(), prev));
                    k
                }
                Err(err) => {
                    out.error = Some(err);
                    return out;
                }
            }
        }
    };

    let ext_key = match ExternalKey::try_new(ext_key) {
        Ok(k) => k,
        Err(err) => {
            out.error = Some(ApiClientError::local(err.to_string()));
            return out;
        }
    };

    match client
        .dismiss_source_email(
            hit.source_id,
            &EmailTriagePayload {
                external_key: ext_key.clone(),
            },
        )
        .await
    {
        Ok(resp) => {
            out.whole_hit_status = Some(resp.import_status);
            out.undo_entries.push(FeedUndoEntry::Imap {
                hit_key: key,
                member_key: None,
                source_id: hit.source_id,
                external_key: ext_key,
            });
        }
        Err(err) => out.error = Some(err),
    }
    out
}
