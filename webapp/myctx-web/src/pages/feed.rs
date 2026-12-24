use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{
    DocumentTitle, DocumentTitleError, LinkRelation, LinkRelationError, ShortDescription,
    ShortDescriptionError, SpaceName, SpaceNameError,
};
use myctx_ui::{
    AliveGuard, GenCounter, Icon, IconName, IconSize, MarkdownBodyView, format_bytes,
    format_relative_past, has_blocking_dialog, is_typing_target,
};
use myctx_wire::content::{ContentDocumentSummary, DocumentsQuery};
use myctx_wire::sources::{
    EmailFeedCountsView, EmailFeedHitView, EmailFeedPayload, EmailFeedSourceStatusView,
    EmailImportPayload, EmailImportStatusWire, EmailPreviewPayload, EmailThreadImportPayload,
    EmailThreadMemberView, EmailTriagePayload, GetEmailOutcomeView, ImportEmailOutcomeView,
    ImportEmailStatusWire, PaperlessImportPayload, PaperlessPreviewOutcomeView,
    PaperlessPreviewPayload, PaperlessTriagePayload, SourceKindWire, SourceView, SyncModeWire,
    ThreadMessageInput,
};
use strum::VariantArray;
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::app::AppOverlayState;
use crate::pages::settings::sources::parse_csv_list;
use crate::routes::{FeedStatusFilter, is_auth_redirect_error};

pub const MAX_THREAD_IMPORT_MESSAGES: usize = 25;
pub const MAX_BATCH_SELECT: usize = 50;
const DEFAULT_PREVIEW_BODY_CHARS: usize = 20_000;

fn default_attachment_selection(
    attachments: &[myctx_wire::sources::EmailAttachmentMetaView],
) -> HashSet<usize> {
    attachments
        .iter()
        .enumerate()
        .filter(|(_, a)| a.importable && !a.is_inline)
        .map(|(idx, _)| idx)
        .collect()
}

fn next_triage_candidate(
    visible: &[EmailFeedHitView],
    current_key: &FeedItemKey,
) -> Option<EmailFeedHitView> {
    let pos = visible.iter().position(|h| &hit_key(h) == current_key)?;
    visible
        .get(pos + 1)
        .or_else(|| pos.checked_sub(1).and_then(|prev| visible.get(prev)))
        .cloned()
}

fn feed_date_group_label_from_ms(ts_ms: f64, now_ms: f64) -> &'static str {
    if !ts_ms.is_finite() || !now_ms.is_finite() {
        return "EARLIER";
    }
    let diff_ms = now_ms - ts_ms;
    if diff_ms < 86_400_000.0 {
        "TODAY"
    } else if diff_ms < 7.0 * 86_400_000.0 {
        "THIS WEEK"
    } else {
        "EARLIER"
    }
}

#[cfg(target_arch = "wasm32")]
fn feed_date_group_label(iso: Option<&str>) -> &'static str {
    let Some(raw) = iso.map(str::trim).filter(|s| !s.is_empty()) else {
        return "EARLIER";
    };
    let ts_ms = js_sys::Date::parse(raw);
    feed_date_group_label_from_ms(ts_ms, js_sys::Date::now())
}

#[cfg(not(target_arch = "wasm32"))]
fn feed_date_group_label(_iso: Option<&str>) -> &'static str {
    "EARLIER"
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
        external_key: String,
    },
    Paperless {
        hit_key: FeedItemKey,
        source_id: Uuid,
        doc_id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FeedToast {
    text: String,
    undo_items: Vec<FeedUndoEntry>,
    open_document_id: Option<Uuid>,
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
        for p in raw_list {
            let clean = p.trim();
            if clean.is_empty() {
                continue;
            }
            if seen.insert(clean.to_ascii_lowercase()) {
                names.push(clean.to_string());
            }
        }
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

fn recompute_thread_aggregate(msg: &mut EmailFeedHitView) {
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
    for m in &mut msg.thread_messages {
        let mk = member_preview_key(src_id, m);
        if !covered_keys.contains(&mk) {
            continue;
        }
        // Preserve already-imported member associations instead of overwriting them.
        if m.existing_document_id.is_none() {
            m.import_status = next_status;
            m.existing_document_id = Some(doc_id);
            m.existing_space = Some(space.to_string());
        }
    }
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
    for m in messages {
        match m.import_status {
            EmailImportStatusWire::New => counts.new += 1,
            EmailImportStatusWire::Imported => counts.imported += 1,
            EmailImportStatusWire::Dismissed => counts.dismissed += 1,
            EmailImportStatusWire::Archived => counts.archived += 1,
        }
    }
    counts
}

fn import_status_badge(status: EmailImportStatusWire) -> &'static str {
    match status {
        EmailImportStatusWire::New => "New",
        EmailImportStatusWire::Imported => "Imported",
        EmailImportStatusWire::Archived => "Archived",
        EmailImportStatusWire::Dismissed => "Skipped",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedRouteParams {
    pub source: Option<Uuid>,
    pub status: FeedStatusFilter,
    pub query: Option<String>,
    pub link: Option<Uuid>,
}

#[derive(Debug, Clone)]
struct CustomImportInput<'a> {
    target_space: &'a str,
    base_title: &'a str,
    use_custom: bool,
    custom_title_raw: &'a str,
    custom_tags_csv: &'a str,
    link_to_id: Option<Uuid>,
    link_relation_raw: &'a str,
    link_note_raw: &'a str,
}

#[derive(Debug, Clone)]
struct CustomImportFields {
    space: Option<String>,
    title: Option<String>,
    tags: Vec<String>,
    link_to_id: Option<Uuid>,
    link_relation: Option<String>,
    link_note: Option<String>,
}

fn build_custom_import_fields(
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

struct DismissOutcome {
    undo_entries: Vec<FeedUndoEntry>,
    member_updates: Vec<(FeedItemKey, EmailImportStatusWire)>,
    whole_hit_status: Option<EmailImportStatusWire>,
    fetched_previews: Vec<(FeedItemKey, GetEmailOutcomeView)>,
    error: Option<ApiClientError>,
}

/// Shared thread-aware dismissal helper used by both single-item Skip and batch Skip.
/// When an IMAP message lacks `external_key` in the feed list (e.g. missing `Message-ID`),
/// fetches that exact message's preview first rather than falling back to an unrelated preview.
async fn dismiss_hit_on_server(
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

#[component]
pub fn FeedView(
    api: ConsoleApi,
    sources: ReadSignal<Vec<SourceView>>,
    selected_source_id: Signal<Option<Uuid>>,
    status_filter: Signal<FeedStatusFilter>,
    route_query: Signal<Option<String>>,
    route_link_id: Signal<Option<Uuid>>,
    allowed_spaces: Signal<Vec<String>>,
    target_space: String,
    on_update_route: Callback<FeedRouteParams>,
    on_open_doc: Callback<Uuid>,
    on_open_sources_settings: Callback<()>,
    on_imported_doc: Callback<()>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new_local(api);
    let default_space_store = StoredValue::new_local(target_space.clone());
    let feed_gen = GenCounter::new();
    let feed_mutation_rev = GenCounter::new();
    let preview_gen = GenCounter::new();
    let doc_search_gen = GenCounter::new();

    let (selected_kind, set_selected_kind) = signal(Option::<SourceKindWire>::None);
    let (selected_folder, set_selected_folder) = signal(String::new());
    let (has_attachments_only, set_has_attachments_only) = signal(false);
    let (search_input, set_search_input) = signal(route_query.get_untracked().unwrap_or_default());

    let (all_messages, set_all_messages) = signal(Vec::<EmailFeedHitView>::new());
    let (source_statuses, set_source_statuses) = signal(Vec::<EmailFeedSourceStatusView>::new());
    let (next_before, set_next_before) = signal(Option::<String>::None);
    let (has_more, set_has_more) = signal(false);
    let (loading, set_loading) = signal(false);
    let (refreshing, set_refreshing) = signal(false);
    let (loading_more, set_loading_more) = signal(false);
    let (feed_error, set_feed_error) = signal(Option::<String>::None);

    // Selection & preview state keyed by full folder-aware `FeedItemKey`.
    let (selected_key, set_selected_key) = signal(Option::<FeedItemKey>::None);
    let (email_preview, set_email_preview) = signal(Option::<GetEmailOutcomeView>::None);
    let (paperless_preview, set_paperless_preview) =
        signal(Option::<PaperlessPreviewOutcomeView>::None);
    let (preview_loading, set_preview_loading) = signal(false);
    let (preview_error, set_preview_error) = signal(Option::<String>::None);
    let (email_cache, set_email_cache) = signal(HashMap::<FeedItemKey, GetEmailOutcomeView>::new());
    let (paperless_cache, set_paperless_cache) =
        signal(HashMap::<FeedItemKey, PaperlessPreviewOutcomeView>::new());

    // Thread member expansion & previews
    let (expanded_members, set_expanded_members) = signal(HashSet::<FeedItemKey>::new());
    let (thread_previews, set_thread_previews) =
        signal(HashMap::<FeedItemKey, GetEmailOutcomeView>::new());
    let (thread_loading, set_thread_loading) = signal(HashSet::<FeedItemKey>::new());
    let (thread_errors, set_thread_errors) = signal(HashMap::<FeedItemKey, String>::new());

    // Selective attachment indices & Paperless save_pdf toggle
    let (selected_attachments, set_selected_attachments) = signal(HashSet::<usize>::new());
    let (paperless_save_pdf, set_paperless_save_pdf) = signal(false);

    // Customize import panel & always-visible import destination
    let (customize_open, set_customize_open) = signal(false);
    let (import_space, set_import_space) = signal(target_space);
    let (import_title, set_import_title) = signal(String::new());
    let (import_tags, set_import_tags) = signal(String::new());
    let (link_target_id, set_link_target_id) = signal(route_link_id.get_untracked());
    let (link_target_label, set_link_target_label) = signal(Option::<String>::None);
    let (link_relation, set_link_relation) = signal("evidence_for".to_string());
    let (link_note, set_link_note) = signal(String::new());
    let (doc_search_q, set_doc_search_q) = signal(String::new());
    let (doc_search_results, set_doc_search_results) = signal(Vec::<ContentDocumentSummary>::new());
    let (doc_searching, set_doc_searching) = signal(false);

    // Batch selection & mutations
    let (select_mode, set_select_mode) = signal(false);
    let (batch_keys, set_batch_keys) = signal(HashSet::<FeedItemKey>::new());
    let (batch_busy, set_batch_busy) = signal(false);
    let (batch_progress, set_batch_progress) = signal(String::new());
    let (mutating, set_mutating) = signal(false);
    let (row_busy_key, set_row_busy_key) = signal(Option::<FeedItemKey>::None);
    let (action_error, set_action_error) = signal(Option::<String>::None);
    let (toast, set_toast) = signal(Option::<FeedToast>::None);
    let doc_search_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    on_cleanup(move || {
        doc_search_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
    });

    // Sync route query / link_id into local inputs when those specific Memo signals change.
    Effect::new(move || {
        set_search_input.set(route_query.get().unwrap_or_default());
    });
    Effect::new(move || {
        set_link_target_id.set(route_link_id.get());
    });

    // Clear folder filter only when the selected source actually changes.
    Effect::new(move || {
        let _ = selected_source_id.get();
        set_selected_folder.set(String::new());
    });

    let visible_messages = Memo::new(move |_| {
        filter_visible_hits(
            &all_messages.get(),
            status_filter.get(),
            has_attachments_only.get(),
        )
    });

    // Derive eligible batch selection strictly from currently visible selectable rows so the
    // displayed count and batch execution always operate on the exact same set.
    let selected_visible_hits = Memo::new(move |_| {
        let keys = batch_keys.get();
        visible_messages
            .get()
            .into_iter()
            .filter(|m| is_batch_selectable(m) && keys.contains(&hit_key(m)))
            .collect::<Vec<_>>()
    });

    // Prune stale keys from `batch_keys` whenever visible/eligible rows change.
    Effect::new(move || {
        let eligible: HashSet<FeedItemKey> = visible_messages
            .get()
            .iter()
            .filter(|m| is_batch_selectable(m))
            .map(hit_key)
            .collect();
        let cur = batch_keys.get_untracked();
        if cur.iter().any(|k| !eligible.contains(k)) {
            set_batch_keys.set(cur.into_iter().filter(|k| eligible.contains(k)).collect());
        }
    });

    let status_counts = Memo::new(move |_| compute_status_counts(&all_messages.get()));

    let selected_hit = Memo::new(move |_| {
        let key = selected_key.get()?;
        all_messages.get().into_iter().find(|m| hit_key(m) == key)
    });

    let clear_preview = move || {
        let _ = preview_gen.next_token();
        set_selected_key.set(None);
        set_email_preview.set(None);
        set_paperless_preview.set(None);
        set_paperless_save_pdf.set(false);
        set_selected_attachments.set(HashSet::new());
        set_preview_loading.set(false);
        set_preview_error.set(None);
        set_expanded_members.set(HashSet::new());
        set_thread_previews.set(HashMap::new());
        set_thread_loading.set(HashSet::new());
        set_thread_errors.set(HashMap::new());
        set_action_error.set(None);
        set_customize_open.set(false);
    };

    let fetch_feed = move |refresh: bool, append: bool| {
        if sources.get_untracked().is_empty() {
            let _ = feed_gen.next_token();
            set_loading.set(false);
            set_refreshing.set(false);
            set_loading_more.set(false);
            set_all_messages.set(Vec::new());
            set_source_statuses.set(Vec::new());
            set_has_more.set(false);
            set_next_before.set(None);
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((seq, feed_gen_arc)) = feed_gen.next_token() else {
            return;
        };
        let Some((mut_rev_start, mut_rev_arc)) = feed_mutation_rev.current_token() else {
            return;
        };
        set_feed_error.set(None);
        if append {
            set_loading_more.set(true);
        } else if refresh {
            set_refreshing.set(true);
            set_email_cache.set(HashMap::new());
            set_paperless_cache.set(HashMap::new());
        } else {
            set_loading.set(true);
        }

        let src_id = selected_source_id.get_untracked();
        let folder = selected_folder.get_untracked();
        let kind = selected_kind.get_untracked();
        let q = route_query.get_untracked();
        let before = if append {
            next_before.get_untracked()
        } else {
            None
        };

        let payload = EmailFeedPayload {
            source_id: src_id,
            kind: if src_id.is_none() {
                kind.map(|k| k.as_str().to_string())
            } else {
                None
            },
            folder: if src_id.is_some() && !folder.trim().is_empty() {
                Some(folder)
            } else {
                None
            },
            query: q.filter(|s| !s.trim().is_empty()),
            before,
            limit: Some(30),
            refresh,
        };

        spawn_local(async move {
            let res = client.sources_feed(&payload).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let is_latest_fetch = feed_gen_arc.load(Ordering::Acquire) == seq;
            if is_latest_fetch {
                let _ = set_loading.try_set(false);
                let _ = set_refreshing.try_set(false);
                let _ = set_loading_more.try_set(false);
            }
            if !is_latest_fetch {
                return;
            }
            // Discard stale snapshot if a mutation succeeded while this feed request was in flight.
            if mut_rev_arc.load(Ordering::Acquire) != mut_rev_start {
                return;
            }
            match res {
                Ok(data) => {
                    let _ = set_source_statuses.try_set(data.sources);
                    let _ = set_next_before.try_set(data.next_before);
                    let _ = set_has_more.try_set(data.has_more);
                    if append {
                        let _ = set_all_messages.try_update(|existing| {
                            let seen: HashSet<FeedItemKey> = existing.iter().map(hit_key).collect();
                            for msg in data.messages {
                                if !seen.contains(&hit_key(&msg)) {
                                    existing.push(msg);
                                }
                            }
                        });
                    } else {
                        let still_selected = selected_key
                            .get_untracked()
                            .is_some_and(|sel| data.messages.iter().any(|m| hit_key(m) == sel));
                        let _ = set_all_messages.try_set(data.messages);
                        if !still_selected {
                            clear_preview();
                        }
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = set_feed_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let mark_mutation_completed = move || {
        let _ = feed_mutation_rev.next_token();
        // Cancel any earlier in-flight feed read and clear its spinners so it cannot clobber the
        // mutated local state.
        let _ = feed_gen.next_token();
        let _ = set_loading.try_set(false);
        let _ = set_refreshing.try_set(false);
        let _ = set_loading_more.try_set(false);
    };

    // Auto-fetch whenever sources, selected_source_id (Memo), kind, folder, or route_query (Memo) change.
    Effect::new(move || {
        let _ = sources.get();
        let _ = selected_source_id.get();
        let _ = selected_kind.get();
        let _ = selected_folder.get();
        let _ = route_query.get();
        fetch_feed(false, false);
    });

    let load_thread_member_preview = move |source_id: Uuid, member: EmailThreadMemberView| {
        let m_key = member_preview_key(source_id, &member);
        if let Some(cached) = email_cache.get_untracked().get(&m_key).cloned() {
            set_thread_previews.update(|m| {
                m.insert(m_key, cached);
            });
            return;
        }
        if thread_loading.get_untracked().contains(&m_key) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((expected_seq, preview_gen_arc)) = preview_gen.current_token() else {
            return;
        };
        set_thread_loading.update(|s| {
            s.insert(m_key.clone());
        });
        set_thread_errors.update(|m| {
            m.remove(&m_key);
        });
        let req = EmailPreviewPayload {
            folder: member.folder,
            uid: member.uid,
            uidvalidity: member.uidvalidity,
            max_body_chars: Some(DEFAULT_PREVIEW_BODY_CHARS),
        };
        spawn_local(async move {
            let res = client.preview_source_email(source_id, &req).await;
            if !alive_tok.load(Ordering::Acquire)
                || preview_gen_arc.load(Ordering::Acquire) != expected_seq
            {
                return;
            }
            let _ = set_thread_loading.try_update(|s| {
                s.remove(&m_key);
            });
            match res {
                Ok(out) => {
                    let _ = set_email_cache.try_update(|c| {
                        c.insert(m_key.clone(), out.clone());
                    });
                    let _ = set_thread_previews.try_update(|m| {
                        m.insert(m_key, out);
                    });
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = set_thread_errors.try_update(|m| {
                            m.insert(m_key, err.message);
                        });
                    }
                }
            }
        });
    };

    let select_hit = move |hit: EmailFeedHitView| {
        let key = hit_key(&hit);
        let Some((seq, preview_gen_arc)) = preview_gen.next_token() else {
            return;
        };
        set_selected_key.set(Some(key.clone()));
        set_email_preview.set(None);
        set_paperless_preview.set(None);
        set_paperless_save_pdf.set(false);
        set_selected_attachments.set(HashSet::new());
        set_preview_error.set(None);
        set_action_error.set(None);
        set_customize_open.set(route_link_id.get_untracked().is_some());
        set_import_title.set(hit.subject.clone());
        set_import_tags.set(String::new());
        set_expanded_members.set(HashSet::new());
        set_thread_previews.set(HashMap::new());
        set_thread_loading.set(HashSet::new());
        set_thread_errors.set(HashMap::new());

        if hit.kind == SourceKindWire::Paperless {
            if let Some(cached) = paperless_cache.get_untracked().get(&key).cloned() {
                set_paperless_save_pdf.set(cached.default_save_pdf);
                set_paperless_preview.set(Some(cached));
                set_preview_loading.set(false);
                return;
            }
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            set_preview_loading.set(true);
            let req = PaperlessPreviewPayload {
                doc_id: hit_doc_id(&hit),
                max_body_chars: Some(DEFAULT_PREVIEW_BODY_CHARS),
            };
            let source_id = hit.source_id;
            spawn_local(async move {
                let res = client.preview_paperless(source_id, &req).await;
                if !alive_tok.load(Ordering::Acquire)
                    || preview_gen_arc.load(Ordering::Acquire) != seq
                {
                    return;
                }
                let _ = set_preview_loading.try_set(false);
                match res {
                    Ok(out) => {
                        let _ = set_paperless_save_pdf.try_set(out.default_save_pdf);
                        let _ = set_paperless_cache.try_update(|c| {
                            c.insert(key, out.clone());
                        });
                        let _ = set_paperless_preview.try_set(Some(out));
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            on_auth_err(err);
                        } else {
                            let _ = set_preview_error.try_set(Some(err.message));
                        }
                    }
                }
            });
            return;
        }

        if is_email_chain(&hit) {
            set_preview_loading.set(false);
            let has_query = route_query
                .get_untracked()
                .is_some_and(|q| !q.trim().is_empty());
            let matched_members: Vec<EmailThreadMemberView> = if has_query {
                hit.thread_messages
                    .iter()
                    .filter(|m| m.matched)
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let to_expand = if !matched_members.is_empty() {
                matched_members
            } else {
                hit.thread_messages.last().cloned().into_iter().collect()
            };
            for member in to_expand {
                let m_key = member_preview_key(hit.source_id, &member);
                set_expanded_members.update(|s| {
                    s.insert(m_key);
                });
                load_thread_member_preview(hit.source_id, member);
            }
            return;
        }

        if let Some(cached) = email_cache.get_untracked().get(&key).cloned() {
            set_selected_attachments.set(default_attachment_selection(&cached.attachments));
            set_email_preview.set(Some(cached));
            set_preview_loading.set(false);
            return;
        }

        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_preview_loading.set(true);
        let req = EmailPreviewPayload {
            folder: hit.folder,
            uid: hit.uid,
            uidvalidity: hit.uidvalidity,
            max_body_chars: Some(DEFAULT_PREVIEW_BODY_CHARS),
        };
        let source_id = hit.source_id;
        spawn_local(async move {
            let res = client.preview_source_email(source_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) || preview_gen_arc.load(Ordering::Acquire) != seq
            {
                return;
            }
            let _ = set_preview_loading.try_set(false);
            match res {
                Ok(out) => {
                    let _ = set_selected_attachments
                        .try_set(default_attachment_selection(&out.attachments));
                    let _ = set_email_cache.try_update(|c| {
                        c.insert(key, out.clone());
                    });
                    let _ = set_email_preview.try_set(Some(out));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = set_preview_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let update_hit_status = move |key: &FeedItemKey,
                                  next_status: EmailImportStatusWire,
                                  existing_doc: Option<Uuid>,
                                  existing_space: Option<String>| {
        let key_owned = key.clone();
        let _ = set_all_messages.try_update(|list| {
            for msg in list.iter_mut() {
                if hit_key(msg) == key_owned {
                    msg.import_status = next_status;
                    if let Some(doc_id) = existing_doc {
                        msg.existing_document_id = Some(doc_id);
                    }
                    if let Some(sp) = existing_space.clone() {
                        msg.existing_space = Some(sp);
                    }
                }
            }
        });
    };

    let update_thread_import = move |key: &FeedItemKey,
                                     covered: &HashSet<FeedItemKey>,
                                     next_status: EmailImportStatusWire,
                                     doc_id: Uuid,
                                     space: &str| {
        let key_owned = key.clone();
        let _ = set_all_messages.try_update(|list| {
            for msg in list.iter_mut() {
                if hit_key(msg) == key_owned {
                    apply_thread_import_result(msg, covered, next_status, doc_id, space);
                }
            }
        });
    };

    let update_member_status =
        move |parent_key: &FeedItemKey,
              m_key: &FeedItemKey,
              next_status: EmailImportStatusWire,
              existing_doc: Option<Uuid>,
              existing_space: Option<String>| {
            let parent_owned = parent_key.clone();
            let member_owned = m_key.clone();
            let _ = set_all_messages.try_update(|list| {
                for msg in list.iter_mut() {
                    if hit_key(msg) == parent_owned {
                        let src_id = msg.source_id;
                        for m in &mut msg.thread_messages {
                            if member_preview_key(src_id, m) == member_owned {
                                m.import_status = next_status;
                                if let Some(doc_id) = existing_doc {
                                    m.existing_document_id = Some(doc_id);
                                }
                                if let Some(sp) = existing_space.clone() {
                                    m.existing_space = Some(sp);
                                }
                            }
                        }
                        recompute_thread_aggregate(msg);
                    }
                }
            });
        };

    let run_import = move |hit: EmailFeedHitView, use_custom: bool, use_preview_opts: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let key = hit_key(&hit);
        let active_email_prev = email_preview
            .get_untracked()
            .filter(|p| email_preview_key(p) == key);
        let active_pl_prev = paperless_preview
            .get_untracked()
            .filter(|p| paperless_preview_key(p) == key);

        let base_title = if hit.kind == SourceKindWire::Paperless {
            active_pl_prev
                .as_ref()
                .map(|p| p.title.clone())
                .unwrap_or_else(|| hit.subject.clone())
        } else {
            active_email_prev
                .as_ref()
                .map(|p| p.subject.clone())
                .unwrap_or_else(|| hit.subject.clone())
        };
        let space_str = import_space.get_untracked();
        let custom_title_val = import_title.get_untracked();
        let custom_tags_val = import_tags.get_untracked();
        let link_rel_val = link_relation.get_untracked();
        let link_note_val = link_note.get_untracked();
        let custom = match build_custom_import_fields(&CustomImportInput {
            target_space: &space_str,
            base_title: &base_title,
            use_custom,
            custom_title_raw: &custom_title_val,
            custom_tags_csv: &custom_tags_val,
            link_to_id: link_target_id.get_untracked(),
            link_relation_raw: &link_rel_val,
            link_note_raw: &link_note_val,
        }) {
            Ok(c) => c,
            Err(err) => {
                set_action_error.set(Some(err.to_string()));
                return;
            }
        };

        let is_paperless = hit.kind == SourceKindWire::Paperless;
        let is_chain = is_email_chain(&hit) && hit.thread_messages.len() >= 2;
        let c_count = chain_count(&hit);
        // Only apply preview-specific attachment/PDF overrides when the loaded preview matches
        // this exact hit; otherwise leave as None so server defaults apply safely.
        let selected_att: Option<Vec<usize>> =
            if use_preview_opts && !is_paperless && !is_chain && active_email_prev.is_some() {
                let mut v: Vec<usize> = selected_attachments.get_untracked().into_iter().collect();
                v.sort_unstable();
                Some(v)
            } else {
                None
            };
        let pl_save_pdf = if use_preview_opts && is_paperless && active_pl_prev.is_some() {
            Some(paperless_save_pdf.get_untracked())
        } else {
            None
        };

        let covered_thread_keys: HashSet<FeedItemKey> = if is_chain {
            hit.thread_messages
                .iter()
                .take(MAX_THREAD_IMPORT_MESSAGES)
                .map(|m| member_preview_key(hit.source_id, m))
                .collect()
        } else {
            HashSet::new()
        };

        let next_after_triage =
            if use_preview_opts && selected_key.get_untracked().as_ref() == Some(&key) {
                next_triage_candidate(&visible_messages.get_untracked(), &key)
            } else {
                None
            };

        set_action_error.set(None);
        if use_preview_opts {
            set_mutating.set(true);
        } else {
            set_row_busy_key.set(Some(key.clone()));
        }

        spawn_local(async move {
            let res: Result<ImportEmailOutcomeView, ApiClientError> = if is_paperless {
                let req = PaperlessImportPayload {
                    doc_id: hit_doc_id(&hit),
                    space: custom.space,
                    title: custom.title,
                    tags: custom.tags,
                    save_pdf: pl_save_pdf,
                    link_to_id: custom.link_to_id,
                    link_relation: custom.link_relation,
                    link_note: custom.link_note,
                    reason: Some("Selective Paperless import via web console".to_string()),
                };
                client.import_paperless(hit.source_id, &req).await
            } else if is_chain {
                let messages: Vec<ThreadMessageInput> = hit
                    .thread_messages
                    .iter()
                    .take(MAX_THREAD_IMPORT_MESSAGES)
                    .map(|m| ThreadMessageInput {
                        folder: m.folder.clone(),
                        uid: m.uid,
                        uidvalidity: m.uidvalidity,
                    })
                    .collect();
                let req = EmailThreadImportPayload {
                    messages,
                    space: custom.space,
                    title: custom.title,
                    tags: custom.tags,
                    save_attachments: Some(true),
                    link_to_id: custom.link_to_id,
                    link_relation: custom.link_relation,
                    link_note: custom.link_note,
                    reason: Some("Email chain import via web console".to_string()),
                };
                client.import_source_email_thread(hit.source_id, &req).await
            } else {
                let save_attachments = match &selected_att {
                    Some(v) => Some(!v.is_empty()),
                    None => Some(true),
                };
                let req = EmailImportPayload {
                    folder: hit.folder,
                    uid: hit.uid,
                    uidvalidity: hit.uidvalidity,
                    space: custom.space,
                    title: custom.title,
                    tags: custom.tags,
                    save_attachments,
                    attachment_indices: selected_att,
                    link_to_id: custom.link_to_id,
                    link_relation: custom.link_relation,
                    link_note: custom.link_note,
                    reason: Some("Selective email import via web console".to_string()),
                };
                client.import_source_email(hit.source_id, &req).await
            };

            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_mutating.try_set(false);
            let _ = set_row_busy_key.try_set(None);
            match res {
                Ok(out) => {
                    mark_mutation_completed();
                    let next_status = if out.outcome == ImportEmailStatusWire::ArchivedSkip {
                        EmailImportStatusWire::Archived
                    } else {
                        EmailImportStatusWire::Imported
                    };
                    if is_chain {
                        update_thread_import(
                            &key,
                            &covered_thread_keys,
                            next_status,
                            out.document_id,
                            &out.space,
                        );
                    } else {
                        update_hit_status(
                            &key,
                            next_status,
                            Some(out.document_id),
                            Some(out.space.clone()),
                        );
                    }
                    let _ = on_imported_doc.try_run(());
                    let msg_count = out.messages_imported.unwrap_or(c_count);
                    let label = match out.outcome {
                        ImportEmailStatusWire::Created => {
                            if is_chain {
                                format!("Imported chain ({msg_count} messages) into {}", out.space)
                            } else {
                                format!("Imported into {}", out.space)
                            }
                        }
                        ImportEmailStatusWire::Existing => format!("Already in {}", out.space),
                        ImportEmailStatusWire::ArchivedSkip => {
                            format!("Previously archived in {}", out.space)
                        }
                    };
                    let _ = set_toast.try_set(Some(FeedToast {
                        text: label,
                        undo_items: Vec::new(),
                        open_document_id: Some(out.document_id),
                    }));
                    let _ = set_customize_open.try_set(false);
                    if use_preview_opts
                        && selected_key.get_untracked().as_ref() == Some(&key)
                        && !matches!(
                            status_filter.get_untracked(),
                            FeedStatusFilter::All | FeedStatusFilter::Imported
                        )
                    {
                        if let Some(next_hit) = next_after_triage {
                            select_hit(next_hit);
                        } else {
                            clear_preview();
                        }
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if use_preview_opts {
                        let _ = set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = set_feed_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let run_import_single_member = move |hit: EmailFeedHitView, member: EmailThreadMemberView| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let p_key = hit_key(&hit);
        let m_key = member_preview_key(hit.source_id, &member);
        let space_str = import_space.get_untracked();
        let space = SpaceName::try_new(space_str.trim())
            .ok()
            .map(SpaceName::into_inner);
        let active_link = link_target_id.get_untracked();
        let req = EmailImportPayload {
            folder: member.folder,
            uid: member.uid,
            uidvalidity: member.uidvalidity,
            space,
            title: None,
            tags: Vec::new(),
            save_attachments: Some(true),
            attachment_indices: None,
            link_to_id: active_link,
            link_relation: active_link.map(|_| "evidence_for".to_string()),
            link_note: None,
            reason: Some("Single message import from email chain via web console".to_string()),
        };
        set_mutating.set(true);
        set_action_error.set(None);
        spawn_local(async move {
            let res = client.import_source_email(hit.source_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_mutating.try_set(false);
            match res {
                Ok(out) => {
                    mark_mutation_completed();
                    let next_status = if out.outcome == ImportEmailStatusWire::ArchivedSkip {
                        EmailImportStatusWire::Archived
                    } else {
                        EmailImportStatusWire::Imported
                    };
                    update_member_status(
                        &p_key,
                        &m_key,
                        next_status,
                        Some(out.document_id),
                        Some(out.space.clone()),
                    );
                    let _ = on_imported_doc.try_run(());
                    let _ = set_toast.try_set(Some(FeedToast {
                        text: format!("Imported message into {}", out.space),
                        undo_items: Vec::new(),
                        open_document_id: Some(out.document_id),
                    }));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = set_action_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let run_dismiss = move |hit: EmailFeedHitView, from_preview: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let key = hit_key(&hit);
        let active_prev = email_preview.get_untracked();
        let cache_snapshot = email_cache.get_untracked();
        let next_after_skip = if from_preview && selected_key.get_untracked().as_ref() == Some(&key)
        {
            next_triage_candidate(&visible_messages.get_untracked(), &key)
        } else {
            None
        };
        if from_preview {
            set_mutating.set(true);
            set_action_error.set(None);
        } else {
            set_row_busy_key.set(Some(key.clone()));
            set_feed_error.set(None);
        }

        spawn_local(async move {
            let out =
                dismiss_hit_on_server(&client, &hit, active_prev.as_ref(), &cache_snapshot).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_mutating.try_set(false);
            let _ = set_row_busy_key.try_set(None);

            for (k, prev) in out.fetched_previews {
                let _ = set_email_cache.try_update(|c| {
                    c.insert(k, prev);
                });
            }
            let mut mutated = false;
            if let Some(st) = out.whole_hit_status {
                update_hit_status(&key, st, None, None);
                mutated = true;
            }
            for (mk, st) in out.member_updates {
                update_member_status(&key, &mk, st, None, None);
                mutated = true;
            }
            if mutated {
                mark_mutation_completed();
            }

            if let Some(err) = out.error {
                if is_auth_redirect_error(&err) {
                    on_auth_err(err);
                    return;
                }
                if !out.undo_entries.is_empty() {
                    let _ = set_toast.try_set(Some(FeedToast {
                        text: format!("Partially skipped; failed: {}", err.message),
                        undo_items: out.undo_entries,
                        open_document_id: None,
                    }));
                } else if from_preview {
                    let _ = set_action_error.try_set(Some(err.message));
                } else {
                    let _ = set_feed_error.try_set(Some(err.message));
                }
            } else if !out.undo_entries.is_empty() {
                let _ = set_toast.try_set(Some(FeedToast {
                    text: "Skipped item.".to_string(),
                    undo_items: out.undo_entries,
                    open_document_id: None,
                }));
                if from_preview
                    && selected_key.get_untracked().as_ref() == Some(&key)
                    && !matches!(
                        status_filter.get_untracked(),
                        FeedStatusFilter::All | FeedStatusFilter::Dismissed
                    )
                {
                    if let Some(next_hit) = next_after_skip {
                        select_hit(next_hit);
                    } else {
                        clear_preview();
                    }
                }
            }
        });
    };

    let run_undismiss = move |hit: EmailFeedHitView, from_preview: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let key = hit_key(&hit);
        let active_prev = email_preview.get_untracked();
        let cache_snapshot = email_cache.get_untracked();
        let next_after_restore =
            if from_preview && selected_key.get_untracked().as_ref() == Some(&key) {
                next_triage_candidate(&visible_messages.get_untracked(), &key)
            } else {
                None
            };
        if from_preview {
            set_mutating.set(true);
            set_action_error.set(None);
        } else {
            set_row_busy_key.set(Some(key.clone()));
            set_feed_error.set(None);
        }

        spawn_local(async move {
            let mut mutated = false;
            let result: Result<(), ApiClientError> = if hit.kind == SourceKindWire::Paperless {
                let doc_id = hit_doc_id(&hit);
                client
                    .undismiss_paperless(hit.source_id, &PaperlessTriagePayload { doc_id })
                    .await
                    .map(|resp| {
                        update_hit_status(&key, resp.import_status, None, None);
                        mutated = true;
                    })
            } else if is_email_chain(&hit) && hit.thread_messages.len() >= 2 {
                let mut err_out = None;
                for m in &hit.thread_messages {
                    if m.import_status != EmailImportStatusWire::Dismissed {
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
                        None => match cache_snapshot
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
                                        let _ = set_email_cache.try_update(|c| {
                                            c.insert(m_key.clone(), prev);
                                        });
                                        k
                                    }
                                    Err(err) => {
                                        err_out = Some(err);
                                        break;
                                    }
                                }
                            }
                        },
                    };
                    match client
                        .undismiss_source_email(
                            hit.source_id,
                            &EmailTriagePayload {
                                external_key: ext_key,
                            },
                        )
                        .await
                    {
                        Ok(resp) => {
                            update_member_status(&key, &m_key, resp.import_status, None, None);
                            mutated = true;
                        }
                        Err(err) => {
                            err_out = Some(err);
                            break;
                        }
                    }
                }
                match err_out {
                    Some(e) => Err(e),
                    None => Ok(()),
                }
            } else {
                let ext_res = match resolve_cached_external_key(
                    &hit,
                    active_prev.as_ref(),
                    &cache_snapshot,
                ) {
                    Some(k) => Ok(k),
                    None => {
                        let prev_req = EmailPreviewPayload {
                            folder: hit.folder.clone(),
                            uid: hit.uid,
                            uidvalidity: hit.uidvalidity,
                            max_body_chars: Some(256),
                        };
                        client
                            .preview_source_email(hit.source_id, &prev_req)
                            .await
                            .map(|prev| {
                                let k = prev.external_key.clone();
                                let _ = set_email_cache.try_update(|c| {
                                    c.insert(key.clone(), prev);
                                });
                                k
                            })
                    }
                };
                match ext_res {
                    Ok(ext_key) => client
                        .undismiss_source_email(
                            hit.source_id,
                            &EmailTriagePayload {
                                external_key: ext_key,
                            },
                        )
                        .await
                        .map(|resp| {
                            update_hit_status(&key, resp.import_status, None, None);
                            mutated = true;
                        }),
                    Err(err) => Err(err),
                }
            };

            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_mutating.try_set(false);
            let _ = set_row_busy_key.try_set(None);
            if mutated {
                mark_mutation_completed();
            }
            match result {
                Ok(()) => {
                    on_flash("Restored to New.".to_string());
                    if from_preview
                        && selected_key.get_untracked().as_ref() == Some(&key)
                        && !matches!(
                            status_filter.get_untracked(),
                            FeedStatusFilter::All | FeedStatusFilter::New
                        )
                    {
                        if let Some(next_hit) = next_after_restore {
                            select_hit(next_hit);
                        } else {
                            clear_preview();
                        }
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if from_preview {
                        let _ = set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = set_feed_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let run_undo_toast = move |entries: Vec<FeedUndoEntry>| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_toast.set(None);
        spawn_local(async move {
            let mut restored = 0usize;
            let mut failed = 0usize;
            let mut first_err: Option<String> = None;

            for entry in entries {
                match entry {
                    FeedUndoEntry::Paperless {
                        hit_key,
                        source_id,
                        doc_id,
                    } => {
                        match client
                            .undismiss_paperless(source_id, &PaperlessTriagePayload { doc_id })
                            .await
                        {
                            Ok(resp) => {
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                update_hit_status(&hit_key, resp.import_status, None, None);
                                restored += 1;
                            }
                            Err(err) => {
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                if is_auth_redirect_error(&err) {
                                    on_auth_err(err);
                                    return;
                                }
                                failed += 1;
                                if first_err.is_none() {
                                    first_err = Some(err.message);
                                }
                            }
                        }
                    }
                    FeedUndoEntry::Imap {
                        hit_key,
                        member_key,
                        source_id,
                        external_key,
                    } => {
                        match client
                            .undismiss_source_email(source_id, &EmailTriagePayload { external_key })
                            .await
                        {
                            Ok(resp) => {
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                if let Some(mk) = member_key {
                                    update_member_status(
                                        &hit_key,
                                        &mk,
                                        resp.import_status,
                                        None,
                                        None,
                                    );
                                } else {
                                    update_hit_status(&hit_key, resp.import_status, None, None);
                                }
                                restored += 1;
                            }
                            Err(err) => {
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                if is_auth_redirect_error(&err) {
                                    on_auth_err(err);
                                    return;
                                }
                                failed += 1;
                                if first_err.is_none() {
                                    first_err = Some(err.message);
                                }
                            }
                        }
                    }
                }
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            if restored > 0 {
                mark_mutation_completed();
            }
            if failed == 0 && restored > 0 {
                on_flash("Undid skip.".to_string());
            } else if restored > 0 {
                on_flash(format!("Restored {restored} item(s); {failed} failed."));
            } else if let Some(msg) = first_err {
                on_flash(format!("Could not undo skip: {msg}"));
            }
        });
    };

    let run_batch_action = move |import_action: bool| {
        if batch_busy.get_untracked() {
            return;
        }
        let hits = selected_visible_hits.get_untracked();
        if hits.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let target_sp = SpaceName::try_new(import_space.get_untracked().trim())
            .ok()
            .map(SpaceName::into_inner);
        let active_link = link_target_id.get_untracked();
        let active_prev = email_preview.get_untracked();
        let cache_snapshot = email_cache.get_untracked();

        let total_hits = hits.len();
        set_batch_busy.set(true);
        set_batch_progress.set(format!(
            "{} 0 of {total_hits}...",
            if import_action {
                "Importing"
            } else {
                "Skipping"
            }
        ));
        set_feed_error.set(None);
        spawn_local(async move {
            let mut done = 0usize;
            let mut failed = 0usize;
            let mut all_undo = Vec::new();
            for (idx, hit) in hits.into_iter().enumerate() {
                let _ = set_batch_progress.try_set(format!(
                    "{} {} of {total_hits}...",
                    if import_action {
                        "Importing"
                    } else {
                        "Skipping"
                    },
                    idx + 1,
                ));
                let key = hit_key(&hit);
                if import_action {
                    let is_chain = is_email_chain(&hit) && hit.thread_messages.len() >= 2;
                    let covered_keys: HashSet<FeedItemKey> = if is_chain {
                        hit.thread_messages
                            .iter()
                            .take(MAX_THREAD_IMPORT_MESSAGES)
                            .map(|m| member_preview_key(hit.source_id, m))
                            .collect()
                    } else {
                        HashSet::new()
                    };
                    let res = if hit.kind == SourceKindWire::Paperless {
                        client
                            .import_paperless(
                                hit.source_id,
                                &PaperlessImportPayload {
                                    doc_id: hit_doc_id(&hit),
                                    space: target_sp.clone(),
                                    title: None,
                                    tags: Vec::new(),
                                    save_pdf: None,
                                    link_to_id: active_link,
                                    link_relation: active_link.map(|_| "evidence_for".to_string()),
                                    link_note: None,
                                    reason: Some(
                                        "Batch Paperless import via web console".to_string(),
                                    ),
                                },
                            )
                            .await
                    } else if is_chain {
                        let messages = hit
                            .thread_messages
                            .iter()
                            .take(MAX_THREAD_IMPORT_MESSAGES)
                            .map(|m| ThreadMessageInput {
                                folder: m.folder.clone(),
                                uid: m.uid,
                                uidvalidity: m.uidvalidity,
                            })
                            .collect();
                        client
                            .import_source_email_thread(
                                hit.source_id,
                                &EmailThreadImportPayload {
                                    messages,
                                    space: target_sp.clone(),
                                    title: None,
                                    tags: Vec::new(),
                                    save_attachments: Some(true),
                                    link_to_id: active_link,
                                    link_relation: active_link.map(|_| "evidence_for".to_string()),
                                    link_note: None,
                                    reason: Some(
                                        "Batch email chain import via web console".to_string(),
                                    ),
                                },
                            )
                            .await
                    } else {
                        client
                            .import_source_email(
                                hit.source_id,
                                &EmailImportPayload {
                                    folder: hit.folder.clone(),
                                    uid: hit.uid,
                                    uidvalidity: hit.uidvalidity,
                                    space: target_sp.clone(),
                                    title: None,
                                    tags: Vec::new(),
                                    save_attachments: Some(true),
                                    attachment_indices: None,
                                    link_to_id: active_link,
                                    link_relation: active_link.map(|_| "evidence_for".to_string()),
                                    link_note: None,
                                    reason: Some("Batch email import via web console".to_string()),
                                },
                            )
                            .await
                    };
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    match res {
                        Ok(out) => {
                            done += 1;
                            let st = if out.outcome == ImportEmailStatusWire::ArchivedSkip {
                                EmailImportStatusWire::Archived
                            } else {
                                EmailImportStatusWire::Imported
                            };
                            if is_chain {
                                update_thread_import(
                                    &key,
                                    &covered_keys,
                                    st,
                                    out.document_id,
                                    &out.space,
                                );
                            } else {
                                update_hit_status(&key, st, Some(out.document_id), Some(out.space));
                            }
                        }
                        Err(err) => {
                            if is_auth_redirect_error(&err) {
                                let _ = set_batch_busy.try_set(false);
                                on_auth_err(err);
                                return;
                            }
                            failed += 1;
                        }
                    }
                } else {
                    let out =
                        dismiss_hit_on_server(&client, &hit, active_prev.as_ref(), &cache_snapshot)
                            .await;
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    for (k, prev) in out.fetched_previews {
                        let _ = set_email_cache.try_update(|c| {
                            c.insert(k, prev);
                        });
                    }
                    let mut hit_mutated = false;
                    if let Some(st) = out.whole_hit_status {
                        update_hit_status(&key, st, None, None);
                        hit_mutated = true;
                    }
                    for (mk, st) in out.member_updates {
                        update_member_status(&key, &mk, st, None, None);
                        hit_mutated = true;
                    }
                    all_undo.extend(out.undo_entries);
                    if let Some(err) = out.error {
                        if is_auth_redirect_error(&err) {
                            let _ = set_batch_busy.try_set(false);
                            on_auth_err(err);
                            return;
                        }
                        failed += 1;
                    } else if hit_mutated {
                        done += 1;
                    }
                }
            }
            if done > 0 {
                mark_mutation_completed();
            }
            let _ = set_batch_busy.try_set(false);
            let _ = set_batch_progress.try_set(String::new());
            let _ = set_batch_keys.try_set(HashSet::new());
            let _ = set_select_mode.try_set(false);
            if import_action && done > 0 {
                let _ = on_imported_doc.try_run(());
            }
            let verb = if import_action { "Imported" } else { "Skipped" };
            let msg = if failed > 0 {
                format!("{verb} {done} item(s); {failed} failed.")
            } else {
                format!("{verb} {done} item(s).")
            };
            if !import_action && !all_undo.is_empty() {
                let _ = set_toast.try_set(Some(FeedToast {
                    text: msg,
                    undo_items: all_undo,
                    open_document_id: None,
                }));
            } else {
                on_flash(msg);
            }
        });
    };

    let run_doc_search = move |q: String| {
        let trimmed = q.trim().to_string();
        if trimmed.is_empty() {
            set_doc_search_results.set(Vec::new());
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((seq, doc_gen_arc)) = doc_search_gen.next_token() else {
            return;
        };
        set_doc_searching.set(true);
        spawn_local(async move {
            let query = DocumentsQuery {
                q: Some(trimmed),
                limit: Some("8".to_string()),
                ..DocumentsQuery::default()
            };
            let res = client.documents(&query).await;
            if !alive_tok.load(Ordering::Acquire) || doc_gen_arc.load(Ordering::Acquire) != seq {
                return;
            }
            let _ = set_doc_searching.try_set(false);
            if let Ok(page) = res {
                let _ = set_doc_search_results.try_set(page.documents);
            }
        });
    };

    let overlay_state = use_context::<AppOverlayState>();
    let feed_keydown = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if ev.meta_key()
            || ev.ctrl_key()
            || ev.alt_key()
            || has_blocking_dialog()
            || overlay_state.is_some_and(|o| o.search_open.get_untracked())
            || is_typing_target(ev.target())
            || loading.get_untracked()
        {
            return;
        }
        let visible = visible_messages.get_untracked();
        let active_key = selected_key.get_untracked();
        let active_idx = active_key
            .as_ref()
            .and_then(|k| visible.iter().position(|h| &hit_key(h) == k));
        let any_mutation_busy = mutating.get_untracked()
            || batch_busy.get_untracked()
            || row_busy_key.get_untracked().is_some();

        match ev.key().as_str() {
            "j" | "ArrowDown" => {
                if visible.is_empty() {
                    return;
                }
                ev.prevent_default();
                let next_idx = match active_idx {
                    Some(i) => (i + 1).min(visible.len().saturating_sub(1)),
                    None => 0,
                };
                if active_idx == Some(next_idx) {
                    return;
                }
                if let Some(hit) = visible.get(next_idx).cloned() {
                    select_hit(hit);
                }
            }
            "k" | "ArrowUp" => {
                if visible.is_empty() {
                    return;
                }
                ev.prevent_default();
                let prev_idx = match active_idx {
                    Some(i) => i.saturating_sub(1),
                    None => 0,
                };
                if active_idx == Some(prev_idx) {
                    return;
                }
                if let Some(hit) = visible.get(prev_idx).cloned() {
                    select_hit(hit);
                }
            }
            "Escape" => {
                if select_mode.get_untracked() {
                    ev.prevent_default();
                    set_select_mode.set(false);
                    set_batch_keys.set(HashSet::new());
                } else if active_key.is_some() {
                    ev.prevent_default();
                    clear_preview();
                }
            }
            "r" => {
                if !ev.repeat() && !refreshing.get_untracked() && !any_mutation_busy {
                    ev.prevent_default();
                    fetch_feed(true, false);
                }
            }
            "c" => {
                if !ev.repeat() && active_idx.is_some() {
                    ev.prevent_default();
                    set_customize_open.update(|v| *v = !*v);
                }
            }
            "i" => {
                if ev.repeat() || any_mutation_busy {
                    return;
                }
                if let Some(hit) = active_idx.and_then(|i| visible.get(i).cloned())
                    && hit.import_status != EmailImportStatusWire::Imported
                {
                    let is_email_chain = hit.kind != SourceKindWire::Paperless
                        && hit.thread_count > 1
                        && !hit.thread_messages.is_empty();
                    let ready = if is_email_chain {
                        true
                    } else if preview_loading.get_untracked() {
                        false
                    } else {
                        let key = hit_key(&hit);
                        if hit.kind == SourceKindWire::Paperless {
                            paperless_preview
                                .get_untracked()
                                .as_ref()
                                .is_some_and(|p| paperless_preview_key(p) == key)
                        } else {
                            email_preview
                                .get_untracked()
                                .as_ref()
                                .is_some_and(|p| email_preview_key(p) == key)
                        }
                    };
                    if ready {
                        ev.prevent_default();
                        run_import(hit, customize_open.get_untracked(), true);
                    }
                }
            }
            "s" => {
                if ev.repeat() || any_mutation_busy {
                    return;
                }
                if let Some(hit) = active_idx.and_then(|i| visible.get(i).cloned())
                    && hit.import_status == EmailImportStatusWire::New
                {
                    ev.prevent_default();
                    run_dismiss(hit, true);
                }
            }
            "u" => {
                if ev.repeat() || any_mutation_busy {
                    return;
                }
                if let Some(hit) = active_idx.and_then(|i| visible.get(i).cloned())
                    && hit.import_status == EmailImportStatusWire::Dismissed
                {
                    ev.prevent_default();
                    run_undismiss(hit, true);
                }
            }
            _ => {}
        }
    });
    on_cleanup(move || {
        feed_keydown.remove();
    });

    view! {
        <div class="sheet">
            <div class="filter-bar u-justify-between u-mb-14">
                <div>
                    <h2 class="u-m-0">"Sources Feed"</h2>
                    <p class="muted u-mt-4-only u-text-13">
                        "Triage live IMAP emails and Paperless-ngx documents before importing."
                    </p>
                </div>
                <div class="btn-row">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get() || refreshing.get()
                        on:click=move |_| fetch_feed(true, false)
                    >
                        {move || if refreshing.get() { "Refreshing..." } else { "Refresh" }}
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| {
                            let _ = on_open_sources_settings.try_run(());
                        }
                    >
                        "Manage connectors"
                    </button>
                </div>
            </div>

            {move || {
                let all_src = sources.get();
                if all_src.is_empty() {
                    return view! {
                        <div class="section-card">
                            <h3 class="u-mt-0">"No connectors configured"</h3>
                            <p class="muted">
                                "Connect an IMAP mailbox or Paperless-ngx server to browse and selectively import documents."
                            </p>
                            <button
                                type="button"
                                class="btn btn-primary btn-sm"
                                on:click=move |_| {
                                    let _ = on_open_sources_settings.try_run(());
                                }
                            >
                                "Add connector"
                            </button>
                        </div>
                    }.into_any();
                }

                let cur_src_id = selected_source_id.get();
                let active_source = cur_src_id
                    .and_then(|id| all_src.iter().find(|s| s.id == id).cloned());
                let folders_for_source: Vec<String> = active_source
                    .as_ref()
                    .filter(|s| !s.is_paperless())
                    .map(|s| s.folders.clone())
                    .unwrap_or_default();
                let default_folder_label = folders_for_source
                    .first()
                    .map(|f| format!("Default folder ({f})"))
                    .unwrap_or_else(|| "Default folder".to_string());

                view! {
                    <div>
                        {move || link_target_id.get().map(|lid| {
                            let label = link_target_label.get().unwrap_or_else(|| lid.to_string());
                            view! {
                                <div class="banner u-mb-12">
                                    <span>{format!("Imports will link to document: {label}")}</span>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            set_link_target_id.set(None);
                                            set_link_target_label.set(None);
                                            let _ = on_update_route.try_run(FeedRouteParams {
                                                source: selected_source_id.get_untracked(),
                                                status: status_filter.get_untracked(),
                                                query: route_query.get_untracked(),
                                                link: None,
                                            });
                                        }
                                    >
                                        "Clear link"
                                    </button>
                                </div>
                            }
                        })}

                        <div class="section-card u-p-12 u-mb-14">
                            <div class="filter-bar u-gap-8 u-flex-wrap u-mb-10">
                                <select
                                    class="text-input"
                                    aria-label="Filter by connector"
                                    prop:value=move || selected_source_id.get().map(|id| id.to_string()).unwrap_or_default()
                                    on:change=move |ev| {
                                        let v = event_target_value(&ev);
                                        let next_src = Uuid::parse_str(v.trim()).ok();
                                        if next_src.is_some() {
                                            set_selected_kind.set(None);
                                        }
                                        let _ = on_update_route.try_run(FeedRouteParams {
                                            source: next_src,
                                            status: status_filter.get_untracked(),
                                            query: route_query.get_untracked(),
                                            link: route_link_id.get_untracked(),
                                        });
                                    }
                                >
                                    <option value="">"All connectors"</option>
                                    {all_src.iter().map(|s| {
                                        let id_str = s.id.to_string();
                                        let label = if s.is_paperless() {
                                            format!("{} (Paperless)", s.name)
                                        } else {
                                            format!("{} (IMAP)", s.name)
                                        };
                                        view! { <option value=id_str>{label}</option> }
                                    }).collect_view()}
                                </select>

                                {cur_src_id.is_none().then(|| view! {
                                    <select
                                        class="text-input"
                                        aria-label="Filter by source kind"
                                        prop:value=move || selected_kind.get().map(|k| k.as_str()).unwrap_or("")
                                        on:change=move |ev| {
                                            let v = event_target_value(&ev);
                                            let next = match v.as_str() {
                                                "imap" => Some(SourceKindWire::Imap),
                                                "paperless" => Some(SourceKindWire::Paperless),
                                                _ => None,
                                            };
                                            set_selected_kind.set(next);
                                        }
                                    >
                                        <option value="">"All kinds"</option>
                                        <option value="imap">"Email (IMAP)"</option>
                                        <option value="paperless">"Paperless-ngx"</option>
                                    </select>
                                })}

                                {(folders_for_source.len() > 1).then(|| {
                                    let folders = folders_for_source.clone();
                                    let def_lbl = default_folder_label.clone();
                                    view! {
                                        <select
                                            class="text-input"
                                            aria-label="Filter by folder"
                                            prop:value=move || selected_folder.get()
                                            on:change=move |ev| set_selected_folder.set(event_target_value(&ev))
                                        >
                                            <option value="">{def_lbl}</option>
                                            {folders.into_iter().map(|f| {
                                                let val = f.clone();
                                                view! { <option value=val>{f}</option> }
                                            }).collect_view()}
                                        </select>
                                    }
                                })}

                                <form
                                    class="u-flex u-gap-6 u-flex-1 u-min-w-200"
                                    on:submit=move |ev| {
                                        ev.prevent_default();
                                        let q = search_input.get().trim().to_string();
                                        let next_q = (!q.is_empty()).then_some(q);
                                        let _ = on_update_route.try_run(FeedRouteParams {
                                            source: selected_source_id.get_untracked(),
                                            status: status_filter.get_untracked(),
                                            query: next_q,
                                            link: route_link_id.get_untracked(),
                                        });
                                    }
                                >
                                    <input
                                        type="search"
                                        class="text-input u-flex-1"
                                        data-inline-filter="true"
                                        placeholder="Search subject, sender, or OCR text..."
                                        prop:value=move || search_input.get()
                                        on:input=move |ev| set_search_input.set(event_target_value(&ev))
                                    />
                                    <button type="submit" class="btn btn-sm">"Search"</button>
                                    {move || route_query.get().is_some().then(|| view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| {
                                                set_search_input.set(String::new());
                                                let _ = on_update_route.try_run(FeedRouteParams {
                                                    source: selected_source_id.get_untracked(),
                                                    status: status_filter.get_untracked(),
                                                    query: None,
                                                    link: route_link_id.get_untracked(),
                                                });
                                            }
                                        >
                                            "Clear"
                                        </button>
                                    })}
                                </form>
                            </div>

                            <div class="filter-bar u-justify-between u-gap-8 u-flex-wrap">
                                <div class="pill-group" role="tablist" aria-label="Feed status filter">
                                    {FeedStatusFilter::VARIANTS.iter().copied().map(|st| {
                                        view! {
                                            <button
                                                type="button"
                                                role="tab"
                                                class="btn btn-sm"
                                                class:btn-primary=move || status_filter.get() == st
                                                aria-selected=move || if status_filter.get() == st { "true" } else { "false" }
                                                on:click=move |_| {
                                                    let _ = on_update_route.try_run(FeedRouteParams {
                                                        source: selected_source_id.get_untracked(),
                                                        status: st,
                                                        query: route_query.get_untracked(),
                                                        link: route_link_id.get_untracked(),
                                                    });
                                                }
                                            >
                                                {move || {
                                                    let c = status_counts.get();
                                                    let n = match st {
                                                        FeedStatusFilter::New => c.new,
                                                        FeedStatusFilter::Imported => c.imported + c.archived,
                                                        FeedStatusFilter::Dismissed => c.dismissed,
                                                        FeedStatusFilter::All => c.total,
                                                    };
                                                    format!("{} ({n})", st.label())
                                                }}
                                            </button>
                                        }
                                    }).collect_view()}
                                </div>

                                <div class="btn-row u-items-center u-flex-wrap">
                                    <label class="u-flex u-items-center u-gap-6 u-text-13">
                                        <span class="muted">"Import to:"</span>
                                        <select
                                            class="text-input u-p-3-6"
                                            aria-label="Import destination space"
                                            prop:value=move || import_space.get()
                                            on:change=move |ev| set_import_space.set(event_target_value(&ev))
                                        >
                                            {move || {
                                                let spaces = allowed_spaces.get();
                                                let def_space = default_space_store.try_get_value().unwrap_or_default();
                                                if spaces.is_empty() {
                                                    let def_val = def_space.clone();
                                                    view! { <option value=def_val>{def_space}</option> }.into_any()
                                                } else {
                                                    spaces.into_iter().map(|sp| {
                                                        let val = sp.clone();
                                                        view! { <option value=val>{sp}</option> }
                                                    }).collect_view().into_any()
                                                }
                                            }}
                                        </select>
                                    </label>
                                    <label class="u-flex u-items-center u-gap-6 u-text-13 u-pointer">
                                        <input
                                            type="checkbox"
                                            prop:checked=move || has_attachments_only.get()
                                            on:change=move |ev| {
                                                if let Some(target) = ev.target()
                                                    && let Ok(inp) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                {
                                                    set_has_attachments_only.set(inp.checked());
                                                }
                                            }
                                        />
                                        <span>"With attachments"</span>
                                    </label>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        class:btn-primary=move || select_mode.get()
                                        on:click=move |_| {
                                            set_select_mode.update(|v| *v = !*v);
                                            set_batch_keys.set(HashSet::new());
                                        }
                                    >
                                        {move || if select_mode.get() { "Done selecting" } else { "Select" }}
                                    </button>
                                </div>
                            </div>
                        </div>

                        {move || select_mode.get().then(|| {
                            let eligible: Vec<FeedItemKey> = visible_messages
                                .get()
                                .iter()
                                .filter(|m| is_batch_selectable(m))
                                .take(MAX_BATCH_SELECT)
                                .map(hit_key)
                                .collect();
                            let eligible_count = eligible.len();
                            let count = selected_visible_hits.get().len();
                            let dest = import_space.get();
                            let progress = batch_progress.get();
                            view! {
                                <div class="banner u-mb-12">
                                    <span>
                                        {if !progress.is_empty() {
                                            progress
                                        } else {
                                            format!("{count} selected (destination: {dest})")
                                        }}
                                    </span>
                                    <div class="btn-row">
                                        {(eligible_count > 0 && count < eligible_count).then(|| {
                                            let all_keys = eligible.clone();
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || batch_busy.get()
                                                    on:click=move |_| {
                                                        set_batch_keys.set(all_keys.iter().cloned().collect());
                                                    }
                                                >
                                                    {format!("Select all ({eligible_count})")}
                                                </button>
                                            }
                                        })}
                                        {(count > 0).then(|| view! {
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || batch_busy.get()
                                                on:click=move |_| set_batch_keys.set(HashSet::new())
                                            >
                                                "Clear"
                                            </button>
                                        })}
                                        <button
                                            type="button"
                                            class="btn btn-primary btn-sm"
                                            disabled=move || count == 0 || batch_busy.get()
                                            on:click=move |_| run_batch_action(true)
                                        >
                                            {move || if batch_busy.get() { "Working..." } else { "Import selected" }}
                                        </button>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || count == 0 || batch_busy.get()
                                            on:click=move |_| run_batch_action(false)
                                        >
                                            "Skip selected"
                                        </button>
                                    </div>
                                </div>
                            }
                        })}

                        {move || toast.get().map(|t| {
                            let undo_entries = t.undo_items.clone();
                            let open_doc = t.open_document_id;
                            view! {
                                <div class="banner u-mb-12">
                                    <span>{t.text}</span>
                                    <div class="btn-row">
                                        {(!undo_entries.is_empty()).then(|| {
                                            let u = undo_entries.clone();
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| run_undo_toast(u.clone())
                                                >
                                                    "Undo"
                                                </button>
                                            }
                                        })}
                                        {open_doc.map(|doc_id| view! {
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                on:click=move |_| {
                                                    let _ = on_open_doc.try_run(doc_id);
                                                }
                                            >
                                                "Open document"
                                            </button>
                                        })}
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| set_toast.set(None)
                                        >
                                            "Dismiss"
                                        </button>
                                    </div>
                                </div>
                            }
                        })}

                        {move || feed_error.get().map(|err| view! {
                            <div class="banner banner-err u-mb-12" role="alert">
                                <span>{err}</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || loading.get() || refreshing.get()
                                    on:click=move |_| fetch_feed(true, false)
                                >
                                    "Retry"
                                </button>
                            </div>
                        })}

                        {move || {
                            let failed_sources: Vec<EmailFeedSourceStatusView> = source_statuses
                                .get()
                                .into_iter()
                                .filter(|s| !s.ok)
                                .collect();
                            (!failed_sources.is_empty()).then(|| view! {
                                <div class="banner banner-err u-mb-12">
                                    <div>
                                        {failed_sources.into_iter().map(|s| {
                                            let err_msg = s.error.unwrap_or_else(|| "Unable to reach source.".to_string());
                                            view! {
                                                <div>{format!("{} ({}): {}", s.source_name, s.folder, err_msg)}</div>
                                            }
                                        }).collect_view()}
                                    </div>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            let _ = on_open_sources_settings.try_run(());
                                        }
                                    >
                                        "Fix in Connectors"
                                    </button>
                                </div>
                            })
                        }}

                        <div class="u-grid u-grid-auto-340 u-gap-16 u-items-start">
                            <div class="section-card u-p-12">
                                {move || {
                                    if loading.get() {
                                        return view! { <p class="muted">"Loading live feed..."</p> }.into_any();
                                    }
                                    let rows = visible_messages.get();
                                    if rows.is_empty() {
                                        let cur_status = status_filter.get();
                                        let counts = status_counts.get();
                                        let all_auto = {
                                            let srcs = sources.get();
                                            !srcs.is_empty()
                                                && srcs.iter().all(|s| {
                                                    !s.is_paperless() && s.sync_mode == SyncModeWire::Auto
                                                })
                                        };
                                        let has_search = route_query.get().is_some() || has_attachments_only.get();
                                        let (heading, copy) = if !has_search
                                            && cur_status == FeedStatusFilter::New
                                            && all_auto
                                        {
                                            (
                                                "Auto-import is active",
                                                "New messages from auto-import mailboxes are saved directly into Documents instead of waiting in Feed.",
                                            )
                                        } else if !has_search
                                            && cur_status == FeedStatusFilter::New
                                            && counts.total > 0
                                        {
                                            (
                                                "All caught up",
                                                "Every item in this feed has been imported or skipped.",
                                            )
                                        } else {
                                            (
                                                "No matching items",
                                                "No items match the current filters.",
                                            )
                                        };
                                        return view! {
                                            <div class="u-py-12">
                                                <strong class="u-text-13">{heading}</strong>
                                                <p class="muted u-my-6 u-text-13">{copy}</p>
                                            </div>
                                        }.into_any();
                                    }
                                    let active_search = route_query
                                        .get()
                                        .is_some_and(|q| !q.trim().is_empty());
                                    let mut last_group: Option<&'static str> = None;
                                    view! {
                                        <div class="u-flex u-flex-col u-gap-8">
                                            {rows.into_iter().map(|hit| {
                                                let grp = feed_date_group_label(hit.date.as_deref());
                                                let show_grp = last_group != Some(grp);
                                                last_group = Some(grp);
                                                let key = hit_key(&hit);
                                                let key_for_active = key.clone();
                                                let key_for_check = key.clone();
                                                let key_for_toggle = key.clone();
                                                let selectable = is_batch_selectable(&hit);
                                                let is_chain = is_email_chain(&hit);
                                                let c_count = chain_count(&hit);
                                                let matched_in_chain = if active_search && is_chain {
                                                    hit.thread_messages.iter().filter(|m| m.matched).count()
                                                } else {
                                                    0
                                                };
                                                let sender = hit_sender_label(&hit);
                                                let subject = if hit.subject.trim().is_empty() {
                                                    "(No subject)".to_string()
                                                } else {
                                                    hit.subject.clone()
                                                };
                                                let status = hit.import_status;
                                                let existing_id = hit.existing_document_id;
                                                let hit_select = hit.clone();
                                                let hit_import = hit.clone();
                                                let hit_dismiss = hit.clone();
                                                let hit_restore = hit.clone();
                                                let is_paperless = hit.kind == SourceKindWire::Paperless;
                                                let folder_meta = (!is_paperless && !hit.folder.is_empty())
                                                    .then(|| format!(" / {}", hit.folder));
                                                let date_raw = hit.date.clone();
                                                let date_rel = hit
                                                    .date
                                                    .as_deref()
                                                    .map(|d| format!(" | {}", format_relative_past(Some(d), d)));
                                                view! {
                                                    <div>
                                                        {show_grp.then(|| view! {
                                                            <div class="feed-date-group">{grp}</div>
                                                        })}
                                                        <div
                                                            class="section-card feed-row-card"
                                                            class:feed-row-active=move || {
                                                                selected_key.get().as_ref() == Some(&key_for_active)
                                                            }
                                                            on:click=move |_| select_hit(hit_select.clone())
                                                        >
                                                            <div class="u-flex u-items-start u-gap-8 u-justify-between">
                                                                <div class="u-flex u-items-start u-gap-8 u-min-w-0 u-flex-1">
                                                                    {move || (select_mode.get() && selectable).then(|| {
                                                                        let k_chk = key_for_check.clone();
                                                                        let k_chg = key_for_toggle.clone();
                                                                        view! {
                                                                            <input
                                                                                type="checkbox"
                                                                                class="u-mt-3"
                                                                                prop:checked=move || batch_keys.get().contains(&k_chk)
                                                                                on:click=|ev| ev.stop_propagation()
                                                                                on:change=move |_| {
                                                                                    set_batch_keys.update(|set| {
                                                                                        if !set.remove(&k_chg) && set.len() < MAX_BATCH_SELECT {
                                                                                            set.insert(k_chg.clone());
                                                                                        }
                                                                                    });
                                                                                }
                                                                            />
                                                                        }
                                                                    })}
                                                                    <div class="u-min-w-0 u-flex-1">
                                                                        <div class="u-flex u-items-center u-gap-6 u-flex-wrap u-text-12">
                                                                            <span class="badge">
                                                                                {if is_paperless { "Paperless" } else { "IMAP" }}
                                                                            </span>
                                                                            <strong>{sender}</strong>
                                                                            {is_chain.then(|| view! {
                                                                                <span class="badge">{format!("{c_count} msgs")}</span>
                                                                            })}
                                                                            {(matched_in_chain > 0).then(|| view! {
                                                                                <span class="badge badge-warn">{format!("{matched_in_chain} matched")}</span>
                                                                            })}
                                                                            {hit.has_attachments.then(|| view! {
                                                                                <span class="badge">"Attachment"</span>
                                                                            })}
                                                                            <span class="badge">{import_status_badge(status)}</span>
                                                                        </div>
                                                                        <div class="u-font-semibold u-mt-4 u-break-word">
                                                                            {subject}
                                                                        </div>
                                                                        <div class="muted u-text-12 u-mt-2" title=date_raw.unwrap_or_default()>
                                                                            {hit.source_name.clone()}
                                                                            {folder_meta}
                                                                            {date_rel}
                                                                        </div>
                                                                    </div>
                                                                </div>
                                                                <div class="btn-row" on:click=|ev| ev.stop_propagation()>
                                                                    {existing_id.map(|doc_id| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            on:click=move |_| {
                                                                                let _ = on_open_doc.try_run(doc_id);
                                                                            }
                                                                        >
                                                                            "Open"
                                                                        </button>
                                                                    })}
                                                                    {(status == EmailImportStatusWire::New).then(|| {
                                                                        let h_imp = hit_import.clone();
                                                                        let h_dis = hit_dismiss.clone();
                                                                        let k_b1 = key.clone();
                                                                        let k_b2 = key.clone();
                                                                        view! {
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-primary btn-sm"
                                                                                disabled=move || row_busy_key.get().as_ref() == Some(&k_b1)
                                                                                on:click=move |_| run_import(h_imp.clone(), false, false)
                                                                            >
                                                                                "Import"
                                                                            </button>
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-sm"
                                                                                disabled=move || row_busy_key.get().as_ref() == Some(&k_b2)
                                                                                on:click=move |_| run_dismiss(h_dis.clone(), false)
                                                                            >
                                                                                "Skip"
                                                                            </button>
                                                                        }
                                                                    })}
                                                                    {(status == EmailImportStatusWire::Dismissed).then(|| {
                                                                        let h_res = hit_restore.clone();
                                                                        let k_b3 = key.clone();
                                                                        view! {
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-sm"
                                                                                disabled=move || row_busy_key.get().as_ref() == Some(&k_b3)
                                                                                on:click=move |_| run_undismiss(h_res.clone(), false)
                                                                            >
                                                                                "Restore"
                                                                            </button>
                                                                        }
                                                                    })}
                                                                </div>
                                                            </div>
                                                        </div>
                                                    </div>
                                                }
                                            }).collect_view()}
                                            {move || (has_more.get() && next_before.get().is_some()).then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || loading_more.get()
                                                    on:click=move |_| fetch_feed(false, true)
                                                >
                                                    {move || if loading_more.get() { "Loading older..." } else { "Load older" }}
                                                </button>
                                            })}
                                        </div>
                                    }.into_any()
                                }}
                            </div>

                            <div class="section-card u-p-14">
                                {move || {
                                    let Some(hit) = selected_hit.get() else {
                                        return view! {
                                            <p class="muted u-m-0">
                                                "Select an email or Paperless document on the left to preview and import."
                                            </p>
                                        }.into_any();
                                    };
                                    let is_paperless = hit.kind == SourceKindWire::Paperless;
                                    let is_chain = is_email_chain(&hit);
                                    let total_chain_msgs = hit.thread_messages.len();
                                    let status = hit.import_status;
                                    let is_already_saved = matches!(
                                        status,
                                        EmailImportStatusWire::Imported | EmailImportStatusWire::Archived
                                    );
                                    let existing_doc = hit.existing_document_id;
                                    let source_name_label = hit.source_name.clone();
                                    let hit_for_import = hit.clone();
                                    let hit_for_dismiss = hit.clone();
                                    let hit_for_restore = hit.clone();
                                    let hit_for_retry = hit.clone();
                                    let cur_key = hit_key(&hit);
                                    let vis_snapshot = visible_messages.get();
                                    let cur_pos = vis_snapshot.iter().position(|h| hit_key(h) == cur_key);
                                    let prev_hit = cur_pos
                                        .and_then(|i| i.checked_sub(1))
                                        .and_then(|i| vis_snapshot.get(i).cloned());
                                    let next_hit = cur_pos
                                        .and_then(|i| vis_snapshot.get(i + 1).cloned());

                                    view! {
                                        <div>
                                            <div class="filter-bar u-justify-between u-items-start u-mb-10 u-gap-8">
                                                <div>
                                                    <h3 class="u-m-0 u-break-word">
                                                        {if hit.subject.trim().is_empty() { "(No subject)".to_string() } else { hit.subject.clone() }}
                                                    </h3>
                                                    <div class="muted u-text-12 u-mt-4">
                                                        {move || format!(
                                                            "{} | {} | Target: {}",
                                                            source_name_label,
                                                            import_status_badge(status),
                                                            import_space.get(),
                                                        )}
                                                    </div>
                                                </div>
                                                <div class="btn-row">
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        aria-label="Previous item"
                                                        title="Previous item (k)"
                                                        disabled=prev_hit.is_none()
                                                        on:click=move |_| {
                                                            if let Some(h) = prev_hit.clone() {
                                                                select_hit(h);
                                                            }
                                                        }
                                                    >
                                                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                    </button>
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        aria-label="Next item"
                                                        title="Next item (j)"
                                                        disabled=next_hit.is_none()
                                                        on:click=move |_| {
                                                            if let Some(h) = next_hit.clone() {
                                                                select_hit(h);
                                                            }
                                                        }
                                                    >
                                                        <Icon name=IconName::ArrowRight size=IconSize::Sm />
                                                    </button>
                                                    {existing_doc.map(|doc_id| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-primary btn-sm"
                                                            on:click=move |_| {
                                                                let _ = on_open_doc.try_run(doc_id);
                                                            }
                                                        >
                                                            "Open document"
                                                        </button>
                                                    })}
                                                    {(!is_already_saved).then(|| view! {
                                                        <>
                                                            <button
                                                                type="button"
                                                                class="btn btn-primary btn-sm"
                                                                disabled=move || mutating.get() || preview_loading.get()
                                                                on:click=move |_| run_import(hit_for_import.clone(), customize_open.get_untracked(), true)
                                                            >
                                                                {move || if mutating.get() {
                                                                    "Importing..."
                                                                } else if is_chain {
                                                                    "Import chain"
                                                                } else {
                                                                    "Import"
                                                                }}
                                                            </button>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| set_customize_open.update(|v| *v = !*v)
                                                            >
                                                                {move || if customize_open.get() { "Hide options" } else { "Customize" }}
                                                            </button>
                                                        </>
                                                    })}
                                                    {(status == EmailImportStatusWire::New).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || mutating.get()
                                                            on:click=move |_| run_dismiss(hit_for_dismiss.clone(), true)
                                                        >
                                                            "Skip"
                                                        </button>
                                                    })}
                                                    {(status == EmailImportStatusWire::Dismissed).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || mutating.get()
                                                            on:click=move |_| run_undismiss(hit_for_restore.clone(), true)
                                                        >
                                                            "Restore"
                                                        </button>
                                                    })}
                                                </div>
                                            </div>

                                            {(is_chain && total_chain_msgs > MAX_THREAD_IMPORT_MESSAGES).then(|| view! {
                                                <div class="banner banner-warn u-mb-10">
                                                    <span>
                                                        {format!(
                                                            "Thread has {total_chain_msgs} messages; Import chain submits the first {MAX_THREAD_IMPORT_MESSAGES}."
                                                        )}
                                                    </span>
                                                </div>
                                            })}

                                            {move || action_error.get().map(|err| view! {
                                                <div class="banner banner-err u-mb-10" role="alert">
                                                    <span>{err}</span>
                                                </div>
                                            })}

                                            {move || customize_open.get().then(|| {
                                                let spaces = allowed_spaces.get();
                                                let def_space = default_space_store.try_get_value().unwrap_or_default();
                                                view! {
                                                    <div class="section-card u-p-12 u-mb-12 u-flex u-flex-col u-gap-10">
                                                        <div class="u-grid u-grid-auto-180 u-gap-10">
                                                            <div>
                                                                <label class="field-label">"Target space"</label>
                                                                <select
                                                                    class="text-input u-w-full"
                                                                    prop:value=move || import_space.get()
                                                                    on:change=move |ev| set_import_space.set(event_target_value(&ev))
                                                                >
                                                                    {if spaces.is_empty() {
                                                                        let def_val = def_space.clone();
                                                                        view! { <option value=def_val>{def_space}</option> }.into_any()
                                                                    } else {
                                                                        spaces.into_iter().map(|sp| {
                                                                            let val = sp.clone();
                                                                            view! { <option value=val>{sp}</option> }
                                                                        }).collect_view().into_any()
                                                                    }}
                                                                </select>
                                                            </div>
                                                            <div>
                                                                <label class="field-label">"Custom title"</label>
                                                                <input
                                                                    type="text"
                                                                    class="text-input u-w-full"
                                                                    prop:value=move || import_title.get()
                                                                    on:input=move |ev| set_import_title.set(event_target_value(&ev))
                                                                />
                                                            </div>
                                                            <div>
                                                                <label class="field-label">"Extra tags (comma-separated)"</label>
                                                                <input
                                                                    type="text"
                                                                    class="text-input u-w-full"
                                                                    placeholder="finance, receipt"
                                                                    prop:value=move || import_tags.get()
                                                                    on:input=move |ev| set_import_tags.set(event_target_value(&ev))
                                                                />
                                                            </div>
                                                        </div>

                                                        <div class="u-border-t u-pt-10">
                                                            <div class="field-label">"Link to existing document (optional)"</div>
                                                            <div class="u-flex u-gap-6 u-mb-6">
                                                                <input
                                                                    type="text"
                                                                    class="text-input u-flex-1"
                                                                    placeholder="Search documents to link..."
                                                                    prop:value=move || doc_search_q.get()
                                                                    on:input=move |ev| {
                                                                        let next_q = event_target_value(&ev);
                                                                        set_doc_search_q.set(next_q.clone());
                                                                        doc_search_timer.update_value(|slot| {
                                                                            if let Some(h) = slot.take() {
                                                                                h.clear();
                                                                            }
                                                                            if next_q.trim().is_empty() {
                                                                                set_doc_search_results.set(Vec::new());
                                                                                return;
                                                                            }
                                                                            if let Ok(h) = set_timeout_with_handle(
                                                                                move || run_doc_search(next_q.clone()),
                                                                                Duration::from_millis(220),
                                                                            ) {
                                                                                *slot = Some(h);
                                                                            }
                                                                        });
                                                                    }
                                                                />
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    disabled=move || doc_searching.get()
                                                                    on:click=move |_| run_doc_search(doc_search_q.get_untracked())
                                                                >
                                                                    {move || if doc_searching.get() { "Searching..." } else { "Find" }}
                                                                </button>
                                                            </div>
                                                            {move || {
                                                                let docs = doc_search_results.get();
                                                                (!docs.is_empty()).then(|| view! {
                                                                    <div class="u-flex u-flex-col u-gap-4 u-mb-8">
                                                                        {docs.into_iter().map(|d| {
                                                                            let id = d.id;
                                                                            let lbl = format!("{} ({})", d.title, d.space);
                                                                            let lbl_click = lbl.clone();
                                                                            view! {
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-sm u-text-left"
                                                                                    on:click=move |_| {
                                                                                        set_link_target_id.set(Some(id));
                                                                                        set_link_target_label.set(Some(lbl_click.clone()));
                                                                                        set_doc_search_results.set(Vec::new());
                                                                                    }
                                                                                >
                                                                                    {lbl}
                                                                                </button>
                                                                            }
                                                                        }).collect_view()}
                                                                    </div>
                                                                })
                                                            }}
                                                            {move || link_target_id.get().is_some().then(|| view! {
                                                                <div class="u-grid u-grid-160 u-gap-8">
                                                                    <select
                                                                        class="text-input"
                                                                        prop:value=move || link_relation.get()
                                                                        on:change=move |ev| set_link_relation.set(event_target_value(&ev))
                                                                    >
                                                                        <option value="evidence_for">"Evidence for"</option>
                                                                        <option value="part_of">"Part of"</option>
                                                                        <option value="related_to">"Related to"</option>
                                                                        <option value="supersedes">"Supersedes"</option>
                                                                    </select>
                                                                    <input
                                                                        type="text"
                                                                        class="text-input"
                                                                        placeholder="Optional link note..."
                                                                        prop:value=move || link_note.get()
                                                                        on:input=move |ev| set_link_note.set(event_target_value(&ev))
                                                                    />
                                                                </div>
                                                            })}
                                                        </div>
                                                    </div>
                                                }
                                            })}

                                            {move || {
                                                if preview_loading.get() {
                                                    return view! { <p class="muted">"Loading preview..."</p> }.into_any();
                                                }
                                                if let Some(err) = preview_error.get() {
                                                    let h_retry = hit_for_retry.clone();
                                                    return view! {
                                                        <div class="banner banner-err" role="alert">
                                                            <span>{err}</span>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| select_hit(h_retry.clone())
                                                            >
                                                                "Retry"
                                                            </button>
                                                        </div>
                                                    }.into_any();
                                                }
                                                if is_paperless {
                                                    let Some(pl) = paperless_preview.get() else {
                                                        return ().into_any();
                                                    };
                                                    return view! {
                                                        <div class="u-flex u-flex-col u-gap-10">
                                                            <div class="muted u-text-13">
                                                                {pl.correspondent.as_ref().map(|c| format!("Correspondent: {c} | "))}
                                                                {pl.document_type.as_ref().map(|dt| format!("Type: {dt} | "))}
                                                                {pl.created.as_deref().map(|dt| format!("Created: {} | ", format_relative_past(Some(dt), dt)))}
                                                                {pl.original_file_name.as_ref().map(|f| format!("File: {f} | "))}
                                                                <code>{pl.external_uri.clone()}</code>
                                                            </div>
                                                            {(!pl.tags.is_empty()).then(|| view! {
                                                                <div class="pill-group">
                                                                    {pl.tags.iter().map(|t| view! { <span class="badge">{format!("#{t}")}</span> }).collect_view()}
                                                                </div>
                                                            })}
                                                            {(!is_already_saved).then(|| view! {
                                                                <label class="u-flex u-items-center u-gap-8 u-text-13 u-pointer">
                                                                    <input
                                                                        type="checkbox"
                                                                        prop:checked=move || paperless_save_pdf.get()
                                                                        on:change=move |ev| {
                                                                            if let Some(target) = ev.target()
                                                                                && let Ok(inp) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                                            {
                                                                                set_paperless_save_pdf.set(inp.checked());
                                                                            }
                                                                        }
                                                                    />
                                                                    <span>"Also save PDF copy to vault"</span>
                                                                </label>
                                                            })}
                                                            <pre class="u-pre-wrap u-font-inherit u-text-13 u-max-h-460 u-overflow-auto u-p-10 u-bg-alt u-rounded-6 u-m-0">
                                                                {pl.content}
                                                            </pre>
                                                            {pl.content_truncated.then(|| view! {
                                                                <div class="muted u-text-12">
                                                                    {format!("Preview truncated (total {} chars).", pl.content_total_chars)}
                                                                </div>
                                                            })}
                                                        </div>
                                                    }.into_any();
                                                }

                                                if is_chain {
                                                    let hit_for_chain = hit.clone();
                                                    let members = hit.thread_messages.clone();
                                                    let src_id = hit.source_id;
                                                    let has_search = route_query
                                                        .get()
                                                        .is_some_and(|q| !q.trim().is_empty());
                                                    return view! {
                                                        <div class="u-flex u-flex-col u-gap-8">
                                                            {members.into_iter().map(|member| {
                                                                let m_key = member_preview_key(src_id, &member);
                                                                let m_key_exp = m_key.clone();
                                                                let m_key_click = m_key.clone();
                                                                let m_click = member.clone();
                                                                let m_retry = member.clone();
                                                                let m_imp = member.clone();
                                                                let h_imp = hit_for_chain.clone();
                                                                let m_status = member.import_status;
                                                                let m_doc = member.existing_document_id;
                                                                let m_matched = has_search && member.matched;
                                                                let m_saved = matches!(
                                                                    m_status,
                                                                    EmailImportStatusWire::Imported | EmailImportStatusWire::Archived
                                                                );
                                                                let m_date = member
                                                                    .date
                                                                    .as_deref()
                                                                    .map(|d| format_relative_past(Some(d), d))
                                                                    .unwrap_or_else(|| "Unknown date".to_string());
                                                                view! {
                                                                    <div class="section-card u-p-10">
                                                                        <div class="filter-bar u-justify-between u-gap-8">
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-sm u-text-left u-flex-1"
                                                                                on:click=move |_| {
                                                                                    let already = expanded_members.get_untracked().contains(&m_key_click);
                                                                                    if already {
                                                                                        set_expanded_members.update(|s| {
                                                                                            s.remove(&m_key_click);
                                                                                        });
                                                                                    } else {
                                                                                        set_expanded_members.update(|s| {
                                                                                            s.insert(m_key_click.clone());
                                                                                        });
                                                                                        load_thread_member_preview(src_id, m_click.clone());
                                                                                    }
                                                                                }
                                                                            >
                                                                                {format!(
                                                                                    "{} - {} [{}]",
                                                                                    extract_sender_display(&member.from),
                                                                                    m_date,
                                                                                    import_status_badge(m_status),
                                                                                )}
                                                                            </button>
                                                                            {m_matched.then(|| view! {
                                                                                <span class="badge badge-warn">"Matched"</span>
                                                                            })}
                                                                            {m_doc.map(|doc_id| view! {
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-sm"
                                                                                    on:click=move |_| {
                                                                                        let _ = on_open_doc.try_run(doc_id);
                                                                                    }
                                                                                >
                                                                                    "Open"
                                                                                </button>
                                                                            })}
                                                                            {(!m_saved).then(|| view! {
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-sm"
                                                                                    disabled=move || mutating.get()
                                                                                    on:click=move |_| run_import_single_member(h_imp.clone(), m_imp.clone())
                                                                                >
                                                                                    "Import message"
                                                                                </button>
                                                                            })}
                                                                        </div>
                                                                        {move || expanded_members.get().contains(&m_key_exp).then(|| {
                                                                            let mk = m_key.clone();
                                                                            let m_retry_inner = m_retry.clone();
                                                                            let is_load = thread_loading.get().contains(&mk);
                                                                            let err_opt = thread_errors.get().get(&mk).cloned();
                                                                            let prev_opt = thread_previews.get().get(&mk).cloned();
                                                                            view! {
                                                                                <div class="u-mt-8">
                                                                                    {if is_load {
                                                                                        view! { <p class="muted u-m-0">"Loading message..."</p> }.into_any()
                                                                                    } else if let Some(err) = err_opt {
                                                                                        view! {
                                                                                            <div class="banner banner-err">
                                                                                                <span>{err}</span>
                                                                                                <button
                                                                                                    type="button"
                                                                                                    class="btn btn-sm"
                                                                                                    on:click=move |_| load_thread_member_preview(src_id, m_retry_inner.clone())
                                                                                                >
                                                                                                    "Retry"
                                                                                                </button>
                                                                                            </div>
                                                                                        }.into_any()
                                                                                    } else if let Some(prev) = prev_opt {
                                                                                        view! {
                                                                                            <div class="u-flex u-flex-col u-gap-8">
                                                                                                <div class="muted u-text-12">
                                                                                                    <div>{format!("From: {}", prev.from)}</div>
                                                                                                    {prev.to.as_ref().map(|t| view! { <div>{format!("To: {t}")}</div> })}
                                                                                                    {prev.date.as_ref().map(|d| view! { <div>{format!("Date: {d}")}</div> })}
                                                                                                </div>
                                                                                                {(!prev.attachments.is_empty()).then(|| view! {
                                                                                                    <div class="pill-group">
                                                                                                        {prev.attachments.iter().map(|a| view! {
                                                                                                            <span class="badge">
                                                                                                                {format!("{} ({})", a.filename, format_bytes(a.size_bytes as u64))}
                                                                                                            </span>
                                                                                                        }).collect_view()}
                                                                                                    </div>
                                                                                                })}
                                                                                                <div class="feed-md-body">
                                                                                                    <MarkdownBodyView
                                                                                                        source=Signal::derive({
                                                                                                            let body = prev.body;
                                                                                                            move || body.clone()
                                                                                                        })
                                                                                                        canonicalize_internal=crate::routes::ConsoleRoute::canonicalize_search
                                                                                                        on_navigate_href=Callback::new(move |href: String| {
                                                                                                            if let crate::routes::ConsoleRoute::Document { id, .. } = crate::routes::ConsoleRoute::from_search(href.trim_start_matches('/')) {
                                                                                                                let _ = on_open_doc.try_run(id);
                                                                                                            } else if !web_sys::window().is_some_and(|w| w.location().assign(&href).is_ok()) {
                                                                                                                on_flash("Could not open the link.".to_string());
                                                                                                            }
                                                                                                        })
                                                                                                    />
                                                                                                </div>
                                                                                            </div>
                                                                                        }.into_any()
                                                                                    } else {
                                                                                        ().into_any()
                                                                                    }}
                                                                                </div>
                                                                            }
                                                                        })}
                                                                    </div>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                    }.into_any();
                                                }

                                                let Some(prev) = email_preview.get() else {
                                                    return ().into_any();
                                                };
                                                let total_importable = prev.attachments.iter().filter(|a| a.importable).count();
                                                view! {
                                                    <div class="u-flex u-flex-col u-gap-10">
                                                        <div class="muted u-text-13">
                                                            <div>{format!("From: {}", prev.from)}</div>
                                                            {prev.to.as_ref().map(|t| view! { <div>{format!("To: {t}")}</div> })}
                                                            {prev.cc.as_ref().map(|c| view! { <div>{format!("Cc: {c}")}</div> })}
                                                            {prev.reply_to.as_ref().map(|r| view! { <div>{format!("Reply-To: {r}")}</div> })}
                                                            {prev.date.as_ref().map(|d| view! { <div>{format!("Date: {d}")}</div> })}
                                                            {prev.message_id.as_ref().map(|mid| view! {
                                                                <div class="mono u-text-12">{format!("Message-ID: {mid}")}</div>
                                                            })}
                                                            <div>{format!("Folder: {}", prev.folder)}</div>
                                                        </div>

                                                        {(!prev.attachments.is_empty()).then(|| view! {
                                                            <div class="section-card u-p-10">
                                                                <div class="filter-bar u-justify-between u-mb-6">
                                                                    <span class="field-label u-m-0">
                                                                        {format!("Attachments ({})", prev.attachments.len())}
                                                                    </span>
                                                                    {(!is_already_saved && total_importable > 0).then(|| view! {
                                                                        <span class="muted u-text-12">
                                                                            {move || format!("{} of {total_importable} selected", selected_attachments.get().len())}
                                                                        </span>
                                                                    })}
                                                                </div>
                                                                {prev.attachments.iter().enumerate().map(|(idx, att)| {
                                                                    let importable = att.importable;
                                                                    let is_inline = att.is_inline;
                                                                    let label = format!(
                                                                        "{} ({}, {})",
                                                                        att.filename,
                                                                        att.mime_type,
                                                                        format_bytes(att.size_bytes as u64)
                                                                    );
                                                                    if is_already_saved {
                                                                        view! {
                                                                            <div class="u-flex u-items-center u-gap-6 u-text-13 u-mb-4">
                                                                                <span>{label}</span>
                                                                                {is_inline.then(|| view! { <span class="badge">"Inline"</span> })}
                                                                            </div>
                                                                        }.into_any()
                                                                    } else {
                                                                        view! {
                                                                            <label class="u-flex u-items-center u-gap-8 u-text-13 u-mb-4">
                                                                                <input
                                                                                    type="checkbox"
                                                                                    disabled=!importable
                                                                                    prop:checked=move || importable && selected_attachments.get().contains(&idx)
                                                                                    on:change=move |_| {
                                                                                        set_selected_attachments.update(|set| {
                                                                                            if !set.remove(&idx) {
                                                                                                set.insert(idx);
                                                                                            }
                                                                                        });
                                                                                    }
                                                                                />
                                                                                <span>
                                                                                    {label}
                                                                                    {(!importable).then_some(" (not importable)")}
                                                                                </span>
                                                                                {is_inline.then(|| view! { <span class="badge">"Inline"</span> })}
                                                                            </label>
                                                                        }.into_any()
                                                                    }
                                                                }).collect_view()}
                                                            </div>
                                                        })}

                                                        <div class="feed-md-body">
                                                            <MarkdownBodyView
                                                                source=Signal::derive({
                                                                    let body = prev.body;
                                                                    move || body.clone()
                                                                })
                                                                canonicalize_internal=crate::routes::ConsoleRoute::canonicalize_search
                                                                on_navigate_href=Callback::new(move |href: String| {
                                                                    if let crate::routes::ConsoleRoute::Document { id, .. } = crate::routes::ConsoleRoute::from_search(href.trim_start_matches('/')) {
                                                                        let _ = on_open_doc.try_run(id);
                                                                    } else if !web_sys::window().is_some_and(|w| w.location().assign(&href).is_ok()) {
                                                                        on_flash("Could not open the link.".to_string());
                                                                    }
                                                                })
                                                            />
                                                        </div>
                                                        {prev.body_truncated.then(|| view! {
                                                            <div class="muted u-text-12">
                                                                {format!("Preview truncated (total {} chars).", prev.body_total_chars)}
                                                            </div>
                                                        })}
                                                    </div>
                                                }.into_any()
                                            }}
                                        </div>
                                    }.into_any()
                                }}
                            </div>
                        </div>
                    </div>
                }.into_any()
            }}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hit(
        kind: SourceKindWire,
        folder: &str,
        uid: u32,
        status: EmailImportStatusWire,
    ) -> EmailFeedHitView {
        EmailFeedHitView {
            source_id: Uuid::from_u128(1),
            source_name: "Personal Gmail".to_string(),
            kind,
            folder: folder.to_string(),
            uidvalidity: 7,
            uid,
            from: "\"Lee\" <lee@example.com>".to_string(),
            to: "alice@example.com".to_string(),
            subject: "Invoice".to_string(),
            date: Some("2026-12-20T09:00:00Z".to_string()),
            message_id: None,
            size_bytes: 1024,
            unseen: false,
            has_attachments: uid == 2,
            external_key: Some(format!("email:{folder}:{uid}")),
            import_status: status,
            existing_document_id: None,
            existing_space: None,
            doc_id: (kind == SourceKindWire::Paperless).then_some(u64::from(uid)),
            correspondent: (kind == SourceKindWire::Paperless).then(|| "City Clinic".to_string()),
            document_type: None,
            paperless_tags: None,
            original_file_name: None,
            external_uri: None,
            archive_serial_number: None,
            thread_id: None,
            thread_count: 1,
            thread_participants: Vec::new(),
            thread_messages: Vec::new(),
        }
    }

    #[test]
    fn imap_keys_distinguish_identical_uids_across_folders_and_prevent_wrong_external_key() {
        let inbox_hit = sample_hit(
            SourceKindWire::Imap,
            "INBOX",
            42,
            EmailImportStatusWire::New,
        );
        let mut archive_hit = sample_hit(
            SourceKindWire::Imap,
            "Archive",
            42,
            EmailImportStatusWire::New,
        );
        archive_hit.external_key = None;

        // Identical `(source_id, uidvalidity, uid)` in different folders produce distinct keys.
        assert_ne!(hit_key(&inbox_hit), hit_key(&archive_hit));

        // Previewing INBOX UID 42 must NOT leak its external_key when resolving Archive UID 42.
        let inbox_preview = GetEmailOutcomeView {
            source_id: inbox_hit.source_id,
            source_name: "Personal Gmail".to_string(),
            folder: "INBOX".to_string(),
            uid: 42,
            uidvalidity: 7,
            from: "Lee <lee@example.com>".to_string(),
            to: None,
            cc: None,
            reply_to: None,
            subject: "Inbox msg".to_string(),
            date: None,
            message_id: None,
            external_key: "email:inbox-only".to_string(),
            import_status: EmailImportStatusWire::New,
            existing_document_id: None,
            existing_space: None,
            body: "Hi".to_string(),
            body_total_chars: 2,
            body_truncated: false,
            attachments: Vec::new(),
        };
        let mut cache = HashMap::new();
        cache.insert(email_preview_key(&inbox_preview), inbox_preview.clone());

        assert_eq!(
            resolve_cached_external_key(&archive_hit, Some(&inbox_preview), &cache),
            None
        );
        let mut inbox_no_key = inbox_hit;
        inbox_no_key.external_key = None;
        assert_eq!(
            resolve_cached_external_key(&inbox_no_key, Some(&inbox_preview), &cache),
            Some("email:inbox-only".to_string())
        );
    }

    #[test]
    fn bounded_thread_import_updates_only_submitted_members_and_preserves_existing_docs() {
        let existing_doc = Uuid::from_u128(500);
        let new_chain_doc = Uuid::from_u128(900);
        let src_id = Uuid::from_u128(1);

        // 26-member thread where member #1 was already independently imported.
        let mut members = Vec::new();
        for i in 1..=26u32 {
            members.push(EmailThreadMemberView {
                uid: i,
                uidvalidity: 7,
                folder: "INBOX".to_string(),
                from: "Lee <lee@example.com>".to_string(),
                subject: format!("Re: Thread {i}"),
                date: None,
                has_attachments: false,
                external_key: Some(format!("email:{i}")),
                import_status: if i == 1 {
                    EmailImportStatusWire::Imported
                } else {
                    EmailImportStatusWire::New
                },
                existing_document_id: (i == 1).then_some(existing_doc),
                existing_space: (i == 1).then(|| "family".to_string()),
                matched: true,
            });
        }
        let mut hit = sample_hit(
            SourceKindWire::Imap,
            "INBOX",
            26,
            EmailImportStatusWire::New,
        );
        hit.thread_count = 26;
        hit.thread_messages = members;

        let covered: HashSet<FeedItemKey> = hit
            .thread_messages
            .iter()
            .take(MAX_THREAD_IMPORT_MESSAGES)
            .map(|m| member_preview_key(src_id, m))
            .collect();

        apply_thread_import_result(
            &mut hit,
            &covered,
            EmailImportStatusWire::Imported,
            new_chain_doc,
            "alice",
        );

        // Member #1 kept its original independent document link!
        assert_eq!(
            hit.thread_messages[0].existing_document_id,
            Some(existing_doc)
        );
        assert_eq!(
            hit.thread_messages[0].existing_space.as_deref(),
            Some("family")
        );
        // Member #25 was covered and got the new chain document.
        assert_eq!(
            hit.thread_messages[24].import_status,
            EmailImportStatusWire::Imported
        );
        assert_eq!(
            hit.thread_messages[24].existing_document_id,
            Some(new_chain_doc)
        );
        // Member #26 was NOT submitted and remains New (aggregate status stays New!).
        assert_eq!(
            hit.thread_messages[25].import_status,
            EmailImportStatusWire::New
        );
        assert_eq!(hit.thread_messages[25].existing_document_id, None);
        assert_eq!(hit.import_status, EmailImportStatusWire::New);
    }

    #[test]
    fn feed_helpers_handle_senders_thread_status_and_filters() {
        let imap = sample_hit(SourceKindWire::Imap, "INBOX", 1, EmailImportStatusWire::New);
        let pl = sample_hit(
            SourceKindWire::Paperless,
            "",
            2,
            EmailImportStatusWire::Imported,
        );
        let dismissed = sample_hit(
            SourceKindWire::Imap,
            "INBOX",
            3,
            EmailImportStatusWire::Dismissed,
        );

        assert_eq!(extract_sender_display("\"Lee\" <lee@example.com>"), "Lee");
        assert_eq!(hit_sender_label(&pl), "City Clinic");
        assert!(is_batch_selectable(&imap));
        assert!(!is_batch_selectable(&pl));
        assert!(is_batch_selectable(&dismissed));

        let all = vec![imap, pl, dismissed];
        assert_eq!(
            filter_visible_hits(&all, FeedStatusFilter::New, false).len(),
            1
        );
        assert_eq!(
            filter_visible_hits(&all, FeedStatusFilter::Imported, false).len(),
            1
        );
        assert_eq!(
            filter_visible_hits(&all, FeedStatusFilter::Dismissed, false).len(),
            1
        );
        assert_eq!(
            filter_visible_hits(&all, FeedStatusFilter::All, true).len(),
            1
        );

        let counts = compute_status_counts(&all);
        assert_eq!(counts.new, 1);
        assert_eq!(counts.imported, 1);
        assert_eq!(counts.dismissed, 1);
        assert_eq!(counts.total, 3);
    }

    #[test]
    fn custom_import_fields_validate_space_title_relation_and_note() {
        let doc_id = Uuid::now_v7();
        let ok = build_custom_import_fields(&CustomImportInput {
            target_space: "family",
            base_title: "Original",
            use_custom: true,
            custom_title_raw: "Custom Title",
            custom_tags_csv: "Finance, Tax, finance",
            link_to_id: Some(doc_id),
            link_relation_raw: "evidence_for",
            link_note_raw: "Attached bill",
        });
        assert!(ok.is_ok());
        if let Ok(c) = ok {
            assert_eq!(c.space.as_deref(), Some("family"));
            assert_eq!(c.title.as_deref(), Some("Custom Title"));
            assert_eq!(c.tags, vec!["finance".to_string(), "tax".to_string()]);
            assert_eq!(c.link_to_id, Some(doc_id));
            assert_eq!(c.link_relation.as_deref(), Some("evidence_for"));
            assert_eq!(c.link_note.as_deref(), Some("Attached bill"));
        }

        // Invalid space fails cleanly with typed error variant.
        let err = build_custom_import_fields(&CustomImportInput {
            target_space: "bad space!",
            base_title: "Orig",
            use_custom: false,
            custom_title_raw: "",
            custom_tags_csv: "",
            link_to_id: None,
            link_relation_raw: "evidence_for",
            link_note_raw: "",
        });
        assert!(matches!(err, Err(FeedImportError::Space(_))));
    }

    #[test]
    fn default_attachment_selection_skips_inline_and_non_importable_attachments() {
        let atts = vec![
            myctx_wire::sources::EmailAttachmentMetaView {
                filename: "invoice.pdf".to_string(),
                mime_type: "application/pdf".to_string(),
                size_bytes: 1024,
                importable: true,
                is_inline: false,
            },
            myctx_wire::sources::EmailAttachmentMetaView {
                filename: "logo.png".to_string(),
                mime_type: "image/png".to_string(),
                size_bytes: 512,
                importable: true,
                is_inline: true,
            },
            myctx_wire::sources::EmailAttachmentMetaView {
                filename: "archive.zip".to_string(),
                mime_type: "application/zip".to_string(),
                size_bytes: 2048,
                importable: false,
                is_inline: false,
            },
        ];
        let selected = default_attachment_selection(&atts);
        assert_eq!(selected, HashSet::from([0]));

        let now = 1_700_000_000_000.0;
        assert_eq!(
            feed_date_group_label_from_ms(now - 3_600_000.0, now),
            "TODAY"
        );
        assert_eq!(
            feed_date_group_label_from_ms(now - 3.0 * 86_400_000.0, now),
            "THIS WEEK"
        );
        assert_eq!(
            feed_date_group_label_from_ms(now - 14.0 * 86_400_000.0, now),
            "EARLIER"
        );
    }
}
