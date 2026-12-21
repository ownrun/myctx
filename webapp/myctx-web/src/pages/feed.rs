use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{DocumentTitle, LinkRelation, ShortDescription, SpaceName};
use myctx_ui::{AliveGuard, GenCounter, format_bytes};
use myctx_wire::content::{ContentDocumentSummary, DocumentsQuery};
use myctx_wire::sources::{
    EmailFeedCountsView, EmailFeedHitView, EmailFeedPayload, EmailFeedSourceStatusView,
    EmailImportPayload, EmailImportStatusWire, EmailPreviewPayload, EmailThreadImportPayload,
    EmailThreadMemberView, EmailTriagePayload, GetEmailOutcomeView, ImportEmailOutcomeView,
    ImportEmailStatusWire, PaperlessImportPayload, PaperlessPreviewOutcomeView,
    PaperlessPreviewPayload, PaperlessTriagePayload, SourceKindWire, SourceView,
    ThreadMessageInput,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::pages::settings::sources::parse_csv_list;
use crate::routes::{FeedStatusFilter, is_auth_redirect_error};

const MAX_THREAD_IMPORT_MESSAGES: usize = 25;
const DEFAULT_PREVIEW_BODY_CHARS: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedUndoEntry {
    Imap {
        hit_key: String,
        member_key: Option<String>,
        source_id: Uuid,
        external_key: String,
    },
    Paperless {
        hit_key: String,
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

pub fn hit_key(hit: &EmailFeedHitView) -> String {
    if hit.kind == SourceKindWire::Paperless {
        format!("paperless:{}:{}", hit.source_id, hit_doc_id(hit))
    } else {
        format!("{}:{}:{}", hit.source_id, hit.uidvalidity, hit.uid)
    }
}

pub fn member_preview_key(source_id: Uuid, member: &EmailThreadMemberView) -> String {
    format!("{source_id}:{}:{}", member.uidvalidity, member.uid)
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

fn build_custom_import_fields(input: &CustomImportInput<'_>) -> Result<CustomImportFields, String> {
    let space = if !input.target_space.trim().is_empty() {
        Some(
            SpaceName::try_new(input.target_space.trim())
                .map_err(|e| e.to_string())?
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
                    .map_err(|e| e.to_string())?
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
                .map_err(|e| e.to_string())?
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
                        .map_err(|e| e.to_string())?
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

    // Selection & preview state
    let (selected_key, set_selected_key) = signal(Option::<String>::None);
    let (email_preview, set_email_preview) = signal(Option::<GetEmailOutcomeView>::None);
    let (paperless_preview, set_paperless_preview) =
        signal(Option::<PaperlessPreviewOutcomeView>::None);
    let (preview_loading, set_preview_loading) = signal(false);
    let (preview_error, set_preview_error) = signal(Option::<String>::None);
    let (email_cache, set_email_cache) = signal(HashMap::<String, GetEmailOutcomeView>::new());
    let (paperless_cache, set_paperless_cache) =
        signal(HashMap::<String, PaperlessPreviewOutcomeView>::new());

    // Thread member expansion & previews
    let (expanded_members, set_expanded_members) = signal(HashSet::<String>::new());
    let (thread_previews, set_thread_previews) =
        signal(HashMap::<String, GetEmailOutcomeView>::new());
    let (thread_loading, set_thread_loading) = signal(HashSet::<String>::new());
    let (thread_errors, set_thread_errors) = signal(HashMap::<String, String>::new());

    // Selective attachment indices & Paperless save_pdf toggle
    let (selected_attachments, set_selected_attachments) = signal(HashSet::<usize>::new());
    let (paperless_save_pdf, set_paperless_save_pdf) = signal(false);

    // Customize import panel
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
    let (batch_keys, set_batch_keys) = signal(HashSet::<String>::new());
    let (batch_busy, set_batch_busy) = signal(false);
    let (mutating, set_mutating) = signal(false);
    let (row_busy_key, set_row_busy_key) = signal(Option::<String>::None);
    let (action_error, set_action_error) = signal(Option::<String>::None);
    let (toast, set_toast) = signal(Option::<FeedToast>::None);

    // Sync route query / link_id into local inputs when route changes externally.
    Effect::new(move || {
        set_search_input.set(route_query.get().unwrap_or_default());
    });
    Effect::new(move || {
        set_link_target_id.set(route_link_id.get());
    });

    // Clear folder filter when source changes.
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
            if !alive_tok.load(Ordering::Acquire) || feed_gen_arc.load(Ordering::Acquire) != seq {
                return;
            }
            let _ = set_loading.try_set(false);
            let _ = set_refreshing.try_set(false);
            let _ = set_loading_more.try_set(false);
            match res {
                Ok(data) => {
                    let _ = set_source_statuses.try_set(data.sources);
                    let _ = set_next_before.try_set(data.next_before);
                    let _ = set_has_more.try_set(data.has_more);
                    if append {
                        let _ = set_all_messages.try_update(|existing| {
                            let seen: HashSet<String> = existing.iter().map(hit_key).collect();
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

    // Auto-fetch whenever sources, selected_source_id, kind, folder, or route query change.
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
        set_preview_error.set(None);
        set_action_error.set(None);
        set_customize_open.set(false);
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
            if let Some(last_member) = hit.thread_messages.last().cloned() {
                let m_key = member_preview_key(hit.source_id, &last_member);
                set_expanded_members.update(|s| {
                    s.insert(m_key);
                });
                load_thread_member_preview(hit.source_id, last_member);
            }
            return;
        }

        if let Some(cached) = email_cache.get_untracked().get(&key).cloned() {
            let defaults: HashSet<usize> = cached
                .attachments
                .iter()
                .enumerate()
                .filter(|(_, a)| a.importable)
                .map(|(idx, _)| idx)
                .collect();
            set_selected_attachments.set(defaults);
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
                    let defaults: HashSet<usize> = out
                        .attachments
                        .iter()
                        .enumerate()
                        .filter(|(_, a)| a.importable)
                        .map(|(idx, _)| idx)
                        .collect();
                    let _ = set_selected_attachments.try_set(defaults);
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

    let update_hit_status = move |key: &str,
                                  next_status: EmailImportStatusWire,
                                  existing_doc: Option<Uuid>,
                                  existing_space: Option<String>,
                                  update_all_members: bool| {
        let key_owned = key.to_string();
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
                    if update_all_members {
                        for m in &mut msg.thread_messages {
                            m.import_status = next_status;
                            if let Some(doc_id) = existing_doc {
                                m.existing_document_id = Some(doc_id);
                            }
                            if let Some(sp) = existing_space.clone() {
                                m.existing_space = Some(sp);
                            }
                        }
                    }
                }
            }
        });
    };

    let update_member_status =
        move |parent_key: &str,
              m_key: &str,
              next_status: EmailImportStatusWire,
              existing_doc: Option<Uuid>,
              existing_space: Option<String>| {
            let parent_owned = parent_key.to_string();
            let member_owned = m_key.to_string();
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
                        msg.import_status = compute_thread_status(&msg.thread_messages);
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
        let base_title = if hit.kind == SourceKindWire::Paperless {
            paperless_preview
                .get_untracked()
                .map(|p| p.title)
                .unwrap_or_else(|| hit.subject.clone())
        } else {
            email_preview
                .get_untracked()
                .map(|p| p.subject)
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
                set_action_error.set(Some(err));
                return;
            }
        };

        let is_paperless = hit.kind == SourceKindWire::Paperless;
        let is_chain = is_email_chain(&hit) && hit.thread_messages.len() >= 2;
        let c_count = chain_count(&hit);
        let selected_att: Option<Vec<usize>> = if use_preview_opts
            && !is_paperless
            && !is_chain
            && email_preview.get_untracked().is_some()
        {
            let mut v: Vec<usize> = selected_attachments.get_untracked().into_iter().collect();
            v.sort_unstable();
            Some(v)
        } else {
            None
        };
        let pl_save_pdf = if use_preview_opts && is_paperless {
            Some(paperless_save_pdf.get_untracked())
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
                    let next_status = if out.outcome == ImportEmailStatusWire::ArchivedSkip {
                        EmailImportStatusWire::Archived
                    } else {
                        EmailImportStatusWire::Imported
                    };
                    update_hit_status(
                        &key,
                        next_status,
                        Some(out.document_id),
                        Some(out.space.clone()),
                        is_chain,
                    );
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
        let req = EmailImportPayload {
            folder: member.folder,
            uid: member.uid,
            uidvalidity: member.uidvalidity,
            space,
            title: None,
            tags: Vec::new(),
            save_attachments: Some(true),
            attachment_indices: None,
            link_to_id: None,
            link_relation: None,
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
        let fallback_ext = email_preview.get_untracked().map(|p| p.external_key);
        if from_preview {
            set_mutating.set(true);
            set_action_error.set(None);
        } else {
            set_row_busy_key.set(Some(key.clone()));
            set_feed_error.set(None);
        }

        spawn_local(async move {
            let mut undo_entries = Vec::new();
            let result: Result<(), ApiClientError> = if hit.kind == SourceKindWire::Paperless {
                let doc_id = hit_doc_id(&hit);
                match client
                    .dismiss_paperless(hit.source_id, &PaperlessTriagePayload { doc_id })
                    .await
                {
                    Ok(resp) => {
                        update_hit_status(&key, resp.import_status, None, None, false);
                        undo_entries.push(FeedUndoEntry::Paperless {
                            hit_key: key.clone(),
                            source_id: hit.source_id,
                            doc_id,
                        });
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            } else if is_email_chain(&hit) && hit.thread_messages.len() >= 2 {
                let mut err_out = None;
                for m in &hit.thread_messages {
                    if m.import_status != EmailImportStatusWire::New {
                        continue;
                    }
                    let Some(ext_key) = m.external_key.clone() else {
                        continue;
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
                            let m_key = member_preview_key(hit.source_id, m);
                            update_member_status(&key, &m_key, resp.import_status, None, None);
                            undo_entries.push(FeedUndoEntry::Imap {
                                hit_key: key.clone(),
                                member_key: Some(m_key),
                                source_id: hit.source_id,
                                external_key: ext_key,
                            });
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
            } else if let Some(ext_key) = hit.external_key.or(fallback_ext) {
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
                        update_hit_status(&key, resp.import_status, None, None, false);
                        undo_entries.push(FeedUndoEntry::Imap {
                            hit_key: key.clone(),
                            member_key: None,
                            source_id: hit.source_id,
                            external_key: ext_key,
                        });
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            } else {
                Err(ApiClientError::local(
                    "Cannot skip this message until its external key is loaded.",
                ))
            };

            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_mutating.try_set(false);
            let _ = set_row_busy_key.try_set(None);
            match result {
                Ok(()) => {
                    if !undo_entries.is_empty() {
                        let _ = set_toast.try_set(Some(FeedToast {
                            text: "Skipped item.".to_string(),
                            undo_items: undo_entries,
                            open_document_id: None,
                        }));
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

    let run_undismiss = move |hit: EmailFeedHitView, from_preview: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let key = hit_key(&hit);
        let fallback_ext = email_preview.get_untracked().map(|p| p.external_key);
        if from_preview {
            set_mutating.set(true);
            set_action_error.set(None);
        } else {
            set_row_busy_key.set(Some(key.clone()));
            set_feed_error.set(None);
        }

        spawn_local(async move {
            let result: Result<(), ApiClientError> = if hit.kind == SourceKindWire::Paperless {
                let doc_id = hit_doc_id(&hit);
                client
                    .undismiss_paperless(hit.source_id, &PaperlessTriagePayload { doc_id })
                    .await
                    .map(|resp| {
                        update_hit_status(&key, resp.import_status, None, None, false);
                    })
            } else if is_email_chain(&hit) && hit.thread_messages.len() >= 2 {
                let mut err_out = None;
                for m in &hit.thread_messages {
                    if m.import_status != EmailImportStatusWire::Dismissed {
                        continue;
                    }
                    let Some(ext_key) = m.external_key.clone() else {
                        continue;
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
                            let m_key = member_preview_key(hit.source_id, m);
                            update_member_status(&key, &m_key, resp.import_status, None, None);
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
            } else if let Some(ext_key) = hit.external_key.or(fallback_ext) {
                client
                    .undismiss_source_email(
                        hit.source_id,
                        &EmailTriagePayload {
                            external_key: ext_key,
                        },
                    )
                    .await
                    .map(|resp| {
                        update_hit_status(&key, resp.import_status, None, None, false);
                    })
            } else {
                Err(ApiClientError::local(
                    "Cannot restore this message without an external key.",
                ))
            };

            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_mutating.try_set(false);
            let _ = set_row_busy_key.try_set(None);
            match result {
                Ok(()) => on_flash("Restored to New.".to_string()),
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
            for entry in entries {
                match entry {
                    FeedUndoEntry::Paperless {
                        hit_key,
                        source_id,
                        doc_id,
                    } => {
                        if let Ok(resp) = client
                            .undismiss_paperless(source_id, &PaperlessTriagePayload { doc_id })
                            .await
                        {
                            if !alive_tok.load(Ordering::Acquire) {
                                return;
                            }
                            update_hit_status(&hit_key, resp.import_status, None, None, false);
                        }
                    }
                    FeedUndoEntry::Imap {
                        hit_key,
                        member_key,
                        source_id,
                        external_key,
                    } => {
                        if let Ok(resp) = client
                            .undismiss_source_email(source_id, &EmailTriagePayload { external_key })
                            .await
                        {
                            if !alive_tok.load(Ordering::Acquire) {
                                return;
                            }
                            if let Some(mk) = member_key {
                                update_member_status(&hit_key, &mk, resp.import_status, None, None);
                            } else {
                                update_hit_status(&hit_key, resp.import_status, None, None, false);
                            }
                        }
                    }
                }
            }
            if alive_tok.load(Ordering::Acquire) {
                on_flash("Undid skip.".to_string());
            }
        });
    };

    let run_batch_action = move |import_action: bool| {
        let keys = batch_keys.get_untracked();
        if keys.is_empty() || batch_busy.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let hits: Vec<EmailFeedHitView> = visible_messages
            .get_untracked()
            .into_iter()
            .filter(|m| keys.contains(&hit_key(m)))
            .collect();
        if hits.is_empty() {
            return;
        }
        let target_sp = SpaceName::try_new(import_space.get_untracked().trim())
            .ok()
            .map(SpaceName::into_inner);
        set_batch_busy.set(true);
        set_feed_error.set(None);
        spawn_local(async move {
            let mut done = 0usize;
            let mut failed = 0usize;
            for hit in hits {
                let key = hit_key(&hit);
                if import_action {
                    let is_chain = is_email_chain(&hit) && hit.thread_messages.len() >= 2;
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
                                    link_to_id: None,
                                    link_relation: None,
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
                                    link_to_id: None,
                                    link_relation: None,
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
                                    link_to_id: None,
                                    link_relation: None,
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
                            update_hit_status(
                                &key,
                                st,
                                Some(out.document_id),
                                Some(out.space),
                                is_chain,
                            );
                        }
                        Err(err) => {
                            if is_auth_redirect_error(&err) {
                                on_auth_err(err);
                                return;
                            }
                            failed += 1;
                        }
                    }
                } else {
                    let ok = if hit.kind == SourceKindWire::Paperless {
                        client
                            .dismiss_paperless(
                                hit.source_id,
                                &PaperlessTriagePayload {
                                    doc_id: hit_doc_id(&hit),
                                },
                            )
                            .await
                            .map(|r| update_hit_status(&key, r.import_status, None, None, false))
                            .is_ok()
                    } else if let Some(ext_key) = hit.external_key.clone() {
                        client
                            .dismiss_source_email(
                                hit.source_id,
                                &EmailTriagePayload {
                                    external_key: ext_key,
                                },
                            )
                            .await
                            .map(|r| update_hit_status(&key, r.import_status, None, None, false))
                            .is_ok()
                    } else {
                        false
                    };
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    if ok {
                        done += 1;
                    } else {
                        failed += 1;
                    }
                }
            }
            let _ = set_batch_busy.try_set(false);
            let _ = set_batch_keys.try_set(HashSet::new());
            let _ = set_select_mode.try_set(false);
            if import_action && done > 0 {
                let _ = on_imported_doc.try_run(());
            }
            let verb = if import_action { "Imported" } else { "Skipped" };
            if failed > 0 {
                on_flash(format!("{verb} {done} item(s); {failed} failed."));
            } else {
                on_flash(format!("{verb} {done} item(s)."));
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

    view! {
        <div class="sheet">
            <div class="filter-bar" style="justify-content:space-between;margin-bottom:14px;">
                <div>
                    <h2 style="margin:0;">"Sources Feed"</h2>
                    <p class="muted" style="margin:4px 0 0;font-size:13px;">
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
                            <h3 style="margin-top:0;">"No connectors configured"</h3>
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

                view! {
                    <div>
                        {move || link_target_id.get().map(|lid| {
                            let label = link_target_label.get().unwrap_or_else(|| lid.to_string());
                            view! {
                                <div class="banner" style="margin-bottom:12px;">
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

                        <div class="section-card" style="padding:12px;margin-bottom:14px;">
                            <div class="filter-bar" style="gap:8px;flex-wrap:wrap;margin-bottom:10px;">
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
                                    view! {
                                        <select
                                            class="text-input"
                                            aria-label="Filter by folder"
                                            prop:value=move || selected_folder.get()
                                            on:change=move |ev| set_selected_folder.set(event_target_value(&ev))
                                        >
                                            <option value="">"All folders"</option>
                                            {folders.into_iter().map(|f| {
                                                let val = f.clone();
                                                view! { <option value=val>{f}</option> }
                                            }).collect_view()}
                                        </select>
                                    }
                                })}

                                <form
                                    style="display:flex;gap:6px;flex:1;min-width:200px;"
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
                                        class="text-input"
                                        style="flex:1;"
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

                            <div class="filter-bar" style="justify-content:space-between;gap:8px;flex-wrap:wrap;">
                                <div class="pill-group" role="tablist" aria-label="Feed status filter">
                                    {FeedStatusFilter::ALL.into_iter().map(|st| {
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

                                <div class="btn-row" style="align-items:center;">
                                    <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer;">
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
                            let count = batch_keys.get().len();
                            view! {
                                <div class="banner" style="margin-bottom:12px;">
                                    <span>{format!("{count} selected")}</span>
                                    <div class="btn-row">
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
                                <div class="banner" style="margin-bottom:12px;">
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
                            <div class="banner banner-err" style="margin-bottom:12px;" role="alert">
                                <span>{err}</span>
                            </div>
                        })}

                        {move || {
                            let failed_sources: Vec<EmailFeedSourceStatusView> = source_statuses
                                .get()
                                .into_iter()
                                .filter(|s| !s.ok)
                                .collect();
                            (!failed_sources.is_empty()).then(|| view! {
                                <div class="banner banner-err" style="margin-bottom:12px;">
                                    <div>
                                        {failed_sources.into_iter().map(|s| {
                                            let err_msg = s.error.unwrap_or_else(|| "Unable to reach source.".to_string());
                                            view! {
                                                <div>{format!("{} ({}): {}", s.source_name, s.folder, err_msg)}</div>
                                            }
                                        }).collect_view()}
                                    </div>
                                </div>
                            })
                        }}

                        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px;align-items:start;">
                            <div class="section-card" style="padding:12px;">
                                {move || {
                                    if loading.get() {
                                        return view! { <p class="muted">"Loading live feed..."</p> }.into_any();
                                    }
                                    let rows = visible_messages.get();
                                    if rows.is_empty() {
                                        return view! {
                                            <p class="muted" style="margin:8px 0;">
                                                "No items match the current filters."
                                            </p>
                                        }.into_any();
                                    }
                                    view! {
                                        <div style="display:flex;flex-direction:column;gap:8px;">
                                            {rows.into_iter().map(|hit| {
                                                let key = hit_key(&hit);
                                                let key_for_active = key.clone();
                                                let key_for_check = key.clone();
                                                let key_for_toggle = key.clone();
                                                let key_for_busy = key.clone();
                                                let is_chain = is_email_chain(&hit);
                                                let c_count = chain_count(&hit);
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
                                                view! {
                                                    <div
                                                        class="section-card"
                                                        style=move || {
                                                            let active = selected_key.get().as_deref() == Some(key_for_active.as_str());
                                                            if active {
                                                                "padding:10px;border-color:var(--accent);cursor:pointer;"
                                                            } else {
                                                                "padding:10px;cursor:pointer;"
                                                            }
                                                        }
                                                        on:click=move |_| select_hit(hit_select.clone())
                                                    >
                                                        <div style="display:flex;align-items:flex-start;gap:8px;justify-content:space-between;">
                                                            <div style="display:flex;align-items:flex-start;gap:8px;min-width:0;flex:1;">
                                                                {move || select_mode.get().then(|| {
                                                                    let k_chk = key_for_check.clone();
                                                                    let k_chg = key_for_toggle.clone();
                                                                    view! {
                                                                        <input
                                                                            type="checkbox"
                                                                            style="margin-top:3px;"
                                                                            prop:checked=move || batch_keys.get().contains(&k_chk)
                                                                            on:click=|ev| ev.stop_propagation()
                                                                            on:change=move |_| {
                                                                                set_batch_keys.update(|set| {
                                                                                    if !set.remove(&k_chg) {
                                                                                        set.insert(k_chg.clone());
                                                                                    }
                                                                                });
                                                                            }
                                                                        />
                                                                    }
                                                                })}
                                                                <div style="min-width:0;flex:1;">
                                                                    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:12px;">
                                                                        <span class="badge">
                                                                            {if is_paperless { "Paperless" } else { "IMAP" }}
                                                                        </span>
                                                                        <strong>{sender}</strong>
                                                                        {is_chain.then(|| view! {
                                                                            <span class="badge">{format!("{c_count} msgs")}</span>
                                                                        })}
                                                                        {hit.has_attachments.then(|| view! {
                                                                            <span class="badge">"Attachment"</span>
                                                                        })}
                                                                        <span class="badge">{import_status_badge(status)}</span>
                                                                    </div>
                                                                    <div style="font-weight:600;margin-top:4px;word-break:break-word;">
                                                                        {subject}
                                                                    </div>
                                                                    <div class="muted" style="font-size:12px;margin-top:2px;">
                                                                        {hit.source_name.clone()}
                                                                        {hit.date.as_ref().map(|d| format!(" | {d}"))}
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
                                                                    let k_b1 = key_for_busy.clone();
                                                                    let k_b2 = key_for_busy.clone();
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-primary btn-sm"
                                                                            disabled=move || row_busy_key.get().as_deref() == Some(k_b1.as_str())
                                                                            on:click=move |_| run_import(h_imp.clone(), false, false)
                                                                        >
                                                                            "Import"
                                                                        </button>
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            disabled=move || row_busy_key.get().as_deref() == Some(k_b2.as_str())
                                                                            on:click=move |_| run_dismiss(h_dis.clone(), false)
                                                                        >
                                                                            "Skip"
                                                                        </button>
                                                                    }
                                                                })}
                                                                {(status == EmailImportStatusWire::Dismissed).then(|| {
                                                                    let h_res = hit_restore.clone();
                                                                    let k_b3 = key_for_busy.clone();
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            disabled=move || row_busy_key.get().as_deref() == Some(k_b3.as_str())
                                                                            on:click=move |_| run_undismiss(h_res.clone(), false)
                                                                        >
                                                                            "Restore"
                                                                        </button>
                                                                    }
                                                                })}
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

                            <div class="section-card" style="padding:14px;">
                                {move || {
                                    let Some(hit) = selected_hit.get() else {
                                        return view! {
                                            <p class="muted" style="margin:0;">
                                                "Select an email or Paperless document on the left to preview and import."
                                            </p>
                                        }.into_any();
                                    };
                                    let is_paperless = hit.kind == SourceKindWire::Paperless;
                                    let is_chain = is_email_chain(&hit);
                                    let status = hit.import_status;
                                    let existing_doc = hit.existing_document_id;
                                    let hit_for_import = hit.clone();
                                    let hit_for_dismiss = hit.clone();
                                    let hit_for_restore = hit.clone();

                                    view! {
                                        <div>
                                            <div class="filter-bar" style="justify-content:space-between;align-items:flex-start;margin-bottom:10px;gap:8px;">
                                                <div>
                                                    <h3 style="margin:0;word-break:break-word;">
                                                        {if hit.subject.trim().is_empty() { "(No subject)".to_string() } else { hit.subject.clone() }}
                                                    </h3>
                                                    <div class="muted" style="font-size:12px;margin-top:4px;">
                                                        {format!("{} | {}", hit.source_name, import_status_badge(status))}
                                                    </div>
                                                </div>
                                                <div class="btn-row">
                                                    {existing_doc.map(|doc_id| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| {
                                                                let _ = on_open_doc.try_run(doc_id);
                                                            }
                                                        >
                                                            "Open document"
                                                        </button>
                                                    })}
                                                    <button
                                                        type="button"
                                                        class="btn btn-primary btn-sm"
                                                        disabled=move || mutating.get()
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

                                            {move || action_error.get().map(|err| view! {
                                                <div class="banner banner-err" style="margin-bottom:10px;" role="alert">
                                                    <span>{err}</span>
                                                </div>
                                            })}

                                            {move || customize_open.get().then(|| {
                                                let spaces = allowed_spaces.get();
                                                let def_space = default_space_store.try_get_value().unwrap_or_default();
                                                view! {
                                                    <div class="section-card" style="padding:12px;margin-bottom:12px;display:flex;flex-direction:column;gap:10px;">
                                                        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;">
                                                            <div>
                                                                <label class="field-label">"Target space"</label>
                                                                <select
                                                                    class="text-input"
                                                                    style="width:100%;"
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
                                                                    class="text-input"
                                                                    style="width:100%;"
                                                                    prop:value=move || import_title.get()
                                                                    on:input=move |ev| set_import_title.set(event_target_value(&ev))
                                                                />
                                                            </div>
                                                            <div>
                                                                <label class="field-label">"Extra tags (comma-separated)"</label>
                                                                <input
                                                                    type="text"
                                                                    class="text-input"
                                                                    style="width:100%;"
                                                                    placeholder="finance, receipt"
                                                                    prop:value=move || import_tags.get()
                                                                    on:input=move |ev| set_import_tags.set(event_target_value(&ev))
                                                                />
                                                            </div>
                                                        </div>

                                                        <div style="border-top:1px solid var(--border);padding-top:10px;">
                                                            <div class="field-label">"Link to existing document (optional)"</div>
                                                            <div style="display:flex;gap:6px;margin-bottom:6px;">
                                                                <input
                                                                    type="text"
                                                                    class="text-input"
                                                                    style="flex:1;"
                                                                    placeholder="Search documents to link..."
                                                                    prop:value=move || doc_search_q.get()
                                                                    on:input=move |ev| set_doc_search_q.set(event_target_value(&ev))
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
                                                                    <div style="display:flex;flex-direction:column;gap:4px;margin-bottom:8px;">
                                                                        {docs.into_iter().map(|d| {
                                                                            let id = d.id;
                                                                            let lbl = format!("{} ({})", d.title, d.space);
                                                                            let lbl_click = lbl.clone();
                                                                            view! {
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-sm"
                                                                                    style="text-align:left;"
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
                                                                <div style="display:grid;grid-template-columns:160px 1fr;gap:8px;">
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
                                                    return view! {
                                                        <div class="banner banner-err" role="alert">
                                                            <span>{err}</span>
                                                        </div>
                                                    }.into_any();
                                                }
                                                if is_paperless {
                                                    let Some(pl) = paperless_preview.get() else {
                                                        return ().into_any();
                                                    };
                                                    return view! {
                                                        <div style="display:flex;flex-direction:column;gap:10px;">
                                                            <div class="muted" style="font-size:13px;">
                                                                {pl.correspondent.as_ref().map(|c| format!("Correspondent: {c} | "))}
                                                                {pl.document_type.as_ref().map(|dt| format!("Type: {dt} | "))}
                                                                <code>{pl.external_uri.clone()}</code>
                                                            </div>
                                                            {(!pl.tags.is_empty()).then(|| view! {
                                                                <div class="pill-group">
                                                                    {pl.tags.iter().map(|t| view! { <span class="badge">{format!("#{t}")}</span> }).collect_view()}
                                                                </div>
                                                            })}
                                                            <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;">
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
                                                            <pre style="white-space:pre-wrap;font-family:inherit;font-size:13px;max-height:460px;overflow:auto;padding:10px;background:var(--surface-2);border-radius:6px;margin:0;">
                                                                {pl.content}
                                                            </pre>
                                                            {pl.content_truncated.then(|| view! {
                                                                <div class="muted" style="font-size:12px;">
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
                                                    return view! {
                                                        <div style="display:flex;flex-direction:column;gap:8px;">
                                                            {members.into_iter().map(|member| {
                                                                let m_key = member_preview_key(src_id, &member);
                                                                let m_key_exp = m_key.clone();
                                                                let m_key_click = m_key.clone();
                                                                let m_key_body = m_key.clone();
                                                                let m_click = member.clone();
                                                                let m_imp = member.clone();
                                                                let h_imp = hit_for_chain.clone();
                                                                let m_status = member.import_status;
                                                                let m_doc = member.existing_document_id;
                                                                view! {
                                                                    <div class="section-card" style="padding:10px;">
                                                                        <div class="filter-bar" style="justify-content:space-between;gap:8px;">
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-sm"
                                                                                style="text-align:left;flex:1;"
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
                                                                                    member.date.as_deref().unwrap_or("Unknown date"),
                                                                                    import_status_badge(m_status),
                                                                                )}
                                                                            </button>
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
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-sm"
                                                                                disabled=move || mutating.get()
                                                                                on:click=move |_| run_import_single_member(h_imp.clone(), m_imp.clone())
                                                                            >
                                                                                "Import message"
                                                                            </button>
                                                                        </div>
                                                                        {move || expanded_members.get().contains(&m_key_exp).then(|| {
                                                                            let mk = m_key_body.clone();
                                                                            let is_load = thread_loading.get().contains(&mk);
                                                                            let err_opt = thread_errors.get().get(&mk).cloned();
                                                                            let prev_opt = thread_previews.get().get(&mk).cloned();
                                                                            view! {
                                                                                <div style="margin-top:8px;">
                                                                                    {if is_load {
                                                                                        view! { <p class="muted" style="margin:0;">"Loading message..."</p> }.into_any()
                                                                                    } else if let Some(err) = err_opt {
                                                                                        view! { <div class="field-error">{err}</div> }.into_any()
                                                                                    } else if let Some(prev) = prev_opt {
                                                                                        view! {
                                                                                            <pre style="white-space:pre-wrap;font-family:inherit;font-size:13px;max-height:300px;overflow:auto;padding:8px;background:var(--surface-2);border-radius:6px;margin:0;">
                                                                                                {prev.body}
                                                                                            </pre>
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
                                                view! {
                                                    <div style="display:flex;flex-direction:column;gap:10px;">
                                                        <div class="muted" style="font-size:13px;">
                                                            <div>{format!("From: {}", prev.from)}</div>
                                                            {prev.to.as_ref().map(|t| view! { <div>{format!("To: {t}")}</div> })}
                                                            {prev.cc.as_ref().map(|c| view! { <div>{format!("Cc: {c}")}</div> })}
                                                            {prev.date.as_ref().map(|d| view! { <div>{format!("Date: {d}")}</div> })}
                                                            <div>{format!("Folder: {}", prev.folder)}</div>
                                                        </div>

                                                        {(!prev.attachments.is_empty()).then(|| view! {
                                                            <div class="section-card" style="padding:10px;">
                                                                <div class="field-label" style="margin-bottom:6px;">
                                                                    {format!("Attachments ({})", prev.attachments.len())}
                                                                </div>
                                                                {prev.attachments.iter().enumerate().map(|(idx, att)| {
                                                                    let importable = att.importable;
                                                                    let label = format!(
                                                                        "{} ({}, {})",
                                                                        att.filename,
                                                                        att.mime_type,
                                                                        format_bytes(att.size_bytes as u64)
                                                                    );
                                                                    view! {
                                                                        <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-bottom:4px;">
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
                                                                        </label>
                                                                    }
                                                                }).collect_view()}
                                                            </div>
                                                        })}

                                                        <pre style="white-space:pre-wrap;font-family:inherit;font-size:13px;max-height:460px;overflow:auto;padding:10px;background:var(--surface-2);border-radius:6px;margin:0;">
                                                            {prev.body}
                                                        </pre>
                                                        {prev.body_truncated.then(|| view! {
                                                            <div class="muted" style="font-size:12px;">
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
        uid: u32,
        status: EmailImportStatusWire,
    ) -> EmailFeedHitView {
        EmailFeedHitView {
            source_id: Uuid::from_u128(1),
            source_name: "Personal Gmail".to_string(),
            kind,
            folder: "INBOX".to_string(),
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
            external_key: Some(format!("email:{uid}")),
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
    fn feed_helpers_handle_keys_senders_thread_status_and_filters() {
        let imap = sample_hit(SourceKindWire::Imap, 1, EmailImportStatusWire::New);
        let pl = sample_hit(
            SourceKindWire::Paperless,
            2,
            EmailImportStatusWire::Imported,
        );
        let dismissed = sample_hit(SourceKindWire::Imap, 3, EmailImportStatusWire::Dismissed);

        assert_eq!(hit_key(&imap), format!("{}:7:1", Uuid::from_u128(1)));
        assert_eq!(hit_key(&pl), format!("paperless:{}:2", Uuid::from_u128(1)));
        assert_eq!(extract_sender_display("\"Lee\" <lee@example.com>"), "Lee");
        assert_eq!(hit_sender_label(&pl), "City Clinic");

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

        let member_new = EmailThreadMemberView {
            uid: 10,
            uidvalidity: 7,
            folder: "INBOX".to_string(),
            from: "Lee <lee@example.com>".to_string(),
            subject: "Re: Plan".to_string(),
            date: None,
            has_attachments: false,
            external_key: Some("email:10".to_string()),
            import_status: EmailImportStatusWire::New,
            existing_document_id: None,
            existing_space: None,
            matched: true,
        };
        let mut member_imp = member_new.clone();
        member_imp.import_status = EmailImportStatusWire::Imported;
        assert_eq!(
            compute_thread_status(&[member_imp.clone(), member_new]),
            EmailImportStatusWire::New
        );
        let mut member_dis = member_imp.clone();
        member_dis.import_status = EmailImportStatusWire::Dismissed;
        assert_eq!(
            compute_thread_status(&[member_imp, member_dis.clone()]),
            EmailImportStatusWire::Imported
        );
        assert_eq!(
            compute_thread_status(&[member_dis]),
            EmailImportStatusWire::Dismissed
        );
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

        // Invalid space fails cleanly.
        assert!(
            build_custom_import_fields(&CustomImportInput {
                target_space: "bad space!",
                base_title: "Orig",
                use_custom: false,
                custom_title_raw: "",
                custom_tags_csv: "",
                link_to_id: None,
                link_relation_raw: "evidence_for",
                link_note_raw: "",
            })
            .is_err()
        );
    }
}
