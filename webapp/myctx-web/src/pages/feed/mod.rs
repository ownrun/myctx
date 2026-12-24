mod model;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{ExternalKey, SpaceName};
use myctx_ui::{
    AliveGuard, DestSplitButton, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant,
    GenCounter, Icon, IconName, IconSize, MarkdownBodyView, QuietCheckbox, format_bytes,
    format_email_date, format_relative_past, has_blocking_dialog, is_typing_target,
};
use myctx_wire::content::{ContentDocumentSummary, DocumentsQuery};
use myctx_wire::sources::{
    EmailFeedHitView, EmailFeedPayload, EmailFeedSourceStatusView, EmailImportPayload,
    EmailImportStatusWire, EmailPreviewPayload, EmailThreadImportPayload, EmailThreadMemberView,
    EmailTriagePayload, GetEmailOutcomeView, ImportEmailOutcomeView, ImportEmailStatusWire,
    PaperlessImportPayload, PaperlessPreviewOutcomeView, PaperlessPreviewPayload,
    PaperlessTriagePayload, SourceKindWire, SourceView, SyncModeWire, ThreadMessageInput,
};
use strum::VariantArray;
use uuid::Uuid;
use wasm_bindgen::JsCast;

pub use self::model::*;
use crate::app::{AppOverlayState, ShellContext, render_topbar_search_button};
use crate::routes::{FeedStatusFilter, is_auth_redirect_error};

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
    let (_doc_searching, set_doc_searching) = signal(false);

    // Batch selection & mutations
    let (select_mode, set_select_mode) = signal(false);
    let (batch_keys, set_batch_keys) = signal(HashSet::<FeedItemKey>::new());
    let (batch_busy, set_batch_busy) = signal(false);
    let (batch_progress, set_batch_progress) = signal(String::new());
    let (mutating, set_mutating) = signal(false);
    let (row_busy_key, set_row_busy_key) = signal(Option::<FeedItemKey>::None);
    let (action_error, set_action_error) = signal(Option::<String>::None);
    let (toast, set_toast_raw) = signal(Option::<FeedToast>::None);
    let (toast_undoing, set_toast_undoing) = signal(false);
    let toast_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let doc_search_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let clear_toast_timer = move || {
        toast_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
    };
    let set_toast = move |next: Option<FeedToast>| {
        clear_toast_timer();
        let has_toast = next.is_some();
        let _ = set_toast_raw.try_set(next);
        if has_toast
            && let Ok(h) = set_timeout_with_handle(
                move || {
                    let _ = set_toast_raw.try_set(None);
                },
                Duration::from_millis(6500),
            )
        {
            toast_timer.set_value(Some(h));
        }
    };
    on_cleanup(move || {
        clear_toast_timer();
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
                            data.messages.into_iter().for_each(|msg| {
                                if !seen.contains(&hit_key(&msg)) {
                                    existing.push(msg);
                                }
                            });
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
            to_expand.into_iter().for_each(|member| {
                let m_key = member_preview_key(hit.source_id, &member);
                set_expanded_members.update(|s| {
                    s.insert(m_key);
                });
                load_thread_member_preview(hit.source_id, member);
            });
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
            list.iter_mut().for_each(|msg| {
                if hit_key(msg) == key_owned {
                    msg.import_status = next_status;
                    if let Some(doc_id) = existing_doc {
                        msg.existing_document_id = Some(doc_id);
                    }
                    if let Some(sp) = existing_space.clone() {
                        msg.existing_space = Some(sp);
                    }
                }
            });
        });
    };

    let update_thread_import = move |key: &FeedItemKey,
                                     covered: &HashSet<FeedItemKey>,
                                     next_status: EmailImportStatusWire,
                                     doc_id: Uuid,
                                     space: &str| {
        let key_owned = key.clone();
        let _ = set_all_messages.try_update(|list| {
            list.iter_mut().for_each(|msg| {
                if hit_key(msg) == key_owned {
                    apply_thread_import_result(msg, covered, next_status, doc_id, space);
                }
            });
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
                list.iter_mut().for_each(|msg| {
                    if hit_key(msg) == parent_owned {
                        let src_id = msg.source_id;
                        msg.thread_messages.iter_mut().for_each(|m| {
                            if member_preview_key(src_id, m) == member_owned {
                                m.import_status = next_status;
                                if let Some(doc_id) = existing_doc {
                                    m.existing_document_id = Some(doc_id);
                                }
                                if let Some(sp) = existing_space.clone() {
                                    m.existing_space = Some(sp);
                                }
                            }
                        });
                        recompute_thread_aggregate(msg);
                    }
                });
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
                    set_toast(Some(FeedToast {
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
                    let single_label = match out.outcome {
                        ImportEmailStatusWire::Created => {
                            format!("Imported message into {}", out.space)
                        }
                        ImportEmailStatusWire::Existing => format!("Already in {}", out.space),
                        ImportEmailStatusWire::ArchivedSkip => {
                            format!("Previously archived in {}", out.space)
                        }
                    };
                    set_toast(Some(FeedToast {
                        text: single_label,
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

            out.fetched_previews.into_iter().for_each(|(k, prev)| {
                let _ = set_email_cache.try_update(|c| {
                    c.insert(k, prev);
                });
            });
            let mut mutated = false;
            if let Some(st) = out.whole_hit_status {
                update_hit_status(&key, st, None, None);
                mutated = true;
            }
            out.member_updates.into_iter().for_each(|(mk, st)| {
                update_member_status(&key, &mk, st, None, None);
                mutated = true;
            });
            if mutated {
                mark_mutation_completed();
            }

            if let Some(err) = out.error {
                if is_auth_redirect_error(&err) {
                    on_auth_err(err);
                    return;
                }
                if !out.undo_entries.is_empty() {
                    set_toast(Some(FeedToast {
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
                let skip_text = if hit.kind == SourceKindWire::Paperless {
                    "Skipped document".to_string()
                } else if is_email_chain(&hit) {
                    format!("Skipped chain ({} messages)", chain_count(&hit))
                } else {
                    "Skipped message".to_string()
                };
                set_toast(Some(FeedToast {
                    text: skip_text,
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
                    let ext_key = match ExternalKey::try_new(ext_key) {
                        Ok(k) => k,
                        Err(err) => {
                            err_out = Some(ApiClientError::local(err.to_string()));
                            break;
                        }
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
                match ext_res.and_then(|raw| {
                    ExternalKey::try_new(raw).map_err(|err| ApiClientError::local(err.to_string()))
                }) {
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
        set_toast(None);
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
                    out.fetched_previews.into_iter().for_each(|(k, prev)| {
                        let _ = set_email_cache.try_update(|c| {
                            c.insert(k, prev);
                        });
                    });
                    let mut hit_mutated = false;
                    if let Some(st) = out.whole_hit_status {
                        update_hit_status(&key, st, None, None);
                        hit_mutated = true;
                    }
                    out.member_updates.into_iter().for_each(|(mk, st)| {
                        update_member_status(&key, &mk, st, None, None);
                        hit_mutated = true;
                    });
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
                set_toast(Some(FeedToast {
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

    let shell = use_context::<ShellContext>();
    let is_desktop_rail = Signal::derive(move || shell.is_none_or(|s| s.is_desktop_rail.get()));
    let show_rail_expand = Signal::derive(move || shell.is_some_and(|s| s.show_rail_expand.get()));
    let on_expand_rail = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_expand_rail.run(());
        }
    });
    let on_open_mobile_menu = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_open_mobile_menu.run(());
        }
    });
    let on_open_palette = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_open_command_palette.run(());
        }
    });

    let check_wide_split = || {
        web_sys::window()
            .and_then(|w| w.match_media("(min-width: 1200px)").ok().flatten())
            .is_some_and(|m| m.matches())
    };
    let (is_wide_split_viewport, set_is_wide_split_viewport) = signal(check_wide_split());
    let split_resize_handle = window_event_listener(ev::resize, move |_| {
        set_is_wide_split_viewport.set(check_wide_split());
    });
    on_cleanup(move || split_resize_handle.remove());

    let (split_preview_enabled, set_split_preview_enabled) = signal(true);
    let (keyword_filter_open, set_keyword_filter_open) = signal(false);
    let (dest_menu_open, set_dest_menu_open) = signal(false);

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
                if dest_menu_open.get_untracked() {
                    ev.prevent_default();
                    set_dest_menu_open.set(false);
                } else if customize_open.get_untracked() {
                    ev.prevent_default();
                    set_customize_open.set(false);
                } else if !(is_wide_split_viewport.get_untracked()
                    && split_preview_enabled.get_untracked())
                    && active_key.is_some()
                {
                    ev.prevent_default();
                    clear_preview();
                } else if select_mode.get_untracked() {
                    ev.prevent_default();
                    set_select_mode.set(false);
                    set_batch_keys.set(HashSet::new());
                }
            }
            "r" => {
                let can_refresh = active_key.is_none()
                    || (is_wide_split_viewport.get_untracked()
                        && split_preview_enabled.get_untracked());
                if can_refresh && !ev.repeat() && !refreshing.get_untracked() && !any_mutation_busy
                {
                    ev.prevent_default();
                    fetch_feed(true, false);
                }
            }
            "c" => {
                if !ev.repeat()
                    && let Some(hit) = active_idx.and_then(|i| visible.get(i))
                    && matches!(
                        hit.import_status,
                        EmailImportStatusWire::New | EmailImportStatusWire::Dismissed
                    )
                {
                    ev.prevent_default();
                    set_customize_open.update(|v| *v = !*v);
                }
            }
            "i" => {
                if ev.repeat() || any_mutation_busy {
                    return;
                }
                if let Some(hit) = active_idx.and_then(|i| visible.get(i).cloned())
                    && matches!(
                        hit.import_status,
                        EmailImportStatusWire::New | EmailImportStatusWire::Dismissed
                    )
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

    let dest_menu_outside = window_event_listener(ev::mousedown, move |ev: web_sys::MouseEvent| {
        if !dest_menu_open.get_untracked() {
            return;
        }
        let inside = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .and_then(|el| el.closest(".split-dest-wrap").ok().flatten())
            .is_some();
        if !inside {
            set_dest_menu_open.set(false);
        }
    });
    on_cleanup(move || dest_menu_outside.remove());

    let feed_slash_keydown =
        window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
            if ev.key() != "/" || ev.meta_key() || ev.ctrl_key() || ev.alt_key() {
                return;
            }
            if has_blocking_dialog()
                || is_typing_target(ev.target())
                || overlay_state.is_some_and(|o| o.search_open.get_untracked())
            {
                return;
            }
            ev.prevent_default();
            if !(is_wide_split_viewport.get_untracked() && split_preview_enabled.get_untracked())
                && selected_key.get_untracked().is_some()
            {
                clear_preview();
            }
            set_keyword_filter_open.set(true);
            request_animation_frame(move || {
                if let Some(el) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.query_selector("input[data-inline-filter=\"true\"]").ok())
                    .flatten()
                    .and_then(|e| e.dyn_into::<web_sys::HtmlInputElement>().ok())
                    && myctx_ui::hooks::try_focus(&el)
                {
                    el.select();
                }
            });
        });
    on_cleanup(move || feed_slash_keydown.remove());

    Effect::new(move || {
        if !is_wide_split_viewport.get() || !split_preview_enabled.get() || select_mode.get() {
            return;
        }
        let rows = visible_messages.get();
        if rows.is_empty() {
            if selected_key.get_untracked().is_some() {
                clear_preview();
            }
            return;
        }
        let cur = selected_key.get();
        let still_visible = cur
            .as_ref()
            .is_some_and(|k| rows.iter().any(|r| &hit_key(r) == k));
        if !still_visible && let Some(first) = rows.first().cloned() {
            select_hit(first);
        }
    });

    let scope_label = Signal::derive(move || {
        let srcs = sources.get();
        if let Some(id) = selected_source_id.get()
            && let Some(found) = srcs.iter().find(|s| s.id == id)
        {
            return found.name.clone();
        }
        if let Some(kind) = selected_kind.get() {
            return if kind == SourceKindWire::Paperless {
                "Paperless-ngx".to_string()
            } else {
                "Email".to_string()
            };
        }
        if srcs.iter().any(|s| s.is_paperless()) {
            "All sources".to_string()
        } else {
            "All mailboxes".to_string()
        }
    });

    let scope_menu_options = Signal::derive(move || {
        let cur = selected_source_id.get();
        let cur_kind = selected_kind.get();
        let srcs = sources.get();
        let has_pl = srcs.iter().any(|s| s.is_paperless());
        let has_imap = srcs.iter().any(|s| !s.is_paperless());
        let all_lbl = if has_pl {
            "All sources"
        } else {
            "All mailboxes"
        };
        let mut opts = vec![
            DropdownOption::new("", all_lbl)
                .icon(if has_pl {
                    IconName::Layers
                } else {
                    IconName::Mail
                })
                .checked(cur.is_none() && cur_kind.is_none()),
        ];
        if has_pl && has_imap {
            opts.push(
                DropdownOption::new("kind:imap", "Email")
                    .group("By type")
                    .icon(IconName::Mail)
                    .checked(cur.is_none() && cur_kind == Some(SourceKindWire::Imap)),
            );
            opts.push(
                DropdownOption::new("kind:paperless", "Paperless-ngx")
                    .group("By type")
                    .icon(IconName::FileText)
                    .checked(cur.is_none() && cur_kind == Some(SourceKindWire::Paperless)),
            );
        }
        srcs.into_iter().for_each(|s| {
            let is_pl = s.is_paperless();
            let mut opt = DropdownOption::new(s.id.to_string(), s.name)
                .group("Connectors")
                .icon(if is_pl {
                    IconName::FileText
                } else {
                    IconName::Mail
                })
                .checked(cur == Some(s.id));
            if !s.enabled {
                opt = opt.detail("Paused");
            } else if s.sync_mode == SyncModeWire::Auto {
                opt = opt.detail("Auto-import");
            }
            opts.push(opt);
        });
        opts
    });

    let selected_source_folders = Signal::derive(move || {
        let Some(cur_id) = selected_source_id.get() else {
            return Vec::new();
        };
        sources
            .get()
            .into_iter()
            .find(|s| s.id == cur_id && !s.is_paperless())
            .map(|s| s.folders)
            .unwrap_or_default()
    });
    let show_folder_options = Signal::derive(move || selected_source_folders.get().len() > 1);
    let default_folder = Signal::derive(move || {
        selected_source_folders
            .get()
            .into_iter()
            .next()
            .unwrap_or_default()
    });
    let has_non_default_folder = Signal::derive(move || {
        let f = selected_folder.get();
        show_folder_options.get() && !f.is_empty() && f != default_folder.get()
    });

    let active_filter_count = Signal::derive(move || {
        let mut n = 0usize;
        if status_filter.get() != FeedStatusFilter::New {
            n += 1;
        }
        if has_non_default_folder.get() {
            n += 1;
        }
        if has_attachments_only.get() {
            n += 1;
        }
        n
    });
    let has_removable_chips = Signal::derive(move || {
        status_filter.get() != FeedStatusFilter::New
            || has_attachments_only.get()
            || has_non_default_folder.get()
    });
    let filter_active = Signal::derive(move || active_filter_count.get() > 0);
    let show_keyword_input = Signal::derive(move || {
        keyword_filter_open.get()
            || !search_input.get().is_empty()
            || route_query.get().is_some_and(|q| !q.trim().is_empty())
    });

    let filter_menu_options = Signal::derive(move || {
        let cur_status = status_filter.get();
        let _ = &status_counts;
        let att_only = has_attachments_only.get();
        let mut opts = vec![
            DropdownOption::new("action:keyword", "Filter by keyword...")
                .icon(IconName::Filter)
                .detail("/"),
            DropdownOption::new("status:new", "New")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::New),
            DropdownOption::new("status:imported", "Imported")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::Imported),
            DropdownOption::new("status:dismissed", "Skipped")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::Dismissed),
            DropdownOption::new("status:all", "All")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::All),
        ];
        if show_folder_options.get() {
            let cur_f = selected_folder.get();
            let def_f = default_folder.get();
            let effective_f = if cur_f.is_empty() { &def_f } else { &cur_f };
            selected_source_folders.get().into_iter().for_each(|f| {
                let checked = effective_f == &f;
                opts.push(
                    DropdownOption::new(format!("folder:{f}"), f)
                        .group("Folder")
                        .checked(checked),
                );
            });
        }
        opts.push(
            DropdownOption::new("att:toggle", "Has attachments")
                .group("Attachments")
                .checked(att_only),
        );
        opts
    });

    let on_scope_select = Callback::new(move |val: String| {
        if val == "kind:imap" {
            set_selected_kind.set(Some(SourceKindWire::Imap));
            let _ = on_update_route.try_run(FeedRouteParams {
                source: None,
                status: status_filter.get_untracked(),
                query: route_query.get_untracked(),
                link: route_link_id.get_untracked(),
            });
            return;
        }
        if val == "kind:paperless" {
            set_selected_kind.set(Some(SourceKindWire::Paperless));
            let _ = on_update_route.try_run(FeedRouteParams {
                source: None,
                status: status_filter.get_untracked(),
                query: route_query.get_untracked(),
                link: route_link_id.get_untracked(),
            });
            return;
        }
        let next_src = Uuid::parse_str(val.trim()).ok();
        set_selected_kind.set(None);
        let _ = on_update_route.try_run(FeedRouteParams {
            source: next_src,
            status: status_filter.get_untracked(),
            query: route_query.get_untracked(),
            link: route_link_id.get_untracked(),
        });
    });

    let on_filter_select = Callback::new(move |val: String| {
        if val == "action:keyword" {
            set_keyword_filter_open.set(true);
            request_animation_frame(move || {
                if let Some(el) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.query_selector("input[data-inline-filter=\"true\"]").ok())
                    .flatten()
                    .and_then(|e| e.dyn_into::<web_sys::HtmlInputElement>().ok())
                    && myctx_ui::hooks::try_focus(&el)
                {
                    el.select();
                }
            });
        } else if let Some(st) = val.strip_prefix("status:") {
            let next_st = match st {
                "imported" => FeedStatusFilter::Imported,
                "dismissed" => FeedStatusFilter::Dismissed,
                "all" => FeedStatusFilter::All,
                _ => FeedStatusFilter::New,
            };
            let _ = on_update_route.try_run(FeedRouteParams {
                source: selected_source_id.get_untracked(),
                status: next_st,
                query: route_query.get_untracked(),
                link: route_link_id.get_untracked(),
            });
        } else if val == "att:toggle" {
            set_has_attachments_only.update(|v| *v = !*v);
        } else if let Some(f) = val.strip_prefix("folder:") {
            if f == default_folder.get_untracked() {
                set_selected_folder.set(String::new());
            } else {
                set_selected_folder.set(f.to_string());
            }
        }
    });

    let has_failed_sources = Signal::derive(move || source_statuses.get().iter().any(|s| !s.ok));
    let render_active_chips = move |extra_class: &'static str| {
        let chips_cls = if extra_class.is_empty() {
            "collection-active-chips".to_string()
        } else {
            format!("collection-active-chips {extra_class}")
        };
        view! {
            <Show when=move || has_removable_chips.get()>
                <div class=chips_cls.clone() aria-label="Active email filters">
                    {move || (status_filter.get() != FeedStatusFilter::New).then(|| {
                        let lbl = status_filter.get().label();
                        view! {
                            <button
                                type="button"
                                class="active-filter-pill"
                                on:click=move |_| {
                                    let _ = on_update_route.try_run(FeedRouteParams {
                                        source: selected_source_id.get_untracked(),
                                        status: FeedStatusFilter::New,
                                        query: route_query.get_untracked(),
                                        link: route_link_id.get_untracked(),
                                    });
                                }
                            >
                                <span>{lbl}</span>
                                <Icon name=IconName::Close size=IconSize::Sm />
                            </button>
                        }
                    })}
                    {move || has_non_default_folder.get().then(|| {
                        let f = selected_folder.get();
                        view! {
                            <button
                                type="button"
                                class="active-filter-pill"
                                on:click=move |_| set_selected_folder.set(String::new())
                            >
                                <span>{format!("Folder: {f}")}</span>
                                <Icon name=IconName::Close size=IconSize::Sm />
                            </button>
                        }
                    })}
                    {move || has_attachments_only.get().then(|| view! {
                        <button
                            type="button"
                            class="active-filter-pill"
                            on:click=move |_| set_has_attachments_only.set(false)
                        >
                            <span>"Has attachments"</span>
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    })}
                    <button
                        type="button"
                        class="inline-link collection-reset-link"
                        on:click=move |_| {
                            set_selected_kind.set(None);
                            set_selected_folder.set(String::new());
                            set_has_attachments_only.set(false);
                            set_search_input.set(String::new());
                            set_keyword_filter_open.set(false);
                            let _ = on_update_route.try_run(FeedRouteParams {
                                source: selected_source_id.get_untracked(),
                                status: FeedStatusFilter::New,
                                query: None,
                                link: route_link_id.get_untracked(),
                            });
                        }
                    >
                        "Clear all"
                    </button>
                </div>
            </Show>
        }
    };
    let render_warnings_and_error = move || {
        view! {
            <>
                {move || {
                    let failed_sources: Vec<EmailFeedSourceStatusView> = source_statuses
                        .get()
                        .into_iter()
                        .filter(|s| !s.ok)
                        .collect();
                    (!failed_sources.is_empty()).then(|| {
                        let names = failed_sources
                            .iter()
                            .map(|s| s.source_name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        view! {
                            <div class="flush-inline-note feed-warn-note" role="status">
                                <span class="access-exposure-icon" aria-hidden="true">
                                    <Icon name=IconName::Alert size=IconSize::Sm />
                                </span>
                                <span>{format!("{names} could not connect.")}</span>
                                <button
                                    type="button"
                                    class="inline-link"
                                    on:click=move |_| { let _ = on_open_sources_settings.try_run(()); }
                                >
                                    "Fix in Connectors"
                                </button>
                            </div>
                        }
                    })
                }}
                {move || feed_error.get().map(|err| view! {
                    <div class="flush-error-block">
                        <div class="flash flash-err" role="alert">
                            <span class="flash-content">
                                <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                <span>{err}</span>
                            </span>
                        </div>
                        <button type="button" class="btn btn-sm" on:click=move |_| fetch_feed(true, false)>
                            <Icon name=IconName::Refresh size=IconSize::Sm />
                            <span>"Retry"</span>
                        </button>
                    </div>
                })}
            </>
        }
    };

    let is_split_active = Signal::derive(move || {
        is_wide_split_viewport.get() && split_preview_enabled.get() && !select_mode.get()
    });
    let is_focused_reader =
        Signal::derive(move || !is_split_active.get() && selected_key.get().is_some());
    let has_batch_selectable =
        Signal::derive(move || visible_messages.get().iter().any(is_batch_selectable));
    let _ = (row_busy_key, FeedStatusFilter::VARIANTS, SyncModeWire::Auto);

    view! {
        <div class="feed-m2-shell" class:feed-m2-split=move || is_split_active.get()>
            <Show
                when=move || !sources.get().is_empty()
                fallback=move || view! {
                    <div class="collection-canvas">
                        <div class="flush-empty-action">
                            <div class="flush-empty-copy">
                                <strong>"No email mailboxes connected"</strong>
                                <p>
                                    "Connect Gmail, Fastmail, iCloud, or custom IMAP in Connectors to browse and selectively import messages into your spaces."
                                </p>
                            </div>
                            <button
                                type="button"
                                class="btn btn-primary btn-sm"
                                on:click=move |_| {
                                    let _ = on_open_sources_settings.try_run(());
                                }
                            >
                                <Icon name=IconName::Plus size=IconSize::Sm />
                                <span>"Open Connectors"</span>
                            </button>
                        </div>
                    </div>
                }
            >
                <Show when=move || !is_focused_reader.get()>
                <Show
                    when=move || is_desktop_rail.get()
                    fallback=move || view! {
                        <header class="mobile-topbar">
                            <div class="mobile-topbar-left">
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Open navigation menu"
                                    on:click=move |_| on_open_mobile_menu.run(())
                                >
                                    <Icon name=IconName::Menu size=IconSize::Sm />
                                </button>
                                <span class="mobile-topbar-title">
                                    {move || {
                                        if sources.get().iter().any(|s| s.kind != SourceKindWire::Imap.as_str()) {
                                            "Feed"
                                        } else {
                                            "Email Feed"
                                        }
                                    }}
                                </span>
                            </div>
                            <button
                                type="button"
                                class="rail-icon-btn"
                                aria-label="Search everything and jump"
                                on:click=move |_| on_open_palette.run(())
                            >
                                <Icon name=IconName::Search size=IconSize::Sm />
                            </button>
                        </header>
                    }
                >
                    <header class="canvas-topbar">
                        <div class="canvas-topbar-inner">
                            <div class="canvas-topbar-left">
                                <Show when=move || show_rail_expand.get()>
                                    <button
                                        type="button"
                                        class="rail-icon-btn"
                                        aria-label="Show navigation sidebar"
                                        title="Show sidebar ([)"
                                        on:click=move |_| on_expand_rail.run(())
                                    >
                                        <Icon name=IconName::Sidebar size=IconSize::Sm />
                                    </button>
                                </Show>

                                {move || link_target_id.get().map(|lid| {
                                    let label = link_target_label.get().unwrap_or_else(|| lid.to_string());
                                    view! {
                                        <button
                                            type="button"
                                            class="btn btn-ghost btn-sm topbar-back-btn"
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
                                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                            <span>{label}</span>
                                        </button>
                                        <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                    }
                                })}

                                <div class="topbar-scope-menu">
                                    <DropdownMenu
                                        label=scope_label
                                        aria_label=Signal::derive(move || {
                                            if sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                                "Select source".to_string()
                                            } else {
                                                "Select mailbox".to_string()
                                            }
                                        })
                                        sheet_title=Signal::derive(move || {
                                            if sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                                "Sources".to_string()
                                            } else {
                                                "Mailbox".to_string()
                                            }
                                        })
                                        options=scope_menu_options
                                        variant=DropdownVariant::Ghost
                                        align=DropdownAlign::Left
                                        on_select=on_scope_select
                                    />
                                </div>
                            </div>

                            {render_topbar_search_button(on_open_palette)}

                            <div class="canvas-topbar-right">
                                <Show when=move || show_keyword_input.get()>
                                    <form
                                        class="topbar-search-wrap"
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
                                        <span class="topbar-search-icon" aria-hidden="true">
                                            <Icon name=IconName::Filter size=IconSize::Sm />
                                        </span>
                                        <input
                                            type="text"
                                            class="topbar-search-input"
                                            data-inline-filter="true"
                                            maxlength="200"
                                            placeholder="Filter feed..."
                                            aria-label="Filter feed"
                                            prop:value=move || search_input.get()
                                            on:input=move |ev| set_search_input.set(event_target_value(&ev))
                                            on:blur=move |_| {
                                                if search_input.get_untracked().trim().is_empty()
                                                    && route_query.get_untracked().is_none()
                                                {
                                                    set_keyword_filter_open.set(false);
                                                }
                                            }
                                            on:keydown=move |ev: ev::KeyboardEvent| {
                                                if ev.key() == "Escape" {
                                                    ev.prevent_default();
                                                    ev.stop_propagation();
                                                    if !search_input.get_untracked().is_empty()
                                                        || route_query.get_untracked().is_some()
                                                    {
                                                        set_search_input.set(String::new());
                                                        let _ = on_update_route.try_run(FeedRouteParams {
                                                            source: selected_source_id.get_untracked(),
                                                            status: status_filter.get_untracked(),
                                                            query: None,
                                                            link: route_link_id.get_untracked(),
                                                        });
                                                    }
                                                    set_keyword_filter_open.set(false);
                                                    if let Some(el) = ev
                                                        .target()
                                                        .and_then(|t| t.dyn_into::<web_sys::HtmlElement>().ok())
                                                    {
                                                        myctx_ui::report_browser_error(
                                                            el.blur(),
                                                            "blur element",
                                                        );
                                                    }
                                                }
                                            }
                                        />
                                        <button
                                            type="button"
                                            class="search-clear"
                                            aria-label="Clear filter"
                                            on:mousedown=|ev| ev.prevent_default()
                                            on:click=move |_| {
                                                set_search_input.set(String::new());
                                                set_keyword_filter_open.set(false);
                                                let _ = on_update_route.try_run(FeedRouteParams {
                                                    source: selected_source_id.get_untracked(),
                                                    status: status_filter.get_untracked(),
                                                    query: None,
                                                    link: route_link_id.get_untracked(),
                                                });
                                            }
                                        >
                                            <Icon name=IconName::Close size=IconSize::Sm />
                                        </button>
                                    </form>
                                </Show>

                                <DropdownMenu
                                    label="Filter"
                                    icon=IconName::Filter
                                    aria_label="Filter emails by keyword, status, folder, or attachments"
                                    sheet_title="Filter"
                                    options=filter_menu_options
                                    variant=DropdownVariant::Secondary
                                    align=DropdownAlign::Right
                                    active=filter_active
                                    on_select=on_filter_select
                                />

                                <Show when=move || has_batch_selectable.get() || select_mode.get()>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        class:btn-active-subtle=move || select_mode.get()
                                        aria-pressed=move || if select_mode.get() { "true" } else { "false" }
                                        disabled=move || batch_busy.get()
                                        on:click=move |_| {
                                            let next = !select_mode.get_untracked();
                                            set_select_mode.set(next);
                                            set_batch_keys.set(HashSet::new());
                                            if next {
                                                clear_preview();
                                            }
                                        }
                                    >
                                        {move || if select_mode.get() { "Cancel" } else { "Select" }}
                                    </button>
                                </Show>

                                <Show when=move || is_wide_split_viewport.get() && !select_mode.get()>
                                    <button
                                        type="button"
                                        class="rail-icon-btn"
                                        class:rail-icon-btn-active=move || split_preview_enabled.get()
                                        aria-pressed=move || if split_preview_enabled.get() { "true" } else { "false" }
                                        aria-label=move || {
                                            if split_preview_enabled.get() {
                                                "Switch to full-width table"
                                            } else {
                                                "Show split preview pane"
                                            }
                                        }
                                        title=move || {
                                            if split_preview_enabled.get() {
                                                "Hide split preview"
                                            } else {
                                                "Show split preview"
                                            }
                                        }
                                        on:click=move |_| {
                                            let next = !split_preview_enabled.get_untracked();
                                            set_split_preview_enabled.set(next);
                                            if !next {
                                                clear_preview();
                                            }
                                        }
                                    >
                                        <Icon name=IconName::Columns size=IconSize::Sm />
                                    </button>
                                </Show>

                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    disabled=move || loading.get() || refreshing.get()
                                    aria-label="Refresh live mailboxes"
                                    title="Refresh mailboxes (r)"
                                    on:click=move |_| fetch_feed(true, false)
                                >
                                    <Icon name=IconName::Refresh size=IconSize::Sm />
                                </button>
                            </div>
                        </div>
                    </header>
                </Show>
                </Show>

                <Show when=move || {
                    is_split_active.get()
                        && (has_removable_chips.get()
                            || has_failed_sources.get()
                            || feed_error.get().is_some())
                }>
                    <div class="feed-split-strip">
                        {render_active_chips("feed-split-chips")}
                        {render_warnings_and_error()}
                    </div>
                </Show>

                <div
                    class=move || {
                        if !is_split_active.get() {
                            "u-contents"
                        } else {
                            "feed-split-body"
                        }
                    }
                >
                    <section
                        class=move || {
                            if is_split_active.get() {
                                "feed-split-list"
                            } else {
                                "collection-canvas"
                            }
                        }
                        class:feed-pane-hidden=move || !is_split_active.get() && selected_key.get().is_some()
                        aria-label="Live emails"
                    >
                        <Show when=move || !is_desktop_rail.get()>
                            <div class="collection-filterbar">
                                <div class="collection-menus collection-menus-mobile">
                                    <DropdownMenu
                                        label=scope_label
                                        aria_label=Signal::derive(move || {
                                            if sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                                "Select source".to_string()
                                            } else {
                                                "Select mailbox".to_string()
                                            }
                                        })
                                        sheet_title=Signal::derive(move || {
                                            if sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                                "Sources".to_string()
                                            } else {
                                                "Mailbox".to_string()
                                            }
                                        })
                                        options=scope_menu_options
                                        variant=DropdownVariant::Secondary
                                        align=DropdownAlign::Left
                                        on_select=on_scope_select
                                    />
                                    <DropdownMenu
                                        label="Filter"
                                        icon=IconName::Filter
                                        aria_label="Filter emails by keyword, status, folder, or attachments"
                                        sheet_title="Filter"
                                        options=filter_menu_options
                                        variant=DropdownVariant::Secondary
                                        align=DropdownAlign::Left
                                        active=filter_active
                                        on_select=on_filter_select
                                    />
                                    <div class="feed-mobile-right-tools">
                                        <Show when=move || has_batch_selectable.get() || select_mode.get()>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                class:btn-active-subtle=move || select_mode.get()
                                                aria-pressed=move || if select_mode.get() { "true" } else { "false" }
                                                disabled=move || batch_busy.get()
                                                on:click=move |_| {
                                                    let next = !select_mode.get_untracked();
                                                    set_select_mode.set(next);
                                                    set_batch_keys.set(HashSet::new());
                                                    if next {
                                                        clear_preview();
                                                    }
                                                }
                                            >
                                                {move || if select_mode.get() { "Cancel" } else { "Select" }}
                                            </button>
                                        </Show>
                                        <button
                                            type="button"
                                            class="rail-icon-btn"
                                            disabled=move || loading.get() || refreshing.get()
                                            aria-label="Refresh mailboxes"
                                            on:click=move |_| fetch_feed(true, false)
                                        >
                                            <Icon name=IconName::Refresh size=IconSize::Sm />
                                        </button>
                                    </div>
                                </div>
                                <Show when=move || show_keyword_input.get()>
                                    <form
                                        class="collection-search-wrap collection-keyword-row"
                                        on:submit=move |ev: ev::SubmitEvent| {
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
                                        <span class="collection-search-icon" aria-hidden="true">
                                            <Icon name=IconName::Filter size=IconSize::Sm />
                                        </span>
                                        <input
                                            type="text"
                                            class="collection-search-input"
                                            data-inline-filter="true"
                                            maxlength="200"
                                            placeholder="Filter feed..."
                                            aria-label="Filter feed"
                                            prop:value=move || search_input.get()
                                            on:input=move |ev| set_search_input.set(event_target_value(&ev))
                                        />
                                        <button
                                            type="button"
                                            class="search-clear"
                                            aria-label="Clear filter"
                                            on:click=move |_| {
                                                set_search_input.set(String::new());
                                                set_keyword_filter_open.set(false);
                                                let _ = on_update_route.try_run(FeedRouteParams {
                                                    source: selected_source_id.get_untracked(),
                                                    status: status_filter.get_untracked(),
                                                    query: None,
                                                    link: route_link_id.get_untracked(),
                                                });
                                            }
                                        >
                                            <Icon name=IconName::Close size=IconSize::Sm />
                                        </button>
                                    </form>
                                </Show>
                            </div>
                        </Show>
                        <Show when=move || select_mode.get()>
                            {move || {
                                let eligible: Vec<FeedItemKey> = visible_messages
                                    .get()
                                    .iter()
                                    .filter(|m| is_batch_selectable(m))
                                    .take(MAX_BATCH_SELECT)
                                    .map(hit_key)
                                    .collect();
                                let eligible_count = eligible.len();
                                let count = selected_visible_hits.get().len();
                                let progress = batch_progress.get();
                                view! {
                                    <div class="feed-batch-bar" role="region" aria-label="Batch email actions">
                                        <div class="feed-batch-left">
                                            <button
                                                type="button"
                                                class="inline-link"
                                                disabled=move || batch_busy.get() || eligible_count == 0
                                                on:click=move |_| {
                                                    if count >= eligible_count {
                                                        set_batch_keys.set(HashSet::new());
                                                    } else {
                                                        set_batch_keys.set(eligible.iter().cloned().collect());
                                                    }
                                                }
                                            >
                                                {if count >= eligible_count && eligible_count > 0 {
                                                    "Clear selection".to_string()
                                                } else {
                                                    format!("Select all ({eligible_count})")
                                                }}
                                            </button>
                                            <span class="feed-batch-count tabular">
                                                {if !progress.is_empty() { progress } else { format!("{count} selected") }}
                                            </span>
                                        </div>
                                        <div class="feed-batch-actions">
                                            <DestSplitButton
                                                label=Signal::derive(move || {
                                                    if batch_busy.get() {
                                                        "Importing...".to_string()
                                                    } else {
                                                        "Import".to_string()
                                                    }
                                                })
                                                current_space=import_space
                                                allowed_spaces=allowed_spaces
                                                personal_space=default_space_store.try_get_value().unwrap_or_default()
                                                open=dest_menu_open
                                                primary_disabled=Signal::derive(move || count == 0 || batch_busy.get())
                                                caret_disabled=Signal::derive(move || count == 0 || batch_busy.get())
                                                on_primary=Callback::new(move |()| run_batch_action(true))
                                                on_toggle_menu=Callback::new(move |()| set_dest_menu_open.update(|v| *v = !*v))
                                                on_select_space=Callback::new(move |sp: String| {
                                                    set_import_space.set(sp);
                                                    set_dest_menu_open.set(false);
                                                })
                                            />
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || count == 0 || batch_busy.get()
                                                on:click=move |_| run_batch_action(false)
                                            >
                                                "Skip"
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-ghost btn-sm"
                                                disabled=move || batch_busy.get()
                                                on:click=move |_| {
                                                    set_select_mode.set(false);
                                                    set_batch_keys.set(HashSet::new());
                                                }
                                            >
                                                "Clear"
                                            </button>
                                        </div>
                                    </div>
                                }
                            }}
                        </Show>
                        <Show when=move || !is_split_active.get()>
                            {render_active_chips("")}
                            {render_warnings_and_error()}
                        </Show>
                        {move || {
                            if loading.get() && visible_messages.get().is_empty() {
                                return view! { <div class="loading-box" role="status">"Loading live mailboxes..."</div> }.into_any();
                            }
                            let rows = visible_messages.get();
                            if rows.is_empty() {
                                let wrap_cls = if is_split_active.get() {
                                    "feed-split-empty"
                                } else {
                                    "flush-empty-action"
                                };
                                let search_q = route_query
                                    .get()
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string();
                                let att_only = has_attachments_only.get();
                                let cur_status = status_filter.get();
                                let imported_count = status_counts.get().imported;
                                let active_auto_sources: Vec<String> = sources
                                    .get()
                                    .into_iter()
                                    .filter(|s| {
                                        s.enabled
                                            && !s.is_paperless()
                                            && s.sync_mode == SyncModeWire::Auto
                                            && selected_source_id
                                                .get()
                                                .is_none_or(|id| id == s.id)
                                    })
                                    .map(|s| s.name)
                                    .collect();
                                let has_auto = !active_auto_sources.is_empty();
                                let (heading, body) = if !search_q.is_empty() {
                                    (
                                        "No matching emails".to_string(),
                                        format!("No live headers matched \"{search_q}\"."),
                                    )
                                } else if att_only {
                                    (
                                        "No emails with attachments".to_string(),
                                        "Clear the attachments filter to see all messages."
                                            .to_string(),
                                    )
                                } else {
                                    match cur_status {
                                        FeedStatusFilter::New => {
                                            if has_auto && imported_count > 0 {
                                                let names = active_auto_sources.join(", ");
                                                let noun = if imported_count == 1 {
                                                    "email was"
                                                } else {
                                                    "emails were"
                                                };
                                                let verb = if active_auto_sources.len() == 1 {
                                                    "uses"
                                                } else {
                                                    "use"
                                                };
                                                (
                                                    "Auto-imported to Documents".to_string(),
                                                    format!(
                                                        "{imported_count} recent {noun} auto-imported ({names} {verb} Auto-import). Switch to Triage in Feed to review new emails first."
                                                    ),
                                                )
                                            } else if imported_count > 0 {
                                                (
                                                    "All caught up".to_string(),
                                                    format!(
                                                        "No unreviewed emails left ({imported_count} already imported)."
                                                    ),
                                                )
                                            } else {
                                                (
                                                    "All caught up".to_string(),
                                                    "No new messages waiting for review."
                                                        .to_string(),
                                                )
                                            }
                                        }
                                        FeedStatusFilter::Imported => (
                                            "No imported emails in this window".to_string(),
                                            "Messages you import appear in both your spaces and this view."
                                                .to_string(),
                                        ),
                                        FeedStatusFilter::Dismissed => (
                                            "No skipped emails".to_string(),
                                            "Messages you skip stay out of New and can be restored anytime."
                                                .to_string(),
                                        ),
                                        FeedStatusFilter::All => (
                                            "No recent messages".to_string(),
                                            "Try refreshing or selecting another mailbox."
                                                .to_string(),
                                        ),
                                    }
                                };
                                let show_clear =
                                    !search_q.is_empty() || has_removable_chips.get();
                                return view! {
                                    <div class=wrap_cls>
                                        <div class="flush-empty-copy">
                                            <strong>{heading}</strong>
                                            <p>{body}</p>
                                        </div>
                                        {if show_clear {
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| {
                                                        set_selected_kind.set(None);
                                                        set_selected_folder.set(String::new());
                                                        set_has_attachments_only.set(false);
                                                        set_search_input.set(String::new());
                                                        set_keyword_filter_open.set(false);
                                                        let _ = on_update_route.try_run(FeedRouteParams {
                                                            source: selected_source_id.get_untracked(),
                                                            status: FeedStatusFilter::New,
                                                            query: None,
                                                            link: route_link_id.get_untracked(),
                                                        });
                                                    }
                                                >
                                                    "Clear all"
                                                </button>
                                            }.into_any()
                                        } else if cur_status == FeedStatusFilter::New && imported_count > 0 {
                                            view! {
                                                <div class="flush-empty-actions">
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        on:click=move |_| {
                                                            let _ = on_update_route.try_run(FeedRouteParams {
                                                                source: selected_source_id.get_untracked(),
                                                                status: FeedStatusFilter::Imported,
                                                                query: route_query.get_untracked(),
                                                                link: route_link_id.get_untracked(),
                                                            });
                                                        }
                                                    >
                                                        {format!("View Imported ({imported_count})")}
                                                    </button>
                                                    {has_auto.then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| {
                                                                let _ = on_open_sources_settings.try_run(());
                                                            }
                                                        >
                                                            "Connectors"
                                                        </button>
                                                    })}
                                                </div>
                                            }.into_any()
                                        } else {
                                            ().into_any()
                                        }}
                                    </div>
                                }.into_any();
                            }
                            let active_search = route_query
                                .get()
                                .is_some_and(|q| !q.trim().is_empty());
                            let split_now = is_split_active.get();
                            let has_paperless_src = sources
                                .get()
                                .iter()
                                .any(|s| s.kind.eq_ignore_ascii_case("paperless"));
                            let mut last_group: Option<&'static str> = None;
                            if !split_now {
                                return view! {
                                    <div
                                        class="feed-table"
                                        class:feed-table-selecting=move || select_mode.get()
                                        role="table"
                                        aria-label="Live emails"
                                    >
                                        <div class="feed-table-head" role="row">
                                            <Show when=move || select_mode.get()>
                                                <span role="columnheader" aria-label="Select"></span>
                                            </Show>
                                            <span role="columnheader">
                                                {if has_paperless_src { "Source / Title" } else { "Sender / Subject" }}
                                            </span>
                                            <span role="columnheader">
                                                {if has_paperless_src { "Connector" } else { "Mailbox" }}
                                            </span>
                                            <span role="columnheader">"Attach"</span>
                                            <span class="feed-col-right" role="columnheader">"Date"</span>
                                        </div>
                                        {rows.into_iter().map(|hit| {
                                            let grp = feed_table_group_label(feed_date_group_label(hit.date.as_deref()));
                                            let show_grp = last_group != Some(grp);
                                            last_group = Some(grp);
                                            let key = hit_key(&hit);
                                            let key_check = key.clone();
                                            let key_row_chk = key.clone();
                                            let key_busy = key.clone();
                                            let key_toggle = key;
                                            let selectable = is_batch_selectable(&hit);
                                            let can_hover_act = hit.import_status == EmailImportStatusWire::New;
                                            let hit_hover_imp = hit.clone();
                                            let hit_hover_skip = hit.clone();
                                            let c_count = chain_count(&hit);
                                            let sender = hit_sender_label(&hit);
                                            let subject = if hit.subject.trim().is_empty() {
                                                "(No subject)".to_string()
                                            } else {
                                                hit.subject.clone()
                                            };
                                            let is_triaged = hit.import_status != EmailImportStatusWire::New;
                                            let status_label = match hit.import_status {
                                                EmailImportStatusWire::Imported => Some("Imported"),
                                                EmailImportStatusWire::Dismissed => Some("Skipped"),
                                                EmailImportStatusWire::Archived => Some("Archived"),
                                                EmailImportStatusWire::New => None,
                                            };
                                            let time_label = hit
                                                .date
                                                .as_deref()
                                                .map(|d| format_relative_past(Some(d), d))
                                                .unwrap_or_else(|| "-".to_string());
                                            let date_title = hit.date.clone().unwrap_or_default();
                                            let is_pl = hit.kind == SourceKindWire::Paperless;
                                            let src_name = hit.source_name.clone();
                                            let src_name_col = hit.source_name.clone();
                                            let has_att = hit.has_attachments;
                                            let subject_aria = format!("Select {subject}");
                                            let hit_select = hit;
                                            view! {
                                                <>
                                                    {show_grp.then(|| view! {
                                                        <div class="doc-group-label" role="presentation">{grp}</div>
                                                    })}
                                                    <div
                                                        class="feed-table-row"
                                                        class:feed-table-row-muted=is_triaged
                                                        class:feed-table-row-checked=move || batch_keys.get().contains(&key_row_chk)
                                                        role="row"
                                                    >
                                                        <Show when=move || select_mode.get()>
                                                            {
                                                                let key_check = key_check.clone();
                                                                let key_change = key_check.clone();
                                                                let aria_lbl = subject_aria.clone();
                                                                view! {
                                                                    <div class="feed-cell-check" role="cell">
                                                                        {selectable.then(|| view! {
                                                                            <QuietCheckbox
                                                                                checked=Signal::derive(move || batch_keys.get().contains(&key_check))
                                                                                aria_label=aria_lbl
                                                                                disabled=batch_busy
                                                                                on_toggle=Callback::new(move |()| {
                                                                                    set_batch_keys.update(|set| {
                                                                                        if !set.remove(&key_change) && set.len() < MAX_BATCH_SELECT {
                                                                                            set.insert(key_change.clone());
                                                                                        }
                                                                                    });
                                                                                })
                                                                            />
                                                                        })}
                                                                    </div>
                                                                }
                                                            }
                                                        </Show>
                                                        <button
                                                            type="button"
                                                            class="feed-row-trigger"
                                                            on:click=move |_| {
                                                                if select_mode.get_untracked() && selectable {
                                                                    set_batch_keys.update(|set| {
                                                                        if !set.remove(&key_toggle) && set.len() < MAX_BATCH_SELECT {
                                                                            set.insert(key_toggle.clone());
                                                                        }
                                                                    });
                                                                } else {
                                                                    select_hit(hit_select.clone());
                                                                }
                                                            }
                                                        >
                                                            <span class="feed-cell-main">
                                                                <span class="feed-main-top">
                                                                    <span class="feed-sender-wrap">
                                                                        <span class="feed-sender-text">{sender}</span>
                                                                        {(c_count >= 2).then(|| view! {
                                                                            <span class="feed-thread-count tabular">{format!("({c_count})")}</span>
                                                                        })}
                                                                    </span>
                                                                    <span class="feed-subject-text">{subject}</span>
                                                                </span>
                                                                <span class="feed-mobile-meta">
                                                                    {is_pl.then(|| view! {
                                                                        <span class="feed-attach-inline" aria-hidden="true">
                                                                            <Icon name=IconName::FileText size=IconSize::Sm />
                                                                        </span>
                                                                    })}
                                                                    <span>{src_name}</span>
                                                                    {if is_pl {
                                                                        view! {
                                                                            <>
                                                                                <span aria-hidden="true">"\u{00B7}"</span>
                                                                                <span>"PDF"</span>
                                                                            </>
                                                                        }.into_any()
                                                                    } else if has_att {
                                                                        view! {
                                                                            <>
                                                                                <span aria-hidden="true">"\u{00B7}"</span>
                                                                                <span class="feed-attach-inline">
                                                                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                                </span>
                                                                            </>
                                                                        }.into_any()
                                                                    } else {
                                                                        ().into_any()
                                                                    }}
                                                                    {status_label.map(|lbl| view! {
                                                                        <>
                                                                            <span aria-hidden="true">"\u{00B7}"</span>
                                                                            <span>{lbl}</span>
                                                                        </>
                                                                    })}
                                                                </span>
                                                            </span>
                                                            <span class="feed-cell-mailbox">{src_name_col}</span>
                                                            <span class="feed-cell-attach">
                                                                {if is_pl {
                                                                    view! {
                                                                        <span class="feed-attach-inline" title="Paperless-ngx PDF">
                                                                            <Icon name=IconName::FileText size=IconSize::Sm />
                                                                            <span>"PDF"</span>
                                                                        </span>
                                                                    }.into_any()
                                                                } else if has_att {
                                                                    view! {
                                                                        <span class="feed-attach-inline" title="Has attachments">
                                                                            <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                            <span>"Files"</span>
                                                                        </span>
                                                                    }.into_any()
                                                                } else {
                                                                    view! { <span class="feed-attach-none">"-"</span> }.into_any()
                                                                }}
                                                            </span>
                                                        </button>
                                                        <div class="feed-cell-end tabular" role="cell">
                                                            <span class="feed-date-label" title=date_title>
                                                                {match status_label {
                                                                    Some(lbl) => view! { <span class="feed-status-quiet">{lbl}</span> }.into_any(),
                                                                    None => view! { <span>{time_label}</span> }.into_any(),
                                                                }}
                                                            </span>
                                                            {can_hover_act.then(|| {
                                                                let k_row = key_busy;
                                                                let h_imp = hit_hover_imp;
                                                                let h_skip = hit_hover_skip;
                                                                move || {
                                                                    (!select_mode.get()).then(|| {
                                                                        let k_imp = k_row.clone();
                                                                        let k_lbl = k_row.clone();
                                                                        let k_skip = k_row.clone();
                                                                        let h_imp_click = h_imp.clone();
                                                                        let h_skip_click = h_skip.clone();
                                                                        view! {
                                                                            <div class="feed-hover-actions">
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-primary btn-compact"
                                                                                    disabled=move || {
                                                                                        batch_busy.get()
                                                                                            || row_busy_key.get().as_ref() == Some(&k_imp)
                                                                                    }
                                                                                    on:click=move |ev: ev::MouseEvent| {
                                                                                        ev.stop_propagation();
                                                                                        run_import(h_imp_click.clone(), false, false);
                                                                                    }
                                                                                >
                                                                                    {move || {
                                                                                        if row_busy_key.get().as_ref() == Some(&k_lbl) {
                                                                                            "..."
                                                                                        } else {
                                                                                            "Import"
                                                                                        }
                                                                                    }}
                                                                                </button>
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-compact"
                                                                                    disabled=move || {
                                                                                        batch_busy.get()
                                                                                            || row_busy_key.get().as_ref() == Some(&k_skip)
                                                                                    }
                                                                                    on:click=move |ev: ev::MouseEvent| {
                                                                                        ev.stop_propagation();
                                                                                        run_dismiss(h_skip_click.clone(), false);
                                                                                    }
                                                                                >
                                                                                    "Skip"
                                                                                </button>
                                                                            </div>
                                                                        }
                                                                    })
                                                                }
                                                            })}
                                                        </div>
                                                    </div>
                                                </>
                                            }
                                        }).collect_view()}
                                        {move || (has_more.get() && next_before.get().is_some()).then(|| view! {
                                            <div class="feed-load-more">
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || loading_more.get()
                                                    on:click=move |_| fetch_feed(false, true)
                                                >
                                                    {move || if loading_more.get() { "Loading older messages..." } else { "Load older messages" }}
                                                </button>
                                            </div>
                                        })}
                                    </div>
                                }.into_any();
                            }
                            view! {
                                <div class="feed-split-list-scroll">
                                    {rows.into_iter().map(|hit| {
                                        let grp = feed_date_group_label(hit.date.as_deref());
                                        let show_grp = last_group != Some(grp);
                                        last_group = Some(grp);
                                        let key = hit_key(&hit);
                                        let key_active = key.clone();
                                        let key_check = key.clone();
                                        let key_toggle = key;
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
                                        let is_triaged = hit.import_status != EmailImportStatusWire::New;
                                        let time_label = match hit.import_status {
                                            EmailImportStatusWire::Imported => "Imported".to_string(),
                                            EmailImportStatusWire::Dismissed => "Skipped".to_string(),
                                            EmailImportStatusWire::Archived => "Archived".to_string(),
                                            EmailImportStatusWire::New => hit
                                                .date
                                                .as_deref()
                                                .map(|d| format_relative_past(Some(d), d))
                                                .unwrap_or_else(|| "-".to_string()),
                                        };
                                        let date_title = hit.date.clone().unwrap_or_default();
                                        let is_pl = hit.kind == SourceKindWire::Paperless;
                                        let src_name = hit.source_name.clone();
                                        let has_att = hit.has_attachments;
                                        let hit_select = hit;
                                        view! {
                                            <>
                                                {show_grp.then(|| view! {
                                                    <div class="feed-split-group-label" role="presentation">{grp}</div>
                                                })}
                                                <button
                                                    type="button"
                                                    class="feed-split-row"
                                                    class:feed-split-row-active=move || selected_key.get().as_ref() == Some(&key_active)
                                                    class:feed-split-row-muted=is_triaged
                                                    on:click=move |_| {
                                                        if select_mode.get_untracked() && selectable {
                                                            set_batch_keys.update(|set| {
                                                                if !set.remove(&key_toggle) && set.len() < MAX_BATCH_SELECT {
                                                                    set.insert(key_toggle.clone());
                                                                }
                                                            });
                                                        } else {
                                                            select_hit(hit_select.clone());
                                                        }
                                                    }
                                                >
                                                    <span class="feed-split-row-top">
                                                        <span class="feed-split-sender-wrap">
                                                            <Show when=move || select_mode.get() && selectable>
                                                                {
                                                                    let key_check = key_check.clone();
                                                                    let key_aria = key_check.clone();
                                                                    let key_icon = key_check.clone();
                                                                    let key_change = key_check.clone();
                                                                    view! {
                                                                        <span
                                                                            role="checkbox"
                                                                            tabindex="0"
                                                                            class="quiet-checkbox"
                                                                            class:quiet-checkbox-checked=move || batch_keys.get().contains(&key_check)
                                                                            aria-checked=move || if batch_keys.get().contains(&key_aria) { "true" } else { "false" }
                                                                            on:click=move |ev| {
                                                                                ev.stop_propagation();
                                                                                set_batch_keys.update(|set| {
                                                                                    if !set.remove(&key_change) && set.len() < MAX_BATCH_SELECT {
                                                                                        set.insert(key_change.clone());
                                                                                    }
                                                                                });
                                                                            }
                                                                        >
                                                                            <Show when=move || batch_keys.get().contains(&key_icon)>
                                                                                <Icon name=IconName::Check size=IconSize::Sm />
                                                                            </Show>
                                                                        </span>
                                                                    }
                                                                }
                                                            </Show>
                                                            <span class="feed-split-sender">{sender}</span>
                                                            {(c_count >= 2).then(|| view! {
                                                                <span class="feed-thread-count tabular">{format!("({c_count})")}</span>
                                                            })}
                                                        </span>
                                                        <span class="feed-split-time tabular" title=date_title>{time_label}</span>
                                                    </span>
                                                    <span class="feed-split-subject">{subject}</span>
                                                    <span class="feed-split-meta">
                                                        {if is_pl {
                                                            view! {
                                                                <>
                                                                    <span class="feed-attach-inline" aria-hidden="true">
                                                                        <Icon name=IconName::FileText size=IconSize::Sm />
                                                                    </span>
                                                                    <span>{src_name}</span>
                                                                    <span aria-hidden="true">"\u{00B7}"</span>
                                                                    <span>"PDF"</span>
                                                                </>
                                                            }.into_any()
                                                        } else {
                                                            view! {
                                                                <>
                                                                    <span>{src_name}</span>
                                                                    {has_att.then(|| view! {
                                                                        <span aria-hidden="true">"\u{00B7}"</span>
                                                                        <span class="feed-attach-inline" aria-label="Has attachments">
                                                                            <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                        </span>
                                                                    })}
                                                                    {(matched_in_chain > 0).then(|| view! {
                                                                        <span aria-hidden="true">"\u{00B7}"</span>
                                                                        <span class="feed-thread-match-cue">{format!("{matched_in_chain} matched")}</span>
                                                                    })}
                                                                </>
                                                            }.into_any()
                                                        }}
                                                    </span>
                                                </button>
                                            </>
                                        }
                                    }).collect_view()}
                                    {move || (has_more.get() && next_before.get().is_some()).then(|| view! {
                                        <div class="feed-load-more">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || loading_more.get()
                                                on:click=move |_| fetch_feed(false, true)
                                            >
                                                {move || if loading_more.get() { "Loading older messages..." } else { "Load older messages" }}
                                            </button>
                                        </div>
                                    })}
                                </div>
                            }.into_any()
                        }}
                    </section>

                    <section
                        class=move || {
                            if is_focused_reader.get() {
                                "u-contents"
                            } else if !is_split_active.get() && selected_key.get().is_none() {
                                "feed-split-preview feed-pane-hidden"
                            } else {
                                "feed-split-preview"
                            }
                        }
                        aria-label="Email preview"
                    >
                        {move || {
                            let Some(hit) = selected_hit.get() else {
                                return view! {
                                    <div class="feed-split-preview-empty">
                                        <p class="hint">
                                            {if loading.get() {
                                                "Loading live mailboxes..."
                                            } else {
                                                "Select an email from the list to read and import."
                                            }}
                                        </p>
                                    </div>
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
                            let existing_space = hit.existing_space.clone();
                            let cur_k = hit_key(&hit);
                            let hit_for_import = hit.clone();
                            let hit_for_dismiss = hit.clone();
                            let hit_for_restore = hit.clone();
                            let hit_for_retry = hit.clone();
                            let hit_subject = if hit.subject.trim().is_empty() {
                                "(No subject)".to_string()
                            } else {
                                hit.subject.clone()
                            };
                            let hit_source_name = hit.source_name.clone();
                            let hit_date_fallback = hit.date.clone();
                            let feed_heading_label = if sources
                                .get_untracked()
                                .iter()
                                .any(|s| s.kind.eq_ignore_ascii_case("paperless"))
                            {
                                "Feed"
                            } else {
                                "Email Feed"
                            };
                            let render_reader_nav = {
                                let cur_k_nav = cur_k;
                                move || {
                                    let rows_now = visible_messages.get();
                                    let pos = rows_now.iter().position(|m| hit_key(m) == cur_k_nav);
                                    let total_visible = rows_now.len();
                                    let prev_hit = pos
                                        .and_then(|i| i.checked_sub(1))
                                        .and_then(|i| rows_now.get(i))
                                        .cloned();
                                    let next_hit = pos
                                        .and_then(|i| rows_now.get(i + 1))
                                        .cloned();
                                    view! {
                                        <div class="feed-reader-nav">
                                            <button
                                                type="button"
                                                class="rail-icon-btn"
                                                aria-label="Previous email (k)"
                                                title="Previous email (k)"
                                                disabled=prev_hit.is_none()
                                                on:click=move |_| {
                                                    if let Some(h) = prev_hit.clone() {
                                                        select_hit(h);
                                                    }
                                                }
                                            >
                                                <Icon name=IconName::ArrowUp size=IconSize::Sm />
                                            </button>
                                            <button
                                                type="button"
                                                class="rail-icon-btn"
                                                aria-label="Next email (j)"
                                                title="Next email (j)"
                                                disabled=next_hit.is_none()
                                                on:click=move |_| {
                                                    if let Some(h) = next_hit.clone() {
                                                        select_hit(h);
                                                    }
                                                }
                                            >
                                                <Icon name=IconName::ArrowDown size=IconSize::Sm />
                                            </button>
                                            {pos.map(|idx| view! {
                                                <span class="feed-reader-pos tabular">
                                                    {format!("{} / {total_visible}", idx + 1)}
                                                </span>
                                            })}
                                        </div>
                                    }
                                }
                            };
                            let render_dest_split = {
                                let hit_imp_base = hit_for_import.clone();
                                move |open_up: bool| {
                                    let hit_imp_btn = hit_imp_base.clone();
                                    view! {
                                        <DestSplitButton
                                            label=Signal::derive(move || {
                                                if mutating.get() {
                                                    "Importing...".to_string()
                                                } else if is_chain {
                                                    "Import chain".to_string()
                                                } else {
                                                    "Import".to_string()
                                                }
                                            })
                                            current_space=import_space
                                            allowed_spaces=allowed_spaces
                                            personal_space=default_space_store.try_get_value().unwrap_or_default()
                                            open=dest_menu_open
                                            primary_disabled=Signal::derive(move || mutating.get() || preview_loading.get())
                                            caret_disabled=mutating
                                            open_up=open_up
                                            on_primary=Callback::new(move |()| {
                                                run_import(hit_imp_btn.clone(), customize_open.get_untracked(), true);
                                            })
                                            on_toggle_menu=Callback::new(move |()| set_dest_menu_open.update(|v| *v = !*v))
                                            on_select_space=Callback::new(move |sp: String| {
                                                set_import_space.set(sp);
                                                set_dest_menu_open.set(false);
                                            })
                                        />
                                    }
                                }
                            };
                            let render_triage_actions = {
                                let hit_d = hit_for_dismiss.clone();
                                let hit_r = hit_for_restore.clone();
                                let exist_sp = existing_space;
                                let render_split = render_dest_split.clone();
                                move || {
                                    if is_already_saved {
                                        let sp_opt = exist_sp.clone();
                                        view! {
                                            <>
                                                <span class="feed-reader-status-copy">
                                                    {if status == EmailImportStatusWire::Archived { "Archived" } else { "Imported" }}
                                                    {sp_opt.map(|sp| view! { <span>" in "<code>{sp}</code></span> })}
                                                </span>
                                                {existing_doc.map(|doc_id| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-primary btn-sm"
                                                        on:click=move |_| { let _ = on_open_doc.try_run(doc_id); }
                                                    >
                                                        "Open document"
                                                    </button>
                                                })}
                                            </>
                                        }.into_any()
                                    } else {
                                        let hd = hit_d.clone();
                                        let hr = hit_r.clone();
                                        view! {
                                            <>
                                                {(status == EmailImportStatusWire::New).then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        disabled=move || mutating.get()
                                                        title="Skip item (s)"
                                                        on:click=move |_| run_dismiss(hd.clone(), true)
                                                    >
                                                        "Skip"
                                                    </button>
                                                })}
                                                {(status == EmailImportStatusWire::Dismissed).then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        disabled=move || mutating.get()
                                                        title="Restore to New (u)"
                                                        on:click=move |_| run_undismiss(hr.clone(), true)
                                                    >
                                                        "Restore"
                                                    </button>
                                                })}
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    class:btn-active-subtle=move || customize_open.get()
                                                    aria-expanded=move || if customize_open.get() { "true" } else { "false" }
                                                    disabled=move || mutating.get()
                                                    on:click=move |_| set_customize_open.update(|v| *v = !*v)
                                                >
                                                    "Link..."
                                                </button>
                                                {render_split(false)}
                                            </>
                                        }.into_any()
                                    }
                                }
                            };
                            let render_nav_top = render_reader_nav.clone();
                            let render_nav_split = render_reader_nav;
                            let render_actions_top = render_triage_actions.clone();
                            let render_actions_split = render_triage_actions;
                            let dock_dismiss = hit_for_dismiss;
                            let dock_restore = hit_for_restore;
                            let dock_split = render_dest_split;

                            view! {
                                <>
                                    {move || if is_focused_reader.get() {
                                        let nav_view = render_nav_top();
                                        let acts_view = is_desktop_rail.get().then(&render_actions_top);
                                        view! {
                                            <header class="canvas-topbar">
                                                <div class="canvas-topbar-inner">
                                                    <div class="canvas-topbar-left">
                                                        <Show when=move || is_desktop_rail.get() && show_rail_expand.get()>
                                                            <button
                                                                type="button"
                                                                class="rail-icon-btn"
                                                                aria-label="Show navigation sidebar"
                                                                title="Show sidebar ([)"
                                                                on:click=move |_| on_expand_rail.run(())
                                                            >
                                                                <Icon name=IconName::Sidebar size=IconSize::Sm />
                                                            </button>
                                                        </Show>
                                                        <button
                                                            type="button"
                                                            class="btn btn-ghost btn-sm topbar-back-btn"
                                                            on:click=move |_| clear_preview()
                                                        >
                                                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                            <span>{feed_heading_label}</span>
                                                        </button>
                                                        <span class="feed-topbar-sep" aria-hidden="true"></span>
                                                        {nav_view}
                                                    </div>
                                                    {render_topbar_search_button(on_open_palette)}
                                                    <div class="canvas-topbar-right">
                                                        {acts_view}
                                                    </div>
                                                </div>
                                            </header>
                                        }.into_any()
                                    } else {
                                        let nav_view = render_nav_split();
                                        let acts_view = render_actions_split();
                                        view! {
                                            <div class="feed-split-preview-bar">
                                                <div class="feed-split-preview-bar-left">
                                                    {nav_view}
                                                </div>
                                                <div class="feed-split-preview-bar-right">
                                                    {acts_view}
                                                </div>
                                            </div>
                                        }.into_any()
                                    }}

                                    <div class=move || if is_focused_reader.get() { "u-contents" } else { "feed-split-preview-scroll" }>
                                        <div class=move || if is_focused_reader.get() { "feed-reader-frame" } else { "feed-reader-frame feed-reader-frame-split" }>
                                            {move || action_error.get().map(|err| view! {
                                                <div class="flash flash-err feed-reader-alert" role="alert">
                                                    <span class="flash-content">
                                                        <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                                        <span>{err}</span>
                                                    </span>
                                                </div>
                                            })}

                                            <h1 class="feed-reader-title">{hit_subject}</h1>

                                            {is_chain.then(|| {
                                                let participants = hit.thread_participants.join(", ");
                                                let src_lbl = hit.source_name.clone();
                                                view! {
                                                    <div class="feed-thread-summary tabular">
                                                        <span>{format!("{total_chain_msgs} messages")}</span>
                                                        {(!participants.is_empty()).then(|| view! {
                                                            <>
                                                                <span aria-hidden="true">"\u{00B7}"</span>
                                                                <span>{participants}</span>
                                                            </>
                                                        })}
                                                        {(!src_lbl.is_empty()).then(|| view! {
                                                            <>
                                                                <span aria-hidden="true">"\u{00B7}"</span>
                                                                <span>{src_lbl}</span>
                                                            </>
                                                        })}
                                                    </div>
                                                }
                                            })}

                                            {(is_chain && total_chain_msgs > MAX_THREAD_IMPORT_MESSAGES).then(|| view! {
                                                <div class="flush-inline-note u-mb-10">
                                                    <span>
                                                        {format!(
                                                            "Thread has {total_chain_msgs} messages; Import chain submits the first {MAX_THREAD_IMPORT_MESSAGES}."
                                                        )}
                                                    </span>
                                                </div>
                                            })}

                                            {move || customize_open.get().then(|| {
                                                let hit_form_imp = hit_for_import.clone();
                                                view! {
                                                    <form
                                                        class="flush-form feed-customize-form"
                                                        on:submit=move |ev| {
                                                            ev.prevent_default();
                                                            run_import(hit_form_imp.clone(), true, true);
                                                        }
                                                    >
                                                        <div class="feed-customize-head">
                                                            <strong>"Customize & link"</strong>
                                                            <button
                                                                type="button"
                                                                class="btn btn-ghost btn-compact"
                                                                on:click=move |_| set_customize_open.set(false)
                                                            >
                                                                "Close"
                                                            </button>
                                                        </div>
                                                        <div class="feed-customize-grid">
                                                            <div class="field">
                                                                <label>"Document title"</label>
                                                                <input
                                                                    type="text"
                                                                    maxlength="240"
                                                                    prop:value=move || import_title.get()
                                                                    on:input=move |ev| set_import_title.set(event_target_value(&ev))
                                                                />
                                                            </div>
                                                            <div class="field">
                                                                <label>"Extra tags"</label>
                                                                <input
                                                                    type="text"
                                                                    maxlength="200"
                                                                    placeholder="travel, receipts"
                                                                    prop:value=move || import_tags.get()
                                                                    on:input=move |ev| set_import_tags.set(event_target_value(&ev))
                                                                />
                                                            </div>
                                                        </div>
                                                        <div class="field">
                                                            <label>"Link to existing document (optional)"</label>
                                                            {move || match link_target_id.get() {
                                                                Some(lid) => {
                                                                    let label = link_target_label
                                                                        .get()
                                                                        .unwrap_or_else(|| lid.to_string());
                                                                    view! {
                                                                        <>
                                                                            <div class="link-selected-chip">
                                                                                <span class="link-selected-title">{label}</span>
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-ghost btn-compact"
                                                                                    disabled=move || mutating.get()
                                                                                    on:click=move |_| {
                                                                                        set_link_target_id.set(None);
                                                                                        set_link_target_label.set(None);
                                                                                        set_doc_search_q.set(String::new());
                                                                                        set_doc_search_results.set(Vec::new());
                                                                                    }
                                                                                >
                                                                                    "Clear"
                                                                                </button>
                                                                            </div>
                                                                            <div class="link-form-controls u-mt-6">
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
                                                                                    class="link-note-input"
                                                                                    placeholder="Optional link note..."
                                                                                    prop:value=move || link_note.get()
                                                                                    on:input=move |ev| set_link_note.set(event_target_value(&ev))
                                                                                />
                                                                            </div>
                                                                        </>
                                                                    }.into_any()
                                                                }
                                                                None => view! {
                                                                    <>
                                                                        <input
                                                                            type="text"
                                                                            class="link-search-input"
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
                                                                        {move || {
                                                                            let docs = doc_search_results.get();
                                                                            (!docs.is_empty()).then(|| view! {
                                                                                <div class="link-search-results" role="listbox">
                                                                                    {docs.into_iter().map(|d| {
                                                                                        let id = d.id;
                                                                                        let title = d.title.clone();
                                                                                        let sp = d.space.clone();
                                                                                        let lbl_click = format!("{} ({})", d.title, d.space);
                                                                                        view! {
                                                                                            <button
                                                                                                type="button"
                                                                                                class="link-search-hit"
                                                                                                on:click=move |_| {
                                                                                                    set_link_target_id.set(Some(id));
                                                                                                    set_link_target_label.set(Some(lbl_click.clone()));
                                                                                                    set_doc_search_q.set(String::new());
                                                                                                    set_doc_search_results.set(Vec::new());
                                                                                                }
                                                                                            >
                                                                                                <span class="link-hit-title">{title}</span>
                                                                                                <span class="link-hit-meta tabular"><code>{sp}</code></span>
                                                                                            </button>
                                                                                        }
                                                                                    }).collect_view()}
                                                                                </div>
                                                                            })
                                                                        }}
                                                                    </>
                                                                }.into_any(),
                                                            }}
                                                        </div>
                                                        <div class="feed-customize-actions">
                                                            <button type="button" class="btn btn-sm" on:click=move |_| set_customize_open.set(false)>"Cancel"</button>
                                                            <button type="submit" class="btn btn-primary btn-sm" disabled=move || mutating.get()>
                                                                {move || format!("Import to {}", import_space.get())}
                                                            </button>
                                                        </div>
                                                    </form>
                                                }
                                            })}

                                            {move || {
                                                if preview_loading.get() {
                                                    return view! { <div class="loading-box" role="status">"Loading preview..."</div> }.into_any();
                                                }
                                                if let Some(err) = preview_error.get() {
                                                    let h_retry = hit_for_retry.clone();
                                                    return view! {
                                                        <div class="flush-error-block">
                                                            <div class="flash flash-err" role="alert">
                                                                <span class="flash-content">
                                                                    <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                                                    <span>{err}</span>
                                                                </span>
                                                            </div>
                                                            <button type="button" class="btn btn-sm" on:click=move |_| select_hit(h_retry.clone())>"Retry"</button>
                                                        </div>
                                                    }.into_any();
                                                }
                                                if is_paperless {
                                                    let Some(pl) = paperless_preview.get() else {
                                                        return view! { <p class="hint">"Loading document preview..."</p> }.into_any();
                                                    };
                                                    let pl_tags = pl.tags;
                                                    let pl_created_label = pl
                                                        .created
                                                        .as_deref()
                                                        .map(format_email_date)
                                                        .or_else(|| {
                                                            hit_date_fallback
                                                                .as_deref()
                                                                .map(|d| format_relative_past(Some(d), "Unknown"))
                                                        })
                                                        .unwrap_or_else(|| "Unknown".to_string());
                                                    let pl_source = if pl.source_name.trim().is_empty() {
                                                        hit_source_name.clone()
                                                    } else {
                                                        pl.source_name
                                                    };
                                                    let pl_uri = pl.external_uri;
                                                    let pl_uri_radio = pl_uri.clone();
                                                    return view! {
                                                        <>
                                                            <div class="feed-flush-envelope" aria-label="Document metadata">
                                                                <div class="feed-kv-row">
                                                                    <span class="feed-kv-label">"Correspondent"</span>
                                                                    <span class="feed-kv-val">{pl.correspondent.unwrap_or_else(|| "Unassigned".to_string())}</span>
                                                                </div>
                                                                {pl.document_type.map(|dt| view! {
                                                                    <div class="feed-kv-row">
                                                                        <span class="feed-kv-label">"Type"</span>
                                                                        <span class="feed-kv-val feed-kv-muted">{dt}</span>
                                                                    </div>
                                                                })}
                                                                {pl.original_file_name.map(|f| view! {
                                                                    <div class="feed-kv-row">
                                                                        <span class="feed-kv-label">"File"</span>
                                                                        <span class="feed-kv-val feed-kv-muted">{f}</span>
                                                                    </div>
                                                                })}
                                                                {(!pl_tags.is_empty()).then(|| view! {
                                                                    <div class="feed-kv-row">
                                                                        <span class="feed-kv-label">"Tags"</span>
                                                                        <span class="feed-kv-val feed-kv-muted">
                                                                            {pl_tags.into_iter().map(|tag| view! {
                                                                                <>
                                                                                    <span class="feed-pl-tag">{format!("#{tag}")}</span>
                                                                                    " "
                                                                                </>
                                                                            }).collect_view()}
                                                                        </span>
                                                                    </div>
                                                                })}
                                                                <div class="feed-kv-row">
                                                                    <span class="feed-kv-label">"Created"</span>
                                                                    <span class="feed-kv-val feed-kv-muted tabular">
                                                                        {format!("{pl_created_label} \u{00B7} {pl_source}")}
                                                                    </span>
                                                                </div>
                                                                <div class="feed-kv-row">
                                                                    <span class="feed-kv-label">"Reference"</span>
                                                                    <span class="feed-kv-val"><code>{pl_uri}</code></span>
                                                                </div>
                                                            </div>
                                                            <article class="reader-prose feed-reader-prose">
                                                                {if pl.content.trim().is_empty() {
                                                                    view! { <p class="hint">"No OCR text extracted for this document."</p> }.into_any()
                                                                } else {
                                                                    view! { <div class="feed-paperless-ocr">{pl.content.clone()}</div> }.into_any()
                                                                }}
                                                                {pl.content_truncated.then(|| {
                                                                    let shown_chars = pl.content.chars().count();
                                                                    view! {
                                                                        <p class="hint tabular">
                                                                            {format!("Showing {shown_chars} of {} characters in preview.", pl.content_total_chars)}
                                                                        </p>
                                                                    }
                                                                })}
                                                            </article>
                                                            {(!is_already_saved).then(|| view! {
                                                                <section class="section-block" aria-label="Attachment mode">
                                                                    <div class="section-head"><h2>"Attachment mode"</h2></div>
                                                                    <div class="flush-list" role="radiogroup" aria-label="Paperless PDF storage">
                                                                        <button
                                                                            type="button"
                                                                            role="radio"
                                                                            aria-checked=move || if !paperless_save_pdf.get() { "true" } else { "false" }
                                                                            class="flush-row flush-radio-row"
                                                                            disabled=move || mutating.get()
                                                                            on:click=move |_| set_paperless_save_pdf.set(false)
                                                                        >
                                                                            <span class="flush-radio-left">
                                                                                <span
                                                                                    class="quiet-radio"
                                                                                    class:quiet-radio-checked=move || !paperless_save_pdf.get()
                                                                                    aria-hidden="true"
                                                                                ></span>
                                                                                <span class="row-main">
                                                                                    <span class="row-title">"Reference only ("<code>{pl_uri_radio}</code>")"</span>
                                                                                    <span class="row-sub">"Zero-copy link to Paperless-ngx without duplicating PDF bytes."</span>
                                                                                </span>
                                                                            </span>
                                                                        </button>
                                                                        <button
                                                                            type="button"
                                                                            role="radio"
                                                                            aria-checked=move || if paperless_save_pdf.get() { "true" } else { "false" }
                                                                            class="flush-row flush-radio-row"
                                                                            disabled=move || mutating.get()
                                                                            on:click=move |_| set_paperless_save_pdf.set(true)
                                                                        >
                                                                            <span class="flush-radio-left">
                                                                                <span
                                                                                    class="quiet-radio"
                                                                                    class:quiet-radio-checked=move || paperless_save_pdf.get()
                                                                                    aria-hidden="true"
                                                                                ></span>
                                                                                <span class="row-main">
                                                                                    <span class="row-title">"Also save PDF copy to vault"</span>
                                                                                    <span class="row-sub">"Downloads and stores an inline copy of the PDF inside myctx vault."</span>
                                                                                </span>
                                                                            </span>
                                                                        </button>
                                                                    </div>
                                                                </section>
                                                            })}
                                                        </>
                                                    }.into_any();
                                                }

                                                if is_chain {
                                                    let hit_for_chain = hit.clone();
                                                    let members = hit.thread_messages.clone();
                                                    let total_members = members.len();
                                                    let src_id = hit.source_id;
                                                    let has_search = route_query.get().is_some_and(|q| !q.trim().is_empty());
                                                    return view! {
                                                        <div class="feed-thread-stack" aria-label="Email thread messages">
                                                            {members.into_iter().enumerate().map(|(m_idx, member)| {
                                                                let m_key = member_preview_key(src_id, &member);
                                                                let m_key_exp = m_key.clone();
                                                                let m_key_open = m_key.clone();
                                                                let m_key_aria = m_key.clone();
                                                                let m_key_chev = m_key.clone();
                                                                let m_key_click = m_key.clone();
                                                                let m_click = member.clone();
                                                                let m_retry = member.clone();
                                                                let m_imp = member.clone();
                                                                let h_imp = hit_for_chain.clone();
                                                                let m_status = member.import_status;
                                                                let m_doc = member.existing_document_id;
                                                                let m_space = member.existing_space.clone();
                                                                let m_has_att = member.has_attachments;
                                                                let m_matched = has_search && member.matched;
                                                                let m_saved = matches!(m_status, EmailImportStatusWire::Imported | EmailImportStatusWire::Archived);
                                                                let m_status_cue = match m_status {
                                                                    EmailImportStatusWire::Imported => Some("Imported"),
                                                                    EmailImportStatusWire::Dismissed => Some("Skipped"),
                                                                    EmailImportStatusWire::Archived => Some("Archived"),
                                                                    EmailImportStatusWire::New => None,
                                                                };
                                                                let m_date_title = member.date.clone().unwrap_or_default();
                                                                let m_date = format_thread_member_date(member.date.as_deref());
                                                                let m_aria_label = format!("Message {} of {total_members}", m_idx + 1);
                                                                view! {
                                                                    <section
                                                                        class="feed-thread-item"
                                                                        class:feed-thread-item-open=move || expanded_members.get().contains(&m_key_open)
                                                                        class:feed-thread-item-matched=m_matched
                                                                    >
                                                                        <button
                                                                            type="button"
                                                                            class="feed-thread-header"
                                                                            aria-expanded=move || if expanded_members.get().contains(&m_key_aria) { "true" } else { "false" }
                                                                            aria-label=m_aria_label
                                                                            on:click=move |_| {
                                                                                let already = expanded_members.get_untracked().contains(&m_key_click);
                                                                                if already {
                                                                                    set_expanded_members.update(|s| { s.remove(&m_key_click); });
                                                                                } else {
                                                                                    set_expanded_members.update(|s| { s.insert(m_key_click.clone()); });
                                                                                    load_thread_member_preview(src_id, m_click.clone());
                                                                                }
                                                                            }
                                                                        >
                                                                            <span class="feed-thread-header-left">
                                                                                <span class="feed-thread-chevron" aria-hidden="true">
                                                                                    {move || if expanded_members.get().contains(&m_key_chev) {
                                                                                        view! { <Icon name=IconName::ChevronDown size=IconSize::Sm /> }.into_any()
                                                                                    } else {
                                                                                        view! { <Icon name=IconName::Chevron size=IconSize::Sm /> }.into_any()
                                                                                    }}
                                                                                </span>
                                                                                <span class="feed-thread-sender">{extract_sender_display(&member.from)}</span>
                                                                                {m_matched.then(|| view! {
                                                                                    <span class="feed-thread-cue feed-thread-cue-match">"Matched"</span>
                                                                                })}
                                                                                {m_status_cue.map(|cue| view! {
                                                                                    <span class="feed-thread-cue">{cue}</span>
                                                                                })}
                                                                            </span>
                                                                            <span class="feed-thread-header-right">
                                                                                {m_has_att.then(|| view! {
                                                                                    <span class="feed-attach-inline" aria-label="Has attachments">
                                                                                        <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                                    </span>
                                                                                })}
                                                                                <span class="feed-thread-date tabular" title=m_date_title>{m_date}</span>
                                                                            </span>
                                                                        </button>
                                                                        {move || expanded_members.get().contains(&m_key_exp).then(|| {
                                                                            let mk = m_key.clone();
                                                                            let m_retry_inner = m_retry.clone();
                                                                            let m_imp_inner = m_imp.clone();
                                                                            let h_imp_inner = h_imp.clone();
                                                                            let m_sp_inner = m_space.clone();
                                                                            let is_load = thread_loading.get().contains(&mk);
                                                                            let err_opt = thread_errors.get().get(&mk).cloned();
                                                                            let prev_opt = thread_previews.get().get(&mk).cloned();
                                                                            view! {
                                                                                <div class="feed-thread-body">
                                                                                    {if is_load {
                                                                                        view! { <p class="hint feed-thread-loading">"Loading message..."</p> }.into_any()
                                                                                    } else if let Some(err) = err_opt {
                                                                                        view! {
                                                                                            <div class="flush-error-block feed-thread-error">
                                                                                                <div class="flash flash-err"><span>{err}</span></div>
                                                                                                <button type="button" class="btn btn-sm" on:click=move |_| load_thread_member_preview(src_id, m_retry_inner.clone())>"Retry"</button>
                                                                                            </div>
                                                                                        }.into_any()
                                                                                    } else if let Some(prev) = prev_opt {
                                                                                        let env_from = prev.from.clone();
                                                                                        let env_to = prev.to.clone().unwrap_or_default();
                                                                                        let env_cc = prev.cc.clone().unwrap_or_default();
                                                                                        let env_date = prev.date.as_deref().map(format_email_date).unwrap_or_default();
                                                                                        let body_empty = prev.body.trim().is_empty();
                                                                                        let body_chars = prev.body.chars().count();
                                                                                        let body_trunc = prev.body_truncated;
                                                                                        let body_total = prev.body_total_chars;
                                                                                        let atts = prev.attachments.clone();
                                                                                        view! {
                                                                                            <>
                                                                                                <div class="feed-thread-envelope">
                                                                                                    {(!env_from.trim().is_empty()).then(|| view! {
                                                                                                        <div class="feed-kv-row"><span class="feed-kv-label">"From"</span><span class="feed-kv-val">{env_from}</span></div>
                                                                                                    })}
                                                                                                    {(!env_to.trim().is_empty()).then(|| view! {
                                                                                                        <div class="feed-kv-row"><span class="feed-kv-label">"To"</span><span class="feed-kv-val">{env_to}</span></div>
                                                                                                    })}
                                                                                                    {(!env_cc.trim().is_empty()).then(|| view! {
                                                                                                        <div class="feed-kv-row"><span class="feed-kv-label">"Cc"</span><span class="feed-kv-val">{env_cc}</span></div>
                                                                                                    })}
                                                                                                    {(!env_date.is_empty()).then(|| view! {
                                                                                                        <div class="feed-kv-row"><span class="feed-kv-label">"Date"</span><span class="feed-kv-val tabular">{env_date}</span></div>
                                                                                                    })}
                                                                                                </div>
                                                                                                <article class="reader-prose feed-thread-prose">
                                                                                                    {if body_empty {
                                                                                                        view! { <p class="hint">"This message has no text body."</p> }.into_any()
                                                                                                    } else {
                                                                                                        view! {
                                                                                                            <MarkdownBodyView
                                                                                                                source=Signal::derive({ let body = prev.body; move || body.clone() })
                                                                                                                canonicalize_internal=crate::routes::ConsoleRoute::canonicalize_search
                                                                                                                on_navigate_href=Callback::new(move |href: String| {
                                                                                                                    if let crate::routes::ConsoleRoute::Document { id, .. } = crate::routes::ConsoleRoute::from_search(href.trim_start_matches('/')) {
                                                                                                                        let _ = on_open_doc.try_run(id);
                                                                                                                    } else if !web_sys::window().is_some_and(|w| w.location().assign(&href).is_ok()) {
                                                                                                                        on_flash("Could not open the link.".to_string());
                                                                                                                    }
                                                                                                                })
                                                                                                            />
                                                                                                        }.into_any()
                                                                                                    }}
                                                                                                    {body_trunc.then(|| view! {
                                                                                                        <p class="hint tabular">{format!("Showing {body_chars} of {body_total} characters in preview.")}</p>
                                                                                                    })}
                                                                                                </article>
                                                                                                {(!atts.is_empty()).then(|| view! {
                                                                                                    <div class="feed-thread-attachments" aria-label="Message attachments">
                                                                                                        {atts.into_iter().map(|att| view! {
                                                                                                            <div class="feed-thread-attach-row">
                                                                                                                <span class="feed-thread-attach-left">
                                                                                                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                                                                    <span class="feed-attach-name">{att.filename}</span>
                                                                                                                    <span class="feed-attach-meta">{att.mime_type}</span>
                                                                                                                </span>
                                                                                                                <span class="feed-attach-meta tabular">{format_bytes(att.size_bytes as u64)}</span>
                                                                                                            </div>
                                                                                                        }).collect_view()}
                                                                                                    </div>
                                                                                                })}
                                                                                                <div class="feed-thread-msg-footer">
                                                                                                    {if !m_saved {
                                                                                                        view! {
                                                                                                            <button
                                                                                                                type="button"
                                                                                                                class="btn btn-ghost btn-compact"
                                                                                                                disabled=move || mutating.get()
                                                                                                                on:click=move |_| run_import_single_member(h_imp_inner.clone(), m_imp_inner.clone())
                                                                                                            >
                                                                                                                "Import this message"
                                                                                                            </button>
                                                                                                        }.into_any()
                                                                                                    } else if let Some(doc_id) = m_doc {
                                                                                                        view! {
                                                                                                            <span class="feed-thread-msg-status">
                                                                                                                {m_sp_inner.map(|sp| view! { <>"Imported in "<code>{sp}</code>" "</> })}
                                                                                                                <button type="button" class="inline-link" on:click=move |_| { let _ = on_open_doc.try_run(doc_id); }>
                                                                                                                    "Open document"
                                                                                                                </button>
                                                                                                            </span>
                                                                                                        }.into_any()
                                                                                                    } else {
                                                                                                        view! { <span class="u-hidden"></span> }.into_any()
                                                                                                    }}
                                                                                                </div>
                                                                                            </>
                                                                                        }.into_any()
                                                                                    } else {
                                                                                        view! { <span class="u-hidden"></span> }.into_any()
                                                                                    }}
                                                                                </div>
                                                                            }
                                                                        })}
                                                                    </section>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                    }.into_any();
                                                }

                                                let Some(prev) = email_preview.get() else {
                                                    return view! { <p class="hint">"Loading message body..."</p> }.into_any();
                                                };
                                                let has_details = !prev.folder.is_empty()
                                                    || prev.reply_to.is_some()
                                                    || prev.message_id.is_some();
                                                let date_display = prev
                                                    .date
                                                    .as_deref()
                                                    .or(hit_date_fallback.as_deref())
                                                    .map(format_email_date)
                                                    .unwrap_or_else(|| "Unknown".to_string());
                                                let total_atts = prev.attachments.len();
                                                view! {
                                                    <>
                                                        <div class="feed-flush-envelope" aria-label="Email headers">
                                                            <div class="feed-kv-row">
                                                                <span class="feed-kv-label">"From"</span>
                                                                <span class="feed-kv-val">{prev.from}</span>
                                                            </div>
                                                            {prev.to.map(|t| view! {
                                                                <div class="feed-kv-row">
                                                                    <span class="feed-kv-label">"To"</span>
                                                                    <span class="feed-kv-val feed-kv-muted">{t}</span>
                                                                </div>
                                                            })}
                                                            {prev.cc.map(|c| view! {
                                                                <div class="feed-kv-row">
                                                                    <span class="feed-kv-label">"Cc"</span>
                                                                    <span class="feed-kv-val feed-kv-muted">{c}</span>
                                                                </div>
                                                            })}
                                                            <div class="feed-kv-row">
                                                                <span class="feed-kv-label">"Date"</span>
                                                                <span class="feed-kv-val feed-kv-muted tabular">
                                                                    {format!("{date_display} \u{00B7} {hit_source_name}")}
                                                                </span>
                                                            </div>
                                                            {has_details.then(|| view! {
                                                                <details class="feed-envelope-details">
                                                                    <summary>"Details"</summary>
                                                                    <div class="feed-envelope-extra">
                                                                        {(!prev.folder.is_empty()).then(|| view! {
                                                                            <div class="feed-kv-row">
                                                                                <span class="feed-kv-label">"Folder"</span>
                                                                                <span class="feed-kv-val feed-kv-muted">{prev.folder}</span>
                                                                            </div>
                                                                        })}
                                                                        {prev.reply_to.map(|r| view! {
                                                                            <div class="feed-kv-row">
                                                                                <span class="feed-kv-label">"Reply-To"</span>
                                                                                <span class="feed-kv-val feed-kv-muted">{r}</span>
                                                                            </div>
                                                                        })}
                                                                        {prev.message_id.map(|mid| view! {
                                                                            <div class="feed-kv-row">
                                                                                <span class="feed-kv-label">"Message-ID"</span>
                                                                                <span class="feed-kv-val feed-kv-muted"><code>{mid}</code></span>
                                                                            </div>
                                                                        })}
                                                                    </div>
                                                                </details>
                                                            })}
                                                        </div>

                                                        <article class="reader-prose feed-reader-prose">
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
                                                            {prev.body_truncated.then(|| view! {
                                                                <p class="hint tabular">
                                                                    {format!("Preview truncated (total {} chars). Full body is saved on import.", prev.body_total_chars)}
                                                                </p>
                                                            })}
                                                        </article>

                                                        {(total_atts > 0).then(|| view! {
                                                            <section class="section-block" aria-label="Email attachments">
                                                                <div class="section-head">
                                                                    <h2>"Attachments"</h2>
                                                                    {(!is_already_saved).then(|| view! {
                                                                        <span class="section-head-state tabular">
                                                                            {move || format!("{} of {total_atts} selected", selected_attachments.get().len())}
                                                                        </span>
                                                                    })}
                                                                </div>
                                                                <div class="flush-list">
                                                                    {prev.attachments.into_iter().enumerate().map(|(idx, att)| {
                                                                        let importable = att.importable;
                                                                        let is_inline = att.is_inline;
                                                                        let mime = att.mime_type;
                                                                        let sz = format_bytes(att.size_bytes as u64);
                                                                        let fname = att.filename;
                                                                        let fname_aria = fname.clone();
                                                                        let can_toggle = importable && !is_already_saved;
                                                                        view! {
                                                                            <div
                                                                                class="flush-row feed-attach-row"
                                                                                class:feed-attach-row-unchecked=move || can_toggle && !selected_attachments.get().contains(&idx)
                                                                            >
                                                                                <div class="feed-attach-left">
                                                                                    {if !is_already_saved {
                                                                                        view! {
                                                                                            <button
                                                                                                type="button"
                                                                                                role="checkbox"
                                                                                                class="quiet-checkbox"
                                                                                                class:quiet-checkbox-checked=move || importable && selected_attachments.get().contains(&idx)
                                                                                                aria-checked=move || if importable && selected_attachments.get().contains(&idx) { "true" } else { "false" }
                                                                                                aria-label=format!("Include {fname_aria}")
                                                                                                disabled=move || !importable || mutating.get()
                                                                                                on:click=move |_| {
                                                                                                    set_selected_attachments.update(|set| {
                                                                                                        if !set.remove(&idx) {
                                                                                                            set.insert(idx);
                                                                                                        }
                                                                                                    });
                                                                                                }
                                                                                            >
                                                                                                <Show when=move || importable && selected_attachments.get().contains(&idx)>
                                                                                                    <Icon name=IconName::Check size=IconSize::Sm />
                                                                                                </Show>
                                                                                            </button>
                                                                                        }.into_any()
                                                                                    } else {
                                                                                        view! {
                                                                                            <span class="row-cue" aria-hidden="true">
                                                                                                <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                                            </span>
                                                                                        }.into_any()
                                                                                    }}
                                                                                    <div class="row-main">
                                                                                        <span class="row-title feed-attach-name">{fname}</span>
                                                                                        <span class="row-sub">
                                                                                            {move || if !importable {
                                                                                                "Skipped (unsupported type or exceeds size limit)".to_string()
                                                                                            } else if is_inline {
                                                                                                if selected_attachments.get().contains(&idx) {
                                                                                                    format!("{mime} (inline image)")
                                                                                                } else {
                                                                                                    "Inline image - skipped by default".to_string()
                                                                                                }
                                                                                            } else {
                                                                                                mime.clone()
                                                                                            }}
                                                                                        </span>
                                                                                    </div>
                                                                                </div>
                                                                                <span class="feed-attach-size tabular">{sz}</span>
                                                                            </div>
                                                                        }
                                                                    }).collect_view()}
                                                                </div>
                                                            </section>
                                                        })}
                                                    </>
                                                }.into_any()
                                            }}
                                        </div>
                                    </div>

                                    {move || (!is_desktop_rail.get()).then(|| {
                                        let hd = dock_dismiss.clone();
                                        let hr = dock_restore.clone();
                                        let split_view = dock_split(true);
                                        view! {
                                            <div class="mobile-triage-dock" role="region" aria-label="Email actions">
                                                {if is_already_saved {
                                                    view! {
                                                        <>
                                                            <span class="feed-reader-status-copy">
                                                                {if status == EmailImportStatusWire::Archived { "Archived" } else { "Imported" }}
                                                            </span>
                                                            {existing_doc.map(|doc_id| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-primary btn-sm"
                                                                    on:click=move |_| { let _ = on_open_doc.try_run(doc_id); }
                                                                >
                                                                    "Open document"
                                                                </button>
                                                            })}
                                                        </>
                                                    }.into_any()
                                                } else {
                                                    view! {
                                                        <>
                                                            <div class="mobile-triage-dock-left">
                                                                {(status == EmailImportStatusWire::New).then(|| view! {
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-sm"
                                                                        disabled=move || mutating.get()
                                                                        on:click=move |_| run_dismiss(hd.clone(), true)
                                                                    >
                                                                        "Skip"
                                                                    </button>
                                                                })}
                                                                {(status == EmailImportStatusWire::Dismissed).then(|| view! {
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-sm"
                                                                        disabled=move || mutating.get()
                                                                        on:click=move |_| run_undismiss(hr.clone(), true)
                                                                    >
                                                                        "Restore"
                                                                    </button>
                                                                })}
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    class:btn-active-subtle=move || customize_open.get()
                                                                    disabled=move || mutating.get()
                                                                    on:click=move |_| set_customize_open.update(|v| *v = !*v)
                                                                >
                                                                    "Link..."
                                                                </button>
                                                            </div>
                                                            <div class="mobile-triage-dock-right">
                                                                {split_view}
                                                            </div>
                                                        </>
                                                    }.into_any()
                                                }}
                                            </div>
                                        }
                                    })}
                                </>
                            }.into_any()
                        }}
                    </section>
                </div>

                {move || toast.get().map(|t| {
                    let undo_entries = t.undo_items.clone();
                    let open_doc = t.open_document_id;
                    let above_dock = selected_key.get().is_some() && !is_desktop_rail.get();
                    view! {
                        <div
                            class="feed-toast"
                            class:feed-toast-above-dock=above_dock
                            role="status"
                            aria-live="polite"
                        >
                            <span>{t.text}</span>
                            <div class="feed-toast-actions">
                                {(!undo_entries.is_empty()).then(|| {
                                    let u = undo_entries.clone();
                                    view! {
                                        <button
                                            type="button"
                                            class="feed-toast-btn"
                                            disabled=move || toast_undoing.get()
                                            on:click=move |_| {
                                                set_toast_undoing.set(true);
                                                run_undo_toast(u.clone());
                                                set_toast_undoing.set(false);
                                            }
                                        >
                                            {move || if toast_undoing.get() { "Undoing..." } else { "Undo" }}
                                        </button>
                                    }
                                })}
                                {open_doc.map(|doc_id| view! {
                                    <button
                                        type="button"
                                        class="feed-toast-btn"
                                        on:click=move |_| {
                                            set_toast(None);
                                            let _ = on_open_doc.try_run(doc_id);
                                        }
                                    >
                                        "Open"
                                    </button>
                                })}
                                <button
                                    type="button"
                                    class="feed-toast-close"
                                    aria-label="Dismiss"
                                    on:click=move |_| set_toast(None)
                                >
                                    <Icon name=IconName::Close size=IconSize::Sm />
                                </button>
                            </div>
                        </div>
                    }
                })}
            </Show>
        </div>
    }
}
