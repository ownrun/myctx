use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{DocumentUuid, ImapFolder, McpAuditReason, SourceUuid, SpaceName};
use myctx_wire::content::DocumentsQuery;
use myctx_wire::sources::{
    EmailFeedHitView, EmailFeedPayload, EmailImportPayload, EmailImportStatusWire,
    EmailPreviewPayload, EmailThreadImportPayload, EmailThreadMemberView, EmailTriagePayload,
    ImportEmailOutcomeView, ImportEmailStatusWire, PaperlessImportPayload, PaperlessPreviewPayload,
    PaperlessTriagePayload, SourceKindWire, ThreadMessageInput,
};

use super::model::{
    CustomImportInput, DEFAULT_PREVIEW_BODY_CHARS, FeedItemKey, FeedToast, FeedUndoEntry,
    MAX_THREAD_IMPORT_MESSAGES, apply_thread_import_result, build_custom_import_fields,
    chain_count, default_attachment_selection, dismiss_hit_on_server, email_preview_key,
    hit_doc_id, hit_key, is_email_chain, member_preview_key, next_triage_candidate,
    paperless_preview_key, recompute_thread_aggregate, resolve_cached_external_key,
};
use super::state::FeedState;
use crate::api::ApiClientError;
use crate::routes::{FeedStatusFilter, FlashMessage, LinkRelationPreset, is_auth_redirect_error};

impl FeedState {
    pub(super) fn mark_mutation_completed(self) {
        let _ = self.feed_mutation_rev.next_token();
        // Cancel any earlier in-flight feed read and clear its spinners so it cannot clobber the
        // mutated local state.
        let _ = self.feed_gen.next_token();
        let _ = self.set_loading.try_set(false);
        let _ = self.set_refreshing.try_set(false);
        let _ = self.set_loading_more.try_set(false);
    }

    pub(super) fn fetch_feed(self, refresh: bool, append: bool) {
        if self.sources.get_untracked().is_empty() {
            let _ = self.feed_gen.next_token();
            self.set_loading.set(false);
            self.set_refreshing.set(false);
            self.set_loading_more.set(false);
            self.set_all_messages.set(Vec::new());
            self.set_source_statuses.set(Vec::new());
            self.set_has_more.set(false);
            self.set_next_before.set(None);
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((seq, feed_gen_arc)) = self.feed_gen.next_token() else {
            return;
        };
        let Some((mut_rev_start, mut_rev_arc)) = self.feed_mutation_rev.current_token() else {
            return;
        };
        self.set_feed_error.set(None);
        if append {
            self.set_loading_more.set(true);
        } else if refresh {
            self.set_refreshing.set(true);
            self.set_email_cache.set(HashMap::new());
            self.set_paperless_cache.set(HashMap::new());
        } else {
            self.set_loading.set(true);
        }

        let src_id = self.selected_source_id.get_untracked();
        let folder = self.selected_folder.get_untracked();
        let kind = self.selected_kind.get_untracked();
        let q = self.route_query.get_untracked();
        let before = if append {
            self.next_before.get_untracked()
        } else {
            None
        };

        let payload = EmailFeedPayload {
            source_id: src_id,
            kind: if src_id.is_none() { kind } else { None },
            folder: if src_id.is_some() {
                ImapFolder::try_new(&folder).ok()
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
                let _ = self.set_loading.try_set(false);
                let _ = self.set_refreshing.try_set(false);
                let _ = self.set_loading_more.try_set(false);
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
                    let _ = self.set_source_statuses.try_set(data.sources);
                    let _ = self.set_next_before.try_set(data.next_before);
                    let _ = self.set_has_more.try_set(data.has_more);
                    if append {
                        let _ = self.set_all_messages.try_update(|existing| {
                            let seen: HashSet<FeedItemKey> = existing.iter().map(hit_key).collect();
                            data.messages.into_iter().for_each(|msg| {
                                if !seen.contains(&hit_key(&msg)) {
                                    existing.push(msg);
                                }
                            });
                        });
                    } else {
                        let still_selected = self
                            .selected_key
                            .get_untracked()
                            .is_some_and(|sel| data.messages.iter().any(|m| hit_key(m) == sel));
                        let _ = self.set_all_messages.try_set(data.messages);
                        if !still_selected {
                            self.clear_preview();
                        }
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_feed_error.try_set(Some(err.message));
                    }
                }
            }
        });
    }

    pub(super) fn load_thread_member_preview(
        self,
        source_id: SourceUuid,
        member: EmailThreadMemberView,
    ) {
        let m_key = member_preview_key(source_id, &member);
        if let Some(cached) = self.email_cache.get_untracked().get(&m_key).cloned() {
            self.set_thread_previews.update(|m| {
                m.insert(m_key, cached);
            });
            return;
        }
        if self.thread_loading.get_untracked().contains(&m_key) {
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((expected_seq, preview_gen_arc)) = self.preview_gen.current_token() else {
            return;
        };
        let Ok(folder) = ImapFolder::try_new(&member.folder) else {
            self.set_thread_errors.update(|m| {
                m.insert(m_key, "Missing IMAP folder on feed item.".to_string());
            });
            return;
        };
        self.set_thread_loading.update(|s| {
            s.insert(m_key.clone());
        });
        self.set_thread_errors.update(|m| {
            m.remove(&m_key);
        });
        let req = EmailPreviewPayload {
            folder,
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
            let _ = self.set_thread_loading.try_update(|s| {
                s.remove(&m_key);
            });
            match res {
                Ok(out) => {
                    let _ = self.set_email_cache.try_update(|c| {
                        c.insert(m_key.clone(), out.clone());
                    });
                    let _ = self.set_thread_previews.try_update(|m| {
                        m.insert(m_key, out);
                    });
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_thread_errors.try_update(|m| {
                            m.insert(m_key, err.message);
                        });
                    }
                }
            }
        });
    }

    pub(super) fn select_hit(self, hit: EmailFeedHitView) {
        let key = hit_key(&hit);
        let Some((seq, preview_gen_arc)) = self.preview_gen.next_token() else {
            return;
        };
        self.set_selected_key.set(Some(key.clone()));
        self.set_email_preview.set(None);
        self.set_paperless_preview.set(None);
        self.set_paperless_save_pdf.set(false);
        self.set_selected_attachments.set(HashSet::new());
        self.set_preview_error.set(None);
        self.set_action_error.set(None);
        self.set_customize_open
            .set(self.route_link_id.get_untracked().is_some());
        self.set_import_title.set(hit.subject.clone());
        self.set_import_tags.set(String::new());
        self.set_expanded_members.set(HashSet::new());
        self.set_thread_previews.set(HashMap::new());
        self.set_thread_loading.set(HashSet::new());
        self.set_thread_errors.set(HashMap::new());

        if hit.kind == SourceKindWire::Paperless {
            if let Some(cached) = self.paperless_cache.get_untracked().get(&key).cloned() {
                self.set_paperless_save_pdf.set(cached.default_save_pdf);
                self.set_paperless_preview.set(Some(cached));
                self.set_preview_loading.set(false);
                return;
            }
            let Some(client) = self.api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = self.alive.token() else {
                return;
            };
            let Some(doc_id) = hit_doc_id(&hit) else {
                self.set_preview_loading.set(false);
                self.set_preview_error.set(Some(
                    "Missing Paperless document ID on feed item.".to_string(),
                ));
                return;
            };
            self.set_preview_loading.set(true);
            let req = PaperlessPreviewPayload {
                doc_id,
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
                let _ = self.set_preview_loading.try_set(false);
                match res {
                    Ok(out) => {
                        let _ = self.set_paperless_save_pdf.try_set(out.default_save_pdf);
                        let _ = self.set_paperless_cache.try_update(|c| {
                            c.insert(key, out.clone());
                        });
                        let _ = self.set_paperless_preview.try_set(Some(out));
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            let _ = self.on_auth_err.try_run(err);
                        } else {
                            let _ = self.set_preview_error.try_set(Some(err.message));
                        }
                    }
                }
            });
            return;
        }

        if is_email_chain(&hit) {
            self.set_preview_loading.set(false);
            let has_query = self
                .route_query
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
                self.set_expanded_members.update(|s| {
                    s.insert(m_key);
                });
                self.load_thread_member_preview(hit.source_id, member);
            });
            return;
        }

        if let Some(cached) = self.email_cache.get_untracked().get(&key).cloned() {
            self.set_selected_attachments
                .set(default_attachment_selection(&cached.attachments));
            self.set_email_preview.set(Some(cached));
            self.set_preview_loading.set(false);
            return;
        }

        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let (Some(uid), Some(uidvalidity)) = (hit.uid, hit.uidvalidity) else {
            self.set_preview_loading.set(false);
            self.set_preview_error
                .set(Some("Missing IMAP message UID on feed item.".to_string()));
            return;
        };
        let Ok(folder) = ImapFolder::try_new(&hit.folder) else {
            self.set_preview_loading.set(false);
            self.set_preview_error
                .set(Some("Missing IMAP folder on feed item.".to_string()));
            return;
        };
        self.set_preview_loading.set(true);
        let req = EmailPreviewPayload {
            folder,
            uid,
            uidvalidity,
            max_body_chars: Some(DEFAULT_PREVIEW_BODY_CHARS),
        };
        let source_id = hit.source_id;
        spawn_local(async move {
            let res = client.preview_source_email(source_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) || preview_gen_arc.load(Ordering::Acquire) != seq
            {
                return;
            }
            let _ = self.set_preview_loading.try_set(false);
            match res {
                Ok(out) => {
                    let _ = self
                        .set_selected_attachments
                        .try_set(default_attachment_selection(&out.attachments));
                    let _ = self.set_email_cache.try_update(|c| {
                        c.insert(key, out.clone());
                    });
                    let _ = self.set_email_preview.try_set(Some(out));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_preview_error.try_set(Some(err.message));
                    }
                }
            }
        });
    }

    fn update_hit_status(
        self,
        key: &FeedItemKey,
        next_status: EmailImportStatusWire,
        existing_doc: Option<DocumentUuid>,
        existing_space: Option<SpaceName>,
    ) {
        let key_owned = key.clone();
        let _ = self.set_all_messages.try_update(|list| {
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
    }

    fn update_thread_import(
        self,
        key: &FeedItemKey,
        covered: &HashSet<FeedItemKey>,
        next_status: EmailImportStatusWire,
        doc_id: DocumentUuid,
        space: &SpaceName,
    ) {
        let key_owned = key.clone();
        let _ = self.set_all_messages.try_update(|list| {
            list.iter_mut().for_each(|msg| {
                if hit_key(msg) == key_owned {
                    apply_thread_import_result(msg, covered, next_status, doc_id, space);
                }
            });
        });
    }

    fn update_member_status(
        self,
        parent_key: &FeedItemKey,
        m_key: &FeedItemKey,
        next_status: EmailImportStatusWire,
        existing_doc: Option<DocumentUuid>,
        existing_space: Option<SpaceName>,
    ) {
        let parent_owned = parent_key.clone();
        let member_owned = m_key.clone();
        let _ = self.set_all_messages.try_update(|list| {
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
    }

    pub(super) fn run_import(
        self,
        hit: EmailFeedHitView,
        use_custom: bool,
        use_preview_opts: bool,
    ) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let key = hit_key(&hit);
        let active_email_prev = self
            .email_preview
            .get_untracked()
            .filter(|p| email_preview_key(p) == key);
        let active_pl_prev = self
            .paperless_preview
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
        let target_space = self.import_space.get_untracked();
        let custom_title_val = self.import_title.get_untracked();
        let custom_tags_val = self.import_tags.get_untracked();
        let link_relation = self.link_relation.get_untracked();
        let link_note_val = self.link_note.get_untracked();
        let custom = match build_custom_import_fields(&CustomImportInput {
            target_space,
            base_title: &base_title,
            use_custom,
            custom_title_raw: &custom_title_val,
            custom_tags_csv: &custom_tags_val,
            link_to_id: self.link_target_id.get_untracked(),
            link_relation,
            link_note_raw: &link_note_val,
        }) {
            Ok(c) => c,
            Err(err) => {
                self.set_action_error.set(Some(err.to_string()));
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
                let mut v: Vec<usize> = self
                    .selected_attachments
                    .get_untracked()
                    .into_iter()
                    .collect();
                v.sort_unstable();
                Some(v)
            } else {
                None
            };
        let pl_save_pdf = if use_preview_opts && is_paperless && active_pl_prev.is_some() {
            Some(self.paperless_save_pdf.get_untracked())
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
            if use_preview_opts && self.selected_key.get_untracked().as_ref() == Some(&key) {
                next_triage_candidate(&self.visible_messages.get_untracked(), &key)
            } else {
                None
            };

        self.set_action_error.set(None);
        if use_preview_opts {
            self.set_mutating.set(true);
        } else {
            self.set_row_busy_key.set(Some(key.clone()));
        }

        spawn_local(async move {
            let res: Result<ImportEmailOutcomeView, ApiClientError> = if is_paperless {
                match hit_doc_id(&hit) {
                    Some(doc_id) => {
                        let req = PaperlessImportPayload {
                            doc_id,
                            space: custom.space,
                            title: custom.title,
                            tags: custom.tags,
                            save_pdf: pl_save_pdf,
                            link_to_id: custom.link_to_id,
                            link_relation: custom.link_relation,
                            link_note: custom.link_note,
                            reason: McpAuditReason::try_new(
                                "Selective Paperless import via web console",
                            )
                            .ok(),
                        };
                        client.import_paperless(hit.source_id, &req).await
                    }
                    None => Err(ApiClientError::local(
                        "Missing Paperless document ID on feed item.",
                    )),
                }
            } else if is_chain {
                let messages: Result<Vec<ThreadMessageInput>, _> = hit
                    .thread_messages
                    .iter()
                    .take(MAX_THREAD_IMPORT_MESSAGES)
                    .map(|m| {
                        Ok::<_, myctx_types::ImapFolderError>(ThreadMessageInput {
                            folder: ImapFolder::try_new(&m.folder)?,
                            uid: m.uid,
                            uidvalidity: m.uidvalidity,
                        })
                    })
                    .collect();
                match messages {
                    Ok(messages) => {
                        let req = EmailThreadImportPayload {
                            messages,
                            space: custom.space,
                            title: custom.title,
                            tags: custom.tags,
                            save_attachments: Some(true),
                            link_to_id: custom.link_to_id,
                            link_relation: custom.link_relation,
                            link_note: custom.link_note,
                            reason: McpAuditReason::try_new("Email chain import via web console")
                                .ok(),
                        };
                        client.import_source_email_thread(hit.source_id, &req).await
                    }
                    Err(_) => Err(ApiClientError::local(
                        "Missing IMAP folder on thread message.",
                    )),
                }
            } else {
                match (
                    ImapFolder::try_new(&hit.folder).ok(),
                    hit.uid,
                    hit.uidvalidity,
                ) {
                    (Some(folder), Some(uid), Some(uidvalidity)) => {
                        let save_attachments = match &selected_att {
                            Some(v) => Some(!v.is_empty()),
                            None => Some(true),
                        };
                        let req = EmailImportPayload {
                            folder,
                            uid,
                            uidvalidity,
                            space: custom.space,
                            title: custom.title,
                            tags: custom.tags,
                            save_attachments,
                            attachment_indices: selected_att,
                            link_to_id: custom.link_to_id,
                            link_relation: custom.link_relation,
                            link_note: custom.link_note,
                            reason: McpAuditReason::try_new(
                                "Selective email import via web console",
                            )
                            .ok(),
                        };
                        client.import_source_email(hit.source_id, &req).await
                    }
                    _ => Err(ApiClientError::local(
                        "Missing IMAP message UID on feed item.",
                    )),
                }
            };

            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = self.set_mutating.try_set(false);
            let _ = self.set_row_busy_key.try_set(None);
            match res {
                Ok(out) => {
                    self.mark_mutation_completed();
                    let next_status = if out.outcome == ImportEmailStatusWire::ArchivedSkip {
                        EmailImportStatusWire::Archived
                    } else {
                        EmailImportStatusWire::Imported
                    };
                    if is_chain {
                        self.update_thread_import(
                            &key,
                            &covered_thread_keys,
                            next_status,
                            out.document_id,
                            &out.space,
                        );
                    } else {
                        self.update_hit_status(
                            &key,
                            next_status,
                            Some(out.document_id),
                            Some(out.space.clone()),
                        );
                    }
                    let _ = self.on_imported_doc.try_run(());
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
                    self.set_toast(Some(FeedToast {
                        text: label,
                        undo_items: Vec::new(),
                        open_document_id: Some(out.document_id),
                    }));
                    let _ = self.set_customize_open.try_set(false);
                    if use_preview_opts
                        && self.selected_key.get_untracked().as_ref() == Some(&key)
                        && !matches!(
                            self.status_filter.get_untracked(),
                            FeedStatusFilter::All | FeedStatusFilter::Imported
                        )
                    {
                        if let Some(next_hit) = next_after_triage {
                            self.select_hit(next_hit);
                        } else {
                            self.clear_preview();
                        }
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else if use_preview_opts {
                        let _ = self.set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = self.set_feed_error.try_set(Some(err.message));
                    }
                }
            }
        });
    }

    pub(super) fn run_import_single_member(
        self,
        hit: EmailFeedHitView,
        member: EmailThreadMemberView,
    ) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let p_key = hit_key(&hit);
        let m_key = member_preview_key(hit.source_id, &member);
        let space = Some(self.import_space.get_untracked());
        let active_link = self.link_target_id.get_untracked();
        let Ok(folder) = ImapFolder::try_new(&member.folder) else {
            self.set_action_error
                .set(Some("Missing IMAP folder on feed item.".to_string()));
            return;
        };
        let req = EmailImportPayload {
            folder,
            uid: member.uid,
            uidvalidity: member.uidvalidity,
            space,
            title: None,
            tags: Vec::new(),
            save_attachments: Some(true),
            attachment_indices: None,
            link_to_id: active_link,
            link_relation: active_link
                .and_then(|_| LinkRelationPreset::EvidenceFor.to_link_relation().ok()),
            link_note: None,
            reason: McpAuditReason::try_new(
                "Single message import from email chain via web console",
            )
            .ok(),
        };
        self.set_mutating.set(true);
        self.set_action_error.set(None);
        spawn_local(async move {
            let res = client.import_source_email(hit.source_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = self.set_mutating.try_set(false);
            match res {
                Ok(out) => {
                    self.mark_mutation_completed();
                    let next_status = if out.outcome == ImportEmailStatusWire::ArchivedSkip {
                        EmailImportStatusWire::Archived
                    } else {
                        EmailImportStatusWire::Imported
                    };
                    self.update_member_status(
                        &p_key,
                        &m_key,
                        next_status,
                        Some(out.document_id),
                        Some(out.space.clone()),
                    );
                    let _ = self.on_imported_doc.try_run(());
                    let single_label = match out.outcome {
                        ImportEmailStatusWire::Created => {
                            format!("Imported message into {}", out.space)
                        }
                        ImportEmailStatusWire::Existing => format!("Already in {}", out.space),
                        ImportEmailStatusWire::ArchivedSkip => {
                            format!("Previously archived in {}", out.space)
                        }
                    };
                    self.set_toast(Some(FeedToast {
                        text: single_label,
                        undo_items: Vec::new(),
                        open_document_id: Some(out.document_id),
                    }));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_action_error.try_set(Some(err.message));
                    }
                }
            }
        });
    }

    pub(super) fn run_dismiss(self, hit: EmailFeedHitView, from_preview: bool) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let key = hit_key(&hit);
        let active_prev = self.email_preview.get_untracked();
        let cache_snapshot = self.email_cache.get_untracked();
        let next_after_skip =
            if from_preview && self.selected_key.get_untracked().as_ref() == Some(&key) {
                next_triage_candidate(&self.visible_messages.get_untracked(), &key)
            } else {
                None
            };
        if from_preview {
            self.set_mutating.set(true);
            self.set_action_error.set(None);
        } else {
            self.set_row_busy_key.set(Some(key.clone()));
            self.set_feed_error.set(None);
        }

        spawn_local(async move {
            let out =
                dismiss_hit_on_server(&client, &hit, active_prev.as_ref(), &cache_snapshot).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = self.set_mutating.try_set(false);
            let _ = self.set_row_busy_key.try_set(None);

            out.fetched_previews.into_iter().for_each(|(k, prev)| {
                let _ = self.set_email_cache.try_update(|c| {
                    c.insert(k, prev);
                });
            });
            let mut mutated = false;
            if let Some(st) = out.whole_hit_status {
                self.update_hit_status(&key, st, None, None);
                mutated = true;
            }
            out.member_updates.into_iter().for_each(|(mk, st)| {
                self.update_member_status(&key, &mk, st, None, None);
                mutated = true;
            });
            if mutated {
                self.mark_mutation_completed();
            }

            if let Some(err) = out.error {
                if is_auth_redirect_error(&err) {
                    let _ = self.on_auth_err.try_run(err);
                    return;
                }
                if !out.undo_entries.is_empty() {
                    self.set_toast(Some(FeedToast {
                        text: format!("Partially skipped; failed: {}", err.message),
                        undo_items: out.undo_entries,
                        open_document_id: None,
                    }));
                } else if from_preview {
                    let _ = self.set_action_error.try_set(Some(err.message));
                } else {
                    let _ = self.set_feed_error.try_set(Some(err.message));
                }
            } else if !out.undo_entries.is_empty() {
                let skip_text = if hit.kind == SourceKindWire::Paperless {
                    "Skipped document".to_string()
                } else if is_email_chain(&hit) {
                    format!("Skipped chain ({} messages)", chain_count(&hit))
                } else {
                    "Skipped message".to_string()
                };
                self.set_toast(Some(FeedToast {
                    text: skip_text,
                    undo_items: out.undo_entries,
                    open_document_id: None,
                }));
                if from_preview
                    && self.selected_key.get_untracked().as_ref() == Some(&key)
                    && !matches!(
                        self.status_filter.get_untracked(),
                        FeedStatusFilter::All | FeedStatusFilter::Dismissed
                    )
                {
                    if let Some(next_hit) = next_after_skip {
                        self.select_hit(next_hit);
                    } else {
                        self.clear_preview();
                    }
                }
            }
        });
    }

    pub(super) fn run_undismiss(self, hit: EmailFeedHitView, from_preview: bool) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let key = hit_key(&hit);
        let active_prev = self.email_preview.get_untracked();
        let cache_snapshot = self.email_cache.get_untracked();
        let next_after_restore =
            if from_preview && self.selected_key.get_untracked().as_ref() == Some(&key) {
                next_triage_candidate(&self.visible_messages.get_untracked(), &key)
            } else {
                None
            };
        if from_preview {
            self.set_mutating.set(true);
            self.set_action_error.set(None);
        } else {
            self.set_row_busy_key.set(Some(key.clone()));
            self.set_feed_error.set(None);
        }

        spawn_local(async move {
            let mut mutated = false;
            let result: Result<(), ApiClientError> = if hit.kind == SourceKindWire::Paperless {
                match hit_doc_id(&hit) {
                    Some(doc_id) => client
                        .undismiss_paperless(hit.source_id, &PaperlessTriagePayload { doc_id })
                        .await
                        .map(|resp| {
                            self.update_hit_status(&key, resp.import_status, None, None);
                            mutated = true;
                        }),
                    None => Err(ApiClientError::local(
                        "Missing Paperless document ID on feed item.",
                    )),
                }
            } else if is_email_chain(&hit) && hit.thread_messages.len() >= 2 {
                let mut err_out = None;
                for m in &hit.thread_messages {
                    if m.import_status != EmailImportStatusWire::Dismissed {
                        continue;
                    }
                    let m_key = member_preview_key(hit.source_id, m);
                    let ext_key = match m.external_key.clone() {
                        Some(k) => k,
                        None => match cache_snapshot.get(&m_key).map(|p| p.external_key.clone()) {
                            Some(k) => k,
                            None => {
                                let Ok(folder) = ImapFolder::try_new(&m.folder) else {
                                    err_out = Some(ApiClientError::local(
                                        "Missing IMAP folder on feed item.",
                                    ));
                                    break;
                                };
                                let prev_req = EmailPreviewPayload {
                                    folder,
                                    uid: m.uid,
                                    uidvalidity: m.uidvalidity,
                                    max_body_chars: Some(256),
                                };
                                match client.preview_source_email(hit.source_id, &prev_req).await {
                                    Ok(prev) => {
                                        let k = prev.external_key.clone();
                                        let _ = self.set_email_cache.try_update(|c| {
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
                            self.update_member_status(&key, &m_key, resp.import_status, None, None);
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
                    None => match (
                        ImapFolder::try_new(&hit.folder).ok(),
                        hit.uid,
                        hit.uidvalidity,
                    ) {
                        (Some(folder), Some(uid), Some(uidvalidity)) => {
                            let prev_req = EmailPreviewPayload {
                                folder,
                                uid,
                                uidvalidity,
                                max_body_chars: Some(256),
                            };
                            client
                                .preview_source_email(hit.source_id, &prev_req)
                                .await
                                .map(|prev| {
                                    let k = prev.external_key.clone();
                                    let _ = self.set_email_cache.try_update(|c| {
                                        c.insert(key.clone(), prev);
                                    });
                                    k
                                })
                        }
                        _ => Err(ApiClientError::local(
                            "Missing IMAP message UID on feed item.",
                        )),
                    },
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
                            self.update_hit_status(&key, resp.import_status, None, None);
                            mutated = true;
                        }),
                    Err(err) => Err(err),
                }
            };

            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = self.set_mutating.try_set(false);
            let _ = self.set_row_busy_key.try_set(None);
            if mutated {
                self.mark_mutation_completed();
            }
            match result {
                Ok(()) => {
                    let _ = self.on_flash.try_run(FlashMessage::ok("Restored to New."));
                    if from_preview
                        && self.selected_key.get_untracked().as_ref() == Some(&key)
                        && !matches!(
                            self.status_filter.get_untracked(),
                            FeedStatusFilter::All | FeedStatusFilter::New
                        )
                    {
                        if let Some(next_hit) = next_after_restore {
                            self.select_hit(next_hit);
                        } else {
                            self.clear_preview();
                        }
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else if from_preview {
                        let _ = self.set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = self.set_feed_error.try_set(Some(err.message));
                    }
                }
            }
        });
    }

    pub(super) fn run_undo_toast(self, entries: Vec<FeedUndoEntry>) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        self.set_toast(None);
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
                                self.update_hit_status(&hit_key, resp.import_status, None, None);
                                restored += 1;
                            }
                            Err(err) => {
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                if is_auth_redirect_error(&err) {
                                    let _ = self.on_auth_err.try_run(err);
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
                                    self.update_member_status(
                                        &hit_key,
                                        &mk,
                                        resp.import_status,
                                        None,
                                        None,
                                    );
                                } else {
                                    self.update_hit_status(
                                        &hit_key,
                                        resp.import_status,
                                        None,
                                        None,
                                    );
                                }
                                restored += 1;
                            }
                            Err(err) => {
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                if is_auth_redirect_error(&err) {
                                    let _ = self.on_auth_err.try_run(err);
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
                self.mark_mutation_completed();
            }
            if failed == 0 && restored > 0 {
                let _ = self.on_flash.try_run(FlashMessage::ok("Undid skip."));
            } else if restored > 0 {
                let _ = self.on_flash.try_run(FlashMessage::err(format!(
                    "Restored {restored} item(s); {failed} failed."
                )));
            } else if let Some(msg) = first_err {
                let _ = self
                    .on_flash
                    .try_run(FlashMessage::err(format!("Could not undo skip: {msg}")));
            }
        });
    }

    pub(super) fn run_batch_action(self, import_action: bool) {
        if self.batch_busy.get_untracked() {
            return;
        }
        let hits = self.selected_visible_hits.get_untracked();
        if hits.is_empty() {
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let target_sp = Some(self.import_space.get_untracked());
        let active_link = self.link_target_id.get_untracked();
        let active_prev = self.email_preview.get_untracked();
        let cache_snapshot = self.email_cache.get_untracked();

        let total_hits = hits.len();
        self.set_batch_busy.set(true);
        self.set_batch_progress.set(format!(
            "{} 0 of {total_hits}...",
            if import_action {
                "Importing"
            } else {
                "Skipping"
            }
        ));
        self.set_feed_error.set(None);
        spawn_local(async move {
            let mut done = 0usize;
            let mut failed = 0usize;
            let mut all_undo = Vec::new();
            for (idx, hit) in hits.into_iter().enumerate() {
                let _ = self.set_batch_progress.try_set(format!(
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
                    let link_relation = active_link
                        .and_then(|_| LinkRelationPreset::EvidenceFor.to_link_relation().ok());
                    let res = if hit.kind == SourceKindWire::Paperless {
                        let Some(doc_id) = hit_doc_id(&hit) else {
                            failed += 1;
                            continue;
                        };
                        client
                            .import_paperless(
                                hit.source_id,
                                &PaperlessImportPayload {
                                    doc_id,
                                    space: target_sp.clone(),
                                    title: None,
                                    tags: Vec::new(),
                                    save_pdf: None,
                                    link_to_id: active_link,
                                    link_relation,
                                    link_note: None,
                                    reason: McpAuditReason::try_new(
                                        "Batch Paperless import via web console",
                                    )
                                    .ok(),
                                },
                            )
                            .await
                    } else if is_chain {
                        let Ok(messages) = hit
                            .thread_messages
                            .iter()
                            .take(MAX_THREAD_IMPORT_MESSAGES)
                            .map(|m| {
                                Ok::<_, myctx_types::ImapFolderError>(ThreadMessageInput {
                                    folder: ImapFolder::try_new(&m.folder)?,
                                    uid: m.uid,
                                    uidvalidity: m.uidvalidity,
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()
                        else {
                            failed += 1;
                            continue;
                        };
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
                                    link_relation,
                                    link_note: None,
                                    reason: McpAuditReason::try_new(
                                        "Batch email chain import via web console",
                                    )
                                    .ok(),
                                },
                            )
                            .await
                    } else {
                        let (Ok(folder), Some(uid), Some(uidvalidity)) =
                            (ImapFolder::try_new(&hit.folder), hit.uid, hit.uidvalidity)
                        else {
                            failed += 1;
                            continue;
                        };
                        client
                            .import_source_email(
                                hit.source_id,
                                &EmailImportPayload {
                                    folder,
                                    uid,
                                    uidvalidity,
                                    space: target_sp.clone(),
                                    title: None,
                                    tags: Vec::new(),
                                    save_attachments: Some(true),
                                    attachment_indices: None,
                                    link_to_id: active_link,
                                    link_relation,
                                    link_note: None,
                                    reason: McpAuditReason::try_new(
                                        "Batch email import via web console",
                                    )
                                    .ok(),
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
                                self.update_thread_import(
                                    &key,
                                    &covered_keys,
                                    st,
                                    out.document_id,
                                    &out.space,
                                );
                            } else {
                                self.update_hit_status(
                                    &key,
                                    st,
                                    Some(out.document_id),
                                    Some(out.space),
                                );
                            }
                        }
                        Err(err) => {
                            if is_auth_redirect_error(&err) {
                                let _ = self.set_batch_busy.try_set(false);
                                let _ = self.on_auth_err.try_run(err);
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
                        let _ = self.set_email_cache.try_update(|c| {
                            c.insert(k, prev);
                        });
                    });
                    let mut hit_mutated = false;
                    if let Some(st) = out.whole_hit_status {
                        self.update_hit_status(&key, st, None, None);
                        hit_mutated = true;
                    }
                    out.member_updates.into_iter().for_each(|(mk, st)| {
                        self.update_member_status(&key, &mk, st, None, None);
                        hit_mutated = true;
                    });
                    all_undo.extend(out.undo_entries);
                    if let Some(err) = out.error {
                        if is_auth_redirect_error(&err) {
                            let _ = self.set_batch_busy.try_set(false);
                            let _ = self.on_auth_err.try_run(err);
                            return;
                        }
                        failed += 1;
                    } else if hit_mutated {
                        done += 1;
                    }
                }
            }
            if done > 0 {
                self.mark_mutation_completed();
            }
            let _ = self.set_batch_busy.try_set(false);
            let _ = self.set_batch_progress.try_set(String::new());
            let _ = self.set_batch_keys.try_set(HashSet::new());
            let _ = self.set_select_mode.try_set(false);
            if import_action && done > 0 {
                let _ = self.on_imported_doc.try_run(());
            }
            let verb = if import_action { "Imported" } else { "Skipped" };
            let msg = if failed > 0 {
                format!("{verb} {done} item(s); {failed} failed.")
            } else {
                format!("{verb} {done} item(s).")
            };
            if !import_action && !all_undo.is_empty() {
                self.set_toast(Some(FeedToast {
                    text: msg,
                    undo_items: all_undo,
                    open_document_id: None,
                }));
            } else {
                let flash = if failed > 0 {
                    FlashMessage::err(msg)
                } else {
                    FlashMessage::ok(msg)
                };
                let _ = self.on_flash.try_run(flash);
            }
        });
    }

    pub(super) fn run_doc_search(self, q: String) {
        let trimmed = q.trim().to_string();
        if trimmed.is_empty() {
            self.doc_search_gen.bump();
            self.set_doc_search_results.set(Vec::new());
            self.set_doc_search_loading.set(false);
            self.set_doc_search_error.set(None);
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((seq, doc_gen_arc)) = self.doc_search_gen.next_token() else {
            return;
        };
        self.set_doc_search_loading.set(true);
        self.set_doc_search_error.set(None);
        spawn_local(async move {
            let query = DocumentsQuery {
                q: Some(trimmed),
                limit: Some(8),
                ..DocumentsQuery::default()
            };
            let res = client.documents(&query).await;
            if !alive_tok.load(Ordering::Acquire) || doc_gen_arc.load(Ordering::Acquire) != seq {
                return;
            }
            let _ = self.set_doc_search_loading.try_set(false);
            match res {
                Ok(page) => {
                    let _ = self.set_doc_search_error.try_set(None);
                    let _ = self.set_doc_search_results.try_set(page.documents);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_doc_search_results.try_set(Vec::new());
                        let _ = self.set_doc_search_error.try_set(Some(err.message));
                    }
                }
            }
        });
    }
}
