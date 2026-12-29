use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::plugins::{
    EmailFeedHitView, EmailImportStatusWire, EmailThreadMemberView, ImportEmailStatusWire,
    ItemImportPayload, ItemPreviewPayload, ItemPreviewView, ItemSearchPayload, ItemsPayload,
    PluginKindWire,
};
use myctx_types::{ImapFolder, PluginItem, RecordUuid, SpaceName};

use super::model::{
    CustomImportFields, CustomImportInput, DEFAULT_PREVIEW_BODY_CHARS, FeedToast, apply_statuses,
    apply_thread_import_result, build_custom_import_fields, chain_count,
    default_attachment_selection, has_new, is_email_chain, items_to_import, items_with_status,
    left_out_note, mails, merge_plugin_statuses, next_triage_candidate, recompute_thread_aggregate,
    same_mails,
};
use super::state::FeedState;
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::{FeedStatusFilter, FlashMessage, LinkRelationPreset, is_auth_redirect_error};

impl FeedState {
    pub(super) fn mark_mutation_completed(self) {
        let _ = self.feed_mutation_rev.next_token();
        // Cancel any earlier in-flight feed read and clear its spinners so it cannot clobber the
        // mutated local state.
        let _ = self.feed_gen.next_token();
        let refreshing = self.refreshing.try_get_untracked() == Some(true);
        let first_page = refreshing || self.loading.try_get_untracked() == Some(true);
        let _ = self.set_loading.try_set(false);
        let _ = self.set_refreshing.try_set(false);
        let _ = self.set_loading_more.try_set(false);
        if first_page {
            // The list still has the rows of the search before, and no next page.
            self.fetch_feed(refreshing, false);
        }
    }

    pub(super) fn fetch_feed(self, refresh: bool, append: bool) {
        let cursor = self.next_cursor.get_untracked().filter(|_| append);
        if append && cursor.is_none() {
            return;
        }
        if self.plugins.get_untracked().is_empty() {
            let _ = self.feed_gen.next_token();
            self.set_loading.set(false);
            self.set_refreshing.set(false);
            self.set_loading_more.set(false);
            self.set_all_messages.set(Vec::new());
            self.set_plugin_statuses.set(Vec::new());
            self.set_next_cursor.set(None);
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
        if !append {
            // The selected rows and the next page belong to the old search.
            self.set_batch_keys.set(HashSet::new());
            self.set_next_cursor.set(None);
        }
        if append {
            self.set_loading_more.set(true);
        } else if refresh {
            self.set_refreshing.set(true);
            self.set_preview_cache.set(HashMap::new());
        } else {
            self.set_loading.set(true);
        }

        let src_id = self.selected_plugin_id.get_untracked();
        let folder = self.selected_folder.get_untracked();
        let kind = self.selected_kind.get_untracked();
        let q = self.route_query.get_untracked();

        let payload = ItemSearchPayload {
            plugin_id: src_id,
            kind: if src_id.is_none() { kind } else { None },
            folder: if src_id.is_some() {
                ImapFolder::try_new(&folder).ok()
            } else {
                None
            },
            query: q.filter(|s| !s.trim().is_empty()),
            cursor,
            limit: Some(30),
            refresh,
            ..ItemSearchPayload::default()
        };

        spawn_local(async move {
            let res = client.search_plugin_items(&payload).await;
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
            // Ask again if a mutation succeeded while this feed request was in flight.
            if mut_rev_arc.load(Ordering::Acquire) != mut_rev_start {
                self.fetch_feed(refresh, append);
                return;
            }
            match res {
                Ok(data) => {
                    let _ = self.set_next_cursor.try_set(data.next_cursor);
                    if append {
                        let _ = self
                            .set_plugin_statuses
                            .try_update(|known| merge_plugin_statuses(known, data.plugins));
                        let _ = self.set_all_messages.try_update(|existing| {
                            let seen: HashSet<PluginItem> =
                                existing.iter().map(|m| m.item.clone()).collect();
                            let more = data.messages.into_iter();
                            existing.extend(more.filter(|m| !seen.contains(&m.item)));
                            // Each plugin goes on from its own place, so the next page can have newer items.
                            existing.sort_by_key(|m| std::cmp::Reverse(m.date));
                        });
                    } else {
                        let _ = self.set_plugin_statuses.try_set(data.plugins);
                        let still_selected = self.selected_key.get_untracked().is_some_and(|sel| {
                            let shown = self.selected_hit.get_untracked();
                            data.messages.iter().any(|new| {
                                new.item == sel
                                    && shown.as_ref().is_none_or(|old| same_mails(old, new))
                            })
                        });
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

    pub(super) fn load_thread_member_preview(self, m_key: PluginItem) {
        if let Some(ItemPreviewView::Imap(cached)) =
            self.preview_cache.get_untracked().get(&m_key).cloned()
        {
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
        self.set_thread_loading.update(|s| {
            s.insert(m_key.clone());
        });
        self.set_thread_errors.update(|m| {
            m.remove(&m_key);
        });
        let req = ItemPreviewPayload {
            item: m_key.clone(),
            max_body_chars: Some(DEFAULT_PREVIEW_BODY_CHARS),
        };
        spawn_local(async move {
            let res = client.preview_plugin_item(&req).await;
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
                    let _ = self.set_preview_cache.try_update(|c| {
                        c.insert(m_key.clone(), out.clone());
                    });
                    if let ItemPreviewView::Imap(mail) = out {
                        let _ = self.set_thread_previews.try_update(|m| {
                            m.insert(m_key, mail);
                        });
                    }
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

    fn show_preview(self, preview: ItemPreviewView) {
        match preview {
            ItemPreviewView::Imap(mail) => {
                let _ = self
                    .set_selected_attachments
                    .try_set(default_attachment_selection(&mail.attachments));
                let _ = self.set_email_preview.try_set(Some(mail));
            }
            ItemPreviewView::Paperless(scan) => {
                let _ = self.set_paperless_save_pdf.try_set(scan.default_save_pdf);
                let _ = self.set_paperless_preview.try_set(Some(scan));
            }
        }
    }

    pub(super) fn select_hit(self, hit: EmailFeedHitView) {
        let key = hit.item.clone();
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
                self.set_expanded_members.update(|s| {
                    s.insert(member.item.clone());
                });
                self.load_thread_member_preview(member.item);
            });
            return;
        }

        if let Some(cached) = self.preview_cache.get_untracked().get(&key).cloned() {
            self.show_preview(cached);
            self.set_preview_loading.set(false);
            return;
        }

        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        self.set_preview_loading.set(true);
        let req = ItemPreviewPayload {
            item: key.clone(),
            max_body_chars: Some(DEFAULT_PREVIEW_BODY_CHARS),
        };
        spawn_local(async move {
            let res = client.preview_plugin_item(&req).await;
            if !alive_tok.load(Ordering::Acquire) || preview_gen_arc.load(Ordering::Acquire) != seq
            {
                return;
            }
            let _ = self.set_preview_loading.try_set(false);
            match res {
                Ok(out) => {
                    let _ = self.set_preview_cache.try_update(|c| {
                        c.insert(key, out.clone());
                    });
                    self.show_preview(out);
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

    /// Change one row of the list.
    fn update_hit(self, item: &PluginItem, change: impl Fn(&mut EmailFeedHitView)) {
        // An answer that is still on its way does not know about the change.
        let _ = self.feed_mutation_rev.next_token();
        let _ = self.set_all_messages.try_update(|list| {
            list.iter_mut()
                .filter(|hit| hit.item == *item)
                .for_each(change);
        });
    }

    fn update_imported(
        self,
        hit: &PluginItem,
        items: &[PluginItem],
        status: EmailImportStatusWire,
        document: RecordUuid,
        space: &SpaceName,
    ) {
        self.update_hit(hit, |msg| {
            if mails(msg).is_some() {
                apply_thread_import_result(msg, items, status, document, space);
            } else {
                msg.import_status = status;
                msg.existing_document_id = Some(document);
                msg.existing_space = Some(space.clone());
            }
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
        let key = hit.item.clone();
        let is_selected = self.selected_key.get_untracked().as_ref() == Some(&key);
        let active_email_prev = self.email_preview.get_untracked().filter(|_| is_selected);
        let active_pl_prev = self
            .paperless_preview
            .get_untracked()
            .filter(|_| is_selected);

        let base_title = if hit.kind == PluginKindWire::Paperless {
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
        let prefix_val = self.import_prefix.get_untracked();
        let custom = match build_custom_import_fields(&CustomImportInput {
            target_space,
            base_title: &base_title,
            use_custom,
            custom_title_raw: &custom_title_val,
            custom_tags_csv: &custom_tags_val,
            link_to_id: self.link_target_id.get_untracked(),
            link_relation,
            link_note_raw: &link_note_val,
            prefix_raw: &prefix_val,
        }) {
            Ok(c) => c,
            Err(err) => {
                self.set_action_error.set(Some(err.to_string()));
                return;
            }
        };

        let is_paperless = hit.kind == PluginKindWire::Paperless;
        let is_chain = mails(&hit).is_some();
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

        let items = items_to_import(&hit);
        let save_files = if is_paperless {
            pl_save_pdf
        } else {
            Some(selected_att.as_ref().is_none_or(|v| !v.is_empty()))
        };
        let req = import_payload(items.clone(), custom, save_files, selected_att);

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
            let res = client.import_plugin_items(&req).await;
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
                    self.update_imported(&key, &items, next_status, out.document_id, &out.space);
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
                    } + &left_out_note(&out.attachments_not_allowed);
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
        let space = self.import_space.get_untracked();
        let req = import_payload(
            vec![member.item.clone()],
            self.without_questions(space),
            Some(true),
            None,
        );
        self.set_mutating.set(true);
        self.set_action_error.set(None);
        spawn_local(async move {
            let res = client.import_plugin_items(&req).await;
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
                    self.update_hit(&hit.item, |msg| {
                        let members = msg.thread_messages.iter_mut();
                        members.filter(|m| m.item == member.item).for_each(|m| {
                            m.import_status = next_status;
                            m.existing_document_id = Some(out.document_id);
                            m.existing_space = Some(out.space.clone());
                        });
                        recompute_thread_aggregate(msg);
                    });
                    let _ = self.on_imported_doc.try_run(());
                    let single_label = match out.outcome {
                        ImportEmailStatusWire::Created => {
                            format!("Imported message into {}", out.space)
                        }
                        ImportEmailStatusWire::Existing => format!("Already in {}", out.space),
                        ImportEmailStatusWire::ArchivedSkip => {
                            format!("Previously archived in {}", out.space)
                        }
                    } + &left_out_note(&out.attachments_not_allowed);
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

    /// Hide a row, or show it again. For a conversation that means each of its mails that is not so yet.
    pub(super) fn run_dismiss(self, hit: EmailFeedHitView, dismiss: bool, from_preview: bool) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let key = hit.item.clone();
        let next_hit = if from_preview && self.selected_key.get_untracked().as_ref() == Some(&key) {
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
            let res = self.set_dismissed(&client, &hit, dismiss).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = self.set_mutating.try_set(false);
            let _ = self.set_row_busy_key.try_set(None);
            let hidden = match res {
                Ok(items) => items,
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else if from_preview {
                        let _ = self.set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = self.set_feed_error.try_set(Some(err.message));
                    }
                    return;
                }
            };
            self.mark_mutation_completed();
            let shown_after = if dismiss {
                let text = if hit.kind == PluginKindWire::Paperless {
                    "Skipped document".to_string()
                } else if is_email_chain(&hit) {
                    format!("Skipped chain ({} messages)", chain_count(&hit))
                } else {
                    "Skipped message".to_string()
                };
                self.set_toast(Some(FeedToast {
                    text,
                    undo_items: vec![(key.clone(), hidden)],
                    open_document_id: None,
                }));
                FeedStatusFilter::Dismissed
            } else {
                let _ = self.on_flash.try_run(FlashMessage::ok("Restored to New."));
                FeedStatusFilter::New
            };
            let filter = self.status_filter.get_untracked();
            if from_preview
                && self.selected_key.get_untracked().as_ref() == Some(&key)
                && filter != FeedStatusFilter::All
                && filter != shown_after
            {
                match next_hit {
                    Some(next_hit) => self.select_hit(next_hit),
                    None => self.clear_preview(),
                }
            }
        });
    }

    /// One request for the row. Returns what changed.
    async fn set_dismissed(
        self,
        client: &ConsoleApi,
        hit: &EmailFeedHitView,
        dismiss: bool,
    ) -> Result<Vec<PluginItem>, ApiClientError> {
        let items = if dismiss {
            items_with_status(hit, EmailImportStatusWire::New)
        } else {
            items_with_status(hit, EmailImportStatusWire::Dismissed)
        };
        let payload = ItemsPayload { items };
        let answer = if dismiss {
            client.dismiss_plugin_items(&payload).await?
        } else {
            client.undismiss_plugin_items(&payload).await?
        };
        self.update_hit(&hit.item, |msg| {
            apply_statuses(msg, &payload.items, &answer.import_statuses);
        });
        Ok(payload.items)
    }

    pub(super) fn run_undo_toast(self, rows: Vec<(PluginItem, Vec<PluginItem>)>) {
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

            for (hit, items) in rows {
                let payload = ItemsPayload { items };
                let res = client.undismiss_plugin_items(&payload).await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(answer) => {
                        self.update_hit(&hit, |msg| {
                            apply_statuses(msg, &payload.items, &answer.import_statuses);
                        });
                        restored += 1;
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            let _ = self.on_auth_err.try_run(err);
                            return;
                        }
                        failed += 1;
                        first_err.get_or_insert(err.message);
                    }
                }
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

    /// What an import takes that asks nothing: the space and the link of the page.
    fn without_questions(self, space: SpaceName) -> CustomImportFields {
        let link_to_id = self.link_target_id.get_untracked();
        CustomImportFields {
            space: Some(space),
            prefix: None,
            title: None,
            tags: Vec::new(),
            link_to_id,
            link_relation: link_to_id
                .and_then(|_| LinkRelationPreset::EvidenceFor.to_link_relation().ok()),
            link_note: None,
        }
    }

    pub(super) fn run_batch_action(self, import_action: bool) {
        if self.batch_busy.get_untracked() {
            return;
        }
        let mut hits = self.selected_visible_hits.get_untracked();
        if !import_action {
            // Undo must not bring back what was hidden before.
            hits.retain(has_new);
        }
        if hits.is_empty() {
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let fields = self.without_questions(self.import_space.get_untracked());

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
            let mut left_out = Vec::new();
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
                if import_action {
                    let items = items_to_import(&hit);
                    // Paperless saves a PDF as its settings say.
                    let save_files = (hit.kind != PluginKindWire::Paperless).then_some(true);
                    let req = import_payload(items.clone(), fields.clone(), save_files, None);
                    let res = client.import_plugin_items(&req).await;
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    match res {
                        Ok(out) => {
                            done += 1;
                            left_out.extend(out.attachments_not_allowed);
                            let st = if out.outcome == ImportEmailStatusWire::ArchivedSkip {
                                EmailImportStatusWire::Archived
                            } else {
                                EmailImportStatusWire::Imported
                            };
                            self.update_imported(
                                &hit.item,
                                &items,
                                st,
                                out.document_id,
                                &out.space,
                            );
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
                    let res = self.set_dismissed(&client, &hit, true).await;
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    match res {
                        Ok(items) => {
                            done += 1;
                            all_undo.push((hit.item, items));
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
            } + &left_out_note(&left_out);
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
}

fn import_payload(
    items: Vec<PluginItem>,
    fields: CustomImportFields,
    save_files: Option<bool>,
    attachment_indices: Option<Vec<usize>>,
) -> ItemImportPayload {
    ItemImportPayload {
        items,
        space: fields.space,
        prefix: fields.prefix,
        title: fields.title,
        tags: fields.tags,
        save_files,
        attachment_indices,
        link_to_id: fields.link_to_id,
        link_relation: fields.link_relation,
        link_note: fields.link_note,
        reason: None,
    }
}
