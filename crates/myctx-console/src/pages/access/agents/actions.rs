use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{AgentLimitsRequest, AgentRecordsQuery};
use myctx_types::{AgentId, AgentName};

use crate::pages::access::agents::model::{
    AgentEditSnapshot, AgentSelection, PendingForget, is_agent_connected, validate_edit_save,
};
use crate::pages::access::agents::state::AgentsState;
use crate::routes::{FlashMessage, is_auth_redirect_error};
use crate::ui::ConfirmDialogSpec;

impl AgentsState {
    /// Centralized browse cancellation and reset so `browse_loading` can never stay stranded.
    pub(super) fn reset_browse(self) {
        self.browse_gen.bump();
        self.set_browse_loading.set(false);
        self.set_browse_error.set(None);
        self.set_doc_query.set(String::new());
        self.set_doc_offset.set(0);
        self.set_page.set(None);
    }

    pub(super) fn browse_agent_docs(
        self,
        agent_id: AgentId,
        expected_rev: i64,
        q: String,
        offset: u32,
        edit_mode: bool,
    ) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = self.browse_gen.next_token() else {
            return;
        };
        self.set_browse_loading.set(true);
        self.set_browse_error.set(None);
        let call = client.agent_records(
            &agent_id,
            &AgentRecordsQuery {
                q,
                offset,
                edit: edit_mode,
            },
        );
        spawn_local(async move {
            let res = call.await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(p) => {
                    let current_rev = self.agents.with_untracked(|list| {
                        list.iter().find(|a| a.id == agent_id).map(|a| a.revision)
                    });
                    let snapshot_rev = self.edit_snapshot.with_untracked(|snap| {
                        snap.as_ref()
                            .filter(|s| s.agent_id == agent_id)
                            .map(|s| s.revision)
                    });
                    let mismatch = p.revision != expected_rev
                        || current_rev.is_some_and(|r| r != p.revision)
                        || (edit_mode && snapshot_rev != Some(p.revision));
                    if mismatch {
                        // Discard the mismatched self.page immediately so `edit=true` rows never leak
                        // into read-only view and stale snapshots cannot be saved.
                        let _ = self.set_page.try_set(None);
                        let _ = self.set_edit_snapshot.try_set(None);
                        let _ = self.set_browse_error.try_set(Some(
                            "Access changed in another session. Refresh to review it.".to_string(),
                        ));
                    } else {
                        let _ = self.set_doc_offset.try_set(offset);
                        let _ = self.set_page.try_set(Some(p));
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_page.try_set(None);
                        let _ = self.set_browse_error.try_set(Some(err.message));
                    }
                }
            }
            let _ = self.set_browse_loading.try_set(false);
        });
    }

    pub(super) fn load_agents(self) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = self.list_gen.next_token() else {
            return;
        };
        self.reset_browse();
        self.set_edit_snapshot.set(None);
        self.set_refreshes.update(|n| *n += 1);
        self.set_loading.set(true);
        self.set_renaming.set(false);
        self.set_action_error.set(None);
        let agents_call = client.agents();
        let questions_call = client.open_questions();
        let inactive_call = client.inactive_agents();
        spawn_local(async move {
            let agents_res = agents_call.await;
            let questions_res = questions_call.await;
            let inactive_res = inactive_call.await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let cur_now = js_sys::Date::now();
            let _ = self.set_now_ms.try_set(cur_now);

            match questions_res {
                Ok(open) => {
                    let _ = self.on_pending_count.try_run(open.len());
                    let _ = self.set_questions_error.try_set(None);
                    let _ = self.set_questions.try_set(open);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                        let _ = self.set_loading.try_set(false);
                        return;
                    }
                    let _ = self.set_questions.try_set(Vec::new());
                    let _ = self.set_questions_error.try_set(Some(err.message));
                }
            }

            // Handle self.inactive saved names explicitly.
            match inactive_res {
                Ok(inact) => {
                    let _ = self.set_inactive_error.try_set(None);
                    let _ = self.set_inactive.try_set(inact);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                        let _ = self.set_loading.try_set(false);
                        return;
                    }
                    let _ = self.set_inactive.try_set(Vec::new());
                    let _ = self.set_inactive_error.try_set(Some(err.message));
                }
            }

            match agents_res {
                Ok(list) => {
                    let _ = self.set_load_error.try_set(None);
                    // If an edit snapshot somehow remained active across refresh, invalidate it
                    // if the authoritative revision changed or the agent vanished.
                    if let Some(snap) = self.edit_snapshot.get_untracked() {
                        let still_matching = list
                            .iter()
                            .find(|a| a.id == snap.agent_id)
                            .is_some_and(|a| a.revision == snap.revision);
                        if !still_matching {
                            let _ = self.set_edit_snapshot.try_set(None);
                            let _ = self.set_action_error.try_set(Some(
                                "Access changed in another session. Review the updated limits before editing again."
                                    .to_string(),
                            ));
                        }
                    }
                    let sel = self.selected_agent_id.get_untracked();
                    let should_browse = if self.edit_snapshot.get_untracked().is_none() {
                        sel.as_ref().and_then(|id| {
                            list.iter()
                                .find(|a| &a.id == id && is_agent_connected(a, cur_now))
                                .map(|a| (a.id.clone(), a.revision))
                        })
                    } else {
                        None
                    };
                    let _ = self.set_agents.try_set(list);
                    if let Some((aid, rev)) = should_browse {
                        self.browse_agent_docs(aid, rev, String::new(), 0, false);
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_load_error.try_set(Some(err));
                    }
                }
            }
            let _ = self.set_loaded.try_set(true);
            let _ = self.set_loading.try_set(false);
        });
    }

    pub(super) fn submit_rename(self, raw: String) {
        if self.saving.get_untracked() || self.loading.get_untracked() {
            return;
        }
        let Some(agent_id) = self.selected_agent_id.get_untracked() else {
            return;
        };
        let next_name = match AgentName::try_new(raw) {
            Ok(n) => n,
            Err(err) => {
                self.set_action_error.set(Some(err.to_string()));
                return;
            }
        };
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        self.set_saving.set(true);
        self.set_action_error.set(None);
        let call = client.rename_agent(&agent_id, &next_name);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = self.set_saving.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = self.set_renaming.try_set(false);
                        let _ = self.on_unsaved.try_run(false);
                        self.load_agents();
                    }
                    let _ = self.on_flash.try_run(FlashMessage::ok(format!(
                        "Renamed assistant to \"{next_name}\"."
                    )));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.ambiguous {
                            self.load_agents();
                        }
                        let _ = self.set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = self.on_flash.try_run(FlashMessage::err(format!(
                            "Could not rename assistant: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    }

    pub(super) fn start_editing(self, aid: AgentId, agent_revision: i64, limits: AgentSelection) {
        if self.loading.get_untracked()
            || self.saving.get_untracked()
            || self.browse_loading.get_untracked()
        {
            return;
        }
        self.set_action_error.set(None);
        self.set_edit_snapshot.set(Some(AgentEditSnapshot {
            agent_id: aid.clone(),
            revision: agent_revision,
            initial: limits.clone(),
        }));
        self.set_edit_selected_only.set(limits.selected);
        self.set_edit_records.set(limits.records.clone());
        self.set_edit_circles.set(limits.circles);
        self.reset_browse();
        self.browse_agent_docs(aid, agent_revision, String::new(), 0, true);
    }

    pub(super) fn cancel_editing(self, aid_cancel: AgentId, agent_revision: i64, connected: bool) {
        self.set_action_error.set(None);
        self.set_edit_snapshot.set(None);
        let _ = self.on_unsaved.try_run(false);
        self.reset_browse();
        if connected {
            self.browse_agent_docs(aid_cancel, agent_revision, String::new(), 0, false);
        }
    }

    pub(super) fn save_access(self) {
        if self.saving.get_untracked()
            || self.loading.get_untracked()
            || self.browse_loading.get_untracked()
        {
            return;
        }
        let snap = self.edit_snapshot.get_untracked();
        let current_agent = snap.as_ref().and_then(|s| {
            self.agents
                .with_untracked(|list| list.iter().find(|a| a.id == s.agent_id).cloned())
        });
        let loaded_page = self.page.get_untracked();
        let has_err = self.browse_error.get_untracked().is_some();
        let (agent_id, revision) = match validate_edit_save(
            snap.as_ref(),
            current_agent.as_ref(),
            loaded_page.as_ref(),
            has_err,
        ) {
            Ok(pair) => pair,
            Err(msg) => {
                self.set_action_error.set(Some(msg.to_string()));
                return;
            }
        };
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some(agent) = current_agent else {
            return;
        };
        let limits = untrack(|| self.edited_selection());
        let req = AgentLimitsRequest {
            revision,
            selected: limits.selected,
            level: agent.level,
            records: limits.selected.then_some(limits.records),
            circles: limits.selected.then_some(limits.circles),
        };
        self.set_saving.set(true);
        self.set_action_error.set(None);
        let call = client.update_agent_access(&agent_id, &req);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = self.set_saving.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = self.set_edit_snapshot.try_set(None);
                        let _ = self.on_unsaved.try_run(false);
                        self.load_agents();
                    }
                    let _ = self.on_flash.try_run(FlashMessage::ok("Access updated."));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.status == 409 {
                            // Server rejected stale revision: discard stale snapshot and force fresh edit.
                            let _ = self.set_edit_snapshot.try_set(None);
                            let _ = self.set_page.try_set(None);
                        }
                        if err.ambiguous || err.status == 409 {
                            self.load_agents();
                        }
                        let _ = self.set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = self.on_flash.try_run(FlashMessage::err(format!(
                            "Could not update the access: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    }

    pub(super) fn open_forget(self, agent_id: AgentId, label: String) {
        if self
            .overlay_state
            .is_some_and(|o| o.search_open.get_untracked())
            || self.saving.get_untracked()
        {
            return;
        }
        self.set_confirm_forget.set(Some(PendingForget {
            spec: ConfirmDialogSpec {
                title: format!("Forget {label}?"),
                body: "Releases the saved name. Audit history is kept.".to_string(),
                confirm_label: "Forget".to_string(),
                danger: true,
            },
            agent_id,
            label,
        }));
    }

    pub(super) fn execute_forget(self) {
        let Some(pending) = self.confirm_forget.get_untracked() else {
            return;
        };
        if self.saving.get_untracked() {
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        self.set_saving.set(true);
        let call = client.forget_agent(&pending.agent_id);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = self.set_saving.try_set(false);
                let _ = self.set_confirm_forget.try_set(None);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = self.on_unsaved.try_run(false);
                        self.load_agents();
                    }
                    let _ = self.on_flash.try_run(FlashMessage::ok(format!(
                        "Forgot the assistant \"{}\".",
                        pending.label
                    )));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            self.load_agents();
                        }
                        let _ = self.on_flash.try_run(FlashMessage::err(format!(
                            "Could not forget assistant: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    }
}
