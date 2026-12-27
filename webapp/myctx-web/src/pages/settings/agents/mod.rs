mod approvals;
mod defaults;
mod model;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{AgentId, AgentName, AuthScope, CircleName, RecordUuid};
use myctx_wire::agents::{
    AgentLimitsRequest, AgentRecordsQuery, AgentRecordsView, AgentView, InactiveAgentView,
    OpenQuestionView, RecordKind, RecordLevel,
};

use self::approvals::AgentApprovalsList;
use self::defaults::NewAgentLimit;
use self::model::*;
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::{AppOverlayState, ShellContext};
use crate::components::{SidebarExpandButton, TopbarSearchButton};
use crate::routes::{ConsoleRoute, FlashMessage, SettingsRoute, is_auth_redirect_error};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, EmptyState, FlashError, FlushRadioRow, GenCounter,
    Icon, IconName, IconSize, InlineFilterInput, LoadingBox, QuietCheckbox, TimerSlot,
    consume_spa_click, format_relative_future_ts, format_relative_past_ts, format_ts_iso,
    record_level_label,
};

#[component]
pub fn AgentsSettingsView(
    api: ConsoleApi,
    sources_enabled: bool,
    route: Signal<SettingsRoute>,
    on_pending_count: Callback<usize>,
    on_select_route: Callback<SettingsRoute>,
    on_navigate: Callback<ConsoleRoute>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let list_gen = GenCounter::new();
    let browse_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let overlay_state = use_context::<AppOverlayState>();
    let shell = use_context::<ShellContext>();

    let (agents, set_agents) = signal(Vec::<AgentView>::new());
    let (questions, set_questions) = signal(Vec::<OpenQuestionView>::new());
    let (questions_error, set_questions_error) = signal(Option::<String>::None);
    let (inactive, set_inactive) = signal(Vec::<InactiveAgentView>::new());
    let (inactive_error, set_inactive_error) = signal(Option::<String>::None);
    let (loaded, set_loaded) = signal(false);
    let (loading, set_loading) = signal(true);
    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
    let (now_ms, set_now_ms) = signal(js_sys::Date::now());

    // Directory search
    let (dir_query, set_dir_query) = signal(String::new());

    // Agent detail browse/edit state
    let (page, set_page) = signal(Option::<AgentRecordsView>::None);
    let (browse_loading, set_browse_loading) = signal(false);
    let (browse_error, set_browse_error) = signal(Option::<String>::None);
    let (doc_query, set_doc_query) = signal(String::new());
    let (doc_offset, set_doc_offset) = signal(0u32);

    // Immutable edit snapshot (holds agent_id + revision; `Some` == editing mode).
    let (edit_snapshot, set_edit_snapshot) = signal(Option::<AgentEditSnapshot>::None);
    let (edit_selected_only, set_edit_selected_only) = signal(false);
    let edit_document_level = RwSignal::new(RecordLevel::Read);
    let edit_file_level = RwSignal::new(RecordLevel::Read);
    let (edit_records, set_edit_records) = signal(Vec::<RecordUuid>::new());
    let (edit_circles, set_edit_circles) = signal(Vec::<CircleName>::new());
    let edited_limits = move || AgentLimits {
        selected: edit_selected_only.get(),
        documents: edit_document_level.get(),
        files: edit_file_level.get(),
        records: edit_records.get(),
        circles: edit_circles.get(),
    };

    let (renaming, set_renaming) = signal(false);
    let (rename_initial, set_rename_initial) = signal(String::new());
    let (rename_value, set_rename_value) = signal(String::new());
    let (saving, set_saving) = signal(false);
    let (action_error, set_action_error) = signal(Option::<String>::None);
    let (confirm_forget, set_confirm_forget) = signal(Option::<PendingForget>::None);

    let selected_agent_id = Signal::derive(move || route.get().agent);
    let editing = Signal::derive(move || edit_snapshot.get().is_some());

    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    Effect::new(move || {
        let edit_dirty = edit_snapshot
            .get()
            .is_some_and(|snap| edited_limits().differs(&snap.initial));
        let rename_dirty =
            renaming.get() && rename_value.get().trim() != rename_initial.get().trim();
        let _ = on_unsaved.try_run(edit_dirty || rename_dirty);
    });

    // Centralized browse cancellation and reset so `browse_loading` can never stay stranded.
    let reset_browse = move || {
        browse_gen.bump();
        set_browse_loading.set(false);
        set_browse_error.set(None);
        set_doc_query.set(String::new());
        set_doc_offset.set(0);
        set_page.set(None);
    };

    let browse_agent_docs =
        move |agent_id: AgentId, expected_rev: i64, q: String, offset: u32, edit_mode: bool| {
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let Some((req_gen, gen_arc)) = browse_gen.next_token() else {
                return;
            };
            set_browse_loading.set(true);
            set_browse_error.set(None);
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
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                match res {
                    Ok(p) => {
                        let current_rev = agents.with_untracked(|list| {
                            list.iter().find(|a| a.id == agent_id).map(|a| a.revision)
                        });
                        let snapshot_rev = edit_snapshot.with_untracked(|snap| {
                            snap.as_ref()
                                .filter(|s| s.agent_id == agent_id)
                                .map(|s| s.revision)
                        });
                        let mismatch = p.revision != expected_rev
                            || current_rev.is_some_and(|r| r != p.revision)
                            || (edit_mode && snapshot_rev != Some(p.revision));
                        if mismatch {
                            // Discard the mismatched page immediately so `edit=true` rows never leak
                            // into read-only view and stale snapshots cannot be saved.
                            let _ = set_page.try_set(None);
                            let _ = set_edit_snapshot.try_set(None);
                            let _ = set_browse_error.try_set(Some(
                                "Access changed in another session. Refresh to review it."
                                    .to_string(),
                            ));
                        } else {
                            let _ = set_doc_offset.try_set(offset);
                            let _ = set_page.try_set(Some(p));
                        }
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            on_auth_err(err);
                        } else {
                            let _ = set_page.try_set(None);
                            let _ = set_browse_error.try_set(Some(err.message));
                        }
                    }
                }
                let _ = set_browse_loading.try_set(false);
            });
        };

    let load_agents = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = list_gen.next_token() else {
            return;
        };
        reset_browse();
        set_edit_snapshot.set(None);
        set_loading.set(true);
        set_renaming.set(false);
        set_action_error.set(None);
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
            let _ = set_now_ms.try_set(cur_now);

            match questions_res {
                Ok(open) => {
                    let _ = on_pending_count.try_run(open.len());
                    let _ = set_questions_error.try_set(None);
                    let _ = set_questions.try_set(open);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                        let _ = set_loading.try_set(false);
                        return;
                    }
                    let _ = set_questions.try_set(Vec::new());
                    let _ = set_questions_error.try_set(Some(err.message));
                }
            }

            // Handle inactive saved names explicitly.
            match inactive_res {
                Ok(inact) => {
                    let _ = set_inactive_error.try_set(None);
                    let _ = set_inactive.try_set(inact);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                        let _ = set_loading.try_set(false);
                        return;
                    }
                    let _ = set_inactive.try_set(Vec::new());
                    let _ = set_inactive_error.try_set(Some(err.message));
                }
            }

            match agents_res {
                Ok(list) => {
                    let _ = set_load_error.try_set(None);
                    // If an edit snapshot somehow remained active across refresh, invalidate it
                    // if the authoritative revision changed or the agent vanished.
                    if let Some(snap) = edit_snapshot.get_untracked() {
                        let still_matching = list
                            .iter()
                            .find(|a| a.id == snap.agent_id)
                            .is_some_and(|a| a.revision == snap.revision);
                        if !still_matching {
                            let _ = set_edit_snapshot.try_set(None);
                            let _ = set_action_error.try_set(Some(
                                "Access changed in another session. Review the updated limits before editing again."
                                    .to_string(),
                            ));
                        }
                    }
                    let sel = selected_agent_id.get_untracked();
                    let should_browse = if edit_snapshot.get_untracked().is_none() {
                        sel.as_ref().and_then(|id| {
                            list.iter()
                                .find(|a| &a.id == id && is_agent_connected(a, cur_now))
                                .map(|a| (a.id.clone(), a.revision))
                        })
                    } else {
                        None
                    };
                    let _ = set_agents.try_set(list);
                    if let Some((aid, rev)) = should_browse {
                        browse_agent_docs(aid, rev, String::new(), 0, false);
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = set_load_error.try_set(Some(err));
                    }
                }
            }
            let _ = set_loaded.try_set(true);
            let _ = set_loading.try_set(false);
        });
    };

    Effect::new(move || {
        load_agents();
    });

    // Lifecycle-managed reactive expiry clock across token expiries.
    let timer_slot = TimerSlot::new();
    Effect::new(move || {
        let cur_now = now_ms.get();
        let ag_list = agents.get();
        timer_slot.clear();
        let deadlines = ag_list
            .iter()
            .flat_map(|a| a.tokens.iter().map(|t| t.until.as_millisecond() as f64));
        if let Some(delay) = next_deadline_delay(deadlines, cur_now, Duration::from_secs(10)) {
            timer_slot.schedule(delay, move || {
                let _ = set_now_ms.try_set(js_sys::Date::now());
            });
        }
    });

    // Refresh directory on window focus when idle.
    let focus_handle = window_event_listener(ev::focus, move |_| {
        if !loading.get_untracked()
            && !saving.get_untracked()
            && !browse_loading.get_untracked()
            && edit_snapshot.get_untracked().is_none()
            && !renaming.get_untracked()
            && selected_agent_id.get_untracked().is_none()
            && dir_query.get_untracked().trim().is_empty()
        {
            load_agents();
        }
    });
    on_cleanup(move || focus_handle.remove());

    // React to URL selection changes (directory <-> detail or switching agent).
    let last_selected = StoredValue::new(selected_agent_id.get_untracked());
    Effect::new(move || {
        let next = selected_agent_id.get();
        let changed = last_selected
            .try_get_value()
            .is_none_or(|prev| prev != next);
        if changed {
            last_selected.set_value(next.clone());
            reset_browse();
            set_edit_snapshot.set(None);
            set_renaming.set(false);
            set_action_error.set(None);
            if let Some(aid) = next {
                let cur_now = js_sys::Date::now();
                let target = agents.with_untracked(|list| {
                    list.iter()
                        .find(|a| a.id == aid)
                        .map(|a| (is_agent_connected(a, cur_now), a.revision))
                });
                if let Some((true, rev)) = target {
                    browse_agent_docs(aid, rev, String::new(), 0, false);
                }
            }
        }
    });

    let submit_rename = move |raw: String| {
        if saving.get_untracked() || loading.get_untracked() {
            return;
        }
        let Some(agent_id) = selected_agent_id.get_untracked() else {
            return;
        };
        let next_name = match AgentName::try_new(raw) {
            Ok(n) => n,
            Err(err) => {
                set_action_error.set(Some(err.to_string()));
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_saving.set(true);
        set_action_error.set(None);
        let call = client.rename_agent(&agent_id, &next_name);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_saving.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = set_renaming.try_set(false);
                        let _ = on_unsaved.try_run(false);
                        load_agents();
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Renamed agent to \"{next_name}\"."
                    )));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.ambiguous {
                            load_agents();
                        }
                        let _ = set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Could not rename agent: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let on_rename_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        submit_rename(rename_value.get_untracked());
    };

    let save_access = move || {
        if saving.get_untracked() || loading.get_untracked() || browse_loading.get_untracked() {
            return;
        }
        let snap = edit_snapshot.get_untracked();
        let current_agent = snap.as_ref().and_then(|s| {
            agents.with_untracked(|list| list.iter().find(|a| a.id == s.agent_id).cloned())
        });
        let loaded_page = page.get_untracked();
        let has_err = browse_error.get_untracked().is_some();
        let (agent_id, revision) = match validate_edit_save(
            snap.as_ref(),
            current_agent.as_ref(),
            loaded_page.as_ref(),
            has_err,
        ) {
            Ok(pair) => pair,
            Err(msg) => {
                set_action_error.set(Some(msg.to_string()));
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let limits = untrack(edited_limits);
        let req = AgentLimitsRequest {
            revision,
            selected: limits.selected,
            documents: limits.documents,
            files: limits.files,
            records: if limits.selected {
                limits.records
            } else {
                Vec::new()
            },
            circles: if limits.selected {
                limits.circles
            } else {
                Vec::new()
            },
        };
        set_saving.set(true);
        set_action_error.set(None);
        let call = client.update_agent_access(&agent_id, &req);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_saving.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = set_edit_snapshot.try_set(None);
                        let _ = on_unsaved.try_run(false);
                        load_agents();
                    }
                    let _ = on_flash.try_run(FlashMessage::ok("Agent access updated."));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.status == 409 {
                            // Server rejected stale revision: discard stale snapshot and force fresh edit.
                            let _ = set_edit_snapshot.try_set(None);
                            let _ = set_page.try_set(None);
                        }
                        if err.ambiguous || err.status == 409 {
                            load_agents();
                        }
                        let _ = set_action_error.try_set(Some(err.message));
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Could not update agent access: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let execute_forget = move |()| {
        let Some(pending) = confirm_forget.get_untracked() else {
            return;
        };
        if saving.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_saving.set(true);
        let call = client.forget_agent(&pending.agent_id);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_saving.try_set(false);
                let _ = set_confirm_forget.try_set(None);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = on_unsaved.try_run(false);
                        load_agents();
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Forgot saved agent name \"{}\".",
                        pending.label
                    )));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_agents();
                        }
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Could not forget agent: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let open_forget = move |agent_id: AgentId, label: String| {
        if overlay_state.is_some_and(|o| o.search_open.get_untracked()) || saving.get_untracked() {
            return;
        }
        set_confirm_forget.set(Some(PendingForget {
            spec: ConfirmDialogSpec {
                title: format!("Forget {label}?"),
                body: "Releases the saved name. Audit history is kept.".to_string(),
                confirm_label: "Forget".to_string(),
                danger: true,
            },
            agent_id,
            label,
        }));
    };

    let confirm_busy = Signal::derive(move || saving.get());
    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());
    let connected_agent_ids = Memo::new(move |_| {
        let cur_now = now_ms.get();
        agents.with(|list| {
            list.iter()
                .filter(|a| is_agent_connected(a, cur_now))
                .map(|a| a.id.clone())
                .collect::<Vec<_>>()
        })
    });

    view! {
        <>
            <Show when=is_desktop_rail>
                <div class="canvas-topbar">
                    <div class="canvas-topbar-inner">
                        <div class="canvas-topbar-left">
                            {shell.map(|s| view! {
                                <SidebarExpandButton
                                    show=s.show_rail_expand
                                    on_expand=s.on_expand_rail
                                />
                            })}
                            <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Agents scope">
                                {move || match selected_agent_id.get() {
                                    Some(sel_id) => {
                                        let crumb_name = agents
                                            .with(|list| {
                                                list.iter()
                                                    .find(|a| a.id == sel_id)
                                                    .map(display_agent_name)
                                            })
                                            .unwrap_or_else(|| "Agent".to_string());
                                        view! {
                                            <>
                                                <a
                                                    class="topbar-crumb-btn"
                                                    href="/?tab=agents"
                                                    on:click=move |ev: ev::MouseEvent| {
                                                        if !consume_spa_click(&ev) {
                                                            return;
                                                        }
                                                        let _ = on_select_route.try_run(SettingsRoute::agents(None));
                                                    }
                                                >
                                                    "Agents"
                                                </a>
                                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                <span class="topbar-crumb-title">{crumb_name}</span>
                                            </>
                                        }.into_any()
                                    }
                                    None => view! {
                                        <span class="topbar-title-crumb">"Agents"</span>
                                    }.into_any(),
                                }}
                            </nav>
                        </div>

                        {shell.map(|s| view! {
                            <TopbarSearchButton on_open=s.on_open_command_palette />
                        })}

                        <div class="canvas-topbar-right">
                            <button
                                type="button"
                                class="rail-icon-btn"
                                aria-label="Refresh agents"
                                title="Refresh"
                                disabled=move || loading.get() || saving.get()
                                on:click=move |_| load_agents()
                            >
                                <Icon name=IconName::Refresh size=IconSize::Sm />
                            </button>
                        </div>
                    </div>
                </div>
            </Show>

            <section class="agents">
                <Show when=move || !is_desktop_rail()>
                    <header>
                        {move || if selected_agent_id.get().is_some() {
                            view! {
                                <a
                                    href="/?tab=agents"
                                    on:click=move |ev: ev::MouseEvent| {
                                        if !crate::ui::consume_spa_click(&ev) {
                                            return;
                                        }
                                        let _ = on_select_route.try_run(SettingsRoute::agents(None));
                                    }
                                >
                                    "All agents"
                                </a>
                            }.into_any()
                        } else {
                            view! {
                                <div class="heading-copy">
                                    <h1>"Agents"</h1>
                                </div>
                            }.into_any()
                        }}
                        <button
                            type="button"
                            class="icon-btn"
                            aria-label="Refresh"
                            title="Refresh"
                            disabled=move || loading.get() || saving.get()
                            on:click=move |_| load_agents()
                        >
                            <Icon name=IconName::Refresh size=IconSize::Sm />
                        </button>
                    </header>
                </Show>

                {move || load_error.get().map(|err| view! {
                    <FlashError
                        message=format!("Could not load agents: {}", err.message)
                        on_retry=Callback::new(move |()| {
                            if !loading.get_untracked() && !saving.get_untracked() {
                                load_agents();
                            }
                        })
                    />
                })}

                {move || selected_agent_id.get().is_none().then(|| questions_error.get().map(|msg| view! {
                    <FlashError
                        message=format!("Could not load questions: {msg}")
                        on_retry=Callback::new(move |()| {
                            if !loading.get_untracked() && !saving.get_untracked() {
                                load_agents();
                            }
                        })
                    />
                }))}

                {move || {
                    let open = if selected_agent_id.get().is_none() { questions.get() } else { Vec::new() };
                    (!open.is_empty()).then(|| view! {
                        <h2>"Questions"</h2>
                        <ul class="agent-questions">
                            {open.into_iter().map(|question| {
                                let route = ConsoleRoute::Question { id: question.id };
                                let count = question.records;
                                view! {
                                    <li>
                                        <a
                                            href=route.to_href()
                                            on:click=move |ev: ev::MouseEvent| {
                                                if consume_spa_click(&ev) {
                                                    let _ = on_navigate.try_run(route.clone());
                                                }
                                            }
                                        >
                                            <bdi>{question.agent_name}</bdi>
                                            {format!(" asks about {count} {}", if count == 1 { "record" } else { "records" })}
                                        </a>
                                        " "
                                        <small>{format_relative_past_ts(question.asked_at)}</small>
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    })
                }}

                {move || selected_agent_id.get().is_none().then(|| inactive_error.get().map(|msg| view! {
                    <FlashError
                        message=format!("Could not load saved agent names: {msg}")
                        on_retry=Callback::new(move |()| {
                            if !loading.get_untracked() && !saving.get_untracked() {
                                load_agents();
                            }
                        })
                    />
                }))}

                <Show when=move || selected_agent_id.get().is_none()>
                    {move || api_store.try_get_value().map(|api| view! { <NewAgentLimit api on_auth_err /> })}
                </Show>

                {move || action_error.get().map(|err| view! {
                    <FlashError
                        message=err
                        on_dismiss=Callback::new(move |()| set_action_error.set(None))
                    />
                })}

                {move || {
                    let _ = connected_agent_ids.get();
                    let cur_now = now_ms.get_untracked();
                    let all_agents = agents.get();
                    let all_inactive = inactive.get();
                    let inactive_ids: HashSet<AgentId> =
                        all_inactive.iter().map(|i| i.agent_id.clone()).collect();

                    // Agent detail view
                    if let Some(sel_id) = selected_agent_id.get() {
                        let maybe_agent = all_agents.into_iter().find(|a| a.id == sel_id);
                        let Some(agent) = maybe_agent else {
                            return if !loaded.get() || loading.get() {
                                view! { <LoadingBox message="Loading access..." /> }.into_any()
                            } else {
                                view! {
                                    <EmptyState title="Agent unavailable" />
                                }.into_any()
                            };
                        };

                        if route.get().approvals {
                            let api = api_store.try_get_value();
                            return view! {
                                <h1>{format!("Approvals of {}", display_agent_name(&agent))}</h1>
                                {api.map(|api| view! {
                                    <AgentApprovalsList
                                        api
                                        agent_id=agent.id.clone()
                                        on_navigate
                                        on_auth_err=Callback::new(on_auth_err)
                                    />
                                })}
                            }.into_any();
                        }

                        let connected = is_agent_connected(&agent, cur_now);
                        let active_scopes = active_agent_scopes(&agent, cur_now);
                        let agent_id_edit = agent.id.clone();
                        let agent_id_search = agent.id.clone();
                        let agent_id_prev = agent.id.clone();
                        let agent_id_next = agent.id.clone();
                        let agent_id_cancel = agent.id.clone();
                        let agent_name_init = agent.name.clone();
                        let agent_revision = agent.revision;
                        let is_external_as = agent.client == "external-as";
                        let can_rename = !is_external_as;

                        let initial = AgentLimits::of(&agent);
                        let approvals_route = SettingsRoute::agent_approvals(agent.id.clone());
                        let agent_for_rows = agent.clone();
                        let scopes_for_rows = active_scopes.clone();
                        let empty_selection =
                            agent.selected && agent.records.is_empty() && agent.circles.is_empty();
                        let cap_label = |kind, level| {
                            (!empty_selection)
                                .then(|| allowed_level(kind, level, &active_scopes))
                                .flatten()
                                .map_or("No access", record_level_label)
                        };
                        let docs_cap_label = cap_label(RecordKind::Document, agent.documents);
                        let files_cap_label = cap_label(RecordKind::File, agent.files);
                        let sources_cap_label = (sources_enabled
                            && active_scopes.contains(&AuthScope::SourcesRead))
                        .then(|| {
                            if active_scopes.contains(&AuthScope::SourcesWrite) {
                                "Read and manage"
                            } else {
                                "Read"
                            }
                        });
                        let scope_summary_text = if empty_selection {
                            "No documents or files selected.".to_string()
                        } else if agent.selected {
                            if agent.circles.is_empty() {
                                "Selected documents and files only.".to_string()
                            } else {
                                let cnames: Vec<&str> =
                                    agent.circles.iter().map(CircleName::as_str).collect();
                                format!("Selected documents and files, and {}.", cnames.join(", "))
                            }
                        } else {
                            "All documents and files that you can access.".to_string()
                        };
                        let seen_rel = format_relative_past_ts(agent.seen);
                        let seen_raw = format_ts_iso(agent.seen);

                        return view! {
                            <>
                                <div class="row">
                                    <h1>{display_agent_name(&agent)}</h1>
                                    {move || (!editing.get() && !renaming.get()).then(|| {
                                        let initial_name = agent_name_init.clone();
                                        let aid = agent_id_edit.clone();
                                        let limits = initial.clone();
                                        view! {
                                            <>
                                                {can_rename.then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost"
                                                        disabled=move || loading.get() || saving.get()
                                                        on:click=move |_| {
                                                            set_rename_initial.set(initial_name.clone());
                                                            set_rename_value.set(initial_name.clone());
                                                            set_renaming.set(true);
                                                        }
                                                    >
                                                        "Rename"
                                                    </button>
                                                })}
                                                <button
                                                    type="button"
                                                    class="btn"
                                                    disabled=move || {
                                                        loading.get()
                                                            || saving.get()
                                                            || browse_loading.get()
                                                            || load_error.get().is_some()
                                                    }
                                                    on:click=move |_| {
                                                        if loading.get_untracked()
                                                            || saving.get_untracked()
                                                            || browse_loading.get_untracked()
                                                        {
                                                            return;
                                                        }
                                                        set_action_error.set(None);
                                                        set_edit_snapshot.set(Some(AgentEditSnapshot {
                                                            agent_id: aid.clone(),
                                                            revision: agent_revision,
                                                            initial: limits.clone(),
                                                        }));
                                                        set_edit_selected_only.set(limits.selected);
                                                        edit_document_level.set(limits.documents);
                                                        edit_file_level.set(limits.files);
                                                        set_edit_records.set(limits.records.clone());
                                                        set_edit_circles.set(limits.circles.clone());
                                                        reset_browse();
                                                        browse_agent_docs(
                                                            aid.clone(),
                                                            agent_revision,
                                                            String::new(),
                                                            0,
                                                            true,
                                                        );
                                                    }
                                                >
                                                    "Edit access"
                                                </button>
                                            </>
                                        }
                                    })}
                                </div>

                                {move || renaming.get().then(|| {
                                    view! {
                                        <form class="row" on:submit=on_rename_submit>
                                            <input
                                                type="text"
                                                aria-label="Agent name"
                                                maxlength="80"
                                                disabled=move || saving.get()
                                                prop:value=move || rename_value.get()
                                                on:input=move |ev| set_rename_value.set(event_target_value(&ev))
                                            />
                                            <button
                                                type="submit"
                                                class="btn"
                                                disabled=move || saving.get() || rename_value.get().trim().is_empty()
                                            >
                                                "Save name"
                                            </button>
                                            <button
                                                type="button"
                                                class="btn"
                                                disabled=move || saving.get()
                                                on:click=move |_| {
                                                    set_renaming.set(false);
                                                    set_action_error.set(None);
                                                    let _ = on_unsaved.try_run(false);
                                                }
                                            >
                                                "Cancel"
                                            </button>
                                        </form>
                                    }
                                })}

                                {move || if is_external_as {
                                    view! {
                                        <p>"Applies to all unidentified apps."</p>
                                    }.into_any()
                                } else if editing.get() {
                                    view! {
                                        <p>"Applies across all your devices."</p>
                                    }.into_any()
                                } else {
                                    ().into_any()
                                }}

                                <details class="agent-details">
                                    <summary>
                                        <span class="agent-details-chevron" aria-hidden="true">
                                            <Icon name=IconName::Chevron size=IconSize::Sm />
                                        </span>
                                        <span>"Sign-in and permissions"</span>
                                    </summary>
                                    <div class="agent-details-body">
                                    <p>{format!("{} / {}", agent.issuer, agent.client)}</p>
                                    <p title=seen_raw>
                                        {format!("Last seen {seen_rel}. Based on active tokens until expiry.")}
                                    </p>
                                    {agent
                                        .tokens
                                        .iter()
                                        .filter(|t| (t.until.as_millisecond() as f64) > cur_now)
                                        .map(|tok| {
                                            let scope_line = if tok.scopes.is_empty() {
                                                "No permissions".to_string()
                                            } else {
                                                tok.scopes
                                                    .iter()
                                                    .map(|s| s.as_str())
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            };
                                            let exp_rel = format_relative_future_ts(tok.until);
                                            let exp_raw = format_ts_iso(tok.until);
                                            view! {
                                                <p>
                                                    <code>{scope_line}</code>
                                                    <small title=exp_raw>{format!("Expires {exp_rel}")}</small>
                                                </p>
                                            }
                                        })
                                        .collect_view()}
                                    </div>
                                </details>

                                {move || if editing.get() {
                                    let aid_cancel = agent_id_cancel.clone();
                                    let available_circles = page.get().map(|p| p.circles).unwrap_or_default();
                                    let snap_rev = edit_snapshot.get().map(|s| s.revision);
                                    let page_ready = page.get().is_some_and(|p| Some(p.revision) == snap_rev);
                                    view! {
                                        <fieldset disabled=move || saving.get()>
                                            <legend>"Access"</legend>
                                            <div class="flush-list" role="radiogroup" aria-label="Access">
                                                <label class="u-contents">
                                                    <FlushRadioRow
                                                        selected=Signal::derive(move || !edit_selected_only.get())
                                                        disabled=saving
                                                        on_select=Callback::new(move |()| set_edit_selected_only.set(false))
                                                    >
                                                        "All documents and files that you can access"
                                                    </FlushRadioRow>
                                                </label>
                                                <label class="u-contents">
                                                    <FlushRadioRow
                                                        selected=edit_selected_only
                                                        disabled=saving
                                                        on_select=Callback::new(move |()| set_edit_selected_only.set(true))
                                                    >
                                                        "Only selected documents, files and circles"
                                                    </FlushRadioRow>
                                                </label>
                                            </div>

                                            {move || edit_selected_only.get().then(|| {
                                                view! {
                                                    <>
                                                        <p>"Includes what is shared with these circles later. Cannot create, share, or use connectors."</p>
                                                        <div class="row">
                                                            {available_circles.clone().into_iter().map(|cname| {
                                                                let c_check = cname.clone();
                                                                let c_toggle = cname.clone();
                                                                let c_label = cname.as_str().to_string();
                                                                let c_label_aria = c_label.clone();
                                                                view! {
                                                                    <label>
                                                                        <QuietCheckbox
                                                                            checked=Signal::derive(move || {
                                                                                edit_circles.with(|list| list.contains(&c_check))
                                                                            })
                                                                            aria_label=c_label_aria
                                                                            disabled=saving
                                                                            on_toggle=Callback::new(move |()| {
                                                                                set_edit_circles.update(|list| toggle_item(list, c_toggle.clone()));
                                                                            })
                                                                        />
                                                                        <span>{c_label}</span>
                                                                    </label>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                        <p>
                                                            {move || {
                                                                let doc_count = edit_records.with(Vec::len);
                                                                let circ_count = edit_circles.with(Vec::len);
                                                                let doc_word = if doc_count == 1 { "record" } else { "records" };
                                                                let circ_word = if circ_count == 1 { "circle" } else { "circles" };
                                                                view! {
                                                                    <>
                                                                        {format!("{doc_count} {doc_word} and {circ_count} {circ_word} selected. ")}
                                                                        {(doc_count == 0 && circ_count == 0).then(|| view! {
                                                                            <strong>"Nothing will be accessible."</strong>
                                                                        })}
                                                                    </>
                                                                }
                                                            }}
                                                        </p>
                                                        <p>"Approvals for everything else end."</p>
                                                    </>
                                                }
                                            })}

                                            <LevelChoice label="Documents" level=edit_document_level disabled=saving />
                                            <LevelChoice label="Files" level=edit_file_level disabled=saving />
                                            <small>"It asks you first for more, and to read anything sensitive."</small>

                                            <div class="row actions">
                                                <button
                                                    type="button"
                                                    class="btn btn-primary"
                                                    disabled=move || {
                                                        loading.get()
                                                            || saving.get()
                                                            || browse_loading.get()
                                                            || browse_error.get().is_some()
                                                            || !page_ready
                                                    }
                                                    on:click=move |_| save_access()
                                                >
                                                    {move || if saving.get() { "Saving..." } else { "Save access" }}
                                                </button>
                                                <button
                                                    type="button"
                                                    class="btn"
                                                    disabled=move || saving.get()
                                                    on:click=move |_| {
                                                        set_action_error.set(None);
                                                        set_edit_snapshot.set(None);
                                                        let _ = on_unsaved.try_run(false);
                                                        reset_browse();
                                                        if connected {
                                                            browse_agent_docs(
                                                                aid_cancel.clone(),
                                                                agent_revision,
                                                                String::new(),
                                                                0,
                                                                false,
                                                            );
                                                        }
                                                    }
                                                >
                                                    "Cancel"
                                                </button>
                                            </div>
                                        </fieldset>
                                    }.into_any()
                                } else {
                                    let seen_r = seen_rel.clone();
                                    let scope_txt = scope_summary_text.clone();
                                    view! {
                                        <>
                                            {if !connected {
                                                view! {
                                                    <>
                                                        <p>
                                                            <strong>"Disconnected"</strong>
                                                            {format!(" \u{00B7} Last seen {seen_r}")}
                                                        </p>
                                                        <p>"Limits apply on reconnect."</p>
                                                    </>
                                                }.into_any()
                                            } else {
                                                view! {
                                                    <>
                                                        <div class="summary">
                                                            <div>
                                                                "Documents"
                                                                <strong>{docs_cap_label}</strong>
                                                            </div>
                                                            <div>
                                                                "Files"
                                                                <strong>{files_cap_label}</strong>
                                                            </div>
                                                            {sources_cap_label.map(|lbl| view! {
                                                                <div>
                                                                    "Sources"
                                                                    <strong>{lbl}</strong>
                                                                </div>
                                                            })}
                                                        </div>
                                                    </>
                                                }.into_any()
                                            }}
                                            <p>{scope_txt}</p>
                                            <p>
                                                <a
                                                    href=ConsoleRoute::Settings(approvals_route.clone()).to_href()
                                                    on:click={
                                                        let approvals_route = approvals_route.clone();
                                                        move |ev: ev::MouseEvent| {
                                                            if consume_spa_click(&ev) {
                                                                let _ = on_select_route.try_run(approvals_route.clone());
                                                            }
                                                        }
                                                    }
                                                >
                                                    "All approvals"
                                                </a>
                                            </p>
                                        </>
                                    }.into_any()
                                }}

                                {move || {
                                    let show_section = if editing.get() {
                                        edit_selected_only.get()
                                    } else {
                                        connected
                                    };
                                    let has_browse_err = browse_error.get().is_some();
                                    if !show_section && !has_browse_err {
                                        return ().into_any();
                                    }
                                    let aid_s = agent_id_search.clone();
                                    let aid_retry_store = StoredValue::new(agent_id_search.clone());
                                    let aid_prev_store = StoredValue::new(agent_id_prev.clone());
                                    let aid_next_store = StoredValue::new(agent_id_next.clone());
                                    let agent_rows_store = StoredValue::new(agent_for_rows.clone());
                                    let scopes_rows_store = StoredValue::new(scopes_for_rows.clone());
                                    let page_state = Memo::new(move |_| {
                                        if !show_section {
                                            0u8
                                        } else if page.with(Option::is_some) {
                                            2u8
                                        } else if browse_loading.get() {
                                            1u8
                                        } else {
                                            0u8
                                        }
                                    });
                                    let visible_docs = Memo::new(move |_| {
                                        let is_edit = editing.get();
                                        page.with(|opt| {
                                            opt.as_ref()
                                                .map(|p| {
                                                    p.records
                                                        .iter()
                                                        .take(AGENTS_PER_PAGE as usize)
                                                        .cloned()
                                                        .map(|doc| (doc, is_edit))
                                                        .collect::<Vec<_>>()
                                                })
                                                .unwrap_or_default()
                                        })
                                    });
                                    view! {
                                        <>
                                            <h2>
                                                {move || if editing.get() { "Select documents and files" } else { "Documents and files in scope" }}
                                            </h2>
                                            {show_section.then(|| view! {
                                                <form
                                                    class="row"
                                                    on:submit=move |ev: ev::SubmitEvent| {
                                                        ev.prevent_default();
                                                        let exp_rev = edit_snapshot
                                                            .get_untracked()
                                                            .map_or(agent_revision, |s| s.revision);
                                                        browse_agent_docs(
                                                            aid_s.clone(),
                                                            exp_rev,
                                                            doc_query.get_untracked(),
                                                            0,
                                                            editing.get_untracked(),
                                                        );
                                                    }
                                                >
                                                    <input
                                                        type="search"
                                                        data-inline-filter="true"
                                                        placeholder="Title or space"
                                                        aria-label="Search documents and files"
                                                        prop:value=move || doc_query.get()
                                                        on:input=move |ev| set_doc_query.set(event_target_value(&ev))
                                                    />
                                                    <button type="submit" class="btn" disabled=move || browse_loading.get() || saving.get()>
                                                        "Search"
                                                    </button>
                                                </form>
                                            })}

                                            {move || browse_error.get().map(|err| view! {
                                                <FlashError
                                                    message=err
                                                    on_retry=Callback::new(move |()| {
                                                        if browse_loading.get_untracked() || saving.get_untracked() {
                                                            return;
                                                        }
                                                        if editing.get_untracked() {
                                                            if let Some(aid_retry) = aid_retry_store.try_get_value() {
                                                                let exp_rev = edit_snapshot
                                                                    .get_untracked()
                                                                    .map_or(agent_revision, |s| s.revision);
                                                                browse_agent_docs(
                                                                    aid_retry,
                                                                    exp_rev,
                                                                    doc_query.get_untracked(),
                                                                    doc_offset.get_untracked(),
                                                                    true,
                                                                );
                                                            }
                                                        } else {
                                                            load_agents();
                                                        }
                                                    })
                                                />
                                            })}

                                            {move || match page_state.get() {
                                                1 => view! { <LoadingBox message="Loading access..." /> }.into_any(),
                                                2 => view! {
                                                    <>
                                                        <table>
                                                            <thead>
                                                                <tr>
                                                                    <th>"Name"</th>
                                                                    <th>{move || if editing.get() { "Included by" } else { "Access" }}</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                <For
                                                                    each=move || visible_docs.get()
                                                                    key=|(row, is_edit)| (
                                                                        row.id,
                                                                        row.title.clone(),
                                                                        row.space.clone(),
                                                                        row.archived,
                                                                        row.role,
                                                                        row.sensitive,
                                                                        row.kind,
                                                                        *is_edit,
                                                                    )
                                                                    children=move |(row, is_edit)| {
                                                                        let doc_id = row.id;
                                                                        let row_circles = row.circles.clone();
                                                                        let row_archived = row.archived;
                                                                        let access_text = agent_rows_store.with_value(|agent_rows| {
                                                                            scopes_rows_store.with_value(|scopes_rows| {
                                                                                format_record_access(agent_rows, scopes_rows, &row, connected)
                                                                            })
                                                                        });
                                                                        let record_route = ConsoleRoute::record(doc_id, row.kind);
                                                                        let doc_href = record_route.to_href();
                                                                        let space_sub = if row_archived {
                                                                            format!("{} / Archived", row.space)
                                                                        } else {
                                                                            row.space.as_str().to_string()
                                                                        };
                                                                        view! {
                                                                            <tr>
                                                                                <td>
                                                                                    {if is_edit {
                                                                                        let aria_lbl = format!("Include {}", row.title);
                                                                                        view! {
                                                                                            <span class="agent-doc-check-row">
                                                                                                <QuietCheckbox
                                                                                                    checked=Signal::derive(move || {
                                                                                                        edit_records.with(|list| list.contains(&doc_id))
                                                                                                    })
                                                                                                    aria_label=aria_lbl
                                                                                                    disabled=saving
                                                                                                    on_toggle=Callback::new(move |()| {
                                                                                                        set_edit_records.update(|list| toggle_item(list, doc_id));
                                                                                                    })
                                                                                                />
                                                                                                <a
                                                                                                    href=doc_href
                                                                                                    target="_blank"
                                                                                                    rel="noopener noreferrer"
                                                                                                >
                                                                                                    {row.title}
                                                                                                </a>
                                                                                            </span>
                                                                                        }.into_any()
                                                                                    } else {
                                                                                        view! {
                                                                                            <a
                                                                                                href=doc_href
                                                                                                on:click=move |ev: ev::MouseEvent| {
                                                                                                    if !crate::ui::consume_spa_click(&ev) {
                                                                                                        return;
                                                                                                    }
                                                                                                    let _ = on_navigate.try_run(record_route.clone());
                                                                                                }
                                                                                            >
                                                                                                {row.title}
                                                                                            </a>
                                                                                        }.into_any()
                                                                                    }}
                                                                                    <small>{space_sub}</small>
                                                                                </td>
                                                                                <td>
                                                                                    {if is_edit {
                                                                                        view! {
                                                                                            <span>
                                                                                                {move || {
                                                                                                    if !edit_selected_only.get() {
                                                                                                        "Everything".to_string()
                                                                                                    } else {
                                                                                                        format_edit_inclusion(
                                                                                                            doc_id,
                                                                                                            &row_circles,
                                                                                                            &edit_records.get(),
                                                                                                            &edit_circles.get(),
                                                                                                        )
                                                                                                    }
                                                                                                }}
                                                                                            </span>
                                                                                        }.into_any()
                                                                                    } else {
                                                                                        access_text.into_any()
                                                                                    }}
                                                                                </td>
                                                                            </tr>
                                                                        }
                                                                    }
                                                                />
                                                            </tbody>
                                                        </table>
                                                        {move || {
                                                            let (has_more, is_empty_docs) = page.with(|opt| {
                                                                opt.as_ref().map_or((false, false), |p| {
                                                                    (
                                                                        p.records.len() > AGENTS_PER_PAGE as usize,
                                                                        p.records.is_empty(),
                                                                    )
                                                                })
                                                            });
                                                            visible_docs_is_empty_note(has_more, is_empty_docs)
                                                        }}
                                                        {move || {
                                                            let cur_offset = doc_offset.get();
                                                            let has_more = page.with(|opt| {
                                                                opt.as_ref().is_some_and(|p| {
                                                                    p.records.len() > AGENTS_PER_PAGE as usize
                                                                })
                                                            });
                                                            (cur_offset > 0 || has_more).then(|| view! {
                                                                <div class="row actions">
                                                                    <button
                                                                        type="button"
                                                                        class="btn"
                                                                        disabled=move || browse_loading.get() || cur_offset == 0
                                                                        on:click=move |_| {
                                                                            let prev_offset = cur_offset.saturating_sub(AGENTS_PER_PAGE);
                                                                            let exp_rev = edit_snapshot
                                                                                .get_untracked()
                                                                                .map_or(agent_revision, |s| s.revision);
                                                                            let Some(aid_prev_btn) = aid_prev_store.try_get_value() else {
                                                                                return;
                                                                            };
                                                                            browse_agent_docs(
                                                                                aid_prev_btn,
                                                                                exp_rev,
                                                                                doc_query.get_untracked(),
                                                                                prev_offset,
                                                                                editing.get_untracked(),
                                                                            );
                                                                        }
                                                                    >
                                                                        "Previous"
                                                                    </button>
                                                                    <button
                                                                        type="button"
                                                                        class="btn"
                                                                        disabled=move || browse_loading.get() || !has_more
                                                                        on:click=move |_| {
                                                                            let exp_rev = edit_snapshot
                                                                                .get_untracked()
                                                                                .map_or(agent_revision, |s| s.revision);
                                                                            let Some(aid_next_btn) = aid_next_store.try_get_value() else {
                                                                                return;
                                                                            };
                                                                            browse_agent_docs(
                                                                                aid_next_btn,
                                                                                exp_rev,
                                                                                doc_query.get_untracked(),
                                                                                cur_offset.saturating_add(AGENTS_PER_PAGE),
                                                                                editing.get_untracked(),
                                                                            );
                                                                        }
                                                                    >
                                                                        "Next"
                                                                    </button>
                                                                </div>
                                                            })
                                                        }}
                                                    </>
                                                }.into_any(),
                                                _ => ().into_any(),
                                            }}
                                        </>
                                    }.into_any()
                                }}
                            </>
                        }.into_any();
                    }

                    // Directory view
                    let directory = all_agents;
                    if !loaded.get() && directory.is_empty() {
                        return view! { <LoadingBox message="Loading access..." /> }.into_any();
                    }

                    let dir_ids: HashSet<AgentId> = directory.iter().map(|e| e.id.clone()).collect();
                    let older_inactive: Vec<InactiveAgentView> = all_inactive
                        .into_iter()
                        .filter(|row| !dir_ids.contains(&row.agent_id))
                        .collect();
                    let has_directory = !directory.is_empty();
                    let dir_store = StoredValue::new(directory);
                    let inactive_store = StoredValue::new(inactive_ids);
                    let filtered_agents = Memo::new(move |_| {
                        let q = dir_query.get().trim().to_ascii_lowercase();
                        dir_store.with_value(|dir| {
                            dir.iter()
                                .filter(|agent| {
                                    q.is_empty()
                                        || display_agent_name(agent).to_ascii_lowercase().contains(&q)
                                        || agent.client.to_ascii_lowercase().contains(&q)
                                        || agent.issuer.to_ascii_lowercase().contains(&q)
                                })
                                .cloned()
                                .collect::<Vec<_>>()
                        })
                    });

                    view! {
                        <>
                            {if has_directory {
                                view! {
                                    <>
                                        <div class="agents-filter-bar">
                                            <InlineFilterInput
                                                value=Signal::derive(move || dir_query.get())
                                                placeholder=Signal::stored("Filter...".to_string())
                                                aria_label=Signal::stored("Filter agents".to_string())
                                                wrap_class="collection-search-wrap agents-filter-wrap"
                                                on_input=Callback::new(move |val| set_dir_query.set(val))
                                                on_clear=Callback::new(move |()| set_dir_query.set(String::new()))
                                            />
                                        </div>
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>"Agent"</th>
                                                    <th>"Access"</th>
                                                    <th class="wide">"Last seen"</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                <For
                                                    each=move || filtered_agents.get()
                                                    key=move |agent| (
                                                        agent.id.clone(),
                                                        agent.name.clone(),
                                                        agent.revision,
                                                        agent.seen,
                                                        is_agent_connected(agent, cur_now),
                                                        inactive_store.with_value(|s| s.contains(&agent.id)),
                                                    )
                                                    children=move |agent| {
                                                        let aid_open = agent.id.clone();
                                                        let aid_forget = agent.id.clone();
                                                        let name = display_agent_name(&agent);
                                                        let name_forget = name.clone();
                                                        let href = format!("/?tab=agents&agent={}", agent.id.as_str());
                                                        let is_inactive = inactive_store
                                                            .with_value(|s| s.contains(&agent.id));
                                                        let dup_name = dir_store.with_value(|dir| {
                                                            dir.iter().any(|other| {
                                                                other.id != agent.id && display_agent_name(other) == name
                                                            })
                                                        });
                                                        let connected = is_agent_connected(&agent, cur_now);
                                                        let limit_label = if !agent.selected {
                                                            "Everything"
                                                        } else if !agent.records.is_empty() || !agent.circles.is_empty() {
                                                            "Selected"
                                                        } else {
                                                            "None"
                                                        };
                                                        let dup_sub = dup_name.then(|| {
                                                            if agent.client == "external-as" {
                                                                agent.issuer.as_str().to_string()
                                                            } else {
                                                                agent.client.clone()
                                                            }
                                                        });
                                                        let seen_label = format_relative_past_ts(agent.seen);
                                                        let seen_raw = format_ts_iso(agent.seen);
                                                        view! {
                                                            <tr>
                                                                <td>
                                                                    <a
                                                                        href=href
                                                                        on:click=move |ev: ev::MouseEvent| {
                                                                            if !crate::ui::consume_spa_click(&ev) {
                                                                                return;
                                                                            }
                                                                            let _ = on_select_route.try_run(SettingsRoute::agents(Some(aid_open.clone())));
                                                                        }
                                                                    >
                                                                        <strong><bdi>{name}</bdi></strong>
                                                                    </a>
                                                                    {(!connected).then(|| view! {
                                                                        <small>"Disconnected"</small>
                                                                    })}
                                                                    {dup_sub.map(|sub| view! {
                                                                        <small>{sub}</small>
                                                                    })}
                                                                    {is_inactive.then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-ghost btn-sm"
                                                                            disabled=move || saving.get()
                                                                            on:click=move |_| open_forget(aid_forget.clone(), name_forget.clone())
                                                                        >
                                                                            "Forget"
                                                                        </button>
                                                                    })}
                                                                </td>
                                                                <td>{limit_label}</td>
                                                                <td class="wide" title=seen_raw>{seen_label}</td>
                                                            </tr>
                                                        }
                                                    }
                                                />
                                            </tbody>
                                        </table>
                                        {move || filtered_agents.with(Vec::is_empty).then(|| view! {
                                            <EmptyState title="No matching agents.">
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| set_dir_query.set(String::new())
                                                >
                                                    "Clear filter"
                                                </button>
                                            </EmptyState>
                                        })}
                                    </>
                                }.into_any()
                            } else if !loading.get() && load_error.get().is_none() {
                                view! {
                                    <EmptyState title="No agents yet" />
                                }.into_any()
                            } else {
                                ().into_any()
                            }}

                            {(!older_inactive.is_empty()).then(|| view! {
                                <details>
                                    <summary>{format!("Saved names ({})", older_inactive.len())}</summary>
                                    {older_inactive.into_iter().map(|saved| {
                                        let aid = saved.agent_id;
                                        let name = saved.name;
                                        let name_btn = name.clone();
                                        view! {
                                            <p>
                                                <bdi>{name}</bdi>
                                                " "
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || saving.get()
                                                    on:click=move |_| open_forget(aid.clone(), name_btn.clone())
                                                >
                                                    "Forget"
                                                </button>
                                            </p>
                                        }
                                    }).collect_view()}
                                </details>
                            })}
                        </>
                    }.into_any()
                }}

                {move || confirm_forget.get().map(|pending| view! {
                    <ConfirmModal
                        spec=pending.spec
                        busy=confirm_busy
                        on_confirm=Callback::new(execute_forget)
                        on_cancel=Callback::new(move |()| set_confirm_forget.set(None))
                    />
                })}
            </section>
        </>
    }
}

fn visible_docs_is_empty_note(has_more: bool, is_empty: bool) -> impl IntoView {
    (!has_more && is_empty).then(|| view! { <EmptyState title="No matching documents." /> })
}

/// Find, Read or Edit for all ordinary documents or files.
#[component]
fn LevelChoice(
    label: &'static str,
    level: RwSignal<RecordLevel>,
    #[prop(into)] disabled: Signal<bool>,
) -> impl IntoView {
    view! {
        <p>{label}</p>
        <div class="flush-list" role="radiogroup" aria-label=label>
            {RecordLevel::VARIANTS.iter().copied().map(|choice| view! {
                <label class="u-contents">
                    <FlushRadioRow
                        selected=Signal::derive(move || level.get() == choice)
                        disabled=disabled
                        on_select=Callback::new(move |()| level.set(choice))
                    >
                        {record_level_label(choice)}
                    </FlushRadioRow>
                </label>
            }).collect_view()}
        </div>
    }
}
