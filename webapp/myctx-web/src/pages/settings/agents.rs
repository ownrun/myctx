use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter};
use myctx_wire::agents::{
    AgentDocumentView, AgentDocumentsPage, AgentDocumentsQuery, AgentLimitsRequest, AgentView,
    InactiveAgentView, SecretApprovalView,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use super::approvals::{SecretApprovalsView, access_agent_id, group_approvals};
use crate::app::AppOverlayState;
use crate::routes::SettingsRoute;

const AGENTS_PER_PAGE: u32 = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingForget {
    spec: ConfirmDialogSpec,
    agent_id: String,
    label: String,
}

fn validate_agent_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 || trimmed.chars().any(char::is_control) {
        return Err("Use 1 to 80 characters on one line.".to_string());
    }
    Ok(trimmed.to_string())
}

fn toggle_item<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if let Some(pos) = list.iter().position(|x| x == &item) {
        list.remove(pos);
    } else {
        list.push(item);
    }
}

fn is_agent_connected(agent: &AgentView, now_ms: f64) -> bool {
    agent
        .tokens
        .iter()
        .any(|t| js_sys::Date::parse(&t.until) > now_ms)
}

fn active_agent_scopes(agent: &AgentView, now_ms: f64) -> HashSet<String> {
    agent
        .tokens
        .iter()
        .filter(|t| js_sys::Date::parse(&t.until) > now_ms)
        .flat_map(|t| t.scopes.iter().cloned())
        .collect()
}

fn format_document_access(
    agent: &AgentView,
    active_scopes: &HashSet<String>,
    row: &AgentDocumentView,
    secrets_enabled: bool,
    has_approved_secret: bool,
    connected: bool,
) -> String {
    if !connected {
        return "Disconnected".to_string();
    }
    let empty_selection = agent.selected && agent.documents.is_empty() && agent.circles.is_empty();
    if empty_selection {
        return "No access".to_string();
    }
    let notes = active_scopes.contains("context:read");
    let downloads = active_scopes.contains("vault:read");
    let secrets = secrets_enabled && (notes || downloads);

    let mut labels: Vec<&'static str> = Vec::new();
    let can_write = row.role != "read";
    if notes {
        labels.push(if can_write && active_scopes.contains("context:write") {
            "Edit"
        } else {
            "Read"
        });
    }
    if downloads && !row.archived && can_write && active_scopes.contains("vault:write") {
        labels.push("Upload");
    }
    if active_scopes.contains("sharing:write") && row.role == "owner" {
        labels.push("Share");
    }
    if secrets && !row.archived && row.has_secret {
        labels.push(if has_approved_secret {
            "Approved secrets"
        } else {
            "Ask first"
        });
    }
    if !labels.is_empty() {
        labels.join(" / ")
    } else if downloads && !row.archived && !row.files.is_empty() {
        "Files only".to_string()
    } else {
        "No access".to_string()
    }
}

#[component]
pub fn AgentsSettingsView(
    api: ConsoleApi,
    secrets_enabled: bool,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_open_doc: Callback<Uuid>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let list_gen = GenCounter::new();
    let browse_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let overlay_state = use_context::<AppOverlayState>();

    let (agents, set_agents) = signal(Vec::<AgentView>::new());
    let (approvals, set_approvals) = signal(Vec::<SecretApprovalView>::new());
    let (inactive, set_inactive) = signal(Vec::<InactiveAgentView>::new());
    let (loaded, set_loaded) = signal(false);
    let (loading, set_loading) = signal(true);
    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);

    // Directory search
    let (dir_query, set_dir_query) = signal(String::new());

    // Agent detail browse/edit state
    let (page, set_page) = signal(Option::<AgentDocumentsPage>::None);
    let (browse_loading, set_browse_loading) = signal(false);
    let (browse_error, set_browse_error) = signal(Option::<String>::None);
    let (doc_query, set_doc_query) = signal(String::new());
    let (doc_offset, set_doc_offset) = signal(0u32);

    let (editing, set_editing) = signal(false);
    let (edit_selected_only, set_edit_selected_only) = signal(false);
    let (edit_files, set_edit_files) = signal(true);
    let (edit_documents, set_edit_documents) = signal(Vec::<Uuid>::new());
    let (edit_circles, set_edit_circles) = signal(Vec::<String>::new());

    let (renaming, set_renaming) = signal(false);
    let (rename_value, set_rename_value) = signal(String::new());
    let (saving, set_saving) = signal(false);
    let (action_error, set_action_error) = signal(Option::<String>::None);
    let (confirm_forget, set_confirm_forget) = signal(Option::<PendingForget>::None);

    let selected_agent_id = Signal::derive(move || route.get().selected);

    let browse_agent_docs = move |agent_id: String, q: String, offset: u32, edit_mode: bool| {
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
        let call = client.agent_documents(
            &agent_id,
            &AgentDocumentsQuery {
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
                    let cached_rev = agents.with_untracked(|list| {
                        list.iter().find(|a| a.id == agent_id).map(|a| a.revision)
                    });
                    if let Some(expected_rev) = cached_rev
                        && p.revision != expected_rev
                    {
                        let _ = set_action_error.try_set(Some(
                            "Agent access changed in another session. Refresh to load the latest limits."
                                .to_string(),
                        ));
                        let _ = set_editing.try_set(false);
                    }
                    let _ = set_doc_offset.try_set(offset);
                    let _ = set_page.try_set(Some(p));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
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
        set_loading.set(true);
        set_editing.set(false);
        set_renaming.set(false);
        set_action_error.set(None);
        let agents_call = client.agents();
        let approvals_call = secrets_enabled.then(|| client.secret_approvals(None));
        let inactive_call = secrets_enabled.then(|| client.inactive_agents());
        spawn_local(async move {
            let agents_res = agents_call.await;
            let approvals_res = match approvals_call {
                Some(call) => Some(call.await),
                None => None,
            };
            let inactive_res = match inactive_call {
                Some(call) => Some(call.await),
                None => None,
            };
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match agents_res {
                Ok(list) => {
                    let _ = set_load_error.try_set(None);
                    let sel = selected_agent_id.get_untracked();
                    let should_browse = sel.as_deref().and_then(|id| {
                        list.iter()
                            .find(|a| a.id == id && is_agent_connected(a, js_sys::Date::now()))
                            .map(|a| a.id.clone())
                    });
                    let _ = set_agents.try_set(list);
                    if let Some(Ok(ap)) = approvals_res {
                        let _ = set_approvals.try_set(ap);
                    }
                    if let Some(Ok(inact)) = inactive_res {
                        let _ = set_inactive.try_set(inact);
                    }
                    if let Some(aid) = should_browse {
                        browse_agent_docs(aid, String::new(), 0, false);
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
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

    // React to URL selection changes (directory <-> detail or switching agent).
    let last_selected = StoredValue::new(selected_agent_id.get_untracked());
    Effect::new(move || {
        let next = selected_agent_id.get();
        let changed = last_selected
            .try_get_value()
            .is_none_or(|prev| prev != next);
        if changed {
            last_selected.set_value(next.clone());
            browse_gen.bump();
            set_editing.set(false);
            set_renaming.set(false);
            set_action_error.set(None);
            set_browse_error.set(None);
            set_doc_query.set(String::new());
            set_doc_offset.set(0);
            set_page.set(None);
            if let Some(aid) = next {
                let is_connected = agents.with_untracked(|list| {
                    list.iter()
                        .find(|a| a.id == aid)
                        .is_some_and(|a| is_agent_connected(a, js_sys::Date::now()))
                });
                if is_connected {
                    browse_agent_docs(aid, String::new(), 0, false);
                }
            }
        }
    });

    let on_rename_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if saving.get_untracked() {
            return;
        }
        let Some(agent_id) = selected_agent_id.get_untracked() else {
            return;
        };
        let next_name = match validate_agent_name(&rename_value.get_untracked()) {
            Ok(n) => n,
            Err(msg) => {
                set_action_error.set(Some(msg));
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
                        load_agents();
                    }
                    on_flash(format!("Renamed agent to \"{next_name}\"."));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.ambiguous {
                            load_agents();
                        }
                        let _ = set_action_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let save_access = move |agent_id: String, revision: i64| {
        if saving.get_untracked() || browse_loading.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let selected_only = edit_selected_only.get_untracked();
        let req = AgentLimitsRequest {
            revision,
            selected: selected_only,
            files: edit_files.get_untracked(),
            documents: if selected_only {
                edit_documents.get_untracked()
            } else {
                Vec::new()
            },
            circles: if selected_only {
                edit_circles.get_untracked()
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
                        let _ = set_editing.try_set(false);
                        load_agents();
                    }
                    on_flash("Agent access updated.".to_string());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.ambiguous {
                            load_agents();
                        }
                        let _ = set_action_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let execute_forget = move |()| {
        let Some(pending) = confirm_forget.get_untracked() else {
            return;
        };
        set_confirm_forget.set(None);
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
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        load_agents();
                    }
                    on_flash(format!("Forgot saved agent name \"{}\".", pending.label));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_agents();
                        }
                        on_flash(format!("Could not forget agent: {}", err.message));
                    }
                }
            }
        });
    };

    let open_forget = move |agent_id: String, label: String| {
        if overlay_state.is_some_and(|o| o.search_open.get_untracked()) || saving.get_untracked() {
            return;
        }
        set_confirm_forget.set(Some(PendingForget {
            spec: ConfirmDialogSpec {
                title: format!("Forget {label}?"),
                body: "This releases the saved name. Audit history stays available.".to_string(),
                confirm_label: "Forget".to_string(),
                danger: true,
            },
            agent_id,
            label,
        }));
    };

    let confirm_busy = Signal::derive(|| false);

    view! {
        <div>
            <div class="sheet-header">
                <div>
                    <h2 style="margin:0;">"Agent access"</h2>
                    <div class="muted">"Control which documents, ordinary files, and circles each connected AI assistant can access."</div>
                </div>
                <button
                    type="button"
                    class="btn btn-sm"
                    disabled=move || loading.get() || saving.get()
                    on:click=move |_| load_agents()
                >
                    {move || if loading.get() { "Refreshing..." } else { "Refresh" }}
                </button>
            </div>

            {move || load_error.get().map(|err| view! {
                <div class="banner banner-err">
                    <span>{format!("Could not load agents: {}", err.message)}</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get()
                        on:click=move |_| load_agents()
                    >
                        "Retry"
                    </button>
                </div>
            })}

            {move || action_error.get().map(|err| view! {
                <div class="banner banner-err"><span>{err}</span></div>
            })}

            {move || {
                let now_ms = js_sys::Date::now();
                let all_agents = agents.get();
                let all_approvals = approvals.get();
                let all_inactive = inactive.get();
                let by_agent: HashMap<String, _> = group_approvals(&all_approvals, true)
                    .into_iter()
                    .map(|g| (g.id.clone(), g))
                    .collect();
                let inactive_ids: HashSet<String> =
                    all_inactive.iter().map(|i| i.agent_id.clone()).collect();

                // Agent detail view
                if let Some(sel_id) = selected_agent_id.get() {
                    let maybe_agent = all_agents.into_iter().find(|a| a.id == sel_id);
                    let Some(agent) = maybe_agent else {
                        return view! {
                            <div class="section-card">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    style="margin-bottom:10px;"
                                    on:click=move |_| {
                                        let _ = on_select_route.try_run(SettingsRoute::agents(None));
                                    }
                                >
                                    "All agents"
                                </button>
                                <p class="muted">
                                    {if !loaded.get() || loading.get() {
                                        "Loading agent details..."
                                    } else {
                                        "This agent is unavailable."
                                    }}
                                </p>
                            </div>
                        }.into_any();
                    };

                    let connected = is_agent_connected(&agent, now_ms);
                    let active_scopes = active_agent_scopes(&agent, now_ms);
                    let agent_id_edit = agent.id.clone();
                    let agent_id_save = agent.id.clone();
                    let agent_id_search = agent.id.clone();
                    let agent_id_prev = agent.id.clone();
                    let agent_id_next = agent.id.clone();
                    let agent_id_cancel = agent.id.clone();
                    let agent_name_init = agent.name.clone();
                    let agent_revision = agent.revision;
                    let can_rename = agent.client != "external-as";

                    let init_selected = agent.selected;
                    let init_files = agent.files;
                    let init_docs = agent.documents.clone();
                    let init_circles = agent.circles.clone();

                    let approved_doc_ids: HashSet<Uuid> = all_approvals
                        .iter()
                        .filter(|r| {
                            (access_agent_id(r) == agent.id || r.agent_id == agent.id)
                                && r.available
                                && r.decision != "pending"
                        })
                        .map(|r| r.document_id)
                        .collect();

                    let agent_for_rows = agent.clone();
                    let scopes_for_rows = active_scopes.clone();
                    let token_count = agent.tokens.len();

                    return view! {
                        <div>
                            <div class="filter-bar">
                                <div class="pill-group" style="align-items:center;">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            let _ = on_select_route.try_run(SettingsRoute::agents(None));
                                        }
                                    >
                                        "All agents"
                                    </button>
                                    <h3 style="margin:0;">{agent.name.clone()}</h3>
                                    <span class="badge">
                                        {if connected { "Connected" } else { "Disconnected" }}
                                    </span>
                                </div>
                                <div class="pill-group">
                                    {(can_rename && !editing.get() && !renaming.get()).then(|| {
                                        let initial = agent_name_init.clone();
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || saving.get()
                                                on:click=move |_| {
                                                    set_rename_value.set(initial.clone());
                                                    set_renaming.set(true);
                                                }
                                            >
                                                "Rename"
                                            </button>
                                        }
                                    })}
                                    {(!editing.get() && !renaming.get()).then(|| {
                                        let aid = agent_id_edit.clone();
                                        let docs = init_docs.clone();
                                        let circs = init_circles.clone();
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                disabled=move || saving.get() || browse_loading.get()
                                                on:click=move |_| {
                                                    set_editing.set(true);
                                                    set_edit_selected_only.set(init_selected);
                                                    set_edit_files.set(init_files);
                                                    set_edit_documents.set(docs.clone());
                                                    set_edit_circles.set(circs.clone());
                                                    set_doc_query.set(String::new());
                                                    browse_agent_docs(aid.clone(), String::new(), 0, true);
                                                }
                                            >
                                                "Edit access"
                                            </button>
                                        }
                                    })}
                                </div>
                            </div>

                            {move || renaming.get().then(|| view! {
                                <form class="section-card inline-form" on:submit=on_rename_submit>
                                    <input
                                        type="text"
                                        class="text-input"
                                        maxlength="80"
                                        aria-label="Agent display name"
                                        disabled=move || saving.get()
                                        prop:value=move || rename_value.get()
                                        on:input=move |ev| set_rename_value.set(event_target_value(&ev))
                                    />
                                    <button
                                        type="submit"
                                        class="btn btn-primary btn-sm"
                                        disabled=move || saving.get() || rename_value.get().trim().is_empty()
                                    >
                                        "Save name"
                                    </button>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || saving.get()
                                        on:click=move |_| set_renaming.set(false)
                                    >
                                        "Cancel"
                                    </button>
                                </form>
                            })}

                            <section class="section-card" aria-label="Agent connection details">
                                <div class="muted" style="font-size:12px;">
                                    {format!(
                                        "Client: {} - Issuer: {} - Last seen: {} - Active tokens: {}",
                                        agent.client, agent.issuer, agent.seen, token_count
                                    )}
                                </div>
                                {(!active_scopes.is_empty()).then(|| {
                                    let mut sorted: Vec<String> = active_scopes.into_iter().collect();
                                    sorted.sort();
                                    view! {
                                        <div class="pill-group" style="margin-top:8px;">
                                            {sorted.into_iter().map(|s| view! {
                                                <span class="badge mono">{s}</span>
                                            }).collect_view()}
                                        </div>
                                    }
                                })}
                            </section>

                            {move || editing.get().then(|| {
                                let aid_save = agent_id_save.clone();
                                let aid_cancel = agent_id_cancel.clone();
                                let available_circles = page.get().map(|p| p.circles).unwrap_or_default();
                                view! {
                                    <section class="section-card" aria-label="Edit agent access limits">
                                        <h3 style="margin-top:0;">"Access scope"</h3>
                                        <div class="pill-group" style="margin-bottom:10px;">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                class:btn-primary=move || !edit_selected_only.get()
                                                disabled=move || saving.get()
                                                on:click=move |_| set_edit_selected_only.set(false)
                                            >
                                                "All documents"
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                class:btn-primary=move || edit_selected_only.get()
                                                disabled=move || saving.get()
                                                on:click=move |_| set_edit_selected_only.set(true)
                                            >
                                                "Selected documents & circles"
                                            </button>
                                        </div>

                                        <label class="checkbox-label" style="margin-bottom:12px;">
                                            <input
                                                type="checkbox"
                                                disabled=move || saving.get()
                                                prop:checked=move || edit_files.get()
                                                on:change=move |ev| {
                                                    if let Some(target) = ev.target()
                                                        && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                    {
                                                        set_edit_files.set(input.checked());
                                                    }
                                                }
                                            />
                                            <span>"Allow ordinary file access"</span>
                                        </label>

                                        {move || (edit_selected_only.get() && !available_circles.is_empty()).then(|| view! {
                                            <div style="margin-bottom:12px;">
                                                <div class="muted" style="font-size:12px;margin-bottom:6px;">
                                                    "Include circles:"
                                                </div>
                                                <div class="pill-group">
                                                    {available_circles.clone().into_iter().map(|cname| {
                                                        let c_check = cname.clone();
                                                        let c_toggle = cname.clone();
                                                        view! {
                                                            <label class="checkbox-label">
                                                                <input
                                                                    type="checkbox"
                                                                    disabled=move || saving.get()
                                                                    prop:checked=move || edit_circles.with(|list| list.contains(&c_check))
                                                                    on:change=move |_| {
                                                                        set_edit_circles.update(|list| toggle_item(list, c_toggle.clone()));
                                                                    }
                                                                />
                                                                <span>{cname}</span>
                                                            </label>
                                                        }
                                                    }).collect_view()}
                                                </div>
                                            </div>
                                        })}

                                        <div class="pill-group">
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                disabled=move || saving.get() || browse_loading.get()
                                                on:click=move |_| save_access(aid_save.clone(), agent_revision)
                                            >
                                                {move || if saving.get() { "Saving..." } else { "Save access" }}
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || saving.get()
                                                on:click=move |_| {
                                                    set_editing.set(false);
                                                    set_doc_query.set(String::new());
                                                    if connected {
                                                        browse_agent_docs(aid_cancel.clone(), String::new(), 0, false);
                                                    } else {
                                                        set_page.set(None);
                                                    }
                                                }
                                            >
                                                "Cancel"
                                            </button>
                                        </div>
                                    </section>
                                }
                            })}

                            <section class="section-card" aria-label="Accessible documents">
                                <div class="filter-bar">
                                    <h3 style="margin:0;">
                                        {move || if editing.get() { "Select documents" } else { "Accessible documents" }}
                                    </h3>
                                    {(connected || editing.get()).then(|| {
                                        let aid_s = agent_id_search.clone();
                                        view! {
                                            <form
                                                class="inline-form"
                                                style="margin:0;"
                                                on:submit=move |ev: ev::SubmitEvent| {
                                                    ev.prevent_default();
                                                    browse_agent_docs(
                                                        aid_s.clone(),
                                                        doc_query.get_untracked(),
                                                        0,
                                                        editing.get_untracked(),
                                                    );
                                                }
                                            >
                                                <input
                                                    type="search"
                                                    class="text-input"
                                                    placeholder="Filter documents..."
                                                    aria-label="Filter documents"
                                                    prop:value=move || doc_query.get()
                                                    on:input=move |ev| set_doc_query.set(event_target_value(&ev))
                                                />
                                                <button type="submit" class="btn btn-sm" disabled=move || browse_loading.get()>
                                                    "Filter"
                                                </button>
                                            </form>
                                        }
                                    })}
                                </div>

                                {move || browse_error.get().map(|err| view! {
                                    <div class="banner banner-err"><span>{err}</span></div>
                                })}

                                {move || {
                                    if !connected && !editing.get() {
                                        return view! {
                                            <p class="muted">"This agent has no active tokens. Click Edit access to configure its limits for future sessions."</p>
                                        }.into_any();
                                    }
                                    if browse_loading.get() && page.get().is_none() {
                                        return view! { <p class="muted">"Loading documents..."</p> }.into_any();
                                    }
                                    let Some(p) = page.get() else {
                                        return view! { <p class="muted">"No documents loaded."</p> }.into_any();
                                    };
                                    let has_more = p.documents.len() > AGENTS_PER_PAGE as usize;
                                    let visible_docs: Vec<AgentDocumentView> = p
                                        .documents
                                        .into_iter()
                                        .take(AGENTS_PER_PAGE as usize)
                                        .collect();
                                    let cur_offset = doc_offset.get();
                                    let aid_p = agent_id_prev.clone();
                                    let aid_n = agent_id_next.clone();
                                    let is_edit = editing.get();
                                    let show_checkboxes = is_edit && edit_selected_only.get();

                                    view! {
                                        <div>
                                            {if visible_docs.is_empty() {
                                                view! { <p class="muted">"No documents match the current view."</p> }.into_any()
                                            } else {
                                                view! {
                                                    <div class="table-card">
                                                        <table>
                                                            <thead>
                                                                <tr>
                                                                    {show_checkboxes.then(|| view! { <th>"Include"</th> })}
                                                                    <th>"Document"</th>
                                                                    <th>"Space"</th>
                                                                    <th>"Access"</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                {visible_docs.into_iter().map(|row| {
                                                                    let doc_id = row.id;
                                                                    let access_text = format_document_access(
                                                                        &agent_for_rows,
                                                                        &scopes_for_rows,
                                                                        &row,
                                                                        secrets_enabled,
                                                                        approved_doc_ids.contains(&doc_id),
                                                                        connected,
                                                                    );
                                                                    let in_selected_circle = edit_circles.with(|cs| {
                                                                        row.circles.iter().any(|c| cs.contains(c))
                                                                    });
                                                                    view! {
                                                                        <tr>
                                                                            {show_checkboxes.then(|| view! {
                                                                                <td>
                                                                                    <input
                                                                                        type="checkbox"
                                                                                        aria-label=format!("Include {}", row.title)
                                                                                        disabled=move || saving.get() || in_selected_circle
                                                                                        prop:checked=move || {
                                                                                            in_selected_circle
                                                                                                || edit_documents.with(|list| list.contains(&doc_id))
                                                                                        }
                                                                                        on:change=move |_| {
                                                                                            set_edit_documents.update(|list| toggle_item(list, doc_id));
                                                                                        }
                                                                                    />
                                                                                </td>
                                                                            })}
                                                                            <td>
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-sm"
                                                                                    on:click=move |_| {
                                                                                        let _ = on_open_doc.try_run(doc_id);
                                                                                    }
                                                                                >
                                                                                    {row.title}
                                                                                </button>
                                                                            </td>
                                                                            <td><span class="badge">{row.space}</span></td>
                                                                            <td class="muted">{access_text}</td>
                                                                        </tr>
                                                                    }
                                                                }).collect_view()}
                                                            </tbody>
                                                        </table>
                                                    </div>
                                                }.into_any()
                                            }}

                                            {(cur_offset > 0 || has_more).then(|| view! {
                                                <div class="pill-group" style="margin-top:10px;">
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        disabled=move || browse_loading.get() || cur_offset == 0
                                                        on:click=move |_| {
                                                            let prev_offset = cur_offset.saturating_sub(AGENTS_PER_PAGE);
                                                            browse_agent_docs(
                                                                aid_p.clone(),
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
                                                        class="btn btn-sm"
                                                        disabled=move || browse_loading.get() || !has_more
                                                        on:click=move |_| {
                                                            browse_agent_docs(
                                                                aid_n.clone(),
                                                                doc_query.get_untracked(),
                                                                cur_offset.saturating_add(AGENTS_PER_PAGE),
                                                                editing.get_untracked(),
                                                            );
                                                        }
                                                    >
                                                        "Next"
                                                    </button>
                                                </div>
                                            })}
                                        </div>
                                    }.into_any()
                                }}
                            </section>

                            {secrets_enabled.then(|| view! {
                                <SecretApprovalsView
                                    api=api_store.try_get_value().unwrap_or_default()
                                    route=route
                                    embedded_agent_id=Some(sel_id.clone())
                                    on_select_route=on_select_route
                                    on_open_doc=on_open_doc
                                    on_flash=on_flash
                                    on_auth_err=on_auth_err
                                />
                            })}
                        </div>
                    }.into_any();
                }

                // Directory view
                if !loaded.get() && all_agents.is_empty() {
                    return view! { <p class="muted">"Loading connected agents..."</p> }.into_any();
                }

                let q = dir_query.get().trim().to_ascii_lowercase();
                let filtered: Vec<AgentView> = all_agents
                    .iter()
                    .filter(|a| {
                        q.is_empty()
                            || a.name.to_ascii_lowercase().contains(&q)
                            || a.client.to_ascii_lowercase().contains(&q)
                            || a.issuer.to_ascii_lowercase().contains(&q)
                    })
                    .cloned()
                    .collect();

                let active_ids: HashSet<&str> = all_agents.iter().map(|a| a.id.as_str()).collect();
                let older_inactive: Vec<InactiveAgentView> = all_inactive
                    .into_iter()
                    .filter(|row| !active_ids.contains(row.agent_id.as_str()))
                    .collect();

                view! {
                    <div>
                        {(!all_agents.is_empty()).then(|| view! {
                            <div class="filter-bar">
                                <input
                                    type="search"
                                    class="text-input"
                                    placeholder="Filter agents..."
                                    aria-label="Filter agents"
                                    prop:value=move || dir_query.get()
                                    on:input=move |ev| set_dir_query.set(event_target_value(&ev))
                                />
                            </div>
                        })}

                        {if all_agents.is_empty() {
                            view! {
                                <div class="section-card">
                                    <p class="muted" style="margin:0;">
                                        "Connected agents appear here after their first MCP request."
                                    </p>
                                </div>
                            }.into_any()
                        } else if filtered.is_empty() {
                            view! { <p class="muted">"No matching agents."</p> }.into_any()
                        } else {
                            view! {
                                <div class="table-card">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>"Agent"</th>
                                                <th>"Document limit"</th>
                                                {secrets_enabled.then(|| view! { <th>"Secrets"</th> })}
                                                <th>"Last seen"</th>
                                                <th>"Actions"</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filtered.into_iter().map(|a| {
                                                let aid_open = a.id.clone();
                                                let aid_manage = a.id.clone();
                                                let aid_forget = a.id.clone();
                                                let name_forget = a.name.clone();
                                                let connected = is_agent_connected(&a, now_ms);
                                                let is_inactive = inactive_ids.contains(&a.id);
                                                let limit_label = if !a.selected {
                                                    "All documents"
                                                } else if !a.documents.is_empty() || !a.circles.is_empty() {
                                                    "Selected"
                                                } else {
                                                    "None"
                                                };
                                                let group = by_agent.get(&a.id);
                                                let secrets_summary = match group {
                                                    Some(g) if g.pending > 0 => format!("{} pending", g.pending),
                                                    Some(g) if g.granted > 0 => format!("{} approved", g.granted),
                                                    _ => "None".to_string(),
                                                };
                                                view! {
                                                    <tr
                                                        class="clickable"
                                                        on:click=move |_| {
                                                            let _ = on_select_route.try_run(SettingsRoute::agents(Some(aid_open.clone())));
                                                        }
                                                    >
                                                        <td>
                                                            <div class="pill-group" style="align-items:center;">
                                                                <strong>{a.name.clone()}</strong>
                                                                {(!connected).then(|| view! {
                                                                    <span class="badge">"Disconnected"</span>
                                                                })}
                                                            </div>
                                                            <div class="muted" style="font-size:12px;">{a.client.clone()}</div>
                                                        </td>
                                                        <td class="muted">{limit_label}</td>
                                                        {secrets_enabled.then(|| view! {
                                                            <td class="muted">{secrets_summary}</td>
                                                        })}
                                                        <td class="mono muted">{a.seen}</td>
                                                        <td on:click=|ev| ev.stop_propagation()>
                                                            <div class="pill-group">
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        let _ = on_select_route.try_run(SettingsRoute::agents(Some(aid_manage.clone())));
                                                                    }
                                                                >
                                                                    "Manage"
                                                                </button>
                                                                {is_inactive.then(|| view! {
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-sm btn-danger"
                                                                        disabled=move || saving.get()
                                                                        on:click=move |_| open_forget(aid_forget.clone(), name_forget.clone())
                                                                    >
                                                                        "Forget"
                                                                    </button>
                                                                })}
                                                            </div>
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }}

                        {(!older_inactive.is_empty()).then(|| view! {
                            <section class="section-card" style="margin-top:16px;" aria-label="Saved inactive agent names">
                                <h3 style="margin-top:0;">{format!("Saved names ({})", older_inactive.len())}</h3>
                                {older_inactive.into_iter().map(|saved| {
                                    let aid = saved.agent_id;
                                    let name = saved.name;
                                    let name_btn = name.clone();
                                    view! {
                                        <div class="list-row">
                                            <span>{name}</span>
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
                                                disabled=move || saving.get()
                                                on:click=move |_| open_forget(aid.clone(), name_btn.clone())
                                            >
                                                "Forget"
                                            </button>
                                        </div>
                                    }
                                }).collect_view()}
                            </section>
                        })}
                    </div>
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
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_agent(selected: bool) -> AgentView {
        AgentView {
            id: "agent-1".to_string(),
            name: "Assistant".to_string(),
            client: "dyn$123".to_string(),
            issuer: "https://idp.example.com".to_string(),
            seen: "2026-12-20T00:00:00Z".to_string(),
            revision: 2,
            selected,
            files: true,
            documents: Vec::new(),
            circles: Vec::new(),
            tokens: Vec::new(),
        }
    }

    fn sample_doc(role: &str, has_secret: bool) -> AgentDocumentView {
        AgentDocumentView {
            id: Uuid::from_u128(1),
            title: "Taxes".to_string(),
            space: "personal".to_string(),
            role: role.to_string(),
            archived: false,
            has_secret,
            files: vec!["form.pdf".to_string()],
            circles: Vec::new(),
        }
    }

    #[test]
    fn validates_agent_names_and_toggles_selection_items() {
        assert_eq!(
            validate_agent_name("  My Assistant  "),
            Ok("My Assistant".to_string())
        );
        assert!(validate_agent_name("   ").is_err());
        assert!(validate_agent_name("line1\nline2").is_err());
        assert!(validate_agent_name(&"a".repeat(81)).is_err());

        let mut list = vec!["family".to_string()];
        toggle_item(&mut list, "cabin".to_string());
        assert_eq!(list, vec!["family", "cabin"]);
        toggle_item(&mut list, "family".to_string());
        assert_eq!(list, vec!["cabin"]);
    }

    #[test]
    fn computes_effective_document_access_summary() {
        let agent = sample_agent(false);
        let scopes: HashSet<String> = [
            "context:read",
            "context:write",
            "vault:read",
            "vault:write",
            "sharing:write",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let doc = sample_doc("owner", true);

        assert_eq!(
            format_document_access(&agent, &scopes, &doc, true, false, true),
            "Edit / Upload / Share / Ask first"
        );
        assert_eq!(
            format_document_access(&agent, &scopes, &doc, true, true, true),
            "Edit / Upload / Share / Approved secrets"
        );
        assert_eq!(
            format_document_access(&agent, &scopes, &doc, true, true, false),
            "Disconnected"
        );
        // Empty selected-only allowlist grants no access.
        let empty_selected = sample_agent(true);
        assert_eq!(
            format_document_access(&empty_selected, &scopes, &doc, true, true, true),
            "No access"
        );
    }
}
