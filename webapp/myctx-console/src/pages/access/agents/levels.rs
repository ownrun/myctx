use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{AgentLimitsRequest, AgentView, RecordKind, RecordLevel};
use myctx_types::{AgentId, AuthScope, USE_CONNECTED_ACCOUNTS_ALLOWS, USE_PASSWORDS_ALLOWS};

use super::model::{active_agent_scopes, allowed_level, is_agent_connected};
use crate::api::{ApiClientError, ConsoleApi};
use crate::ui::{AliveGuard, RadioLine, ToggleSwitch, record_level_label};

/// What an agent may do with ordinary records without asking, and whether it can use connected accounts and passwords. Each choice is saved at once.
#[component]
pub(super) fn AgentLevels(
    api: ConsoleApi,
    agent_id: AgentId,
    agents: ReadSignal<Vec<AgentView>>,
    set_agents: WriteSignal<Vec<AgentView>>,
    connectors_enabled: bool,
    now_ms: ReadSignal<f64>,
    saving: ReadSignal<bool>,
    set_saving: WriteSignal<bool>,
    /// While the selection of records is edited or the agents load.
    #[prop(into)]
    disabled: Signal<bool>,
    on_saved: Callback<()>,
    on_failed: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let store = StoredValue::new((api, agent_id));
    let find = move |list: &Vec<AgentView>| {
        store
            .try_with_value(|(_, id)| list.iter().find(|agent| agent.id == *id).cloned())
            .flatten()
    };
    let agent = Memo::new(move |_| agents.with(find));
    let wanted = RwSignal::new(RecordLevel::Find);
    let connected_accounts = RwSignal::new(false);
    let passwords = RwSignal::new(false);
    // `saving` is also on while the page saves something else, such as a name.
    let saving_level = RwSignal::new(false);
    let show_saved = move || {
        if let Some(agent) = agents.with_untracked(find) {
            wanted.set(agent.level);
            connected_accounts.set(agent.use_connected_accounts);
            passwords.set(agent.use_passwords);
        }
    };
    Effect::new(move || {
        agent.track();
        if !saving.get_untracked() {
            show_saved();
        }
    });

    // A switch only if the person changed it, so that a new level never brings back an old one.
    let save = move |level: RecordLevel,
                     mut use_connected_accounts: Option<bool>,
                     mut use_passwords: Option<bool>| {
        // With the arrow keys one choice follows another. The save that runs takes the last one too.
        if saving_level.get_untracked() {
            wanted.set(level);
            return;
        }
        if saving.get_untracked() {
            return;
        }
        wanted.set(level);
        if let Some(on) = use_connected_accounts {
            connected_accounts.set(on);
        }
        if let Some(on) = use_passwords {
            passwords.set(on);
        }
        let (Some(alive), Some(client)) =
            (alive.token(), store.try_with_value(|(api, _)| api.clone()))
        else {
            return;
        };
        saving_level.set(true);
        set_saving.set(true);
        spawn_local(async move {
            // From right after the last save. If something else changed since, the server refuses the next one.
            let mut revision = None;
            let result = loop {
                let level = wanted.get_untracked();
                let Some(now) = agents.with_untracked(find) else {
                    break Ok(());
                };
                if now.level == level
                    && use_connected_accounts.is_none_or(|on| on == now.use_connected_accounts)
                    && use_passwords.is_none_or(|on| on == now.use_passwords)
                {
                    break Ok(());
                }
                let limits = AgentLimitsRequest {
                    revision: revision.unwrap_or(now.revision),
                    selected: now.selected,
                    level,
                    records: None,
                    circles: None,
                    use_connected_accounts,
                    use_passwords,
                };
                let saved = client.update_agent_access(&now.id, &limits).await;
                if saved.is_ok() {
                    revision = Some(limits.revision + 1);
                    // A file can have joined the selection since the page was loaded.
                    match client.agents().await {
                        Ok(list) => {
                            let _ = set_agents.try_set(list);
                        }
                        Err(err) => {
                            leptos::logging::warn!("Could not load the assistants: {err}");
                            // The choice is saved. The old revision stays, so the server refuses the old selection.
                            let _ = set_agents.try_update(|list| {
                                if let Some(agent) = list.iter_mut().find(|a| a.id == now.id) {
                                    agent.level = level;
                                    agent.use_connected_accounts = use_connected_accounts
                                        .unwrap_or(agent.use_connected_accounts);
                                    agent.use_passwords =
                                        use_passwords.unwrap_or(agent.use_passwords);
                                }
                            });
                        }
                    }
                }
                if !alive.load(Ordering::Acquire) {
                    let _ = set_saving.try_set(false);
                    return;
                }
                if let Err(err) = saved {
                    break Err(err);
                }
                if wanted.get_untracked() == level {
                    break Ok(());
                }
                use_connected_accounts = None;
                use_passwords = None;
            };
            set_saving.set(false);
            saving_level.set(false);
            show_saved();
            let _ = match result {
                Ok(()) => on_saved.try_run(()),
                Err(err) => on_failed.try_run(err),
            };
        });
    };

    // What the sign-in leaves of the level. It can allow less than the person does here, and less for one kind.
    let limit = move |kind: RecordKind, name: &str| {
        let agent = agent.get()?;
        let (level, now) = (wanted.get(), now_ms.get());
        if !is_agent_connected(&agent, now) {
            return None;
        }
        match allowed_level(kind, level, &active_agent_scopes(&agent, now)) {
            None => Some(format!("Its sign-in does not allow {name}.")),
            Some(most) if most < level => Some(format!(
                "Its sign-in allows for {name} only: {}.",
                record_level_label(most)
            )),
            Some(_) => None,
        }
        .map(|text| view! { <small>{text}</small> })
    };
    let off = Memo::new(move |_| {
        let agent = agent.get()?;
        if agent.client == "external-as" {
            Some("Always off here, because myctx cannot tell these apps apart.")
        } else {
            agent
                .selected
                .then_some("Always off for an assistant that is limited to a selection.")
        }
    });
    let not_signed_in_for_connected_accounts = move || {
        let (agent, now) = (agent.get()?, now_ms.get());
        (is_agent_connected(&agent, now)
            && !active_agent_scopes(&agent, now).contains(&AuthScope::ContextRead))
        .then(|| view! { <div class="row-sub">"Its sign-in does not allow this."</div> })
    };
    let toggle = move |title: &'static str,
                       allows: &'static str,
                       value: RwSignal<bool>,
                       on_toggle: Callback<()>| {
        view! {
            <div class="toggle-row">
                <div class="row-main">
                    <div class="row-title">{title}</div>
                    <div class="row-sub row-sub-full">{move || off.get().unwrap_or(allows)}</div>
                    {not_signed_in_for_connected_accounts}
                </div>
                <ToggleSwitch
                    checked=value
                    aria_label=title
                    disabled=Signal::derive(move || disabled.get() || saving.get() || off.get().is_some())
                    on_toggle
                />
            </div>
        }
    };
    let locked = move || disabled.get() || saving.get() && !saving_level.get();
    let options = RecordLevel::VARIANTS
        .iter()
        .map(|level| (*level, record_level_label(*level)))
        .collect::<Vec<_>>();

    view! {
        <section>
            <h2>"What it may do without asking"</h2>
            <div class="agent-levels">
                <div>
                    <RadioLine
                        legend="Ordinary documents and files"
                        name="level"
                        options
                        value=wanted
                        disabled=Signal::derive(locked)
                        on_pick=Callback::new(move |level| save(level, None, None))
                    />
                    {move || limit(RecordKind::Document, "documents")}
                    {move || limit(RecordKind::File, "files")}
                </div>
                <div class="agent-level-fixed">
                    <span>"Sensitive records"</span>
                    <span>"Only find. It always asks for more"</span>
                </div>
            </div>
            <p>"Each level includes the one before it. Below Edit, it asks you before it reads or edits more, and it cannot add, archive or share anything."</p>
            {connectors_enabled.then(|| view! {
                {toggle(
                    "Use connected accounts",
                    USE_CONNECTED_ACCOUNTS_ALLOWS,
                    connected_accounts,
                    Callback::new(move |()| save(wanted.get_untracked(), Some(!connected_accounts.get_untracked()), None)),
                )}
                {toggle(
                    "Use passwords",
                    USE_PASSWORDS_ALLOWS,
                    passwords,
                    Callback::new(move |()| save(wanted.get_untracked(), None, Some(!passwords.get_untracked()))),
                )}
            })}
        </section>
    }
}
