use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{AgentLimitsRequest, AgentView, RecordKind, RecordLevel};
use myctx_types::{AgentId, AuthScope};

use super::model::{active_agent_scopes, allowed_level, is_agent_connected};
use crate::api::{ApiClientError, ConsoleApi};
use crate::ui::{AliveGuard, RadioLine, record_level_label};

/// What an agent may do with ordinary records without asking. Each choice is saved at once.
#[component]
pub(super) fn AgentLevels(
    api: ConsoleApi,
    agent_id: AgentId,
    agents: ReadSignal<Vec<AgentView>>,
    set_agents: WriteSignal<Vec<AgentView>>,
    sources_enabled: bool,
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
    // `saving` is also on while the page saves something else, such as a name.
    let saving_level = RwSignal::new(false);
    let show_saved = move || {
        if let Some(agent) = agents.with_untracked(find) {
            wanted.set(agent.level);
        }
    };
    Effect::new(move || {
        agent.track();
        if !saving.get_untracked() {
            show_saved();
        }
    });

    let pick = move |level: RecordLevel| {
        // With the arrow keys one choice follows another. The save that runs takes the last one too.
        if saving_level.get_untracked() {
            wanted.set(level);
            return;
        }
        if saving.get_untracked() {
            return;
        }
        wanted.set(level);
        let (Some(alive), Some(client)) =
            (alive.token(), store.try_with_value(|(api, _)| api.clone()))
        else {
            return;
        };
        saving_level.set(true);
        set_saving.set(true);
        spawn_local(async move {
            let result = loop {
                let level = wanted.get_untracked();
                let Some(now) = agents.with_untracked(find) else {
                    break Ok(());
                };
                if now.level == level {
                    break Ok(());
                }
                let limits = AgentLimitsRequest {
                    revision: now.revision,
                    selected: now.selected,
                    level,
                    records: None,
                    circles: None,
                };
                let saved = client.update_agent_access(&now.id, &limits).await;
                if saved.is_ok() {
                    // A file can have joined the selection since the page was loaded.
                    match client.agents().await {
                        Ok(list) => {
                            let _ = set_agents.try_set(list);
                        }
                        Err(err) => {
                            leptos::logging::warn!("Could not load the assistants: {err}");
                            // The level is saved. The old revision stays, so the server refuses the old selection.
                            let _ = set_agents.try_update(|list| {
                                if let Some(agent) = list.iter_mut().find(|a| a.id == now.id) {
                                    agent.level = level;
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
    let sources = move || {
        let agent = agent.get().filter(|_| sources_enabled)?;
        let scopes = active_agent_scopes(&agent, now_ms.get());
        scopes.contains(&AuthScope::SourcesRead).then(|| {
            if scopes.contains(&AuthScope::SourcesWrite) {
                "Read and manage"
            } else {
                "Read"
            }
        })
    };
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
                        disabled=Signal::derive(move || {
                            disabled.get() || saving.get() && !saving_level.get()
                        })
                        on_pick=Callback::new(pick)
                    />
                    {move || limit(RecordKind::Document, "documents")}
                    {move || limit(RecordKind::File, "files")}
                </div>
                <div class="agent-level-fixed">
                    <span>"Sensitive records"</span>
                    <span>"Only find. It always asks for more"</span>
                </div>
                {move || sources().map(|text| view! {
                    <div class="agent-level-fixed">
                        <span>"Connectors"</span>
                        <span>{text}</span>
                    </div>
                })}
            </div>
            <p>"Each level includes the one before it. Below Edit, it asks you before it reads or edits more, and it cannot add, archive or share anything."</p>
        </section>
    }
}
