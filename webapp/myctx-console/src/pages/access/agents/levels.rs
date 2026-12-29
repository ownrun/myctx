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
    let wanted = RwSignal::new((RecordLevel::Find, RecordLevel::Find));
    let show_saved = move || {
        if let Some(agent) = agents.with_untracked(find) {
            wanted.set((agent.documents, agent.files));
        }
    };
    Effect::new(move || {
        agent.track();
        if !saving.get_untracked() {
            show_saved();
        }
    });

    let pick = move |levels: (RecordLevel, RecordLevel)| {
        wanted.set(levels);
        // With the arrow keys one choice follows another. The save that runs takes the last one too.
        if saving.get_untracked() {
            return;
        }
        let (Some(alive), Some(client)) =
            (alive.token(), store.try_with_value(|(api, _)| api.clone()))
        else {
            return;
        };
        set_saving.set(true);
        spawn_local(async move {
            let result = loop {
                let (documents, files) = wanted.get_untracked();
                let Some(now) = agents.with_untracked(find) else {
                    break Ok(());
                };
                if (now.documents, now.files) == (documents, files) {
                    break Ok(());
                }
                let limits = AgentLimitsRequest {
                    revision: now.revision,
                    selected: now.selected,
                    documents,
                    files,
                    records: now.records,
                    circles: now.circles,
                };
                let saved = match client.update_agent_access(&now.id, &limits).await {
                    Ok(_) => client.agents().await,
                    Err(err) => Err(err),
                };
                let saved = saved.map(|list| {
                    let _ = set_agents.try_set(list);
                });
                if !alive.load(Ordering::Acquire) {
                    let _ = set_saving.try_set(false);
                    return;
                }
                if saved.is_err() {
                    break saved;
                }
                if wanted.get_untracked() == (documents, files) {
                    break Ok(());
                }
            };
            set_saving.set(false);
            show_saved();
            let _ = match result {
                Ok(()) => on_saved.try_run(()),
                Err(err) => on_failed.try_run(err),
            };
        });
    };

    // What the sign-in leaves of a level. It can allow less than the person does here.
    let limit = move |kind: RecordKind, level: RecordLevel| {
        let agent = agent.get()?;
        let now = now_ms.get();
        if !is_agent_connected(&agent, now) {
            return None;
        }
        match allowed_level(kind, level, &active_agent_scopes(&agent, now)) {
            None => Some("Its sign-in does not allow this.".to_string()),
            Some(most) if most < level => Some(format!(
                "Its sign-in allows only: {}.",
                record_level_label(most)
            )),
            Some(_) => None,
        }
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
    let options = || {
        RecordLevel::VARIANTS
            .iter()
            .map(|level| (*level, record_level_label(*level)))
            .collect::<Vec<_>>()
    };
    let note = move |text: Option<String>| text.map(|text| view! { <small>{text}</small> });
    let documents = Signal::derive(move || wanted.get().0);
    let files = Signal::derive(move || wanted.get().1);

    view! {
        <section>
            <h2>"What it may do without asking"</h2>
            <div class="agent-levels">
                <div>
                    <RadioLine
                        legend="Ordinary documents"
                        name="level-documents"
                        options=options()
                        value=documents
                        disabled
                        on_pick=Callback::new(move |level| pick((level, wanted.get_untracked().1)))
                    />
                    {move || note(limit(RecordKind::Document, documents.get()))}
                </div>
                <div>
                    <RadioLine
                        legend="Ordinary files"
                        name="level-files"
                        options=options()
                        value=files
                        disabled
                        on_pick=Callback::new(move |level| pick((wanted.get_untracked().0, level)))
                    />
                    {move || note(limit(RecordKind::File, files.get()))}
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
            <p>"Each level includes the one before it. For anything more, it asks you."</p>
        </section>
    }
}
