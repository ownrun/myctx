use leptos::prelude::*;
use myctx_console_api::access::{RecordAgentView, RecordReadView, RecordReader};
use myctx_console_api::records::ContentDocumentDetailResponse;

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, RouteLink};
use crate::pages::records::sensitive::{SensitiveChange, SensitiveDialog};
use crate::routes::{ConsoleRoute, FlashMessage, SettingsRoute};
use crate::ui::{
    Icon, IconName, IconSize, SectionHead, format_relative_future_ts, format_relative_past_ts,
    format_ts_iso, record_level_label,
};

/// Whether assistants have to ask, which of them can open the record now, and who opened it.
#[component]
pub(super) fn AssistantAccess(
    api_store: StoredValue<ConsoleApi>,
    doc: Signal<ContentDocumentDetailResponse>,
    /// Another change of who has the record runs, and can end in a dialog.
    busy: Signal<bool>,
    on_navigate: Callback<ConsoleRoute>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let change = RwSignal::new(None);
    let sensitive = Memo::new(move |_| doc.with(|d| d.sensitive));
    let may_change = Memo::new(move |_| doc.with(|d| d.my_access.is_owner()));
    let shows_reads = Memo::new(move |_| doc.with(|d| d.my_access.is_owner() && d.sensitive));
    // Load again after each change, because it can end an approval.
    let current = Memo::new(move |_| doc.with(|d| (d.id, d.revision)));

    view! {
        <section class="section-block" aria-label="Assistants">
            <SectionHead title="Assistants" />
            <div class="flush-list">
                <div class="flush-row">
                    <div class="row-main">
                        <div class="row-title-line">
                            <Show when=move || sensitive.get()>
                                <span class="row-cue" aria-hidden="true">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                </span>
                            </Show>
                            <span class="row-title">
                                {move || if sensitive.get() { "Sensitive" } else { "Not sensitive" }}
                            </span>
                        </div>
                        <div class="access-space-desc">
                            {move || if sensitive.get() {
                                "Assistants see its title, and have to ask you before they read it."
                            } else {
                                "Assistants need no question if you let them read what is not sensitive."
                            }}
                        </div>
                    </div>
                    <Show when=move || may_change.get()>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=busy
                            on:click=move |_| {
                                let d = doc.get_untracked();
                                change.set(Some(SensitiveChange {
                                    id: d.id,
                                    kind: d.kind,
                                    title: d.title,
                                    revision: d.revision,
                                    sensitive: d.sensitive,
                                }));
                            }
                        >
                            {move || if sensitive.get() { "Mark as not sensitive" } else { "Mark as sensitive" }}
                        </button>
                    </Show>
                </div>
                <Loaded
                    load=move || api_store.get_value().record_agents(current.get().0)
                    on_auth_err=on_auth_err
                    show=move |agents| if agents.is_empty() {
                        view! { <div class="flush-empty">"None of your assistants can open it."</div> }.into_any()
                    } else {
                        agents
                            .into_iter()
                            .map(|agent| agent_row(agent, on_navigate))
                            .collect_view()
                            .into_any()
                    }
                />
            </div>
        </section>

        <Show when=move || shows_reads.get()>
            <section class="section-block" aria-label="Who opened it">
                <SectionHead title="Who opened it" />
                <div class="flush-list">
                    <Loaded
                        load=move || api_store.get_value().record_reads(current.get().0)
                        on_auth_err=on_auth_err
                        show=|reads| if reads.is_empty() {
                            view! { <div class="flush-empty">"Nobody yet."</div> }.into_any()
                        } else {
                            reads.into_iter().map(read_row).collect_view().into_any()
                        }
                    />
                </div>
            </section>
        </Show>

        <SensitiveDialog
            api_store=api_store
            change=change
            on_done=on_reload_doc
            on_flash=on_flash
            on_auth_err=on_auth_err
        />
    }
}

fn agent_row(agent: RecordAgentView, on_navigate: Callback<ConsoleRoute>) -> impl IntoView {
    let why = match (agent.approved, agent.ends_at) {
        (false, _) => "You let it read what is not sensitive".to_string(),
        (true, None) => "You allowed it until you end it".to_string(),
        (true, Some(ends_at)) => {
            format!(
                "You allowed it, ends {}",
                format_relative_future_ts(ends_at)
            )
        }
    };
    let route = ConsoleRoute::Settings(if agent.approved {
        SettingsRoute::agent_approvals(agent.id)
    } else {
        SettingsRoute::agents(Some(agent.id))
    });
    view! {
        <div class="flush-row">
            <div class="row-main">
                <div class="row-title-line">
                    <RouteLink route=route on_navigate=on_navigate class="row-title">
                        {agent.name}
                    </RouteLink>
                </div>
                <div class="row-sub">{why}</div>
            </div>
            <span class="role-static">{record_level_label(agent.level)}</span>
        </div>
    }
}

fn read_row(read: RecordReadView) -> impl IntoView {
    let how = match read.reader {
        RecordReader::Console => "In the console".to_string(),
        RecordReader::Agent(name) => format!("Assistant {name}"),
        RecordReader::RemovedAgent => "An assistant that was removed".to_string(),
        RecordReader::UnidentifiedApp => "An app that could not be identified".to_string(),
    };
    view! {
        <div class="flush-row">
            <div class="row-main">
                <div class="row-title-line">
                    <span class="row-title">{read.person.into_inner()}</span>
                </div>
                <div class="row-sub">
                    {how}
                    {read.version.map(|version| format!(" \u{00B7} v{version}"))}
                </div>
            </div>
            <span class="row-sub tabular" title=format_ts_iso(read.read_at)>
                {format_relative_past_ts(read.read_at)}
            </span>
        </div>
    }
}
