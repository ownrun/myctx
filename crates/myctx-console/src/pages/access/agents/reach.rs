use leptos::prelude::*;
use myctx_console_api::access::AgentView;
use myctx_types::CircleName;

use crate::pages::access::agents::model::{AgentSelection, toggle_item};
use crate::pages::access::agents::state::AgentsState;
use crate::ui::{FlushRadioRow, QuietCheckbox};

/// What an assistant can reach. The person edits it here.
#[component]
pub(super) fn AgentReach(
    state: AgentsState,
    agent: AgentView,
    connected: bool,
    connectors_enabled: bool,
) -> impl IntoView {
    let agent_id_edit = agent.id.clone();
    let agent_id_cancel = agent.id.clone();
    let agent_revision = agent.revision;
    let shared = agent.client == "external-as";

    let initial = AgentSelection::of(&agent);
    let scope_summary_text =
        if agent.selected && agent.records.is_empty() && agent.circles.is_empty() {
            "Nothing. No document, file or circle is selected.".to_string()
        } else if agent.selected {
            if agent.circles.is_empty() {
                "Selected documents and files only.".to_string()
            } else {
                let cnames: Vec<&str> = agent.circles.iter().map(CircleName::as_str).collect();
                format!("Selected documents and files, and {}.", cnames.join(", "))
            }
        } else {
            "All documents and files that you can access.".to_string()
        };

    view! {
        <div class="row">
            <h2>"What it can reach"</h2>
            {move || (!state.editing.get()).then(|| {
                let aid = agent_id_edit.clone();
                let limits = initial.clone();
                view! {
                    <button
                        type="button"
                        class="btn"
                        disabled=move || {
                            state.loading.get()
                                || state.saving.get()
                                || state.browse_loading.get()
                                || state.load_error.get().is_some()
                        }
                        on:click=move |_| state.start_editing(aid.clone(), agent_revision, limits.clone())
                    >
                        "Edit access"
                    </button>
                }
            })}
        </div>

        {move || if state.editing.get() {
            let aid_cancel = agent_id_cancel.clone();
            let available_circles = state.page.get().map(|p| p.circles).unwrap_or_default();
            let snap_rev = state.edit_snapshot.get().map(|s| s.revision);
            let page_ready = state.page.get().is_some_and(|p| Some(p.revision) == snap_rev);
            view! {
                <ReachForm
                    state
                    available_circles
                    page_ready
                    on_cancel=Callback::new(move |()| {
                        state.cancel_editing(aid_cancel.clone(), agent_revision, connected);
                    })
                    shows_accounts=connectors_enabled && !shared
                />
            }.into_any()
        } else {
            view! { <p>{scope_summary_text.clone()}</p> }.into_any()
        }}
    }
}

#[component]
fn ReachForm(
    state: AgentsState,
    available_circles: Vec<CircleName>,
    /// Whether the records on the page are of the revision that the person edits.
    page_ready: bool,
    /// Whether the settings of connected accounts can count for this assistant.
    shows_accounts: bool,
    on_cancel: Callback<()>,
) -> impl IntoView {
    view! {
        <fieldset disabled=move || state.saving.get()>
            <legend>"Access"</legend>
            <div class="flush-list" role="radiogroup" aria-label="Access">
                <label class="u-contents">
                    <FlushRadioRow
                        selected=Signal::derive(move || !state.edit_selected_only.get())
                        disabled=state.saving
                        on_select=Callback::new(move |()| state.set_edit_selected_only.set(false))
                    >
                        "All documents and files that you can access"
                    </FlushRadioRow>
                </label>
                <label class="u-contents">
                    <FlushRadioRow
                        selected=state.edit_selected_only
                        disabled=state.saving
                        on_select=Callback::new(move |()| state.set_edit_selected_only.set(true))
                    >
                        "Only selected documents, files and circles"
                    </FlushRadioRow>
                </label>
            </div>

            {move || {
                let ends_limit = !state.edit_selected_only.get()
                    && state.edit_snapshot.with(|snap| snap.as_ref().is_some_and(|s| s.initial.selected));
                (shows_accounts && ends_limit).then(|| view! {
                    <p>"The settings of your connected accounts count again: it can use each account that is set to Allow for it."</p>
                })
            }}
            {move || state.edit_selected_only.get().then(|| {
                view! {
                    <>
                        <p>"It also gets what is shared with these circles later. It cannot create documents, share, or use connected accounts."</p>
                        <p>"Files of a selected document are not included. Select them too."</p>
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
                                                state.edit_circles.with(|list| list.contains(&c_check))
                                            })
                                            aria_label=c_label_aria
                                            disabled=state.saving
                                            on_toggle=Callback::new(move |()| {
                                                state.set_edit_circles.update(|list| toggle_item(list, c_toggle.clone()));
                                            })
                                        />
                                        <span>{c_label}</span>
                                    </label>
                                }
                            }).collect_view()}
                        </div>
                        <p>
                            {move || {
                                let doc_count = state.edit_records.with(Vec::len);
                                let circ_count = state.edit_circles.with(Vec::len);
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

            <div class="row actions">
                <button
                    type="button"
                    class="btn btn-primary"
                    disabled=move || {
                        state.loading.get()
                            || state.saving.get()
                            || state.browse_loading.get()
                            || state.browse_error.get().is_some()
                            || !page_ready
                    }
                    on:click=move |_| state.save_access()
                >
                    {move || if state.saving.get() { "Saving..." } else { "Save access" }}
                </button>
                <button
                    type="button"
                    class="btn"
                    disabled=move || state.saving.get()
                    on:click=move |_| {
                        let _ = on_cancel.try_run(());
                    }
                >
                    "Cancel"
                </button>
            </div>
        </fieldset>
    }
}
