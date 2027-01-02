use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::access::{AgentRecordView, AgentView};
use myctx_types::AgentId;

use crate::pages::access::agents::model::{
    AGENTS_PER_PAGE, active_agent_scopes, format_edit_inclusion, format_record_access, toggle_item,
};
use crate::pages::access::agents::state::AgentsState;
use crate::routes::ConsoleRoute;
use crate::ui::{EmptyState, FlashError, LoadingBox, QuietCheckbox, consume_spa_click};

/// The records that an assistant can reach, or from which the person selects some.
#[component]
pub(super) fn AgentRecords(
    state: AgentsState,
    agent: AgentView,
    connected: bool,
    cur_now: f64,
) -> impl IntoView {
    let agent_id = StoredValue::new(agent.id.clone());
    let agent_revision = agent.revision;
    let scopes_rows_store = StoredValue::new(active_agent_scopes(&agent, cur_now));
    let agent_rows_store = StoredValue::new(agent);

    move || {
        let show_section = if state.editing.get() {
            state.edit_selected_only.get()
        } else {
            connected
        };
        let has_browse_err = state.browse_error.get().is_some();
        if !show_section && !has_browse_err {
            return ().into_any();
        }
        let page_state = Memo::new(move |_| {
            if !show_section {
                0u8
            } else if state.page.with(Option::is_some) {
                2u8
            } else if state.browse_loading.get() {
                1u8
            } else {
                0u8
            }
        });
        let visible_docs = Memo::new(move |_| {
            let is_edit = state.editing.get();
            state.page.with(|opt| {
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
                {show_section.then(|| view! { <RecordSearch state agent_id agent_revision /> })}

                {move || state.browse_error.get().map(|err| view! {
                    <FlashError
                        message=err
                        on_retry=Callback::new(move |()| {
                            if state.browse_loading.get_untracked() || state.saving.get_untracked() {
                                return;
                            }
                            if state.editing.get_untracked() {
                                if let Some(aid_retry) = agent_id.try_get_value() {
                                    let exp_rev = state.edit_snapshot
                                        .get_untracked()
                                        .map_or(agent_revision, |s| s.revision);
                                    state.browse_agent_docs(
                                        aid_retry,
                                        exp_rev,
                                        state.doc_query.get_untracked(),
                                        state.doc_offset.get_untracked(),
                                        true,
                                    );
                                }
                            } else {
                                state.load_agents();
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
                                        <th>{move || if state.editing.get() { "Included by" } else { "Access" }}</th>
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
                                            let access_text = agent_rows_store.with_value(|agent_rows| {
                                                scopes_rows_store.with_value(|scopes_rows| {
                                                    format_record_access(agent_rows, scopes_rows, &row, connected)
                                                })
                                            });
                                            view! { <RecordRow state row is_edit access_text /> }
                                        }
                                    />
                                </tbody>
                            </table>
                            {move || {
                                let (has_more, is_empty_docs) = state.page.with(|opt| {
                                    opt.as_ref().map_or((false, false), |p| {
                                        (
                                            p.records.len() > AGENTS_PER_PAGE as usize,
                                            p.records.is_empty(),
                                        )
                                    })
                                });
                                visible_docs_is_empty_note(has_more, is_empty_docs)
                            }}
                            <RecordPaging state agent_id agent_revision />
                        </>
                    }.into_any(),
                    _ => ().into_any(),
                }}
            </>
        }.into_any()
    }
}

#[component]
fn RecordSearch(
    state: AgentsState,
    agent_id: StoredValue<AgentId>,
    agent_revision: i64,
) -> impl IntoView {
    view! {
        <form
            class="row"
            on:submit=move |ev: ev::SubmitEvent| {
                ev.prevent_default();
                let Some(aid) = agent_id.try_get_value() else {
                    return;
                };
                let exp_rev = state.edit_snapshot
                    .get_untracked()
                    .map_or(agent_revision, |s| s.revision);
                state.browse_agent_docs(
                    aid,
                    exp_rev,
                    state.doc_query.get_untracked(),
                    0,
                    state.editing.get_untracked(),
                );
            }
        >
            <input
                type="search"
                data-inline-filter="true"
                placeholder="Title or space"
                aria-label="Search documents and files"
                prop:value=move || state.doc_query.get()
                on:input=move |ev| state.set_doc_query.set(event_target_value(&ev))
            />
            <button type="submit" class="btn" disabled=move || state.browse_loading.get() || state.saving.get()>
                "Search"
            </button>
        </form>
    }
}

#[component]
fn RecordRow(
    state: AgentsState,
    row: AgentRecordView,
    is_edit: bool,
    access_text: &'static str,
) -> impl IntoView {
    let doc_id = row.id;
    let row_circles = row.circles.clone();
    let row_archived = row.archived;
    let record_route = ConsoleRoute::record(doc_id, row.kind);
    let doc_href = record_route.to_href();
    let space_sub = format!(
        "{}{}{}",
        row.space,
        if row.sensitive { " / Sensitive" } else { "" },
        if row_archived { " / Archived" } else { "" },
    );
    view! {
        <tr>
            <td>
                {if is_edit {
                    let aria_lbl = format!("Include {}", row.title);
                    view! {
                        <span class="agent-doc-check-row">
                            <QuietCheckbox
                                checked=Signal::derive(move || {
                                    state.edit_records.with(|list| list.contains(&doc_id))
                                })
                                aria_label=aria_lbl
                                disabled=state.saving
                                on_toggle=Callback::new(move |()| {
                                    state.set_edit_records.update(|list| toggle_item(list, doc_id));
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
                                if !consume_spa_click(&ev) {
                                    return;
                                }
                                let _ = state.on_navigate.try_run(record_route.clone());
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
                                if !state.edit_selected_only.get() {
                                    "Everything".to_string()
                                } else {
                                    format_edit_inclusion(
                                        doc_id,
                                        &row_circles,
                                        &state.edit_records.get(),
                                        &state.edit_circles.get(),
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

#[component]
fn RecordPaging(
    state: AgentsState,
    agent_id: StoredValue<AgentId>,
    agent_revision: i64,
) -> impl IntoView {
    move || {
        let cur_offset = state.doc_offset.get();
        let has_more = state.page.with(|opt| {
            opt.as_ref()
                .is_some_and(|p| p.records.len() > AGENTS_PER_PAGE as usize)
        });
        (cur_offset > 0 || has_more).then(|| {
            view! {
                <div class="row actions">
                    <button
                        type="button"
                        class="btn"
                        disabled=move || state.browse_loading.get() || cur_offset == 0
                        on:click=move |_| {
                            let prev_offset = cur_offset.saturating_sub(AGENTS_PER_PAGE);
                            let exp_rev = state.edit_snapshot
                                .get_untracked()
                                .map_or(agent_revision, |s| s.revision);
                            let Some(aid_prev_btn) = agent_id.try_get_value() else {
                                return;
                            };
                            state.browse_agent_docs(
                                aid_prev_btn,
                                exp_rev,
                                state.doc_query.get_untracked(),
                                prev_offset,
                                state.editing.get_untracked(),
                            );
                        }
                    >
                        "Previous"
                    </button>
                    <button
                        type="button"
                        class="btn"
                        disabled=move || state.browse_loading.get() || !has_more
                        on:click=move |_| {
                            let exp_rev = state.edit_snapshot
                                .get_untracked()
                                .map_or(agent_revision, |s| s.revision);
                            let Some(aid_next_btn) = agent_id.try_get_value() else {
                                return;
                            };
                            state.browse_agent_docs(
                                aid_next_btn,
                                exp_rev,
                                state.doc_query.get_untracked(),
                                cur_offset.saturating_add(AGENTS_PER_PAGE),
                                state.editing.get_untracked(),
                            );
                        }
                    >
                        "Next"
                    </button>
                </div>
            }
        })
    }
}

fn visible_docs_is_empty_note(has_more: bool, is_empty: bool) -> impl IntoView {
    (!has_more && is_empty)
        .then(|| view! { <EmptyState title="No matching documents or files." /> })
}
