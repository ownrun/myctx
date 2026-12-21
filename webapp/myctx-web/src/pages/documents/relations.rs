use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{LinkRelation, ShortDescription};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DropdownMenu, DropdownOption, DropdownSize,
    DropdownVariant, GenCounter, Icon, IconName, IconSize, format_relative_past,
};
use myctx_wire::content::{
    ContentDocumentRelationsResponse, ContentDocumentSummary, CreateDocumentLinkRequest,
    DeleteDocumentLinkRequest, DocumentsQuery, RelatedDocumentView,
};
use uuid::Uuid;

const RELATION_OPTIONS: &[(&str, &str)] = &[
    ("related_to", "Related to"),
    ("part_of", "Part of"),
    ("evidence_for", "Evidence for"),
    ("supersedes", "Supersedes"),
];

fn relation_label(raw: &str) -> &str {
    match raw {
        "related_to" => "Related to",
        "part_of" => "Part of",
        "evidence_for" => "Evidence for",
        "supersedes" => "Supersedes",
        other => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingUnlink {
    to_id: Uuid,
    title: String,
    relation: String,
    direction: String,
}

#[component]
pub fn RelationsPanel(
    api: ConsoleApi,
    document_id: Uuid,
    can_write: bool,
    #[prop(optional)] can_import_email: bool,
    #[prop(optional)] on_import_email: Option<Callback<()>>,
    on_open_doc: Callback<Uuid>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let search_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let search_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    on_cleanup(move || {
        search_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
    });

    let (data, set_data) =
        signal(Option::<Result<ContentDocumentRelationsResponse, ApiClientError>>::None);
    let (picker_query, set_picker_query) = signal(String::new());
    let (picker_results, set_picker_results) = signal(Vec::<ContentDocumentSummary>::new());
    let (picker_searching, set_picker_searching) = signal(false);
    let (selected_target, set_selected_target) = signal(Option::<(Uuid, String)>::None);
    let (relation_input, set_relation_input) = signal("related_to".to_string());
    let (note_input, set_note_input) = signal(String::new());
    let (busy, set_busy) = signal(false);
    let (pending_unlink, set_pending_unlink) = signal(Option::<PendingUnlink>::None);

    let reload = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_data.set(None);
        spawn_local(async move {
            let res = client.document_relations(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_data.try_set(Some(Err(err)));
                    }
                }
            }
        });
    };

    Effect::new(reload);

    let schedule_doc_search = move |raw: String| {
        search_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            let _ = search_gen.next_token();
            set_picker_results.set(Vec::new());
            set_picker_searching.set(false);
            return;
        }
        if let Ok(parsed_id) = Uuid::parse_str(&trimmed)
            && parsed_id != document_id
        {
            set_selected_target.set(Some((parsed_id, trimmed)));
            set_picker_query.set(String::new());
            set_picker_results.set(Vec::new());
            set_picker_searching.set(false);
            return;
        }
        set_picker_searching.set(true);
        if let Ok(handle) = set_timeout_with_handle(
            move || {
                let Some(client) = api_store.try_get_value() else {
                    return;
                };
                let Some(alive_tok) = alive.token() else {
                    return;
                };
                let Some((req_gen, gen_arc)) = search_gen.next_token() else {
                    return;
                };
                spawn_local(async move {
                    let res = client
                        .documents(&DocumentsQuery {
                            q: Some(trimmed),
                            limit: Some("8".to_string()),
                            ..DocumentsQuery::default()
                        })
                        .await;
                    if !alive_tok.load(Ordering::Acquire)
                        || gen_arc.load(Ordering::Acquire) != req_gen
                    {
                        return;
                    }
                    let _ = set_picker_searching.try_set(false);
                    if let Ok(resp) = res {
                        let filtered = resp
                            .documents
                            .into_iter()
                            .filter(|d| d.id != document_id)
                            .collect();
                        let _ = set_picker_results.try_set(filtered);
                    }
                });
            },
            Duration::from_millis(200),
        ) {
            search_timer.set_value(Some(handle));
        }
    };

    let add_link = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let to_id = if let Some((id, _)) = selected_target.get() {
            id
        } else if let Ok(id) = Uuid::parse_str(picker_query.get().trim()) {
            id
        } else {
            let _ = on_flash.try_run("Select a target document from search results.".to_string());
            return;
        };
        if to_id == document_id {
            let _ = on_flash.try_run("Cannot link a document to itself.".to_string());
            return;
        }
        let relation = match LinkRelation::try_new(relation_input.get()) {
            Ok(rel) => rel,
            Err(err) => {
                let _ = on_flash.try_run(err.to_string());
                return;
            }
        };
        let raw_note = note_input.get();
        let note = if raw_note.trim().is_empty() {
            None
        } else {
            match ShortDescription::try_new(raw_note) {
                Ok(n) => Some(n),
                Err(err) => {
                    let _ = on_flash.try_run(err.to_string());
                    return;
                }
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let req = CreateDocumentLinkRequest {
            to_id,
            relation,
            note,
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.create_document_link(document_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_selected_target.try_set(None);
                    let _ = set_picker_query.try_set(String::new());
                    let _ = set_picker_results.try_set(Vec::new());
                    let _ = set_note_input.try_set(String::new());
                    let _ = on_flash.try_run("Link added.".to_string());
                    reload();
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let confirm_unlink = Callback::new(move |()| {
        let Some(target) = pending_unlink.get_untracked() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Ok(relation) = LinkRelation::try_new(target.relation) else {
            let _ = on_flash.try_run("Invalid link relation.".to_string());
            set_pending_unlink.set(None);
            return;
        };
        let req = DeleteDocumentLinkRequest {
            to_id: target.to_id,
            relation,
            direction: Some(target.direction),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.delete_document_link(document_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_pending_unlink.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run("Link removed.".to_string());
                    reload();
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
        });
    });

    let relation_dropdown_options = Signal::derive(move || {
        let cur = relation_input.get();
        RELATION_OPTIONS
            .iter()
            .map(|(val, lbl)| DropdownOption::new(*val, *lbl).checked(cur == *val))
            .collect::<Vec<_>>()
    });
    let confirm_spec = Signal::derive(move || {
        pending_unlink.get().map(|p| ConfirmDialogSpec {
            title: "Remove link?".to_string(),
            body: format!(
                "Remove the \"{}\" link to \"{}\"? The linked document itself will not be deleted.",
                relation_label(&p.relation),
                p.title
            ),
            confirm_label: "Remove link".to_string(),
            danger: true,
        })
    });

    view! {
        <div class="panel-box">
            <div class="sheet-header u-mb-12">
                <h3 class="u-m-0">"Links & Related Documents"</h3>
                {if can_import_email && can_write {
                    on_import_email.map(|cb| view! {
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = cb.try_run(());
                            }
                        >
                            <Icon name=IconName::Mail size=IconSize::Sm />
                            <span>"Import email"</span>
                        </button>
                    })
                } else {
                    None
                }}
            </div>

            {can_write.then(|| view! {
                <form on:submit=add_link class="rel-form u-mb-14">
                    <div class="rel-picker-wrap">
                        {move || match selected_target.get() {
                            Some((_, title)) => view! {
                                <div class="rel-selected-chip">
                                    <Icon name=IconName::FileText size=IconSize::Sm />
                                    <span class="rel-selected-title">{title}</span>
                                    <button
                                        type="button"
                                        class="icon-btn"
                                        aria-label="Clear selected document"
                                        on:click=move |_| set_selected_target.set(None)
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </div>
                            }.into_any(),
                            None => view! {
                                <div class="rel-search-box">
                                    <input
                                        type="text"
                                        placeholder="Search document to link..."
                                        aria-label="Search target document"
                                        class="text-input"
                                        prop:value=move || picker_query.get()
                                        on:input=move |ev| {
                                            let val = event_target_value(&ev);
                                            set_picker_query.set(val.clone());
                                            schedule_doc_search(val);
                                        }
                                    />
                                    <Show when=move || picker_searching.get() || !picker_results.get().is_empty()>
                                        <div class="rel-search-results" role="listbox" aria-label="Matching documents">
                                            <Show when=move || picker_searching.get()>
                                                <div class="muted u-p-4-8 u-text-12">"Searching..."</div>
                                            </Show>
                                            {move || picker_results.get().into_iter().map(|doc| {
                                                let did = doc.id;
                                                let title = doc.title.clone();
                                                let title_pick = doc.title.clone();
                                                let sp = doc.space;
                                                view! {
                                                    <button
                                                        type="button"
                                                        class="rel-search-option"
                                                        role="option"
                                                        on:click=move |_| {
                                                            set_selected_target.set(Some((did, title_pick.clone())));
                                                            set_picker_query.set(String::new());
                                                            set_picker_results.set(Vec::new());
                                                        }
                                                    >
                                                        <span class="rel-search-option-title">{title}</span>
                                                        <span class="badge mono">{sp}</span>
                                                    </button>
                                                }
                                            }).collect_view()}
                                        </div>
                                    </Show>
                                </div>
                            }.into_any(),
                        }}
                    </div>

                    <div class="inline-form">
                        <DropdownMenu
                            label=Signal::derive(move || relation_label(&relation_input.get()).to_string())
                            aria_label="Link relation"
                            options=relation_dropdown_options
                            on_select=Callback::new(move |val: String| set_relation_input.set(val))
                            variant=DropdownVariant::Select
                            size=DropdownSize::Sm
                        />
                        <input
                            type="text"
                            placeholder="Optional note..."
                            aria-label="Optional link note"
                            class="text-input"
                            prop:value=move || note_input.get()
                            on:input=move |ev| set_note_input.set(event_target_value(&ev))
                        />
                        <button
                            type="submit"
                            class="btn btn-primary btn-sm"
                            disabled=move || busy.get() || (selected_target.get().is_none() && picker_query.get().trim().is_empty())
                        >
                            <Icon name=IconName::Link size=IconSize::Sm />
                            <span>"Add link"</span>
                        </button>
                    </div>
                </form>
            })}

            {move || match data.get() {
                None => view! { <p class="muted">"Loading relations..."</p> }.into_any(),
                Some(Err(err)) => view! {
                    <div class="banner banner-err">
                        <span>{err.message}</span>
                        <button type="button" class="btn btn-sm" on:click=move |_| reload()>
                            "Retry"
                        </button>
                    </div>
                }.into_any(),
                Some(Ok(resp)) => {
                    let mut superseded: Vec<RelatedDocumentView> = Vec::new();
                    let mut mentioned: Vec<RelatedDocumentView> = Vec::new();
                    let mut similar: Vec<RelatedDocumentView> = Vec::new();
                    for item in resp.related {
                        match item.relation_kind.as_str() {
                            "supersedes" | "superseded_by" => superseded.push(item),
                            "mention" | "mentioned_in" | "backlink" => mentioned.push(item),
                            _ => similar.push(item),
                        }
                    }

                    view! {
                        <div>
                            <h4 class="u-my-14-8">"Explicit links"</h4>
                            {if resp.links.is_empty() {
                                view! { <p class="muted">"No explicit links yet."</p> }.into_any()
                            } else {
                                view! {
                                    <div class="table-card u-mb-14">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>"Direction"</th>
                                                    <th>"Relation"</th>
                                                    <th>"Document"</th>
                                                    <th>"Note"</th>
                                                    <th></th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {resp.links.into_iter().map(|link| {
                                                    let tid = link.document.id;
                                                    let title = link.document.title.clone();
                                                    let title_unlink = link.document.title;
                                                    let rel = link.relation.clone();
                                                    let rel_display = relation_label(&link.relation).to_string();
                                                    let dir = link.direction.clone();
                                                    let is_outgoing = link.direction == "outgoing";
                                                    view! {
                                                        <tr>
                                                            <td><span class="badge">{link.direction}</span></td>
                                                            <td><span class="badge">{rel_display}</span></td>
                                                            <td>
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-ghost btn-sm"
                                                                    on:click=move |_| {
                                                                        let _ = on_open_doc.try_run(tid);
                                                                    }
                                                                >
                                                                    {title}
                                                                </button>
                                                            </td>
                                                            <td class="muted">{link.note}</td>
                                                            <td>
                                                                {(can_write && is_outgoing).then(|| view! {
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-danger btn-sm"
                                                                        disabled=move || busy.get()
                                                                        on:click=move |_| {
                                                                            set_pending_unlink.set(Some(PendingUnlink {
                                                                                to_id: tid,
                                                                                title: title_unlink.clone(),
                                                                                relation: rel.clone(),
                                                                                direction: dir.clone(),
                                                                            }));
                                                                        }
                                                                    >
                                                                        "Remove"
                                                                    </button>
                                                                })}
                                                            </td>
                                                        </tr>
                                                    }
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    </div>
                                }.into_any()
                            }}

                            {render_related_group("Replaced documents", superseded, on_open_doc)}
                            {render_related_group("Mentioned in", mentioned, on_open_doc)}
                            {if similar.is_empty() {
                                view! {
                                    <div>
                                        <h4 class="u-my-14-8">"Similar documents"</h4>
                                        <p class="muted">"No related documents found."</p>
                                    </div>
                                }.into_any()
                            } else {
                                render_related_group("Similar documents", similar, on_open_doc)
                            }}
                        </div>
                    }.into_any()
                }
            }}

            {move || confirm_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy.get())
                    on_confirm=confirm_unlink
                    on_cancel=Callback::new(move |()| set_pending_unlink.set(None))
                />
            })}
        </div>
    }
}

fn render_related_group(
    heading: &'static str,
    items: Vec<RelatedDocumentView>,
    on_open_doc: Callback<Uuid>,
) -> AnyView {
    if items.is_empty() {
        return view! { <span class="u-hidden"></span> }.into_any();
    }
    view! {
        <div class="u-mb-14">
            <h4 class="u-my-14-8">{heading}</h4>
            <div class="table-card">
                <table>
                    <thead>
                        <tr>
                            <th>"Document"</th>
                            <th>"Space"</th>
                            <th>"Tags / Context"</th>
                            <th>"Updated"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {items.into_iter().map(|r| {
                            let rid = r.id;
                            let updated = format_relative_past(Some(&r.updated_at), "");
                            let shared_tags = r.shared_tags;
                            let kind_fallback = r.relation_kind;
                            view! {
                                <tr>
                                    <td>
                                        <button
                                            type="button"
                                            class="btn btn-ghost btn-sm"
                                            on:click=move |_| {
                                                let _ = on_open_doc.try_run(rid);
                                            }
                                        >
                                            {r.title}
                                        </button>
                                    </td>
                                    <td><span class="badge mono">{r.space}</span></td>
                                    <td>
                                        {if shared_tags.is_empty() {
                                            view! { <span class="muted">{kind_fallback}</span> }.into_any()
                                        } else {
                                            view! {
                                                <div class="tag-list">
                                                    {shared_tags.into_iter().map(|t| view! {
                                                        <span class="tag">{format!("#{t}")}</span>
                                                    }).collect_view()}
                                                </div>
                                            }.into_any()
                                        }}
                                    </td>
                                    <td class="muted u-text-12">{updated}</td>
                                </tr>
                            }
                        }).collect_view()}
                    </tbody>
                </table>
            </div>
        </div>
    }
    .into_any()
}
