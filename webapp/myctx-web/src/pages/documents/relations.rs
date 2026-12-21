use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{LinkRelation, ShortDescription};
use myctx_ui::AliveGuard;
use myctx_wire::content::{
    ContentDocumentRelationsResponse, CreateDocumentLinkRequest, DeleteDocumentLinkRequest,
};
use uuid::Uuid;

#[component]
pub fn RelationsPanel(
    api: ConsoleApi,
    document_id: Uuid,
    can_write: bool,
    on_open_doc: Callback<Uuid>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let (data, set_data) =
        signal(Option::<Result<ContentDocumentRelationsResponse, ApiClientError>>::None);
    let (target_id_input, set_target_id_input) = signal(String::new());
    let (relation_input, set_relation_input) = signal("related".to_string());
    let (note_input, set_note_input) = signal(String::new());
    let (busy, set_busy) = signal(false);

    let reload = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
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

    let add_link = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let raw_id = target_id_input.get();
        let Ok(to_id) = Uuid::parse_str(raw_id.trim()) else {
            let _ = on_flash.try_run("Enter a valid target document UUID.".to_string());
            return;
        };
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
                    let _ = set_target_id_input.try_set(String::new());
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

    view! {
        <div class="panel-box">
            <h3 style="margin-top:0;">"Links & Related Documents"</h3>

            {can_write.then(|| view! {
                <form on:submit=add_link class="inline-form">
                    <input
                        type="text"
                        placeholder="Target document UUID..."
                        class="text-input"
                        prop:value=move || target_id_input.get()
                        on:input=move |ev| set_target_id_input.set(event_target_value(&ev))
                    />
                    <input
                        type="text"
                        placeholder="Relation (e.g. related, supersedes)"
                        class="text-input"
                        prop:value=move || relation_input.get()
                        on:input=move |ev| set_relation_input.set(event_target_value(&ev))
                    />
                    <input
                        type="text"
                        placeholder="Optional note..."
                        class="text-input"
                        prop:value=move || note_input.get()
                        on:input=move |ev| set_note_input.set(event_target_value(&ev))
                    />
                    <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                        "Add link"
                    </button>
                </form>
            })}

            {move || match data.get() {
                None => view! { <p class="muted">"Loading relations..."</p> }.into_any(),
                Some(Err(err)) => view! { <div class="banner banner-err"><span>{err.message}</span></div> }.into_any(),
                Some(Ok(resp)) => view! {
                    <div>
                        <h4 style="margin:14px 0 8px;">"Explicit links"</h4>
                        {if resp.links.is_empty() {
                            view! { <p class="muted">"No explicit links yet."</p> }.into_any()
                        } else {
                            view! {
                                <div class="table-card" style="margin-bottom:14px;">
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
                                                let rel = link.relation.clone();
                                                let dir = link.direction.clone();
                                                view! {
                                                    <tr>
                                                        <td><span class="badge">{link.direction.clone()}</span></td>
                                                        <td class="mono">{link.relation.clone()}</td>
                                                        <td>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    let _ = on_open_doc.try_run(tid);
                                                                }
                                                            >
                                                                {link.document.title}
                                                            </button>
                                                        </td>
                                                        <td class="muted">{link.note}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        let Some(client) = api_store.try_get_value() else {
                                                                            return;
                                                                        };
                                                                        let Some(alive_tok) = alive.token() else {
                                                                            return;
                                                                        };
                                                                        let Ok(relation) = LinkRelation::try_new(rel.clone()) else {
                                                                            let _ = on_flash.try_run("Invalid link relation.".to_string());
                                                                            return;
                                                                        };
                                                                        let req = DeleteDocumentLinkRequest {
                                                                            to_id: tid,
                                                                            relation,
                                                                            direction: Some(dir.clone()),
                                                                            reason: None,
                                                                        };
                                                                        spawn_local(async move {
                                                                            let res = client.delete_document_link(document_id, &req).await;
                                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                                return;
                                                                            }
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

                        <h4 style="margin:14px 0 8px;">"Related by tags & context"</h4>
                        {if resp.related.is_empty() {
                            view! { <p class="muted">"No related documents found."</p> }.into_any()
                        } else {
                            view! {
                                <div class="table-card">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>"Document"</th>
                                                <th>"Space"</th>
                                                <th>"Why related"</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {resp.related.into_iter().map(|r| {
                                                let rid = r.id;
                                                let shared = if r.shared_tags.is_empty() {
                                                    r.relation_kind
                                                } else {
                                                    format!("shared tags: {}", r.shared_tags.join(", "))
                                                };
                                                view! {
                                                    <tr>
                                                        <td>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    let _ = on_open_doc.try_run(rid);
                                                                }
                                                            >
                                                                {r.title}
                                                            </button>
                                                        </td>
                                                        <td class="muted">{r.space}</td>
                                                        <td class="muted">{shared}</td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }}
                    </div>
                }.into_any(),
            }}
        </div>
    }
}
