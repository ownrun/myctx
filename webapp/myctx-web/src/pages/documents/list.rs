use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::{AliveGuard, GenCounter};
use myctx_wire::content::{ContentBulkArchiveRequest, ContentDocumentSummary, DocumentsQuery};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::routes::ConsoleRoute;

#[component]
pub fn DocumentsView(
    api: ConsoleApi,
    space: Option<SpaceName>,
    query: Option<String>,
    on_open: impl Fn(Uuid) + Copy + Send + Sync + 'static,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let list_gen = GenCounter::new();

    let (items, set_items) = signal(Vec::<ContentDocumentSummary>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_offset, set_next_offset) = signal(Option::<i64>::None);
    let searching = query.as_deref().is_some_and(|q| !q.trim().is_empty());
    let (sort, set_sort) = signal(if searching { "relevance" } else { "updated" }.to_string());
    let (origin, set_origin) = signal("all".to_string());
    let (include_archived, set_include_archived) = signal(false);
    let (selected, set_selected) = signal(BTreeSet::<Uuid>::new());
    let (bulk_busy, set_bulk_busy) = signal(false);

    let heading = match (&space, &query) {
        (_, Some(q)) => format!("Search: {q}"),
        (Some(sp), None) => format!("Space: {}", sp.as_str()),
        (None, None) => "Documents".to_string(),
    };

    let base_query = StoredValue::new((query, space.map(SpaceName::into_inner)));
    let api_store = StoredValue::new(api);

    let fetch_page = move |offset: Option<i64>, append: bool| {
        let Some((q, sp)) = base_query.try_get_value() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = list_gen.next_token() else {
            return;
        };
        if append {
            set_loading_more.set(true);
        } else {
            set_loading.set(true);
            set_selected.set(BTreeSet::new());
        }
        let origin_val = origin.get_untracked();
        let req = DocumentsQuery {
            q,
            space: sp,
            origin: (origin_val != "all").then_some(origin_val),
            include_archived: include_archived.get_untracked().then(|| "1".to_string()),
            sort: Some(sort.get_untracked()),
            offset: offset.map(|o| o.to_string()),
            ..DocumentsQuery::default()
        };
        spawn_local(async move {
            let res = client.documents(&req).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(page) => {
                    let _ = set_error.try_set(None);
                    let _ = set_next_offset.try_set(page.next_offset);
                    if append {
                        let _ = set_items.try_update(|all| all.extend(page.documents));
                    } else {
                        let _ = set_items.try_set(page.documents);
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_error.try_set(Some(err.message));
                    }
                }
            }
            let _ = set_loading.try_set(false);
            let _ = set_loading_more.try_set(false);
        });
    };

    Effect::new(move || {
        let _ = sort.get();
        let _ = origin.get();
        let _ = include_archived.get();
        fetch_page(None, false);
    });

    let bulk_archive = move |_| {
        let ids: Vec<Uuid> = selected.get_untracked().into_iter().collect();
        if ids.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_bulk_busy.set(true);
        spawn_local(async move {
            let res = client
                .bulk_archive_documents(&ContentBulkArchiveRequest { ids, reason: None })
                .await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    on_flash(format!(
                        "Archived {} document(s) ({} already archived, {} skipped).",
                        resp.archived_ids.len(),
                        resp.already_archived_ids.len(),
                        resp.skipped_ids.len()
                    ));
                    fetch_page(None, false);
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(err.message);
                    }
                }
            }
            let _ = set_bulk_busy.try_set(false);
        });
    };

    view! {
        <div class="filter-bar">
            <h2 style="margin:0;">{heading}</h2>
            <div class="pill-group" style="align-items:center;">
                <select
                    class="text-input"
                    aria-label="Origin filter"
                    prop:value=move || origin.get()
                    on:change=move |ev| set_origin.set(event_target_value(&ev))
                >
                    <option value="all">"All sources"</option>
                    <option value="note">"Notes"</option>
                    <option value="email">"Email"</option>
                </select>
                <select
                    class="text-input"
                    aria-label="Sort order"
                    prop:value=move || sort.get()
                    on:change=move |ev| set_sort.set(event_target_value(&ev))
                >
                    {searching.then(|| view! { <option value="relevance">"Relevance"</option> })}
                    <option value="updated">"Recently updated"</option>
                    <option value="created">"Recently created"</option>
                    <option value="title">"Title A-Z"</option>
                    <option value="expiring">"Expiring soon"</option>
                </select>
                <label class="checkbox-label">
                    <input
                        type="checkbox"
                        prop:checked=move || include_archived.get()
                        on:change=move |ev| {
                            if let Some(target) = ev.target()
                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                            {
                                set_include_archived.set(input.checked());
                            }
                        }
                    />
                    <span>"Archived"</span>
                </label>
            </div>
        </div>

        <Show when=move || !selected.get().is_empty()>
            <div class="banner banner-warn">
                <span>{move || format!("{} selected", selected.get().len())}</span>
                <div class="pill-group">
                    <button
                        type="button"
                        class="btn btn-primary btn-sm"
                        disabled=move || bulk_busy.get()
                        on:click=bulk_archive
                    >
                        {move || if bulk_busy.get() { "Archiving..." } else { "Archive selected" }}
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| set_selected.set(BTreeSet::new())
                    >
                        "Clear"
                    </button>
                </div>
            </div>
        </Show>

        {move || error.get().map(|msg| view! {
            <div class="banner banner-err"><span>{msg}</span></div>
        })}

        <Show
            when=move || !loading.get()
            fallback=|| view! { <p class="muted">"Loading documents..."</p> }
        >
            <div class="table-card">
                <table>
                    <thead>
                        <tr>
                            <th style="width:36px;"></th>
                            <th>"Title"</th>
                            <th>"Space"</th>
                            <th>"Tags"</th>
                            <th>"Version"</th>
                            <th>"Updated"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || items
                            .get()
                            .into_iter()
                            .map(|doc| {
                                let id = doc.id;
                                let href = ConsoleRoute::Document { id }.to_href();
                                let ver = format!("v{}", doc.version);
                                let archived = doc.archived_at.is_some();
                                let has_secret = doc.has_secret;
                                let file_count = doc.file_count;
                                view! {
                                    <tr>
                                        <td>
                                            <input
                                                type="checkbox"
                                                aria-label="Select document"
                                                prop:checked=move || selected.get().contains(&id)
                                                on:change=move |ev| {
                                                    if let Some(target) = ev.target()
                                                        && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                    {
                                                        set_selected.update(|set| {
                                                            if input.checked() {
                                                                set.insert(id);
                                                            } else {
                                                                set.remove(&id);
                                                            }
                                                        });
                                                    }
                                                }
                                            />
                                        </td>
                                        <td>
                                            <a
                                                href=href
                                                style="color:inherit;text-decoration:none;font-weight:600;"
                                                on:click=move |ev| {
                                                    if !ev.meta_key() && !ev.ctrl_key() && !ev.shift_key() && ev.button() == 0 {
                                                        ev.prevent_default();
                                                        on_open(id);
                                                    }
                                                }
                                            >
                                                {doc.title}
                                            </a>
                                            {archived.then(|| view! {
                                                <span class="badge" style="margin-left:6px;">"Archived"</span>
                                            })}
                                            {has_secret.then(|| view! {
                                                <span class="badge badge-warn" style="margin-left:6px;">"Secret"</span>
                                            })}
                                            {(file_count > 0).then(|| view! {
                                                <span class="muted" style="margin-left:6px;">{format!("{file_count} file(s)")}</span>
                                            })}
                                        </td>
                                        <td><span class="badge">{doc.space}</span></td>
                                        <td>
                                            <div class="pill-group">
                                                {doc.tags.into_iter().map(|t| view! { <span class="tag">{t}</span> }).collect_view()}
                                            </div>
                                        </td>
                                        <td class="mono muted">{ver}</td>
                                        <td class="muted">{doc.updated_at}</td>
                                    </tr>
                                }
                            })
                            .collect_view()}
                    </tbody>
                </table>
            </div>

            {move || next_offset.get().map(|offset| view! {
                <div style="margin-top:14px;text-align:center;">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading_more.get()
                        on:click=move |_| fetch_page(Some(offset), true)
                    >
                        {move || if loading_more.get() { "Loading..." } else { "Load more" }}
                    </button>
                </div>
            })}
        </Show>
    }
}
