use std::time::Duration;

use js_sys::Uint8Array;
use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{
    DocumentTitle, MAX_DOCUMENT_TITLE_CHARS, MAX_TAG_CHARS, SpaceName, UploadFilename,
    is_inline_preview_allowed, normalize_and_validate_mime_type, sniff_mime,
};
use myctx_wire::auth::{AuthInfoResponse, MeResponse};
use myctx_wire::circles::CirclesListResponse;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentSummary, ContentOverviewResponse,
    DocumentDetailQuery, DocumentsQuery, FileListEntry, FilesQuery, UpdateContentDocumentRequest,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use crate::api::{ApiClientError, ConsoleApi};
use crate::editor::{EditorState, SaveBanner};
use crate::routes::{
    ConsoleRoute, FileKindFilter, ThemeMode, build_login_href, format_bytes, is_safe_redirect_url,
};

#[derive(Debug, Clone)]
struct PreflightFile {
    filename: String,
    declared_mime: String,
    sniffed_mime: Option<&'static str>,
    size_bytes: u64,
    inline_preview_candidate: bool,
}

fn read_browser_route() -> ConsoleRoute {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    ConsoleRoute::from_search(&search)
}

fn push_browser_route(route: &ConsoleRoute) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        let _ =
            history.push_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(&route.to_href()));
    }
}

fn load_saved_theme() -> ThemeMode {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item("myctx_theme").ok().flatten())
        .map(|v| ThemeMode::from_str_lossy(&v))
        .unwrap_or(ThemeMode::System)
}

fn apply_theme(mode: ThemeMode) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        if mode == ThemeMode::System {
            let _ = storage.remove_item("myctx_theme");
        } else {
            let _ = storage.set_item("myctx_theme", mode.as_str());
        }
    }
    let dark = match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => window
            .match_media("(prefers-color-scheme: dark)")
            .ok()
            .flatten()
            .is_some_and(|mql| mql.matches()),
    };
    if let Some(doc) = window.document()
        && let Some(root) = doc.document_element()
    {
        let _ = root.set_attribute("data-theme", if dark { "dark" } else { "light" });
    }
}

fn safe_redirect_href(raw: Option<&str>, fallback: &str) -> String {
    match raw {
        Some(url) if is_safe_redirect_url(url) => url.trim().to_string(),
        _ => fallback.to_string(),
    }
}

#[component]
pub fn App() -> impl IntoView {
    let (me, set_me) = signal(Option::<Result<MeResponse, ApiClientError>>::None);
    let (route, set_route) = signal(read_browser_route());
    let (theme, set_theme) = signal(load_saved_theme());
    let (overview, set_overview) =
        signal(Option::<Result<ContentOverviewResponse, ApiClientError>>::None);
    let (search_open, set_search_open) = signal(false);
    let (search_query, set_search_query) = signal(String::new());
    let (flash, set_flash) = signal(Option::<String>::None);
    let (editor_unsaved, set_editor_unsaved) = signal(false);

    Effect::new(move || {
        apply_theme(theme.get());
    });

    let load_overview = move |csrf_token: String| {
        spawn_local(async move {
            let client = ConsoleApi::new(csrf_token);
            let res = client.overview(None).await;
            let _ = set_overview.try_set(Some(res));
        });
    };

    // Load session state immediately on boot without blocking on overview.
    Effect::new(move || {
        spawn_local(async move {
            let client = ConsoleApi::default();
            let res = client.me().await;
            let csrf = match &res {
                Ok(MeResponse::SignedIn { csrf_token, .. }) => Some(csrf_token.clone()),
                _ => None,
            };
            let _ = set_me.try_set(Some(res));
            if let Some(token) = csrf {
                load_overview(token);
            }
        });
    });

    // Global browser history + Cmd/Ctrl+K listeners cleaned up automatically on owner drop.
    let popstate_handle = window_event_listener(ev::popstate, move |_| {
        set_editor_unsaved.set(false);
        set_route.set(read_browser_route());
    });
    let keydown_handle = window_event_listener(ev::keydown, move |ev| {
        let key = ev.key();
        if (ev.meta_key() || ev.ctrl_key()) && key.eq_ignore_ascii_case("k") {
            ev.prevent_default();
            set_search_open.update(|open| *open = !*open);
        } else if key == "Escape" {
            set_search_open.set(false);
        }
    });
    on_cleanup(move || {
        popstate_handle.remove();
        keydown_handle.remove();
    });

    let navigate = move |next: ConsoleRoute| {
        if editor_unsaved.get_untracked() {
            set_flash.set(Some(
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            ));
            return;
        }
        push_browser_route(&next);
        set_route.set(next);
    };

    let handle_auth_error = move |err: ApiClientError| {
        if err.is_unauthorized() || err.reauth_url.is_some() {
            set_editor_unsaved.set(false);
            set_me.set(Some(Err(err)));
        }
    };

    view! {
        {move || match me.get() {
            None => view! {
                <div class="auth-card">
                    <h2 style="margin-top:0;">"myctx"</h2>
                    <p class="muted">"Loading session..."</p>
                </div>
            }.into_any(),
            Some(Err(err)) => {
                let fallback_login = build_login_href(&route.get());
                let login_href = safe_redirect_href(err.reauth_url.as_deref(), &fallback_login);
                let action_label = if err.reauth_url.is_some() {
                    "Re-verify sign-in"
                } else {
                    "Sign in"
                };
                view! {
                    <div class="auth-card">
                        <h2 style="margin-top:0;">"myctx"</h2>
                        <div class="banner banner-err"><span>{err.message}</span></div>
                        <a class="btn btn-primary" href=login_href>{action_label}</a>
                    </div>
                }.into_any()
            }
            Some(Ok(MeResponse::SignedOut { oidc_display_name, .. })) => {
                let login_href = move || build_login_href(&route.get());
                view! {
                    <div class="auth-card">
                        <h2 style="margin-top:0;">"Sign in to myctx"</h2>
                        <p class="muted">
                            {format!("Authenticate with {oidc_display_name} to access your workspace.")}
                        </p>
                        <a class="btn btn-primary" href=login_href>
                            {format!("Continue with {oidc_display_name}")}
                        </a>
                    </div>
                }.into_any()
            }
            Some(Ok(MeResponse::SignedIn {
                display_name,
                csrf_token,
                ..
            })) => {
                let api = ConsoleApi::new(csrf_token.clone());
                let csrf_for_retry = csrf_token;
                let api_for_views = api.clone();
                let active_space = move || match route.get() {
                    ConsoleRoute::Documents { space, .. } => space,
                    _ => None,
                };
                view! {
                    <div class="app-shell">
                        <aside class="sidebar">
                            <div class="brand">
                                <span>"myctx"</span>
                                <span class="badge">{display_name}</span>
                            </div>

                            <div class="nav-group">
                                <div class="nav-label">"Workspace"</div>
                                <button
                                    type="button"
                                    class="nav-item"
                                    class:active=move || matches!(route.get(), ConsoleRoute::Documents { space: None, .. })
                                    on:click=move |_| navigate(ConsoleRoute::Documents { space: None, query: None })
                                >
                                    <span>"Documents"</span>
                                    <span class="muted">
                                        {move || overview.get().and_then(Result::ok).map(|o| o.total_documents.to_string()).unwrap_or_default()}
                                    </span>
                                </button>
                                <button
                                    type="button"
                                    class="nav-item"
                                    class:active=move || matches!(route.get(), ConsoleRoute::Files { .. })
                                    on:click=move |_| navigate(ConsoleRoute::Files {
                                        kind: FileKindFilter::All,
                                        space: None,
                                        query: None,
                                    })
                                >
                                    <span>"Files"</span>
                                </button>
                                <button
                                    type="button"
                                    class="nav-item"
                                    class:active=move || matches!(route.get(), ConsoleRoute::Circles)
                                    on:click=move |_| navigate(ConsoleRoute::Circles)
                                >
                                    <span>"Circles"</span>
                                    <span class="muted">
                                        {move || overview.get().and_then(Result::ok).map(|o| o.circles.len().to_string()).unwrap_or_default()}
                                    </span>
                                </button>
                                <button
                                    type="button"
                                    class="nav-item"
                                    class:active=move || matches!(route.get(), ConsoleRoute::Settings)
                                    on:click=move |_| navigate(ConsoleRoute::Settings)
                                >
                                    <span>"Settings"</span>
                                </button>
                            </div>

                            <div class="nav-group">
                                <div class="nav-label">"Spaces"</div>
                                {move || match overview.get() {
                                    None => view! { <div class="muted" style="padding:4px 8px;">"Loading spaces..."</div> }.into_any(),
                                    Some(Err(err)) => {
                                        let token = csrf_for_retry.clone();
                                        view! {
                                            <div style="padding:4px 8px;">
                                                <div class="field-error">{err.message}</div>
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    style="margin-top:6px;"
                                                    on:click=move |_| load_overview(token.clone())
                                                >
                                                    "Retry"
                                                </button>
                                            </div>
                                        }.into_any()
                                    }
                                    Some(Ok(ov)) => ov
                                        .spaces
                                        .into_iter()
                                        .filter_map(|s| {
                                            let parsed = SpaceName::try_new(s.space.clone()).ok()?;
                                            Some((parsed, s.space, s.document_count))
                                        })
                                        .map(|(sp, label, count)| {
                                            let sp_active = sp.clone();
                                            let sp_click = sp.clone();
                                            view! {
                                                <button
                                                    type="button"
                                                    class="nav-item"
                                                    class:active=move || active_space().as_ref() == Some(&sp_active)
                                                    on:click=move |_| navigate(ConsoleRoute::Documents {
                                                        space: Some(sp_click.clone()),
                                                        query: None,
                                                    })
                                                >
                                                    <span>{label}</span>
                                                    <span class="muted">{count}</span>
                                                </button>
                                            }
                                        })
                                        .collect_view()
                                        .into_any(),
                                }}
                            </div>
                        </aside>

                        <div class="main-col">
                            <header class="topbar">
                                <div class="topbar-left">
                                    <span class="mono">{move || route.get().to_href()}</span>
                                </div>
                                <Show when=move || !matches!(route.get(), ConsoleRoute::Settings)>
                                    <button
                                        type="button"
                                        class="search-trigger"
                                        on:click=move |_| set_search_open.set(true)
                                    >
                                        <span>"Search or jump..."</span>
                                        <span class="kbd">"Cmd K"</span>
                                    </button>
                                </Show>
                                <div class="topbar-right">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| navigate(ConsoleRoute::Settings)
                                    >
                                        "Account"
                                    </button>
                                </div>
                            </header>

                            <main class="workspace">
                                {move || flash.get().map(|msg| view! {
                                    <div class="banner banner-warn">
                                        <span>{msg}</span>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| set_flash.set(None)
                                        >
                                            "Dismiss"
                                        </button>
                                    </div>
                                })}

                                {move || {
                                    let api = api_for_views.clone();
                                    match route.get() {
                                        ConsoleRoute::Documents { space, query } => view! {
                                            <DocumentsView
                                                api=api
                                                space=space
                                                query=query
                                                on_open=move |id| navigate(ConsoleRoute::Document { id })
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                        ConsoleRoute::Document { id } => view! {
                                            <DocumentReaderView
                                                api=api
                                                id=id
                                                on_back=move |space| navigate(ConsoleRoute::Documents { space, query: None })
                                                on_flash=move |msg| set_flash.set(Some(msg))
                                                on_unsaved=move |dirty| set_editor_unsaved.set(dirty)
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                        ConsoleRoute::Files { kind, space, query } => {
                                            let sp_for_kind = space.clone();
                                            let q_for_kind = query.clone();
                                            view! {
                                                <FilesView
                                                    api=api
                                                    kind=kind
                                                    space=space
                                                    query=query
                                                    on_kind=Callback::new(move |k| navigate(ConsoleRoute::Files {
                                                        kind: k,
                                                        space: sp_for_kind.clone(),
                                                        query: q_for_kind.clone(),
                                                    }))
                                                    on_open_doc=move |id| navigate(ConsoleRoute::Document { id })
                                                    on_flash=move |msg| set_flash.set(Some(msg))
                                                    on_auth_err=handle_auth_error
                                                />
                                            }.into_any()
                                        }
                                        ConsoleRoute::Circles => view! {
                                            <CirclesView
                                                api=api
                                                on_open_space=move |sp| navigate(ConsoleRoute::Documents {
                                                    space: Some(sp),
                                                    query: None,
                                                })
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                        ConsoleRoute::Settings => view! {
                                            <SettingsView
                                                api=api
                                                theme=theme
                                                set_theme=set_theme
                                                on_flash=move |msg| set_flash.set(Some(msg))
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                    }
                                }}
                            </main>
                        </div>

                        <Show when=move || search_open.get()>
                            <div class="modal-backdrop" on:click=move |_| set_search_open.set(false)>
                                <div class="modal" on:click=|ev| ev.stop_propagation()>
                                    <form on:submit=move |ev: ev::SubmitEvent| {
                                        ev.prevent_default();
                                        let q = search_query.get().trim().to_string();
                                        set_search_open.set(false);
                                        set_search_query.set(String::new());
                                        navigate(ConsoleRoute::Documents {
                                            space: None,
                                            query: (!q.is_empty()).then_some(q),
                                        });
                                    }>
                                        <input
                                            class="modal-input"
                                            type="text"
                                            placeholder="Search documents and press Enter..."
                                            prop:value=move || search_query.get()
                                            on:input=move |ev| set_search_query.set(event_target_value(&ev))
                                            autofocus=true
                                        />
                                    </form>
                                </div>
                            </div>
                        </Show>
                    </div>
                }.into_any()
            }
        }}
    }
}

#[component]
fn DocumentsView(
    api: ConsoleApi,
    space: Option<SpaceName>,
    query: Option<String>,
    on_open: impl Fn(Uuid) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let (items, set_items) = signal(Vec::<ContentDocumentSummary>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_offset, set_next_offset) = signal(Option::<i64>::None);

    let heading = match (&space, &query) {
        (_, Some(q)) => format!("Search: {q}"),
        (Some(sp), None) => format!("Space: {}", sp.as_str()),
        (None, None) => "Documents".to_string(),
    };

    let base_query = StoredValue::new(DocumentsQuery {
        q: query,
        space: space.map(SpaceName::into_inner),
        ..DocumentsQuery::default()
    });
    let api_store = StoredValue::new(api);

    let fetch_page = move |offset: Option<i64>, append: bool| {
        if append {
            set_loading_more.set(true);
        } else {
            set_loading.set(true);
        }
        let mut req = base_query.get_value();
        req.offset = offset.map(|o| o.to_string());
        let client = api_store.get_value();
        spawn_local(async move {
            match client.documents(&req).await {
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
        fetch_page(None, false);
    });

    view! {
        <div class="filter-bar">
            <h2 style="margin:0;">{heading}</h2>
        </div>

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
                                view! {
                                    <tr>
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

#[component]
fn DocumentReaderView(
    api: ConsoleApi,
    id: Uuid,
    on_back: impl Fn(Option<SpaceName>) + Copy + Send + Sync + 'static,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_unsaved: impl Fn(bool) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let (doc_state, set_doc_state) =
        signal(Option::<Result<ContentDocumentDetailResponse, ApiClientError>>::None);
    let (editor, set_editor) = signal(Option::<EditorState>::None);
    let (loading_full, set_loading_full) = signal(false);
    let (tag_input, set_tag_input) = signal(String::new());
    let (tag_error, set_tag_error) = signal(Option::<String>::None);

    let api_store = StoredValue::new(api);
    let debounce_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);

    let cancel_timer = move || {
        debounce_timer.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.clear();
            }
        });
    };

    on_cleanup(move || {
        cancel_timer();
        on_unsaved(false);
    });

    // Keep parent navigation guard synced with dirty/in-flight edit state.
    Effect::new(move || {
        let dirty_or_busy = editor
            .get()
            .is_some_and(|ed| ed.editing && (ed.is_dirty() || ed.is_busy()));
        on_unsaved(dirty_or_busy);
    });

    // Initial document load.
    Effect::new(move || {
        let client = api_store.get_value();
        spawn_local(async move {
            match client.document(id, &DocumentDetailQuery::default()).await {
                Ok(doc) => {
                    let initial_editor = EditorState::from_document(&doc);
                    let _ = set_editor.try_set(Some(initial_editor));
                    let _ = set_doc_state.try_set(Some(Ok(doc)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_doc_state.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    // Serialized PATCH runner driven by EditorState (at most one in-flight PATCH).
    let dispatch_patch = move |initial_rev: u64, initial_req: UpdateContentDocumentRequest| {
        let client = api_store.get_value();
        spawn_local(async move {
            let mut next = Some((initial_rev, initial_req));
            while let Some((sent_rev, req)) = next.take() {
                match client.patch_document(id, &req).await {
                    Ok(updated) => {
                        let _ = set_doc_state.try_set(Some(Ok(updated.clone())));
                        let mut follow_up = None;
                        let _ = set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                follow_up = ed.on_save_ok(sent_rev, &updated);
                            }
                        });
                        next = follow_up;
                    }
                    Err(err) => {
                        if err.is_unauthorized() || err.reauth_url.is_some() {
                            on_auth_err(err);
                            break;
                        }
                        let is_conflict = err.is_version_conflict();
                        let ambiguous = err.ambiguous;
                        let msg = err.message;
                        let _ = set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.on_save_err(is_conflict, msg, ambiguous);
                            }
                        });
                        break;
                    }
                }
            }
        });
    };

    let flush_save_now = move || {
        cancel_timer();
        let mut to_send = None;
        let _ = set_editor.try_update(|slot| {
            if let Some(ed) = slot.as_mut() {
                to_send = ed.begin_save();
            }
        });
        if let Some((rev, req)) = to_send {
            dispatch_patch(rev, req);
        }
    };

    let schedule_autosave = move || {
        cancel_timer();
        if let Ok(handle) = set_timeout_with_handle(
            move || {
                let mut to_send = None;
                let _ = set_editor.try_update(|slot| {
                    if let Some(ed) = slot.as_mut() {
                        to_send = ed.begin_save();
                    }
                });
                if let Some((rev, req)) = to_send {
                    dispatch_patch(rev, req);
                }
            },
            Duration::from_millis(800),
        ) {
            debounce_timer.set_value(Some(handle));
        }
    };

    let start_edit = move |_| {
        let Some(Ok(doc)) = doc_state.get_untracked() else {
            return;
        };
        if !doc.body_truncated {
            set_tag_error.set(None);
            set_editor.update(|slot| {
                if let Some(ed) = slot.as_mut() {
                    ed.enter_edit(&doc);
                }
            });
            return;
        }
        // Load full paginated body before enabling body editing so long docs cannot be truncated.
        set_loading_full.set(true);
        let client = api_store.get_value();
        spawn_local(async move {
            match client.document_full(id, Some(doc)).await {
                Ok(full_doc) => {
                    let _ = set_doc_state.try_set(Some(Ok(full_doc.clone())));
                    let _ = set_tag_error.try_set(None);
                    let _ = set_editor.try_update(|slot| {
                        if let Some(ed) = slot.as_mut() {
                            ed.enter_edit(&full_doc);
                        }
                    });
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(format!(
                            "Could not load complete document for editing: {}",
                            err.message
                        ));
                    }
                }
            }
            let _ = set_loading_full.try_set(false);
        });
    };

    let finish_edit = move |_| {
        cancel_timer();
        let mut to_send = None;
        set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                to_send = ed.request_done();
            }
        });
        if let Some((rev, req)) = to_send {
            dispatch_patch(rev, req);
        }
    };

    let reload_latest = move |_| {
        cancel_timer();
        let client = api_store.get_value();
        spawn_local(async move {
            match client.document_full(id, None).await {
                Ok(latest) => {
                    let _ = set_doc_state.try_set(Some(Ok(latest.clone())));
                    let _ = set_editor.try_update(|slot| {
                        if let Some(ed) = slot.as_mut() {
                            ed.reload_from_document(&latest);
                        }
                    });
                    on_flash("Reloaded latest version from server.".to_string());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(err.message);
                    }
                }
            }
        });
    };

    let copy_body = move |_| {
        if let Some(ed) = editor.get_untracked()
            && ed.editing
        {
            let text = ed.draft_body;
            if let Some(window) = web_sys::window() {
                let promise = window.navigator().clipboard().write_text(&text);
                spawn_local(async move {
                    match JsFuture::from(promise).await {
                        Ok(_) => on_flash("Draft body copied to clipboard.".to_string()),
                        Err(_) => on_flash("Clipboard permission denied.".to_string()),
                    }
                });
            }
            return;
        }
        let Some(Ok(doc)) = doc_state.get_untracked() else {
            return;
        };
        let client = api_store.get_value();
        spawn_local(async move {
            let full_body = if doc.body_truncated {
                match client.document_full(id, Some(doc)).await {
                    Ok(full) => {
                        let body = full.body.clone();
                        let _ = set_doc_state.try_set(Some(Ok(full)));
                        body
                    }
                    Err(err) => {
                        on_flash(format!("Failed loading full body to copy: {}", err.message));
                        return;
                    }
                }
            } else {
                doc.body
            };
            if let Some(window) = web_sys::window() {
                let promise = window.navigator().clipboard().write_text(&full_body);
                match JsFuture::from(promise).await {
                    Ok(_) => on_flash("Document body copied to clipboard.".to_string()),
                    Err(_) => on_flash("Clipboard permission denied.".to_string()),
                }
            }
        });
    };

    let add_tag = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let raw = tag_input.get();
        let mut res = Ok(());
        set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                res = ed.add_tag(&raw);
            }
        });
        match res {
            Ok(()) => {
                set_tag_input.set(String::new());
                set_tag_error.set(None);
                schedule_autosave();
            }
            Err(msg) => set_tag_error.set(Some(msg)),
        }
    };

    let is_loaded_ok = Memo::new(move |_| matches!(doc_state.get(), Some(Ok(_))));
    let is_editing = Memo::new(move |_| editor.get().is_some_and(|ed| ed.editing));
    let is_busy = Memo::new(move |_| editor.get().is_some_and(|ed| ed.is_busy()));

    view! {
        {move || match doc_state.get() {
            None => view! { <div class="sheet"><p class="muted">"Loading document..."</p></div> }.into_any(),
            Some(Err(err)) => view! {
                <div class="sheet">
                    <div class="banner banner-err"><span>{err.message}</span></div>
                    <button type="button" class="btn" on:click=move |_| on_back(None)>
                        "Back to documents"
                    </button>
                </div>
            }.into_any(),
            Some(Ok(_)) => view! { <span style="display:none;"></span> }.into_any(),
        }}

        // Keep the reader/editor DOM mounted stably across autosave version updates so focus,
        // selection, and undo history in inputs are never disrupted.
        <Show when=move || is_loaded_ok.get()>
            <article class="sheet" class:editing=move || is_editing.get()>
                <div class="sheet-header">
                    <div class="crumb-row">
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let sp = doc_state
                                    .get_untracked()
                                    .and_then(Result::ok)
                                    .and_then(|d| SpaceName::try_new(d.space).ok());
                                on_back(sp);
                            }
                        >
                            {move || {
                                let label = doc_state
                                    .get()
                                    .and_then(Result::ok)
                                    .map(|d| d.space)
                                    .unwrap_or_else(|| "documents".to_string());
                                format!("<- {label}")
                            }}
                        </button>
                        <span class="mono">
                            {move || doc_state.get().and_then(Result::ok).map(|d| format!("v{}", d.version)).unwrap_or_default()}
                        </span>
                        <span>
                            {move || doc_state.get().and_then(Result::ok).map(|d| d.updated_at).unwrap_or_default()}
                        </span>
                        <Show when=move || is_editing.get()>
                            <span class="badge badge-ok">
                                {move || editor.get().map_or("", |ed| ed.banner.label())}
                            </span>
                        </Show>
                    </div>

                    <div class="pill-group">
                        <button type="button" class="btn btn-sm" on:click=copy_body>
                            "Copy"
                        </button>
                        <Show when=move || {
                            doc_state.get().and_then(Result::ok).is_some_and(|d| {
                                matches!(d.my_access.as_str(), "owner" | "write")
                                    && d.archived_at.is_none()
                            })
                        }>
                            <Show
                                when=move || is_editing.get()
                                fallback=move || view! {
                                    <button
                                        type="button"
                                        class="btn btn-primary btn-sm"
                                        disabled=move || loading_full.get()
                                        on:click=start_edit
                                    >
                                        {move || if loading_full.get() { "Loading..." } else { "Edit" }}
                                    </button>
                                }
                            >
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    disabled=move || is_busy.get()
                                    on:click=finish_edit
                                >
                                    {move || if is_busy.get() { "Saving..." } else { "Done" }}
                                </button>
                            </Show>
                        </Show>
                    </div>
                </div>

                {move || editor.get().and_then(|ed| match ed.banner {
                    SaveBanner::Conflict { message } => Some(view! {
                        <div class="banner banner-err">
                            <span>{format!("Version conflict: {message}")}</span>
                            <button type="button" class="btn btn-sm" on:click=reload_latest>
                                "Reload latest"
                            </button>
                        </div>
                    }.into_any()),
                    SaveBanner::Error { message, ambiguous } => Some(view! {
                        <div class="banner banner-err">
                            <span>
                                {if ambiguous {
                                    format!("{message} (reload to verify whether the server applied it)")
                                } else {
                                    message
                                }}
                            </span>
                            <div class="pill-group">
                                <button type="button" class="btn btn-sm" on:click=move |_| flush_save_now()>
                                    "Retry"
                                </button>
                                <button type="button" class="btn btn-sm" on:click=reload_latest>
                                    "Reload"
                                </button>
                            </div>
                        </div>
                    }.into_any()),
                    _ => None,
                })}

                <Show
                    when=move || is_editing.get()
                    fallback=move || view! {
                        <h1 class="doc-title">
                            {move || doc_state.get().and_then(Result::ok).map(|d| d.title).unwrap_or_default()}
                        </h1>
                        <div class="tag-list">
                            {move || doc_state
                                .get()
                                .and_then(Result::ok)
                                .map(|d| d.tags)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|tag| view! { <span class="tag">{tag}</span> })
                                .collect_view()}
                        </div>
                        <div class="doc-body">
                            {move || doc_state.get().and_then(Result::ok).map(|d| d.body).unwrap_or_default()}
                        </div>
                        <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.body_truncated)>
                            <div class="banner banner-warn" style="margin-top:16px;">
                                <span>"Showing first part of a long document."</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || loading_full.get()
                                    on:click=move |_| {
                                        let Some(Ok(doc)) = doc_state.get_untracked() else { return };
                                        set_loading_full.set(true);
                                        let client = api_store.get_value();
                                        spawn_local(async move {
                                            match client.document_full(id, Some(doc)).await {
                                                Ok(full) => {
                                                    let _ = set_doc_state.try_set(Some(Ok(full)));
                                                }
                                                Err(err) => on_flash(err.message),
                                            }
                                            let _ = set_loading_full.try_set(false);
                                        });
                                    }
                                >
                                    {move || if loading_full.get() { "Loading..." } else { "Load full body" }}
                                </button>
                            </div>
                        </Show>
                    }
                >
                    <div>
                        <input
                            class="title-input"
                            type="text"
                            maxlength=MAX_DOCUMENT_TITLE_CHARS.to_string()
                            prop:value=move || editor.get().map(|ed| ed.draft_title).unwrap_or_default()
                            on:input=move |ev| {
                                let val = event_target_value(&ev);
                                set_editor.update(|slot| {
                                    if let Some(ed) = slot.as_mut() {
                                        ed.set_title(val);
                                    }
                                });
                                schedule_autosave();
                            }
                        />
                        {move || {
                            let raw = editor.get().map(|ed| ed.draft_title).unwrap_or_default();
                            match DocumentTitle::try_new(&raw) {
                                Ok(_) => view! {
                                    <div class="muted" style="margin-top:4px;">
                                        {format!("{}/{} chars", raw.chars().count(), MAX_DOCUMENT_TITLE_CHARS)}
                                    </div>
                                }.into_any(),
                                Err(err) => view! {
                                    <div class="field-error">{err.to_string()}</div>
                                }.into_any(),
                            }
                        }}

                        <div class="tag-list" style="margin-top:12px;">
                            {move || editor
                                .get()
                                .map(|ed| ed.draft_tags)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|tag| {
                                    let label = tag.clone();
                                    view! {
                                        <span class="tag">
                                            <span>{label}</span>
                                            <button
                                                type="button"
                                                style="border:none;background:none;color:inherit;cursor:pointer;padding:0 2px;"
                                                on:click=move |_| {
                                                    set_editor.update(|slot| {
                                                        if let Some(ed) = slot.as_mut() {
                                                            ed.remove_tag(&tag);
                                                        }
                                                    });
                                                    schedule_autosave();
                                                }
                                            >
                                                "x"
                                            </button>
                                        </span>
                                    }
                                })
                                .collect_view()}
                        </div>

                        <form on:submit=add_tag style="display:flex;gap:8px;margin-bottom:14px;">
                            <input
                                type="text"
                                placeholder="Add tag..."
                                maxlength=MAX_TAG_CHARS.to_string()
                                style="padding:6px 10px;border-radius:7px;border:1px solid var(--border);background:var(--surface);color:var(--text);min-width:240px;"
                                prop:value=move || tag_input.get()
                                on:input=move |ev| set_tag_input.set(event_target_value(&ev))
                            />
                            <button type="submit" class="btn btn-sm">"Add tag"</button>
                        </form>
                        {move || tag_error.get().map(|e| view! { <div class="field-error" style="margin-bottom:10px;">{e}</div> })}

                        <textarea
                            class="body-textarea"
                            prop:value=move || editor.get().map(|ed| ed.draft_body).unwrap_or_default()
                            on:input=move |ev| {
                                let val = event_target_value(&ev);
                                set_editor.update(|slot| {
                                    if let Some(ed) = slot.as_mut() {
                                        ed.set_body(val);
                                    }
                                });
                                schedule_autosave();
                            }
                        />
                    </div>
                </Show>
            </article>
        </Show>
    }
}

#[component]
fn FilesView(
    api: ConsoleApi,
    kind: FileKindFilter,
    space: Option<SpaceName>,
    query: Option<String>,
    on_kind: Callback<FileKindFilter>,
    on_open_doc: impl Fn(Uuid) + Copy + Send + Sync + 'static,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let (items, set_items) = signal(Vec::<FileListEntry>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_cursor, set_next_cursor) = signal(Option::<String>::None);
    let (drag_over, set_drag_over) = signal(false);
    let (preflight, set_preflight) = signal(Vec::<PreflightFile>::new());

    let base_query = StoredValue::new(FilesQuery {
        q: query,
        kind: kind.query_value().map(str::to_owned),
        space: space.map(SpaceName::into_inner),
        before: None,
        limit: None,
    });
    let api_store = StoredValue::new(api);

    let fetch_page = move |cursor: Option<String>, append: bool| {
        if append {
            set_loading_more.set(true);
        } else {
            set_loading.set(true);
        }
        let mut req = base_query.get_value();
        req.before = cursor;
        let client = api_store.get_value();
        spawn_local(async move {
            match client.files(&req).await {
                Ok(resp) => {
                    let _ = set_error.try_set(None);
                    let _ = set_next_cursor.try_set(resp.next_cursor);
                    if append {
                        let _ = set_items.try_update(|all| all.extend(resp.files));
                    } else {
                        let _ = set_items.try_set(resp.files);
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
        fetch_page(None, false);
    });

    let inspect_files = move |list: web_sys::FileList| {
        for idx in 0..list.length() {
            let Some(file) = list.get(idx) else {
                continue;
            };
            let raw_name = file.name();
            let valid_name = match UploadFilename::try_new(raw_name.clone()) {
                Ok(n) => n.into_inner(),
                Err(err) => {
                    on_flash(format!("Rejected filename '{raw_name}': {err}"));
                    continue;
                }
            };
            let declared_mime = normalize_and_validate_mime_type(&file.type_())
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let size_bytes = file.size() as u64;
            let blob: web_sys::Blob = file.into();
            let head = blob.slice_with_f64_and_f64(0.0, 16.0).ok();
            spawn_local(async move {
                let sniffed_mime = match head {
                    Some(slice) => match JsFuture::from(slice.array_buffer()).await {
                        Ok(buf) => sniff_mime(&Uint8Array::new(&buf).to_vec()).map(|s| s.mime),
                        Err(_) => None,
                    },
                    None => None,
                };
                let inline_preview_candidate = sniffed_mime.is_some_and(is_inline_preview_allowed);
                let _ = set_preflight.try_update(|all| {
                    all.insert(
                        0,
                        PreflightFile {
                            filename: valid_name,
                            declared_mime,
                            sniffed_mime,
                            size_bytes,
                            inline_preview_candidate,
                        },
                    );
                });
            });
        }
    };

    view! {
        <div class="filter-bar">
            <h2 style="margin:0;">"Files"</h2>
            <div class="pill-group">
                {FileKindFilter::ALL
                    .into_iter()
                    .map(|k| {
                        view! {
                            <button
                                type="button"
                                class="btn btn-sm"
                                class:btn-primary=move || kind == k
                                on:click=move |_| on_kind.run(k)
                            >
                                {k.label()}
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
        </div>

        <div
            class="dropzone"
            class:over=move || drag_over.get()
            on:dragover=move |ev: ev::DragEvent| {
                ev.prevent_default();
                set_drag_over.set(true);
            }
            on:dragleave=move |_| set_drag_over.set(false)
            on:drop=move |ev: ev::DragEvent| {
                ev.prevent_default();
                set_drag_over.set(false);
                if let Some(dt) = ev.data_transfer()
                    && let Some(list) = dt.files()
                {
                    inspect_files(list);
                }
            }
        >
            <div style="font-weight:600;margin-bottom:6px;">
                "Drop files to inspect filename and magic-byte header locally (server enforces final upload policy)"
            </div>
            <label class="btn btn-sm">
                <span>"Choose file..."</span>
                <input
                    type="file"
                    multiple=true
                    style="display:none;"
                    on:change=move |ev: ev::Event| {
                        if let Some(target) = ev.target()
                            && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                            && let Some(list) = input.files()
                        {
                            inspect_files(list);
                            input.set_value("");
                        }
                    }
                />
            </label>
        </div>

        <Show when=move || !preflight.get().is_empty()>
            <div class="table-card" style="margin-bottom:16px;">
                <table>
                    <thead>
                        <tr>
                            <th>"Local inspection"</th>
                            <th>"Declared MIME"</th>
                            <th>"Magic-byte sniff"</th>
                            <th>"Size"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || preflight.get().into_iter().map(|f| view! {
                            <tr>
                                <td><strong>{f.filename}</strong></td>
                                <td class="mono muted">{f.declared_mime}</td>
                                <td>
                                    {match f.sniffed_mime {
                                        Some(m) => view! {
                                            <span class=if f.inline_preview_candidate { "badge badge-ok" } else { "badge" }>
                                                {m}
                                            </span>
                                        }.into_any(),
                                        None => view! {
                                            <span class="muted">"unmatched (attachment-only)"</span>
                                        }.into_any(),
                                    }}
                                </td>
                                <td class="mono muted">{format_bytes(f.size_bytes)}</td>
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
            </div>
        </Show>

        {move || error.get().map(|msg| view! {
            <div class="banner banner-err"><span>{msg}</span></div>
        })}

        <Show
            when=move || !loading.get()
            fallback=|| view! { <p class="muted">"Loading files..."</p> }
        >
            <div class="table-card">
                <table>
                    <thead>
                        <tr>
                            <th>"Filename"</th>
                            <th>"Document"</th>
                            <th>"MIME"</th>
                            <th>"Size"</th>
                            <th>"Added"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || items.get().into_iter().map(|entry| {
                            let doc_id = entry.document_id;
                            let size = entry.file.size_bytes.map_or_else(|| "-".to_string(), format_bytes);
                            view! {
                                <tr>
                                    <td>
                                        <strong>{entry.file.filename}</strong>
                                        {entry.file.is_secret.then(|| view! {
                                            <span class="badge badge-warn" style="margin-left:8px;">"Secret"</span>
                                        })}
                                    </td>
                                    <td>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| on_open_doc(doc_id)
                                        >
                                            {entry.title}
                                        </button>
                                    </td>
                                    <td class="mono muted">{entry.file.mime_type}</td>
                                    <td class="mono muted">{size}</td>
                                    <td class="muted">{entry.file.created_at}</td>
                                </tr>
                            }
                        }).collect_view()}
                    </tbody>
                </table>
            </div>

            {move || next_cursor.get().map(|cursor| view! {
                <div style="margin-top:14px;text-align:center;">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading_more.get()
                        on:click=move |_| fetch_page(Some(cursor.clone()), true)
                    >
                        {move || if loading_more.get() { "Loading..." } else { "Load more" }}
                    </button>
                </div>
            })}
        </Show>
    }
}

#[component]
fn CirclesView(
    api: ConsoleApi,
    on_open_space: impl Fn(SpaceName) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let (data, set_data) = signal(Option::<Result<CirclesListResponse, ApiClientError>>::None);

    Effect::new(move || {
        let api = api.clone();
        spawn_local(async move {
            match api.circles().await {
                Ok(resp) => {
                    let _ = set_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_data.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    view! {
        <div class="filter-bar">
            <h2 style="margin:0;">"Circles"</h2>
        </div>

        {move || match data.get() {
            None => view! { <p class="muted">"Loading circles..."</p> }.into_any(),
            Some(Err(err)) => view! {
                <div class="banner banner-err"><span>{err.message}</span></div>
            }.into_any(),
            Some(Ok(resp)) => view! {
                <div class="table-card">
                    <table>
                        <thead>
                            <tr>
                                <th>"Circle"</th>
                                <th>"Role"</th>
                                <th>"Members"</th>
                                <th>"Documents"</th>
                                <th></th>
                            </tr>
                        </thead>
                        <tbody>
                            {resp.circles.into_iter().map(|c| {
                                let space_parsed = SpaceName::try_new(c.name.clone()).ok();
                                view! {
                                    <tr>
                                        <td>
                                            <strong>{c.name}</strong>
                                            <div class="muted">{c.description}</div>
                                        </td>
                                        <td><span class="badge">{c.my_role}</span></td>
                                        <td class="muted">{c.members.len()}</td>
                                        <td class="muted">{c.document_count}</td>
                                        <td>
                                            {space_parsed.map(|sp| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| on_open_space(sp.clone())
                                                >
                                                    "View documents"
                                                </button>
                                            })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                </div>
            }.into_any(),
        }}
    }
}

#[component]
fn SettingsView(
    api: ConsoleApi,
    theme: ReadSignal<ThemeMode>,
    set_theme: WriteSignal<ThemeMode>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let (auth, set_auth) = signal(Option::<Result<AuthInfoResponse, ApiClientError>>::None);

    let api_load = api.clone();
    Effect::new(move || {
        let api = api_load.clone();
        spawn_local(async move {
            match api.auth_info().await {
                Ok(info) => {
                    let _ = set_auth.try_set(Some(Ok(info)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_auth.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    let api_logout = StoredValue::new(api);
    let do_logout = move |_| {
        let client = api_logout.get_value();
        spawn_local(async move {
            match client.logout().await {
                Ok(resp) => {
                    if let Some(window) = web_sys::window() {
                        let target = safe_redirect_href(resp.logout_url.as_deref(), "/");
                        let _ = window.location().assign(&target);
                    }
                }
                Err(err) => on_flash(err.message),
            }
        });
    };

    view! {
        <div class="sheet">
            <div class="sheet-header">
                <h2 style="margin:0;">"Account & Settings"</h2>
                <button type="button" class="btn btn-sm" on:click=do_logout>
                    "Sign out"
                </button>
            </div>

            <div style="margin-bottom:20px;">
                <div class="nav-label" style="padding-left:0;">"Appearance"</div>
                <div class="pill-group" style="margin-top:6px;">
                    {ThemeMode::ALL.into_iter().map(|mode| view! {
                        <button
                            type="button"
                            class="btn btn-sm"
                            class:btn-primary=move || theme.get() == mode
                            on:click=move |_| set_theme.set(mode)
                        >
                            {mode.label()}
                        </button>
                    }).collect_view()}
                </div>
            </div>

            {move || match auth.get() {
                None => view! { <p class="muted">"Loading account details..."</p> }.into_any(),
                Some(Err(err)) => view! {
                    <div class="banner banner-err"><span>{err.message}</span></div>
                }.into_any(),
                Some(Ok(info)) => view! {
                    <div>
                        <p><strong>"User: "</strong><span class="mono">{info.user}</span></p>
                        <p><strong>"MCP URL: "</strong><span class="mono">{info.mcp_url}</span></p>
                        <p class="muted">
                            {format!("{} active sessions, {} linked identities", info.sessions.len(), info.identities.len())}
                        </p>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}
