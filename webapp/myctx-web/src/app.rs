use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::GenCounter;
use myctx_wire::auth::MeResponse;
use myctx_wire::content::ContentOverviewResponse;
use myctx_wire::sources::{SourceDefaultsView, SourceView};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::pages::circles::{CirclesCoordinator, CirclesView};
use crate::pages::documents::{DocumentReaderView, DocumentsView};
use crate::pages::feed::{FeedRouteParams, FeedView};
use crate::pages::files::FilesView;
use crate::pages::settings::SettingsView;
use crate::pages::settings::sources::{BoundSourceDraft, bind_source_draft};
use crate::routes::{
    CircleRouteTarget, ConsoleRoute, FeedStatusFilter, FileKindFilter, SettingsRoute, SettingsTab,
    ThemeMode, build_login_href_with_draft, build_return_to, build_safe_reauth_href,
    extract_draft_token, is_auth_redirect_error,
};

/// Shared read-only signal for coordinating overlays across the app shell.
#[derive(Clone, Copy)]
pub struct AppOverlayState {
    pub search_open: ReadSignal<bool>,
}

#[derive(Clone, PartialEq, Eq)]
enum ActivePage {
    Documents {
        space: Option<SpaceName>,
        query: Option<String>,
    },
    Document {
        id: Uuid,
    },
    Files {
        kind: FileKindFilter,
        space: Option<SpaceName>,
        query: Option<String>,
    },
    Feed,
    Circles,
    Settings,
}

impl ActivePage {
    fn from_route(route: &ConsoleRoute) -> Self {
        match route {
            ConsoleRoute::Documents { space, query } => Self::Documents {
                space: space.clone(),
                query: query.clone(),
            },
            ConsoleRoute::Document { id } => Self::Document { id: *id },
            ConsoleRoute::Files { kind, space, query } => Self::Files {
                kind: *kind,
                space: space.clone(),
                query: query.clone(),
            },
            ConsoleRoute::Feed { .. } => Self::Feed,
            ConsoleRoute::Circles { .. } => Self::Circles,
            ConsoleRoute::Settings(_) => Self::Settings,
        }
    }
}

fn read_initial_draft_token() -> Option<String> {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    extract_draft_token(&search)
}

fn read_browser_route() -> ConsoleRoute {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    let hash = web_sys::window()
        .and_then(|w| w.location().hash().ok())
        .unwrap_or_default();
    ConsoleRoute::from_search_and_hash(&search, &hash)
}

fn push_browser_route(route: &ConsoleRoute) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        let _ =
            history.push_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(&route.to_href()));
    }
}

fn replace_browser_route(route: &ConsoleRoute) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        let _ = history.replace_state_with_url(
            &wasm_bindgen::JsValue::NULL,
            "",
            Some(&route.to_href()),
        );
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

fn has_blocking_dialog() -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| {
            d.query_selector("[role=\"dialog\"][aria-modal=\"true\"]")
                .ok()
        })
        .flatten()
        .is_some()
}

#[component]
fn SearchModal(
    search_query: ReadSignal<String>,
    set_search_query: WriteSignal<String>,
    on_close: Callback<()>,
    on_submit_query: Callback<Option<String>>,
) -> impl IntoView {
    let input_ref = NodeRef::<leptos::html::Input>::new();
    let previous_focus = StoredValue::new_local(
        web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element())
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok()),
    );

    Effect::new(move || {
        if let Some(input) = input_ref.get() {
            let _ = input.focus();
        }
    });

    let keydown_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        let key = ev.key();
        if (ev.meta_key() || ev.ctrl_key()) && key.eq_ignore_ascii_case("k") {
            ev.prevent_default();
            ev.stop_propagation();
            let _ = on_close.try_run(());
            return;
        }
        if key == "Escape" {
            ev.prevent_default();
            ev.stop_propagation();
            let _ = on_close.try_run(());
            return;
        }
        if key == "Tab" {
            ev.prevent_default();
            if let Some(input) = input_ref.get_untracked() {
                let _ = input.focus();
            }
        }
    });
    on_cleanup(move || {
        keydown_handle.remove();
        if let Some(Some(el)) = previous_focus.try_get_value() {
            let _ = el.focus();
        }
    });

    view! {
        <div class="modal-backdrop" on:click=move |_| { let _ = on_close.try_run(()); }>
            <div
                class="modal"
                role="dialog"
                aria-modal="true"
                aria-label="Search documents"
                on:click=|ev| ev.stop_propagation()
            >
                <form on:submit=move |ev: ev::SubmitEvent| {
                    ev.prevent_default();
                    let q = search_query.get_untracked().trim().to_string();
                    set_search_query.set(String::new());
                    let _ = on_submit_query.try_run((!q.is_empty()).then_some(q));
                }>
                    <input
                        node_ref=input_ref
                        class="modal-input"
                        type="text"
                        placeholder="Search documents and press Enter..."
                        prop:value=move || search_query.get()
                        on:input=move |ev| set_search_query.set(event_target_value(&ev))
                    />
                </form>
            </div>
        </div>
    }
}

#[component]
pub fn App() -> impl IntoView {
    let overview_gen = GenCounter::new();
    let nav_gen = GenCounter::new();
    let initial_route = read_browser_route();
    let initial_draft_token = read_initial_draft_token();
    // Strip any `?draft=` token from the browser address bar synchronously before starting
    // network requests so the token never lingers in the URL bar or history.
    if initial_draft_token.is_some() {
        replace_browser_route(&initial_route);
    }

    let (me, set_me) = signal(Option::<Result<MeResponse, ApiClientError>>::None);
    let (route, set_route) = signal(initial_route);
    let (theme, set_theme) = signal(load_saved_theme());
    let (overview, set_overview) =
        signal(Option::<Result<ContentOverviewResponse, ApiClientError>>::None);
    let (search_open, set_search_open) = signal(false);
    let (search_query, set_search_query) = signal(String::new());
    let (flash, set_flash) = signal(Option::<String>::None);
    let (editor_unsaved, set_editor_unsaved) = signal(false);
    let (sources, set_sources) = signal(Vec::<SourceView>::new());
    let (pending_draft_token, set_pending_draft_token) = signal(initial_draft_token);
    let (pending_draft, set_pending_draft) = signal(Option::<BoundSourceDraft>::None);

    provide_context(AppOverlayState { search_open });

    Effect::new(move || {
        apply_theme(theme.get());
    });

    // Clear a bound setup draft automatically whenever the user navigates away from its target
    // (including sidebar clicks, settings-tab switches, and browser Back/Forward).
    Effect::new(move || {
        let cur = route.get();
        if let Some(bound) = pending_draft.get_untracked() {
            let still_matches = matches!(
                cur,
                ConsoleRoute::Settings(SettingsRoute {
                    tab: SettingsTab::Sources,
                    source: Some(target),
                    ..
                }) if target == bound.target
            );
            if !still_matches {
                set_pending_draft.set(None);
            }
        }
    });

    let load_overview = move |csrf_token: String| {
        let Some((req_gen, gen_arc)) = overview_gen.next_token() else {
            return;
        };
        spawn_local(async move {
            let client = ConsoleApi::new(csrf_token);
            let res = client.overview(None).await;
            if gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = set_overview.try_set(Some(res));
        });
    };

    Effect::new(move || {
        let nav_start = nav_gen.current_token();
        spawn_local(async move {
            let client = ConsoleApi::default();
            let res = client.me().await;
            let signed_in_info = match &res {
                Ok(MeResponse::SignedIn {
                    csrf_token,
                    sources_enabled,
                    sources: initial_sources,
                    ..
                }) => Some((
                    csrf_token.clone(),
                    *sources_enabled,
                    initial_sources.clone(),
                )),
                _ => None,
            };
            if let Some((_, _, initial_sources)) = &signed_in_info {
                let _ = set_sources.try_set(initial_sources.clone());
            }
            let _ = set_me.try_set(Some(res));
            if let Some((token, sources_enabled, initial_sources)) = signed_in_info {
                load_overview(token.clone());
                if let Some(draft_tok) = pending_draft_token.get_untracked() {
                    let _ = set_pending_draft_token.try_set(None);
                    let nav_unchanged = || {
                        nav_start
                            .as_ref()
                            .is_some_and(|(seq, arc)| arc.load(Ordering::Acquire) == *seq)
                    };
                    if !sources_enabled {
                        if nav_unchanged() {
                            let fallback = ConsoleRoute::Documents {
                                space: None,
                                query: None,
                            };
                            replace_browser_route(&fallback);
                            let _ = set_route.try_set(fallback);
                        }
                        let _ = set_flash
                            .try_set(Some("Sources are not enabled on this server.".to_string()));
                    } else {
                        let authed_client = ConsoleApi::new(token);
                        match authed_client.consume_source_draft(&draft_tok).await {
                            Ok(env) => {
                                if !nav_unchanged() {
                                    return;
                                }
                                match bind_source_draft(env.draft, &initial_sources) {
                                    Ok(bound) => {
                                        let target = bound.target;
                                        let next = ConsoleRoute::Settings(SettingsRoute::sources(
                                            Some(target),
                                        ));
                                        let _ = set_pending_draft.try_set(Some(bound));
                                        replace_browser_route(&next);
                                        let _ = set_route.try_set(next);
                                    }
                                    Err(err) => {
                                        let _ = set_flash.try_set(Some(err.to_string()));
                                    }
                                }
                            }
                            Err(err) => {
                                if is_auth_redirect_error(&err) {
                                    let _ = set_me.try_set(Some(Err(err)));
                                    return;
                                }
                                let _ = set_flash.try_set(Some(err.message));
                            }
                        }
                    }
                }
            }
        });
    });

    let sync_from_browser_location = move || {
        let _ = nav_gen.next_token();
        let next = read_browser_route();
        let prev = route.get_untracked();
        if ActivePage::from_route(&next) != ActivePage::from_route(&prev) {
            set_editor_unsaved.set(false);
        }
        set_route.set(next);
    };
    let popstate_handle = window_event_listener(ev::popstate, move |_| {
        sync_from_browser_location();
    });
    let hashchange_handle = window_event_listener(ev::hashchange, move |_| {
        sync_from_browser_location();
    });
    let keydown_handle = window_event_listener(ev::keydown, move |ev| {
        if search_open.get_untracked() || has_blocking_dialog() {
            return;
        }
        let key = ev.key();
        if (ev.meta_key() || ev.ctrl_key()) && key.eq_ignore_ascii_case("k") {
            if matches!(route.get_untracked(), ConsoleRoute::Settings(_)) {
                return;
            }
            ev.prevent_default();
            set_search_open.set(true);
        }
    });
    on_cleanup(move || {
        popstate_handle.remove();
        hashchange_handle.remove();
        keydown_handle.remove();
    });

    let navigate = move |next: ConsoleRoute| {
        if editor_unsaved.get_untracked() {
            set_flash.set(Some(
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            ));
            return;
        }
        let _ = nav_gen.next_token();
        push_browser_route(&next);
        set_route.set(next);
    };

    let replace_route = move |next: ConsoleRoute| {
        if editor_unsaved.get_untracked() {
            return;
        }
        let _ = nav_gen.next_token();
        replace_browser_route(&next);
        set_route.set(next);
    };

    let handle_auth_error = move |err: ApiClientError| {
        if is_auth_redirect_error(&err) {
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
                let cur_route = route.get();
                let draft_tok = pending_draft_token.get();
                let return_to = build_return_to(&cur_route, draft_tok.as_deref());
                let fallback_login = build_login_href_with_draft(&cur_route, draft_tok.as_deref());
                let safe_reauth = build_safe_reauth_href(err.reauth_url.as_deref(), &return_to);
                let action_label = if safe_reauth.is_some() {
                    "Re-verify sign-in"
                } else {
                    "Sign in"
                };
                let login_href = safe_reauth.unwrap_or(fallback_login);
                view! {
                    <div class="auth-card">
                        <h2 style="margin-top:0;">"myctx"</h2>
                        <div class="banner banner-err"><span>{err.message}</span></div>
                        <a class="btn btn-primary" href=login_href>{action_label}</a>
                    </div>
                }.into_any()
            }
            Some(Ok(MeResponse::SignedOut { oidc_display_name, .. })) => {
                let login_href = move || {
                    build_login_href_with_draft(&route.get(), pending_draft_token.get().as_deref())
                };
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
                user_id,
                user,
                display_name,
                target_space,
                csrf_token,
                allow_secrets,
                sources_enabled,
                oidc_display_name,
                uploads,
                defaults,
                ..
            })) => {
                let current_user_id = user_id.to_string();
                let current_username = user.into_inner();
                let target_space_str = target_space;
                let source_defaults = defaults.unwrap_or(SourceDefaultsView {
                    max_initial_messages: 50,
                    poll_interval_secs: 300,
                });
                let api = ConsoleApi::new(csrf_token.clone());
                let csrf_for_retry = csrf_token.clone();
                let circles_coordinator = CirclesCoordinator::new();
                let on_circles_mutated = Callback::new({
                    let token = csrf_token.clone();
                    move |()| load_overview(token.clone())
                });
                let on_sources_mutated = Callback::new({
                    let token = csrf_token;
                    move |()| load_overview(token.clone())
                });
                let feed_source_id: Signal<Option<Uuid>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Feed { source, .. } => source,
                    _ => None,
                })
                .into();
                let feed_status: Signal<FeedStatusFilter> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Feed { status, .. } => status,
                    _ => FeedStatusFilter::New,
                })
                .into();
                let feed_query: Signal<Option<String>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Feed { query, .. } => query,
                    _ => None,
                })
                .into();
                let feed_link_id: Signal<Option<Uuid>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Feed { link, .. } => link,
                    _ => None,
                })
                .into();
                let on_select_circle_target = Callback::new(move |circle: Option<CircleRouteTarget>| {
                    navigate(ConsoleRoute::Circles { circle });
                });
                let circle_target = Signal::derive(move || match route.get() {
                    ConsoleRoute::Circles { circle } => circle,
                    _ => None,
                });
                let on_select_settings = Callback::new(move |next: SettingsRoute| {
                    navigate(ConsoleRoute::Settings(next));
                });
                let settings_route = Signal::derive(move || match route.get() {
                    ConsoleRoute::Settings(s) => s,
                    _ => SettingsRoute::account(),
                });
                let on_signed_out = Callback::new({
                    let oidc_name = oidc_display_name;
                    move |()| {
                        set_editor_unsaved.set(false);
                        set_overview.set(None);
                        set_me.set(Some(Ok(MeResponse::SignedOut {
                            authenticated: false,
                            sources_enabled,
                            allow_secrets,
                            oidc_display_name: oidc_name.clone(),
                        })));
                    }
                });
                let active_page = Memo::new(move |_| ActivePage::from_route(&route.get()));
                let api_for_views = api.clone();
                let allowed_spaces = Signal::derive(move || {
                    overview
                        .get()
                        .and_then(Result::ok)
                        .map(|o| o.allowed_spaces)
                        .unwrap_or_default()
                });
                let can_access_vault = Signal::derive(move || {
                    overview
                        .get()
                        .and_then(Result::ok)
                        .is_some_and(|o| o.can_access_vault)
                });
                let active_space = move || match route.get() {
                    ConsoleRoute::Documents { space, .. } => space,
                    _ => None,
                };
                view! {
                    <div class="app-shell" inert=move || search_open.get()>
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
                                {sources_enabled.then(|| view! {
                                    <button
                                        type="button"
                                        class="nav-item"
                                        class:active=move || matches!(route.get(), ConsoleRoute::Feed { .. })
                                        on:click=move |_| navigate(ConsoleRoute::Feed {
                                            source: None,
                                            status: FeedStatusFilter::New,
                                            query: None,
                                            link: None,
                                        })
                                    >
                                        <span>"Feed"</span>
                                        <span class="muted">
                                            {move || {
                                                let n = sources.get().len();
                                                if n > 0 {
                                                    n.to_string()
                                                } else {
                                                    String::new()
                                                }
                                            }}
                                        </span>
                                    </button>
                                })}
                                <button
                                    type="button"
                                    class="nav-item"
                                    class:active=move || matches!(route.get(), ConsoleRoute::Circles { .. })
                                    on:click=move |_| navigate(ConsoleRoute::Circles { circle: None })
                                >
                                    <span>"Circles"</span>
                                    <span class="muted">
                                        {move || overview.get().and_then(Result::ok).map(|o| o.circles.len().to_string()).unwrap_or_default()}
                                    </span>
                                </button>
                                <button
                                    type="button"
                                    class="nav-item"
                                    class:active=move || matches!(
                                        route.get(),
                                        ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Account, .. })
                                    )
                                    on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::account()))
                                >
                                    <span>"Account"</span>
                                </button>
                                {sources_enabled.then(|| view! {
                                    <button
                                        type="button"
                                        class="nav-item"
                                        class:active=move || matches!(
                                            route.get(),
                                            ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Sources, .. })
                                        )
                                        on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)))
                                    >
                                        <span>"Connectors"</span>
                                        <span class="muted">
                                            {move || sources.get().len().to_string()}
                                        </span>
                                    </button>
                                })}
                                <button
                                    type="button"
                                    class="nav-item"
                                    class:active=move || matches!(
                                        route.get(),
                                        ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Agents, .. })
                                    )
                                    on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::agents(None)))
                                >
                                    <span>"Agents"</span>
                                </button>
                                {allow_secrets.then(|| view! {
                                    <button
                                        type="button"
                                        class="nav-item"
                                        class:active=move || matches!(
                                            route.get(),
                                            ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Secrets, .. })
                                        )
                                        on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::secrets(None, None)))
                                    >
                                        <span>"Secret access"</span>
                                    </button>
                                })}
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
                                <Show when=move || !matches!(route.get(), ConsoleRoute::Settings(_))>
                                    <button
                                        type="button"
                                        class="search-trigger"
                                        on:click=move |_| {
                                            if !has_blocking_dialog() {
                                                set_search_open.set(true);
                                            }
                                        }
                                    >
                                        <span>"Search or jump..."</span>
                                        <span class="kbd">"Cmd K"</span>
                                    </button>
                                </Show>
                                <div class="topbar-right">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::account()))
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
                                    match active_page.get() {
                                        ActivePage::Documents { space, query } => view! {
                                            <DocumentsView
                                                api=api
                                                space=space
                                                query=query
                                                on_open=move |id| navigate(ConsoleRoute::Document { id })
                                                on_flash=move |msg| set_flash.set(Some(msg))
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                        ActivePage::Document { id } => view! {
                                            <DocumentReaderView
                                                api=api
                                                id=id
                                                user_id=current_user_id.clone()
                                                secrets_enabled=allow_secrets
                                                can_access_vault=can_access_vault
                                                uploads=uploads.clone()
                                                allowed_spaces=allowed_spaces
                                                on_navigate=Callback::new(navigate)
                                                on_back=move |space| navigate(ConsoleRoute::Documents { space, query: None })
                                                on_flash=move |msg| set_flash.set(Some(msg))
                                                on_unsaved=move |dirty| set_editor_unsaved.set(dirty)
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                        ActivePage::Files { kind, space, query } => {
                                            let sp_for_kind = space.clone();
                                            let q_for_kind = query.clone();
                                            view! {
                                                <FilesView
                                                    api=api
                                                    kind=kind
                                                    space=space
                                                    query=query
                                                    secrets_enabled=allow_secrets
                                                    can_access_vault=can_access_vault
                                                    uploads=uploads.clone()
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
                                        ActivePage::Feed => {
                                            if !sources_enabled {
                                                return view! {
                                                    <div class="sheet">
                                                        <div class="section-card">
                                                            <h3 style="margin-top:0;">"Sources are disabled"</h3>
                                                            <p class="muted">"External sources are not enabled on this server."</p>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| navigate(ConsoleRoute::Documents {
                                                                    space: None,
                                                                    query: None,
                                                                })
                                                            >
                                                                "Back to Documents"
                                                            </button>
                                                        </div>
                                                    </div>
                                                }.into_any();
                                            }
                                            view! {
                                                <FeedView
                                                    api=api
                                                    sources=sources
                                                    selected_source_id=feed_source_id
                                                    status_filter=feed_status
                                                    route_query=feed_query
                                                    route_link_id=feed_link_id
                                                    allowed_spaces=allowed_spaces
                                                    target_space=target_space_str.clone()
                                                    on_update_route=Callback::new(move |params: FeedRouteParams| {
                                                        navigate(ConsoleRoute::Feed {
                                                            source: params.source,
                                                            status: params.status,
                                                            query: params.query,
                                                            link: params.link,
                                                        });
                                                    })
                                                    on_open_doc=Callback::new(move |id| navigate(ConsoleRoute::Document { id }))
                                                    on_open_sources_settings=Callback::new(move |()| {
                                                        navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)));
                                                    })
                                                    on_imported_doc=on_sources_mutated
                                                    on_flash=move |msg| set_flash.set(Some(msg))
                                                    on_auth_err=handle_auth_error
                                                />
                                            }.into_any()
                                        }
                                        ActivePage::Circles => {
                                            let uname = current_username.clone();
                                            view! {
                                                <CirclesView
                                                    api=api
                                                    current_user=uname
                                                    coordinator=circles_coordinator
                                                    target=circle_target
                                                    on_select_target=on_select_circle_target
                                                    on_open_space=move |sp| navigate(ConsoleRoute::Documents {
                                                        space: Some(sp),
                                                        query: None,
                                                    })
                                                    on_mutated=on_circles_mutated
                                                    on_flash=move |msg| set_flash.set(Some(msg))
                                                    on_auth_err=handle_auth_error
                                                />
                                            }.into_any()
                                        }
                                        ActivePage::Settings => view! {
                                            <SettingsView
                                                api=api
                                                secrets_enabled=allow_secrets
                                                sources_enabled=sources_enabled
                                                sources=sources
                                                set_sources=set_sources
                                                source_defaults=source_defaults.clone()
                                                target_space=target_space_str.clone()
                                                pending_draft=pending_draft
                                                set_pending_draft=set_pending_draft
                                                route=settings_route
                                                on_select_route=on_select_settings
                                                on_replace_route=Callback::new(move |next: SettingsRoute| {
                                                    replace_route(ConsoleRoute::Settings(next));
                                                })
                                                on_open_doc=Callback::new(move |id| navigate(ConsoleRoute::Document { id }))
                                                on_open_feed_source=Callback::new(move |source| {
                                                    navigate(ConsoleRoute::Feed {
                                                        source,
                                                        status: FeedStatusFilter::New,
                                                        query: None,
                                                        link: None,
                                                    });
                                                })
                                                on_sources_synced=on_sources_mutated
                                                on_signed_out=on_signed_out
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
                    </div>

                    <Show when=move || search_open.get()>
                        <SearchModal
                            search_query=search_query
                            set_search_query=set_search_query
                            on_close=Callback::new(move |()| set_search_open.set(false))
                            on_submit_query=Callback::new(move |query: Option<String>| {
                                set_search_open.set(false);
                                navigate(ConsoleRoute::Documents { space: None, query });
                            })
                        />
                    </Show>
                }.into_any()
            }
        }}
    }
}
