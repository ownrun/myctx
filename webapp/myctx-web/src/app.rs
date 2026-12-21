use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::{
    GenCounter, has_blocking_dialog, is_typing_target, restore_focus_deferred, trap_dialog_tab,
};
use myctx_wire::auth::MeResponse;
use myctx_wire::content::{ContentDocumentSummary, ContentOverviewResponse, SearchMatch};
use myctx_wire::sources::{SourceDefaultsView, SourceView};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::components::{CommandPalette, ShortcutsModal};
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
use crate::search_preview::{DocumentFocusTarget, PreviewHandoffSlot};

/// Shared read-only signal for coordinating overlays across the app shell.
#[derive(Clone, Copy)]
pub struct AppOverlayState {
    pub search_open: Signal<bool>,
}

#[derive(Clone, PartialEq, Eq)]
enum ActivePage {
    Documents,
    Document { id: Uuid },
    Files,
    Feed,
    Circles,
    Settings,
}

impl ActivePage {
    fn from_route(route: &ConsoleRoute) -> Self {
        match route {
            ConsoleRoute::Documents { .. } => Self::Documents,
            ConsoleRoute::Document { id } => Self::Document { id: *id },
            ConsoleRoute::Files { .. } => Self::Files,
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

fn read_history_idx() -> Option<i32> {
    web_sys::window()
        .and_then(|w| w.history().ok())
        .and_then(|h| h.state().ok())
        .and_then(|val| val.as_f64())
        .map(|n| n as i32)
}

fn push_browser_route_indexed(route: &ConsoleRoute, next_idx: i32) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        let _ = history.push_state_with_url(
            &wasm_bindgen::JsValue::from_f64(f64::from(next_idx)),
            "",
            Some(&route.to_href()),
        );
    }
}

fn replace_browser_route_indexed(route: &ConsoleRoute, idx: i32) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        let _ = history.replace_state_with_url(
            &wasm_bindgen::JsValue::from_f64(f64::from(idx)),
            "",
            Some(&route.to_href()),
        );
    }
}

const THEME_STORAGE_KEY: &str = "myctx_console_theme";
const LEGACY_THEME_STORAGE_KEY: &str = "myctx_theme";

fn load_saved_theme() -> ThemeMode {
    let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) else {
        return ThemeMode::System;
    };
    if let Some(value) = storage.get_item(THEME_STORAGE_KEY).ok().flatten() {
        return ThemeMode::from_str_lossy(&value);
    }
    if let Some(legacy) = storage.get_item(LEGACY_THEME_STORAGE_KEY).ok().flatten() {
        let mode = ThemeMode::from_str_lossy(&legacy);
        if mode == ThemeMode::System {
            let _ = storage.remove_item(THEME_STORAGE_KEY);
        } else {
            let _ = storage.set_item(THEME_STORAGE_KEY, mode.as_str());
        }
        let _ = storage.remove_item(LEGACY_THEME_STORAGE_KEY);
        return mode;
    }
    ThemeMode::System
}

fn apply_theme(mode: ThemeMode) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        if mode == ThemeMode::System {
            let _ = storage.remove_item(THEME_STORAGE_KEY);
        } else {
            let _ = storage.set_item(THEME_STORAGE_KEY, mode.as_str());
        }
        let _ = storage.remove_item(LEGACY_THEME_STORAGE_KEY);
    }
    if let Some(doc) = window.document()
        && let Some(root) = doc.document_element()
    {
        match mode {
            ThemeMode::Dark => {
                let _ = root.set_attribute("data-theme", "dark");
            }
            ThemeMode::Light => {
                let _ = root.set_attribute("data-theme", "light");
            }
            ThemeMode::System => {
                let _ = root.remove_attribute("data-theme");
            }
        }
    }
}

fn is_mobile_viewport() -> bool {
    web_sys::window()
        .and_then(|w| w.match_media("(max-width: 820px)").ok().flatten())
        .is_some_and(|mql| mql.matches())
}

fn focus_inline_filter_input() -> bool {
    let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.query_selector("input[data-inline-filter=\"true\"]").ok())
        .flatten()
    else {
        return false;
    };
    if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() {
        let _ = input.focus();
        input.select();
        return true;
    }
    false
}

#[component]
pub fn App() -> impl IntoView {
    let overview_gen = GenCounter::new();
    let nav_gen = GenCounter::new();
    let preview_handoff = PreviewHandoffSlot::new();
    let initial_route = read_browser_route();
    let initial_draft_token = read_initial_draft_token();
    let initial_history_idx = read_history_idx().unwrap_or(0);
    // Stamp the initial history entry with its index (and strip any `?draft=` token synchronously)
    // so rejected Back/Forward traversals can reverse with `history.go(delta)` cleanly.
    replace_browser_route_indexed(&initial_route, initial_history_idx);

    let history_idx = StoredValue::new(initial_history_idx);
    let suppress_next_popstate = StoredValue::new(false);

    let (me, set_me) = signal(Option::<Result<MeResponse, ApiClientError>>::None);
    let (route, set_route) = signal(initial_route);
    let (theme, set_theme) = signal(load_saved_theme());
    let (overview, set_overview) =
        signal(Option::<Result<ContentOverviewResponse, ApiClientError>>::None);
    let (palette_open, set_palette_open) = signal(false);
    let (shortcuts_open, set_shortcuts_open) = signal(false);
    let (sidebar_collapsed, set_sidebar_collapsed) = signal(false);
    let (is_mobile, set_is_mobile) = signal(is_mobile_viewport());
    let (mobile_drawer_open, set_mobile_drawer_open) = signal(false);
    let (feed_expanded, set_feed_expanded) = signal(true);
    let (recent_documents, set_recent_documents) = signal(Vec::<ContentDocumentSummary>::new());
    let (pending_doc_focus, set_pending_doc_focus) =
        signal(Option::<(Uuid, DocumentFocusTarget)>::None);
    let (flash, set_flash) = signal(Option::<String>::None);
    let (editor_unsaved, set_editor_unsaved) = signal(false);
    let (sources, set_sources) = signal(Vec::<SourceView>::new());
    let (pending_draft_token, set_pending_draft_token) = signal(initial_draft_token);
    let (pending_draft, set_pending_draft) = signal(Option::<BoundSourceDraft>::None);

    let sidebar_ref = NodeRef::<leptos::html::Aside>::new();
    let drawer_close_ref = NodeRef::<leptos::html::Button>::new();
    let mobile_menu_btn_ref = NodeRef::<leptos::html::Button>::new();
    let drawer_was_open = StoredValue::new(false);

    let modal_open = Signal::derive(move || palette_open.get() || shortcuts_open.get());
    let overlay_open = Signal::derive(move || {
        palette_open.get() || shortcuts_open.get() || mobile_drawer_open.get()
    });
    provide_context(AppOverlayState {
        search_open: overlay_open,
    });

    // Manage focus when opening/closing the mobile navigation drawer.
    Effect::new(move || {
        let open = mobile_drawer_open.get();
        let prev = drawer_was_open.get_value();
        drawer_was_open.set_value(open);
        if open && !prev {
            if let Some(btn) = drawer_close_ref.get_untracked() {
                let _ = btn.focus();
            }
        } else if !open
            && prev
            && !modal_open.get_untracked()
            && let Some(btn) = mobile_menu_btn_ref.get_untracked()
        {
            restore_focus_deferred(Some(btn.into()));
        }
    });

    // Close the mobile drawer automatically if viewport widens back to desktop.
    Effect::new(move || {
        if !is_mobile.get() && mobile_drawer_open.get_untracked() {
            set_mobile_drawer_open.set(false);
        }
    });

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
                            let fallback = ConsoleRoute::documents_all();
                            replace_browser_route_indexed(&fallback, history_idx.get_value());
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
                                        replace_browser_route_indexed(
                                            &next,
                                            history_idx.get_value(),
                                        );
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

    let open_palette_checked = move || {
        if editor_unsaved.get_untracked() {
            set_flash.set(Some(
                "Finish or resolve unsaved edits before switching views.".to_string(),
            ));
            return;
        }
        if mobile_drawer_open.get_untracked() {
            set_mobile_drawer_open.set(false);
            if let Some(btn) = mobile_menu_btn_ref.get_untracked() {
                let _ = btn.focus();
            }
        }
        set_palette_open.set(true);
    };

    let open_shortcuts_checked = move || {
        if mobile_drawer_open.get_untracked() {
            set_mobile_drawer_open.set(false);
            if let Some(btn) = mobile_menu_btn_ref.get_untracked() {
                let _ = btn.focus();
            }
        }
        set_shortcuts_open.set(true);
    };

    let navigate_checked = move |next: ConsoleRoute| -> bool {
        if editor_unsaved.get_untracked() {
            set_flash.set(Some(
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            ));
            return false;
        }
        if !matches!(next, ConsoleRoute::Documents { query: Some(_), .. }) {
            preview_handoff.clear();
        }
        let _ = nav_gen.next_token();
        set_mobile_drawer_open.set(false);
        let next_idx = history_idx.get_value().saturating_add(1);
        history_idx.set_value(next_idx);
        push_browser_route_indexed(&next, next_idx);
        set_route.set(next);
        true
    };

    let navigate = move |next: ConsoleRoute| {
        let _ = navigate_checked(next);
    };

    let replace_route = move |next: ConsoleRoute| {
        if editor_unsaved.get_untracked() {
            return;
        }
        let _ = nav_gen.next_token();
        set_mobile_drawer_open.set(false);
        replace_browser_route_indexed(&next, history_idx.get_value());
        set_route.set(next);
    };

    let open_document_with_match = move |(id, hit): (Uuid, Option<SearchMatch>)| {
        if editor_unsaved.get_untracked() {
            set_flash.set(Some(
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            ));
            return;
        }
        let focus = hit.as_ref().map(DocumentFocusTarget::from_match);
        set_pending_doc_focus.set(focus.map(|target| (id, target)));
        let _ = navigate_checked(ConsoleRoute::Document { id });
    };

    let sync_from_browser_location = move || {
        if suppress_next_popstate.get_value() {
            suppress_next_popstate.set_value(false);
            return;
        }
        let next = read_browser_route();
        let prev = route.get_untracked();
        let observed_idx = read_history_idx();
        let prev_idx = history_idx.get_value();
        if editor_unsaved.get_untracked() && next != prev {
            // Reverse the traversal with `history.go(delta)` so the Forward stack stays intact.
            let delta = observed_idx.map_or(1, |target_idx| {
                let d = prev_idx.saturating_sub(target_idx);
                if d == 0 { 1 } else { d }
            });
            suppress_next_popstate.set_value(true);
            if let Some(window) = web_sys::window()
                && let Ok(history) = window.history()
            {
                let _ = history.go_with_delta(delta);
            }
            set_flash.set(Some(
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            ));
            return;
        }
        if let Some(idx) = observed_idx {
            history_idx.set_value(idx);
        }
        let _ = nav_gen.next_token();
        preview_handoff.clear();
        if ActivePage::from_route(&next) != ActivePage::from_route(&prev) {
            set_editor_unsaved.set(false);
        }
        set_mobile_drawer_open.set(false);
        set_route.set(next);
    };
    let beforeunload_handle =
        window_event_listener(ev::beforeunload, move |ev: web_sys::BeforeUnloadEvent| {
            if editor_unsaved.get_untracked() {
                ev.prevent_default();
                ev.set_return_value("");
            }
        });
    let resize_handle = window_event_listener(ev::resize, move |_| {
        set_is_mobile.set(is_mobile_viewport());
    });
    let popstate_handle = window_event_listener(ev::popstate, move |_| {
        sync_from_browser_location();
    });
    let hashchange_handle = window_event_listener(ev::hashchange, move |_| {
        sync_from_browser_location();
    });
    let keydown_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        let signed_in = matches!(me.get_untracked(), Some(Ok(MeResponse::SignedIn { .. })));
        if !signed_in {
            return;
        }

        let key = ev.key();
        if (ev.meta_key() || ev.ctrl_key()) && !ev.alt_key() && key.eq_ignore_ascii_case("k") {
            ev.prevent_default();
            if palette_open.get_untracked() {
                set_palette_open.set(false);
            } else if !shortcuts_open.get_untracked() && !has_blocking_dialog() {
                open_palette_checked();
            }
            return;
        }

        if mobile_drawer_open.get_untracked() {
            if key == "Tab"
                && let Some(aside) = sidebar_ref.get_untracked()
            {
                trap_dialog_tab(aside.as_ref(), &ev);
                return;
            }
            if key == "Escape" || (key == "[" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key())
            {
                ev.prevent_default();
                ev.stop_propagation();
                set_mobile_drawer_open.set(false);
            }
            return;
        }

        if key == "Escape" {
            if palette_open.get_untracked()
                || shortcuts_open.get_untracked()
                || has_blocking_dialog()
            {
                return;
            }
            if is_typing_target(ev.target()) || editor_unsaved.get_untracked() {
                return;
            }
            match route.get_untracked() {
                ConsoleRoute::Document { .. } | ConsoleRoute::Settings(_) => {
                    ev.prevent_default();
                    navigate(ConsoleRoute::documents_all());
                }
                ConsoleRoute::Circles { circle: Some(_) } => {
                    ev.prevent_default();
                    navigate(ConsoleRoute::Circles { circle: None });
                }
                _ => {}
            }
            return;
        }

        if ev.meta_key()
            || ev.ctrl_key()
            || ev.alt_key()
            || palette_open.get_untracked()
            || shortcuts_open.get_untracked()
            || has_blocking_dialog()
            || is_typing_target(ev.target())
        {
            return;
        }

        if key == "?" {
            ev.prevent_default();
            open_shortcuts_checked();
            return;
        }

        if key == "[" {
            ev.prevent_default();
            if is_mobile.get_untracked() {
                set_mobile_drawer_open.update(|open| *open = !*open);
            } else {
                set_sidebar_collapsed.update(|collapsed| *collapsed = !*collapsed);
            }
            return;
        }

        if key == "/" {
            ev.prevent_default();
            if !focus_inline_filter_input() {
                open_palette_checked();
            }
        }
    });
    on_cleanup(move || {
        beforeunload_handle.remove();
        resize_handle.remove();
        popstate_handle.remove();
        hashchange_handle.remove();
        keydown_handle.remove();
        preview_handoff.clear();
    });

    let handle_auth_error = move |err: ApiClientError| {
        if is_auth_redirect_error(&err) {
            preview_handoff.clear();
            set_editor_unsaved.set(false);
            set_palette_open.set(false);
            set_shortcuts_open.set(false);
            set_mobile_drawer_open.set(false);
            set_me.set(Some(Err(err)));
        }
    };

    view! {
        {move || match me.get() {
            None => view! {
                <div class="auth-card">
                    <h2 class="u-mt-0">"myctx"</h2>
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
                        <h2 class="u-mt-0">"myctx"</h2>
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
                        <h2 class="u-mt-0">"Sign in to myctx"</h2>
                        <p class="muted">
                            {format!("Authenticate with {oidc_display_name} to access your workspace.")}
                        </p>
                        <a class="btn btn-primary" href=login_href>
                            {format!("Continue to {oidc_display_name}")}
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
                let account_label = if display_name.trim().is_empty() {
                    current_username.clone()
                } else {
                    display_name.clone()
                };
                let account_initial = account_label
                    .trim()
                    .chars()
                    .next()
                    .map(|c| c.to_uppercase().to_string())
                    .unwrap_or_else(|| "?".to_string());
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

                // Reactive Memo route slices so in-place filter/tab changes never remount views.
                let doc_space: Signal<Option<SpaceName>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { space, .. } => space,
                    _ => None,
                })
                .into();
                let doc_query: Signal<Option<String>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { query, .. } => query,
                    _ => None,
                })
                .into();
                let doc_tag: Signal<Option<String>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { tag, .. } => tag,
                    _ => None,
                })
                .into();
                let doc_expiring: Signal<bool> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { expiring, .. } => expiring,
                    _ => false,
                })
                .into();
                let doc_archived: Signal<bool> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { archived, .. } => archived,
                    _ => false,
                })
                .into();

                let files_kind: Signal<FileKindFilter> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Files { kind, .. } => kind,
                    _ => FileKindFilter::All,
                })
                .into();
                let files_space: Signal<Option<SpaceName>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Files { space, .. } => space,
                    _ => None,
                })
                .into();
                let files_query: Signal<Option<String>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Files { query, .. } => query,
                    _ => None,
                })
                .into();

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
                        set_recent_documents.set(Vec::new());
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
                let api_for_palette = api;
                let overview_ok = Signal::derive(move || overview.get().and_then(Result::ok));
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
                let can_import = Signal::derive(move || sources_enabled && !sources.get().is_empty());
                let has_source_errors = Signal::derive(move || {
                    sources.get().iter().any(|s| s.last_error.is_some())
                });
                let active_space = move || match route.get() {
                    ConsoleRoute::Documents { space, .. } => space,
                    _ => None,
                };
                let update_route_cb = Callback::new(move |(next, replace): (ConsoleRoute, bool)| {
                    if replace {
                        replace_route(next);
                    } else {
                        navigate(next);
                    }
                });

                view! {
                    <div
                        class="app-shell"
                        class:sidebar-collapsed=move || sidebar_collapsed.get()
                        inert=move || modal_open.get()
                    >
                        <Show when=move || mobile_drawer_open.get()>
                            <button
                                type="button"
                                class="drawer-scrim"
                                tabindex="-1"
                                aria-label="Close navigation menu"
                                on:click=move |_| set_mobile_drawer_open.set(false)
                            ></button>
                        </Show>

                        <aside
                            node_ref=sidebar_ref
                            class="sidebar"
                            class:sidebar-drawer-open=move || mobile_drawer_open.get()
                            inert=move || is_mobile.get() && !mobile_drawer_open.get()
                            aria-label="Primary navigation"
                        >
                            <div class="brand">
                                <button
                                    type="button"
                                    class="brand-btn"
                                    on:click=move |_| navigate(ConsoleRoute::documents_all())
                                >
                                    <span>"myctx"</span>
                                </button>
                                <button
                                    node_ref=drawer_close_ref
                                    type="button"
                                    class="btn btn-sm"
                                    aria-label=move || {
                                        if mobile_drawer_open.get() {
                                            "Close navigation menu"
                                        } else {
                                            "Collapse navigation sidebar"
                                        }
                                    }
                                    title="Toggle sidebar ([)"
                                    on:click=move |_| {
                                        if mobile_drawer_open.get_untracked() {
                                            set_mobile_drawer_open.set(false);
                                        } else {
                                            set_sidebar_collapsed.update(|c| *c = !*c);
                                        }
                                    }
                                >
                                    {move || if mobile_drawer_open.get() { "Close" } else { "[" }}
                                </button>
                            </div>

                            <nav class="sidebar-scroll" aria-label="Workspace navigation">
                                <div class="nav-group">
                                    <div class="nav-label">"Library"</div>
                                    <button
                                        type="button"
                                        class="nav-item"
                                        class:active=move || matches!(
                                            route.get(),
                                            ConsoleRoute::Documents {
                                                space: None,
                                                expiring: false,
                                                archived: false,
                                                ..
                                            }
                                        )
                                        on:click=move |_| navigate(ConsoleRoute::documents_all())
                                    >
                                        <span>"Documents"</span>
                                        <span class="muted">
                                            {move || overview.get().and_then(Result::ok).map(|o| o.total_documents.to_string()).unwrap_or_default()}
                                        </span>
                                    </button>
                                    <Show when=move || overview.get().and_then(Result::ok).is_none_or(|o| o.can_access_vault)>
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
                                    </Show>
                                    <Show when=move || overview.get().and_then(Result::ok).is_some_and(|o| o.expiring_soon_count > 0)>
                                        <button
                                            type="button"
                                            class="nav-item"
                                            class:active=move || matches!(
                                                route.get(),
                                                ConsoleRoute::Documents { expiring: true, .. }
                                            )
                                            on:click=move |_| navigate(ConsoleRoute::Documents {
                                                space: None,
                                                query: None,
                                                tag: None,
                                                expiring: true,
                                                archived: false,
                                            })
                                        >
                                            <span>"Expiring soon"</span>
                                            <span class="badge badge-warn">
                                                {move || overview.get().and_then(Result::ok).map(|o| o.expiring_soon_count.to_string()).unwrap_or_default()}
                                            </span>
                                        </button>
                                    </Show>
                                    <Show when=move || overview.get().and_then(Result::ok).is_some_and(|o| o.archived_count > 0)>
                                        <button
                                            type="button"
                                            class="nav-item"
                                            class:active=move || matches!(
                                                route.get(),
                                                ConsoleRoute::Documents { archived: true, .. }
                                            )
                                            on:click=move |_| navigate(ConsoleRoute::Documents {
                                                space: None,
                                                query: None,
                                                tag: None,
                                                expiring: false,
                                                archived: true,
                                            })
                                        >
                                            <span>"Include archived"</span>
                                            <span class="muted">
                                                {move || overview.get().and_then(Result::ok).map(|o| o.archived_count.to_string()).unwrap_or_default()}
                                            </span>
                                        </button>
                                    </Show>
                                </div>

                                <div class="nav-group">
                                    <div class="nav-label">"Spaces"</div>
                                    {move || match overview.get() {
                                        None => view! { <div class="muted u-p-4-8">"Loading spaces..."</div> }.into_any(),
                                        Some(Err(err)) => {
                                            let token = csrf_for_retry.clone();
                                            view! {
                                                <div class="u-p-4-8">
                                                    <div class="field-error">{err.message}</div>
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm u-mt-6"
                                                        on:click=move |_| load_overview(token.clone())
                                                    >
                                                        "Retry"
                                                    </button>
                                                </div>
                                            }.into_any()
                                        }
                                        Some(Ok(ov)) => {
                                            let circle_names: BTreeSet<String> =
                                                ov.circles.into_iter().map(|c| c.circle).collect();
                                            ov.spaces
                                                .into_iter()
                                                .filter_map(|s| {
                                                    let parsed = SpaceName::try_new(s.space.clone()).ok()?;
                                                    let is_circle = circle_names.contains(&s.space);
                                                    Some((parsed, s.space, s.document_count, is_circle))
                                                })
                                                .map(|(sp, label, count, is_circle)| {
                                                    let sp_active = sp.clone();
                                                    let sp_click = sp.clone();
                                                    let kind_hint = if is_circle { "Circle" } else { "Personal" };
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="nav-item"
                                                            class:active=move || active_space().as_ref() == Some(&sp_active)
                                                            title=format!("{kind_hint} space")
                                                            on:click=move |_| navigate(ConsoleRoute::Documents {
                                                                space: Some(sp_click.clone()),
                                                                query: None,
                                                                tag: None,
                                                                expiring: false,
                                                                archived: false,
                                                            })
                                                        >
                                                            <span class="nav-item-text">{label}</span>
                                                            <span class="muted">{count}</span>
                                                        </button>
                                                    }
                                                })
                                                .collect_view()
                                                .into_any()
                                        }
                                    }}
                                </div>

                                {sources_enabled.then(|| view! {
                                    <div class="nav-group">
                                        <div class="nav-label">"Connectors"</div>
                                        <div class="nav-row-split">
                                            <button
                                                type="button"
                                                class="nav-item"
                                                class:active=move || matches!(
                                                    route.get(),
                                                    ConsoleRoute::Feed { source: None, .. }
                                                )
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
                                                        if n > 0 { n.to_string() } else { String::new() }
                                                    }}
                                                </span>
                                            </button>
                                            <Show when=move || !sources.get().is_empty()>
                                                <button
                                                    type="button"
                                                    class="nav-expand-btn"
                                                    aria-expanded=move || if feed_expanded.get() { "true" } else { "false" }
                                                    aria-label="Toggle connected sources"
                                                    on:click=move |_| set_feed_expanded.update(|v| *v = !*v)
                                                >
                                                    {move || if feed_expanded.get() { "-" } else { "+" }}
                                                </button>
                                            </Show>
                                        </div>
                                        <Show when=move || feed_expanded.get() && !sources.get().is_empty()>
                                            <div class="nav-children">
                                                {move || sources.get().into_iter().map(|src| {
                                                    let sid = src.id;
                                                    let has_err = src.last_error.is_some();
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="nav-item nav-child"
                                                            class:active=move || matches!(
                                                                route.get(),
                                                                ConsoleRoute::Feed { source: Some(id), .. } if id == sid
                                                            )
                                                            on:click=move |_| navigate(ConsoleRoute::Feed {
                                                                source: Some(sid),
                                                                status: FeedStatusFilter::New,
                                                                query: None,
                                                                link: None,
                                                            })
                                                        >
                                                            <span class="nav-item-text">{src.name}</span>
                                                            {has_err.then(|| view! {
                                                                <span class="status-dot-err" aria-label="Sync error"></span>
                                                            })}
                                                        </button>
                                                    }
                                                }).collect_view()}
                                            </div>
                                        </Show>
                                        <button
                                            type="button"
                                            class="nav-item"
                                            class:active=move || matches!(
                                                route.get(),
                                                ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Sources, .. })
                                            )
                                            on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)))
                                        >
                                            <span>"Manage connectors"</span>
                                        </button>
                                    </div>
                                })}

                                <div class="nav-group">
                                    <div class="nav-label">"AI access & sharing"</div>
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
                            </nav>

                            <div class="sidebar-footer">
                                <button
                                    type="button"
                                    class="nav-item sidebar-account-btn"
                                    class:active=move || matches!(
                                        route.get(),
                                        ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Account, .. })
                                    )
                                    on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::account()))
                                >
                                    <span class="account-pill">
                                        <span class="avatar-circle" aria-hidden="true">{account_initial}</span>
                                        <span class="nav-item-text">{account_label}</span>
                                    </span>
                                    <Show when=move || sources_enabled && has_source_errors.get()>
                                        <span class="status-dot-err" aria-label="Source has sync error"></span>
                                    </Show>
                                </button>
                                <button
                                    type="button"
                                    class="nav-item"
                                    aria-label="Keyboard shortcuts"
                                    on:click=move |_| open_shortcuts_checked()
                                >
                                    <span>"Shortcuts"</span>
                                    <kbd class="kbd">"?"</kbd>
                                </button>
                            </div>
                        </aside>

                        <div class="main-col" inert=move || mobile_drawer_open.get()>
                            <header class="topbar">
                                <div class="topbar-left">
                                    <button
                                        node_ref=mobile_menu_btn_ref
                                        type="button"
                                        class="btn btn-sm mobile-menu-btn"
                                        aria-label="Open navigation menu"
                                        aria-expanded=move || if mobile_drawer_open.get() { "true" } else { "false" }
                                        on:click=move |_| set_mobile_drawer_open.update(|open| *open = !*open)
                                    >
                                        "Menu"
                                    </button>
                                    <Show when=move || sidebar_collapsed.get()>
                                        <button
                                            type="button"
                                            class="btn btn-sm desktop-expand-btn"
                                            aria-label="Show navigation sidebar"
                                            title="Show sidebar ([)"
                                            on:click=move |_| set_sidebar_collapsed.set(false)
                                        >
                                            "]"
                                        </button>
                                    </Show>
                                    <span class="mono topbar-route-label">{move || route.get().to_href()}</span>
                                </div>
                                <button
                                    type="button"
                                    class="search-trigger"
                                    aria-label="Search everything and jump"
                                    on:click=move |_| {
                                        if !has_blocking_dialog() && !shortcuts_open.get_untracked() {
                                            open_palette_checked();
                                        }
                                    }
                                >
                                    <span>"Search or jump..."</span>
                                    <kbd class="kbd">"Cmd K"</kbd>
                                </button>
                                <div class="topbar-right">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        aria-label="Keyboard shortcuts"
                                        title="Keyboard shortcuts (?)"
                                        on:click=move |_| {
                                            if !has_blocking_dialog() {
                                                set_shortcuts_open.set(true);
                                            }
                                        }
                                    >
                                        "?"
                                    </button>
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
                                        ActivePage::Documents => view! {
                                            <DocumentsView
                                                api=api
                                                space=doc_space
                                                query=doc_query
                                                tag=doc_tag
                                                expiring=doc_expiring
                                                archived=doc_archived
                                                preview_handoff=preview_handoff
                                                on_update_route=update_route_cb
                                                on_open=Callback::new(open_document_with_match)
                                                on_recent_loaded=Callback::new(move |docs| set_recent_documents.set(docs))
                                                on_flash=move |msg| set_flash.set(Some(msg))
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                        ActivePage::Document { id } => {
                                            let focus_for_doc = Signal::derive(move || {
                                                pending_doc_focus
                                                    .get()
                                                    .and_then(|(doc_id, target)| (doc_id == id).then_some(target))
                                            });
                                            view! {
                                                <DocumentReaderView
                                                    api=api
                                                    id=id
                                                    user_id=current_user_id.clone()
                                                    secrets_enabled=allow_secrets
                                                    can_access_vault=can_access_vault
                                                    uploads=uploads.clone()
                                                    allowed_spaces=allowed_spaces
                                                    focus_target=focus_for_doc
                                                    on_clear_focus=Callback::new(move |()| set_pending_doc_focus.set(None))
                                                    on_navigate=Callback::new(navigate)
                                                    on_back=move |space| navigate(ConsoleRoute::Documents {
                                                        space,
                                                        query: None,
                                                        tag: None,
                                                        expiring: false,
                                                        archived: false,
                                                    })
                                                    on_flash=move |msg| set_flash.set(Some(msg))
                                                    on_unsaved=move |dirty| set_editor_unsaved.set(dirty)
                                                    on_auth_err=handle_auth_error
                                                />
                                            }.into_any()
                                        }
                                        ActivePage::Files => view! {
                                            <FilesView
                                                api=api
                                                kind=files_kind
                                                space=files_space
                                                query=files_query
                                                secrets_enabled=allow_secrets
                                                can_access_vault=can_access_vault
                                                uploads=uploads.clone()
                                                on_update_route=update_route_cb
                                                on_open_doc=move |id| navigate(ConsoleRoute::Document { id })
                                                on_flash=move |msg| set_flash.set(Some(msg))
                                                on_auth_err=handle_auth_error
                                            />
                                        }.into_any(),
                                        ActivePage::Feed => {
                                            if !sources_enabled {
                                                return view! {
                                                    <div class="sheet">
                                                        <div class="section-card">
                                                            <h3 class="u-mt-0">"Sources are disabled"</h3>
                                                            <p class="muted">"External sources are not enabled on this server."</p>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| navigate(ConsoleRoute::documents_all())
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
                                                        tag: None,
                                                        expiring: false,
                                                        archived: false,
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

                    <Show when=move || palette_open.get()>
                        <CommandPalette
                            api=api_for_palette.clone()
                            overview=overview_ok
                            recent_documents=recent_documents.into()
                            sources_enabled=sources_enabled
                            secrets_enabled=allow_secrets
                            can_import=can_import
                            preview_handoff=preview_handoff
                            on_close=Callback::new(move |()| set_palette_open.set(false))
                            on_open_document=Callback::new(open_document_with_match)
                            on_search_all=Callback::new(move |q: String| {
                                navigate_checked(ConsoleRoute::Documents {
                                    space: None,
                                    query: Some(q),
                                    tag: None,
                                    expiring: false,
                                    archived: false,
                                })
                            })
                            on_search_email=Callback::new(move |q: String| {
                                navigate(ConsoleRoute::Feed {
                                    source: None,
                                    status: FeedStatusFilter::All,
                                    query: Some(q),
                                    link: None,
                                });
                            })
                            on_navigate=Callback::new(navigate)
                            on_auth_err=Callback::new(handle_auth_error)
                        />
                    </Show>

                    <Show when=move || shortcuts_open.get()>
                        <ShortcutsModal
                            on_close=Callback::new(move |()| set_shortcuts_open.set(false))
                        />
                    </Show>
                }.into_any()
            }
        }}
    }
}
