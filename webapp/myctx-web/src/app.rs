use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::clear_stored_sessions;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::{
    GenCounter, Icon, IconName, IconSize, has_blocking_dialog, is_typing_target,
    restore_focus_deferred, trap_dialog_tab,
};
use myctx_wire::agents::ApprovalDecision;
use myctx_wire::auth::{AuthProviderView, MeResponse};
use myctx_wire::content::{
    ContentDocumentSummary, ContentOverviewResponse, DocumentsQuery, SearchMatch, TagSummary,
};
use myctx_wire::sources::{SourceDefaultsView, SourceKindWire, SourceView};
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
    CircleRouteTarget, ConsoleRoute, FeedStatusFilter, FileKindFilter, FlashKind, SettingsRoute,
    SettingsTab, ThemeMode, build_login_href_for_provider, build_login_href_with_draft,
    build_return_to, build_safe_reauth_href, extract_draft_token, extract_url_flash,
    is_auth_redirect_error, is_safe_external_nav_url,
};
use crate::search_preview::{DocumentFocusTarget, PreviewHandoffSlot};

#[derive(Debug, Clone, PartialEq, Eq)]
struct FlashState {
    kind: FlashKind,
    text: String,
}

fn classify_flash_kind(msg: &str) -> FlashKind {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("failed")
        || lower.contains("error")
        || lower.contains("could not")
        || lower.contains("unable")
        || lower.contains("invalid")
        || lower.contains("cannot")
        || lower.contains("finish ")
        || lower.contains("save or discard")
        || lower.contains("wait for or cancel")
        || lower.contains("not enabled")
        || lower.contains("at most ")
        || lower.contains("up to ")
        || lower.contains("select a target")
        || lower.contains("skipped ")
        || lower.contains("rejected ")
        || lower.contains("quota")
        || lower.contains("conflict")
        || lower.contains("warning")
    {
        FlashKind::Err
    } else {
        FlashKind::Ok
    }
}

fn read_initial_url_flash() -> Option<FlashState> {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    extract_url_flash(&search).map(|(kind, text)| FlashState { kind, text })
}

fn set_document_title(title: &str) {
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        doc.set_title(title);
    }
}

/// Shared read-only signal for coordinating overlays across the app shell.
#[derive(Clone, Copy)]
pub struct AppOverlayState {
    pub search_open: Signal<bool>,
}

/// Shared shell layout & navigation callbacks provided to pages so each view can
/// render its contextual Svelte-faithful `.canvas-topbar`.
#[derive(Clone, Copy)]
pub struct ShellContext {
    pub is_desktop_rail: Signal<bool>,
    pub show_rail_expand: Signal<bool>,
    pub on_expand_rail: Callback<()>,
    pub on_open_mobile_menu: Callback<()>,
    pub on_open_command_palette: Callback<()>,
}

/// Renders the centered "Search or jump..." command palette trigger inside a `.canvas-topbar`.
pub fn render_topbar_search_button(on_open: Callback<()>) -> impl IntoView {
    view! {
        <div class="canvas-topbar-center">
            <button
                type="button"
                class="topbar-center-search-btn"
                aria-label="Search everything and jump"
                title="Search everything & jump (\u{2318}K)"
                on:click=move |_| on_open.run(())
            >
                <span class="topbar-center-search-left">
                    <Icon name=IconName::Search size=IconSize::Sm />
                    <span>"Search or jump..."</span>
                </span>
                <kbd class="global-search-kbd" aria-hidden="true">"\u{2318}K"</kbd>
            </button>
        </div>
    }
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
            ConsoleRoute::Document { id, .. } => Self::Document { id: *id },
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
        myctx_ui::report_browser_error(
            history.push_state_with_url(
                &wasm_bindgen::JsValue::from_f64(f64::from(next_idx)),
                "",
                Some(&route.to_href()),
            ),
            "update browser history",
        );
    }
}

fn replace_browser_route_indexed(route: &ConsoleRoute, idx: i32) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        myctx_ui::report_browser_error(
            history.replace_state_with_url(
                &wasm_bindgen::JsValue::from_f64(f64::from(idx)),
                "",
                Some(&route.to_href()),
            ),
            "update browser history",
        );
    }
}

fn strip_flash_params_preserve_url(idx: i32) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let Ok(history) = window.history() else {
        return;
    };
    let search = window.location().search().unwrap_or_default();
    let hash = window.location().hash().unwrap_or_default();
    let raw = search.strip_prefix('?').unwrap_or(&search);
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    let mut had_flash = false;
    url::form_urlencoded::parse(raw.as_bytes()).for_each(|(k, v)| {
        if k == "err" || k == "msg" {
            had_flash = true;
            return;
        }
        ser.append_pair(&k, &v);
    });
    let next_url = if had_flash {
        let qs = ser.finish();
        if qs.is_empty() {
            format!("/{hash}")
        } else {
            format!("/?{qs}{hash}")
        }
    } else {
        let path = window
            .location()
            .pathname()
            .unwrap_or_else(|_| "/".to_string());
        format!("{path}{search}{hash}")
    };
    myctx_ui::report_browser_error(
        history.replace_state_with_url(
            &wasm_bindgen::JsValue::from_f64(f64::from(idx)),
            "",
            Some(&next_url),
        ),
        "update browser history",
    );
}

pub fn apply_saved_theme_sync() {
    apply_theme(load_saved_theme());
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
        persist_theme(&storage, mode);
        return mode;
    }
    ThemeMode::System
}

fn persist_theme(storage: &web_sys::Storage, mode: ThemeMode) {
    let saved = match mode {
        ThemeMode::System => storage.remove_item(THEME_STORAGE_KEY),
        _ => storage.set_item(THEME_STORAGE_KEY, mode.as_str()),
    };
    myctx_ui::report_browser_error(
        saved.and_then(|()| storage.remove_item(LEGACY_THEME_STORAGE_KEY)),
        "persist theme preference",
    );
}

fn apply_theme(mode: ThemeMode) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        persist_theme(&storage, mode);
    }
    if let Some(doc) = window.document()
        && let Some(root) = doc.document_element()
    {
        let applied = match mode {
            ThemeMode::System => root.remove_attribute("data-theme"),
            _ => root.set_attribute("data-theme", mode.as_str()),
        };
        myctx_ui::report_browser_error(applied, "apply theme");
    }
}

fn is_mobile_viewport() -> bool {
    web_sys::window()
        .and_then(|w| w.match_media("(max-width: 959px)").ok().flatten())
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
    if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>()
        && myctx_ui::hooks::try_focus(&input)
    {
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
    let initial_flash = read_initial_url_flash();
    let initial_history_idx = read_history_idx().unwrap_or(0);
    // Stamp the initial history entry with its index and strip only `?err=` / `?msg=`,
    // preserving `?draft=` and any non-route params until `/api/me` resolves.
    strip_flash_params_preserve_url(initial_history_idx);

    let history_idx = StoredValue::new(initial_history_idx);
    let suppress_next_popstate = StoredValue::new(false);
    let settings_return_route = StoredValue::new(ConsoleRoute::documents_all());
    let flash_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);

    let (me, set_me) = signal(Option::<Result<MeResponse, ApiClientError>>::None);
    let (auth_providers, set_auth_providers) = signal(Vec::<AuthProviderView>::new());
    let (route, set_route) = signal(initial_route);
    let (theme, set_theme) = signal(load_saved_theme());
    let (overview, set_overview) =
        signal(Option::<Result<ContentOverviewResponse, ApiClientError>>::None);
    let (expanded_spaces, set_expanded_spaces) = signal(BTreeSet::<String>::new());
    let (space_tags, set_space_tags) = signal(BTreeMap::<String, Vec<TagSummary>>::new());
    let (loading_space_tags, set_loading_space_tags) = signal(BTreeSet::<String>::new());
    let (secret_pending_count, set_secret_pending_count) = signal(0usize);
    let (signing_out, set_signing_out) = signal(false);
    let (palette_open, set_palette_open) = signal(false);
    let (shortcuts_open, set_shortcuts_open) = signal(false);
    let (sidebar_collapsed, set_sidebar_collapsed) = signal(false);
    let (is_mobile, set_is_mobile) = signal(is_mobile_viewport());
    let (mobile_drawer_open, set_mobile_drawer_open) = signal(false);
    let (mobile_settings_root, set_mobile_settings_root) = signal(false);
    let (feed_expanded, set_feed_expanded) = signal(false);
    let (recent_documents, set_recent_documents) = signal(Vec::<ContentDocumentSummary>::new());
    let (recent_documents_fetched, set_recent_documents_fetched) = signal(false);
    let (pending_doc_focus, set_pending_doc_focus) =
        signal(Option::<(Uuid, DocumentFocusTarget)>::None);
    let (doc_traversal_stack, set_doc_traversal_stack) = signal(Vec::<(Uuid, String)>::new());
    let (flash, set_flash_state) = signal(initial_flash);
    let (editor_unsaved, set_editor_unsaved) = signal(false);
    let (sources, set_sources) = signal(Vec::<SourceView>::new());
    let (pending_draft_token, set_pending_draft_token) = signal(initial_draft_token);
    let (pending_draft, set_pending_draft) = signal(Option::<BoundSourceDraft>::None);

    let clear_flash_timer = move || {
        flash_timer.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.clear();
            }
        });
    };

    let dismiss_flash = move || {
        clear_flash_timer();
        let _ = set_flash_state.try_set(None);
    };

    let show_flash = move |kind: FlashKind, text: String| {
        clear_flash_timer();
        let _ = set_flash_state.try_set(Some(FlashState { kind, text }));
        if kind == FlashKind::Ok
            && let Ok(handle) = set_timeout_with_handle(
                move || {
                    let _ = set_flash_state.try_set(None);
                },
                Duration::from_secs(8),
            )
        {
            flash_timer.set_value(Some(handle));
        }
    };

    let set_flash = move |next: Option<String>| match next {
        Some(text) => show_flash(classify_flash_kind(&text), text),
        None => dismiss_flash(),
    };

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
                myctx_ui::hooks::try_focus(&btn);
            }
        } else if !open
            && prev
            && !modal_open.get_untracked()
            && let Some(btn) = mobile_menu_btn_ref.get_untracked()
        {
            restore_focus_deferred(Some(btn.into()));
        }
    });

    // Close the mobile drawer and mobile settings root automatically if viewport widens back to desktop.
    Effect::new(move || {
        if !is_mobile.get() {
            if mobile_drawer_open.get_untracked() {
                set_mobile_drawer_open.set(false);
            }
            if mobile_settings_root.get_untracked() {
                set_mobile_settings_root.set(false);
            }
        }
    });

    Effect::new(move || {
        apply_theme(theme.get());
    });

    // Auto-expand connected sources in the rail when navigating to a specific feed source.
    Effect::new(move || {
        if matches!(
            route.get(),
            ConsoleRoute::Feed {
                source: Some(_),
                ..
            }
        ) {
            set_feed_expanded.set(true);
        }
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
        set_space_tags.set(BTreeMap::new());
        spawn_local(async move {
            let client = ConsoleApi::new(csrf_token);
            let res = client.overview(None).await;
            if gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = set_overview.try_set(Some(res));
        });
    };

    let load_pending_approvals = move |csrf_token: String| {
        spawn_local(async move {
            let client = ConsoleApi::new(csrf_token);
            match client.secret_approvals(None).await {
                Ok(list) => {
                    let now = js_sys::Date::now();
                    let count = list
                        .iter()
                        .filter(|a| {
                            a.decision == ApprovalDecision::Pending
                                && a.expires_at
                                    .as_deref()
                                    .is_none_or(|iso| js_sys::Date::parse(iso) > now)
                        })
                        .count();
                    let _ = set_secret_pending_count.try_set(count);
                }
                res => myctx_ui::report_browser_error(res, "load pending secret approvals"),
            }
        });
    };

    let load_session = move || {
        let nav_start = nav_gen.current_token();
        set_me.set(None);
        spawn_local(async move {
            let client = ConsoleApi::default();
            let res = client.me().await;
            let signed_in_info = match &res {
                Ok(MeResponse::SignedIn {
                    user,
                    csrf_token,
                    sources_enabled,
                    allow_secrets,
                    sources: initial_sources,
                    ..
                }) => {
                    set_document_title(&format!("myctx - {user}"));
                    Some((
                        csrf_token.clone(),
                        *sources_enabled,
                        *allow_secrets,
                        initial_sources.clone(),
                    ))
                }
                Ok(MeResponse::SignedOut { .. }) => {
                    set_document_title("myctx");
                    spawn_local(async move {
                        match ConsoleApi::default().auth_providers().await {
                            Ok(resp) => {
                                let _ = set_auth_providers.try_set(resp.providers);
                            }
                            res => myctx_ui::report_browser_error(res, "load sign-in providers"),
                        }
                    });
                    None
                }
                Err(_) => {
                    set_document_title("myctx");
                    None
                }
            };
            if let Some((_, _, _, initial_sources)) = &signed_in_info {
                let _ = set_sources.try_set(initial_sources.clone());
            }
            let _ = set_me.try_set(Some(res));
            if let Some((token, sources_enabled, allow_secrets, initial_sources)) = signed_in_info {
                load_overview(token.clone());
                let cur_route = route.get_untracked();
                if allow_secrets {
                    if !matches!(
                        cur_route,
                        ConsoleRoute::Settings(SettingsRoute {
                            tab: SettingsTab::Agents | SettingsTab::Secrets,
                            ..
                        })
                    ) {
                        load_pending_approvals(token.clone());
                    }
                } else {
                    let _ = set_secret_pending_count.try_set(0);
                }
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
                        show_flash(
                            FlashKind::Err,
                            "Sources are not enabled on this server.".to_string(),
                        );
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
                                        show_flash(FlashKind::Err, err.to_string());
                                    }
                                }
                            }
                            Err(err) => {
                                if is_auth_redirect_error(&err) {
                                    let _ = set_me.try_set(Some(Err(err)));
                                    return;
                                }
                                show_flash(FlashKind::Err, err.message);
                            }
                        }
                    }
                }
            }
        });
    };

    Effect::new(move || {
        load_session();
    });

    let open_palette_checked = move || {
        if editor_unsaved.get_untracked() {
            show_flash(
                FlashKind::Err,
                "Finish or resolve unsaved edits before switching views.".to_string(),
            );
            return;
        }
        if mobile_drawer_open.get_untracked() {
            set_mobile_drawer_open.set(false);
            if let Some(btn) = mobile_menu_btn_ref.get_untracked() {
                myctx_ui::hooks::try_focus(&btn);
            }
        }
        if recent_documents.get_untracked().is_empty()
            && !recent_documents_fetched.get_untracked()
            && !matches!(route.get_untracked(), ConsoleRoute::Documents { .. })
            && let Some(Ok(MeResponse::SignedIn { csrf_token, .. })) = me.get_untracked()
        {
            set_recent_documents_fetched.set(true);
            spawn_local(async move {
                let client = ConsoleApi::new(csrf_token);
                if let Ok(resp) = client
                    .documents(&DocumentsQuery {
                        limit: Some("5".to_string()),
                        ..DocumentsQuery::default()
                    })
                    .await
                    && recent_documents.get_untracked().is_empty()
                {
                    let _ = set_recent_documents.try_set(resp.documents);
                }
            });
        }
        set_palette_open.set(true);
    };

    let open_shortcuts_checked = move || {
        if mobile_drawer_open.get_untracked() {
            set_mobile_drawer_open.set(false);
            if let Some(btn) = mobile_menu_btn_ref.get_untracked() {
                myctx_ui::hooks::try_focus(&btn);
            }
        }
        set_shortcuts_open.set(true);
    };

    let navigate_checked = move |next: ConsoleRoute| -> bool {
        if editor_unsaved.get_untracked() {
            show_flash(
                FlashKind::Err,
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            );
            return false;
        }
        let prev = route.get_untracked();
        if !prev.is_settings_rail_route() && next.is_settings_rail_route() {
            settings_return_route.set_value(prev);
        }
        if !matches!(next, ConsoleRoute::Documents { query: Some(_), .. }) {
            preview_handoff.clear();
        }
        let _ = nav_gen.next_token();
        set_mobile_drawer_open.set(false);
        set_mobile_settings_root.set(false);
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
            show_flash(
                FlashKind::Err,
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            );
            return;
        }
        let focus = hit.as_ref().map(DocumentFocusTarget::from_match);
        set_pending_doc_focus.set(focus.map(|target| (id, target)));
        set_doc_traversal_stack.set(Vec::new());
        let _ = navigate_checked(ConsoleRoute::document(id));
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
                myctx_ui::report_browser_error(
                    history.go_with_delta(delta),
                    "update browser history",
                );
            }
            show_flash(
                FlashKind::Err,
                "Finish or resolve unsaved edits before leaving this document.".to_string(),
            );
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
            } else if shortcuts_open.get_untracked() {
                set_shortcuts_open.set(false);
                open_palette_checked();
            } else if !has_blocking_dialog() {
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
            if ev.default_prevented()
                || palette_open.get_untracked()
                || shortcuts_open.get_untracked()
                || has_blocking_dialog()
            {
                return;
            }
            if is_typing_target(ev.target()) || editor_unsaved.get_untracked() {
                return;
            }
            match route.get_untracked() {
                ConsoleRoute::Document { .. } => {
                    ev.prevent_default();
                    let mut popped = None;
                    set_doc_traversal_stack.update(|stack| {
                        popped = stack.pop();
                    });
                    if let Some((prev_id, _)) = popped {
                        navigate(ConsoleRoute::document(prev_id));
                    } else {
                        navigate(ConsoleRoute::documents_all());
                    }
                }
                ConsoleRoute::Circles { circle: Some(_) } => {
                    ev.prevent_default();
                    navigate(ConsoleRoute::Circles { circle: None });
                }
                ConsoleRoute::Settings(SettingsRoute {
                    tab: SettingsTab::Sources,
                    source: Some(_),
                    ..
                }) => {
                    ev.prevent_default();
                    navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)));
                }
                r if r.is_settings_rail_route() => {
                    ev.prevent_default();
                    if is_mobile.get_untracked() && !mobile_settings_root.get_untracked() {
                        set_mobile_settings_root.set(true);
                    } else {
                        set_mobile_settings_root.set(false);
                        let back = settings_return_route.get_value();
                        navigate(if back.is_settings_rail_route() {
                            ConsoleRoute::documents_all()
                        } else {
                            back
                        });
                    }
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
            if route.get_untracked().is_settings_rail_route() {
                return;
            }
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
            if !focus_inline_filter_input()
                && !matches!(
                    route.get_untracked(),
                    ConsoleRoute::Documents { .. } | ConsoleRoute::Feed { .. }
                )
            {
                open_palette_checked();
            }
        }
    });
    on_cleanup(move || {
        clear_flash_timer();
        beforeunload_handle.remove();
        resize_handle.remove();
        popstate_handle.remove();
        hashchange_handle.remove();
        keydown_handle.remove();
        preview_handoff.clear();
    });

    let render_flash_banner = move || {
        flash.get().map(|f| {
            let is_err = f.kind == FlashKind::Err;
            view! {
                <div
                    class=if is_err { "flash flash-err" } else { "flash" }
                    role=if is_err { "alert" } else { "status" }
                >
                    <span class="flash-content">
                        <span
                            class=if is_err { "status-dot status-dot-err" } else { "status-dot status-dot-ok" }
                            aria-hidden="true"
                        ></span>
                        <span>{f.text}</span>
                    </span>
                    <button
                        type="button"
                        class="flash-dismiss"
                        aria-label="Dismiss message"
                        on:click=move |_| dismiss_flash()
                    >
                        <Icon name=IconName::Close size=IconSize::Sm />
                    </button>
                </div>
            }
        })
    };

    let handle_auth_error = move |err: ApiClientError| {
        if is_auth_redirect_error(&err) {
            preview_handoff.clear();
            set_editor_unsaved.set(false);
            set_overview.set(None);
            set_sources.set(Vec::new());
            set_expanded_spaces.set(BTreeSet::new());
            set_space_tags.set(BTreeMap::new());
            set_recent_documents.set(Vec::new());
            set_recent_documents_fetched.set(false);
            set_secret_pending_count.set(0);
            set_pending_draft.set(None);
            set_doc_traversal_stack.set(Vec::new());
            set_palette_open.set(false);
            set_shortcuts_open.set(false);
            set_mobile_drawer_open.set(false);
            set_mobile_settings_root.set(false);
            set_document_title("myctx");
            set_me.set(Some(Err(err)));
        }
    };

    view! {
        {move || match me.get() {
            None => view! {
                <div class="auth-shell">
                    <div class="loading-box" role="status">"Loading myctx..."</div>
                </div>
            }.into_any(),
            Some(Err(err)) => {
                let is_auth_err = is_auth_redirect_error(&err);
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
                let heading = if is_auth_err {
                    "Sign in required"
                } else {
                    "Unable to connect"
                };
                view! {
                    <div class="auth-shell">
                        <div class="auth-panel">
                            <div class="auth-brand">
                                <Icon name=IconName::Brand size=IconSize::Brand />
                                <span class="brand-name">"myctx"</span>
                            </div>
                            <section class="auth-card">
                                <h1>{heading}</h1>
                                {render_flash_banner}
                                <div class="flash flash-err" role="alert">
                                    <span class="flash-content">
                                        <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                        <span>{err.message}</span>
                                    </span>
                                </div>
                                {if is_auth_err {
                                    view! {
                                        <a class="btn btn-primary btn-block" href=login_href>
                                            <Icon name=IconName::External size=IconSize::Sm />
                                            <span>{action_label}</span>
                                        </a>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button
                                            type="button"
                                            class="btn btn-primary btn-block"
                                            on:click=move |_| load_session()
                                        >
                                            <Icon name=IconName::Refresh size=IconSize::Sm />
                                            <span>"Retry"</span>
                                        </button>
                                    }.into_any()
                                }}
                            </section>
                        </div>
                    </div>
                }.into_any()
            }
            Some(Ok(MeResponse::SignedOut { oidc_display_name, .. })) => {
                let fallback_name = oidc_display_name;
                view! {
                    <div class="auth-shell">
                        <div class="auth-panel">
                            <div class="auth-brand">
                                <Icon name=IconName::Brand size=IconSize::Brand />
                                <span class="brand-name">"myctx"</span>
                            </div>
                            <section class="auth-card">
                                <h1>"Sign in"</h1>
                                <p>"You'll be redirected to your identity provider."</p>
                                {render_flash_banner}
                                {move || {
                                    let providers = auth_providers.get();
                                    let cur_route = route.get();
                                    let draft_tok = pending_draft_token.get();
                                    if providers.len() > 1 {
                                        view! {
                                            <div class="auth-provider-list">
                                                {providers.into_iter().enumerate().map(|(idx, prov)| {
                                                    let href = build_login_href_for_provider(
                                                        &prov.id,
                                                        &cur_route,
                                                        draft_tok.as_deref(),
                                                    );
                                                    let label = if prov.display_name.trim().is_empty() {
                                                        prov.id.to_string()
                                                    } else {
                                                        prov.display_name
                                                    };
                                                    let cls = if idx == 0 {
                                                        "btn btn-primary btn-block"
                                                    } else {
                                                        "btn btn-block"
                                                    };
                                                    view! {
                                                        <a class=cls href=href>
                                                            <Icon name=IconName::External size=IconSize::Sm />
                                                            <span>{format!("Continue to {label}")}</span>
                                                        </a>
                                                    }
                                                }).collect_view()}
                                            </div>
                                        }.into_any()
                                    } else {
                                        let href = if let Some(only) = providers.first() {
                                            build_login_href_for_provider(
                                                &only.id,
                                                &cur_route,
                                                draft_tok.as_deref(),
                                            )
                                        } else {
                                            build_login_href_with_draft(
                                                &cur_route,
                                                draft_tok.as_deref(),
                                            )
                                        };
                                        let label = providers
                                            .first()
                                            .map(|p| {
                                                if p.display_name.trim().is_empty() {
                                                    p.id.to_string()
                                                } else {
                                                    p.display_name.clone()
                                                }
                                            })
                                            .unwrap_or_else(|| fallback_name.clone());
                                        let btn_text = if label.trim().is_empty() {
                                            "Continue".to_string()
                                        } else {
                                            format!("Continue to {label}")
                                        };
                                        view! {
                                            <a class="btn btn-primary btn-block" href=href>
                                                <Icon name=IconName::External size=IconSize::Sm />
                                                <span>{btn_text}</span>
                                            </a>
                                        }.into_any()
                                    }
                                }}
                            </section>
                        </div>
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
                let account_label = current_username.clone();
                let raw_display_name = display_name.trim().to_string();
                let account_initial = (if raw_display_name.is_empty() {
                    account_label.as_str()
                } else {
                    raw_display_name.as_str()
                })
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
                let doc_tags: Signal<Vec<String>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { tags, .. } => tags,
                    _ => Vec::new(),
                })
                .into();
                let doc_origin: Signal<Option<String>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { origin, .. } => origin,
                    _ => None,
                })
                .into();
                let doc_source_prefix: Signal<Option<myctx_types::SourcePrefix>> =
                    Memo::new(move |_| match route.get() {
                        ConsoleRoute::Documents { source_prefix, .. } => source_prefix,
                        _ => None,
                    })
                    .into();
                let doc_sort: Signal<Option<String>> = Memo::new(move |_| match route.get() {
                    ConsoleRoute::Documents { sort, .. } => sort,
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
                    move |logout_url: Option<String>| {
                        clear_stored_sessions();
                        set_editor_unsaved.set(false);
                        set_overview.set(None);
                        set_sources.set(Vec::new());
                        set_expanded_spaces.set(BTreeSet::new());
                        set_space_tags.set(BTreeMap::new());
                        set_sidebar_collapsed.set(false);
                        set_mobile_drawer_open.set(false);
                        set_mobile_settings_root.set(false);
                        set_pending_draft.set(None);
                        set_recent_documents.set(Vec::new());
                        set_recent_documents_fetched.set(false);
                        set_secret_pending_count.set(0);
                        set_document_title("myctx");
                        set_me.set(Some(Ok(MeResponse::SignedOut {
                            authenticated: false,
                            sources_enabled,
                            allow_secrets,
                            oidc_display_name: oidc_name.clone(),
                        })));
                        // Provider navigation can fail or leave this document loaded.
                        if let Some(url) = logout_url {
                            if is_safe_external_nav_url(&url)
                                && web_sys::window().is_some_and(|w| w.location().assign(url.trim()).is_ok())
                            {
                                return;
                            }
                            show_flash(FlashKind::Err, "Signed out here. Could not open the provider sign-out page.".to_string());
                        }
                        spawn_local(async move {
                            match ConsoleApi::default().auth_providers().await {
                                Ok(resp) => {
                                    let _ = set_auth_providers.try_set(resp.providers);
                                }
                                res => myctx_ui::report_browser_error(res, "load sign-in providers"),
                            }
                        });
                    }
                });
                let api_for_rail_logout = api.clone();
                let api_for_space_tags = api.clone();
                let handle_rail_logout = Callback::new(move |()| {
                    if signing_out.get_untracked() {
                        return;
                    }
                    set_signing_out.set(true);
                    let client = api_for_rail_logout.clone();
                    spawn_local(async move {
                        let res = client.logout().await;
                        let _ = set_signing_out.try_set(false);
                        match res {
                            Ok(resp) => {
                                if resp.logout_url.is_none() {
                                    show_flash(FlashKind::Ok, "Signed out.".to_string());
                                }
                                let _ = on_signed_out.try_run(resp.logout_url);
                            }
                            Err(err) => {
                                show_flash(FlashKind::Err, err.message);
                            }
                        }
                    });
                });
                let toggle_space_expand = Callback::new(move |space_name: String| {
                    let mut now_expanded = false;
                    set_expanded_spaces.update(|set| {
                        if set.contains(&space_name) {
                            set.remove(&space_name);
                        } else {
                            set.insert(space_name.clone());
                            now_expanded = true;
                        }
                    });
                    if now_expanded
                        && !space_tags.get_untracked().contains_key(&space_name)
                        && !loading_space_tags.get_untracked().contains(&space_name)
                    {
                        set_loading_space_tags.update(|s| {
                            s.insert(space_name.clone());
                        });
                        let client = api_for_space_tags.clone();
                        spawn_local(async move {
                            let res = client.overview(Some(&space_name)).await;
                            let _ = set_loading_space_tags.try_update(|s| {
                                s.remove(&space_name);
                            });
                            match res {
                                Ok(ov) => {
                                    let _ = set_space_tags.try_update(|m| {
                                        m.insert(space_name, ov.tags);
                                    });
                                }
                                Err(err) => {
                                    show_flash(FlashKind::Err, format!("Could not load topics: {}", err.message));
                                }
                            }
                        });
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
                        .is_none_or(|o| o.can_access_vault)
                });
                let can_import = Signal::derive(move || sources_enabled && !sources.get().is_empty());
                let has_source_errors = Signal::derive(move || {
                    sources.get().iter().any(|s| s.last_error.is_some())
                });
                let active_space = move || match route.get() {
                    ConsoleRoute::Documents { space, .. } => space,
                    _ => None,
                };
                let active_doc_tags = move || match route.get() {
                    ConsoleRoute::Documents { tags, .. } => tags,
                    _ => Vec::new(),
                };
                let is_settings_rail = Memo::new(move |_| route.get().is_settings_rail_route());
                let has_non_imap_source = Signal::derive(move || {
                    sources
                        .get()
                        .iter()
                        .any(|s| s.kind != SourceKindWire::Imap.as_str())
                });
                let update_route_cb = Callback::new(move |(next, replace): (ConsoleRoute, bool)| {
                    if replace {
                        replace_route(next);
                    } else {
                        navigate(next);
                    }
                });

                let is_desktop_rail = Signal::derive(move || !is_mobile.get());
                let show_rail_expand =
                    Signal::derive(move || !is_mobile.get() && sidebar_collapsed.get());
                provide_context(ShellContext {
                    is_desktop_rail,
                    show_rail_expand,
                    on_expand_rail: Callback::new(move |()| set_sidebar_collapsed.set(false)),
                    on_open_mobile_menu: Callback::new(move |()| set_mobile_drawer_open.set(true)),
                    on_open_command_palette: Callback::new(move |()| {
                        if !has_blocking_dialog() && !shortcuts_open.get_untracked() {
                            open_palette_checked();
                        }
                    }),
                });
                let mobile_bar_title = Signal::derive(move || match route.get() {
                    ConsoleRoute::Documents { space: Some(sp), .. } => sp.into_inner(),
                    ConsoleRoute::Documents { expiring: true, .. } => "Expiring soon".to_string(),
                    ConsoleRoute::Documents { archived: true, .. } => "Archived".to_string(),
                    ConsoleRoute::Documents {
                        source_prefix: Some(pref),
                        ..
                    } => sources
                        .get()
                        .into_iter()
                        .find(|s| s.id.simple().to_string().starts_with(pref.as_str()))
                        .map_or_else(|| "Email source".to_string(), |s| s.name),
                    ConsoleRoute::Documents { .. } => "All spaces".to_string(),
                    ConsoleRoute::Files { .. } => "Files".to_string(),
                    ConsoleRoute::Feed { .. } => "Feed".to_string(),
                    ConsoleRoute::Circles { .. } => "Circles".to_string(),
                    ConsoleRoute::Settings(s) => match s.tab {
                        SettingsTab::Account => "Account".to_string(),
                        SettingsTab::Sources => "Connectors".to_string(),
                        SettingsTab::Agents => "Agents".to_string(),
                        SettingsTab::Secrets => "Secret access".to_string(),
                    },
                    ConsoleRoute::Document { .. } => "Document".to_string(),
                });
                let show_mobile_topbar = Signal::derive(move || {
                    is_mobile.get()
                        && !is_settings_rail.get()
                        && !matches!(
                            active_page.get(),
                            ActivePage::Feed | ActivePage::Document { .. }
                        )
                });
                let show_mobile_settings_dir = Memo::new(move |_| {
                    is_settings_rail.get() && !is_desktop_rail.get() && mobile_settings_root.get()
                });
                let account_initial_mobile = account_initial.clone();
                let account_label_mobile = account_label.clone();
                let target_space_mobile = target_space_str.clone();
                let render_primary_rail = {
                    let acc_initial = account_initial;
                    let acc_label = account_label;
                    let retry_tok = csrf_for_retry;
                    move |drawer_mode: bool| {
                        let acc_initial = acc_initial.clone();
                        let acc_label = acc_label.clone();
                        let retry_tok = retry_tok.clone();
                        view! {
                            <aside
                                node_ref=sidebar_ref
                                class=if drawer_mode { "app-rail app-rail-drawer" } else { "app-rail" }
                                aria-label="Primary navigation"
                            >
                                <div class="rail-brand-bar">
                                    <button
                                        type="button"
                                        class="rail-brand-trigger"
                                        title="All spaces"
                                        on:click=move |_| navigate(ConsoleRoute::documents_all())
                                    >
                                        <Icon name=IconName::Brand size=IconSize::Brand />
                                        <span class="brand-name">"myctx"</span>
                                    </button>
                                    <div class="rail-brand-actions">
                                        <button
                                            node_ref=drawer_close_ref
                                            type="button"
                                            class="rail-icon-btn"
                                            aria-label=if drawer_mode {
                                                "Close navigation menu"
                                            } else {
                                                "Collapse sidebar"
                                            }
                                            title=if drawer_mode {
                                                "Close menu (Esc)"
                                            } else {
                                                "Toggle sidebar ([)"
                                            }
                                            on:click=move |_| {
                                                if drawer_mode {
                                                    set_mobile_drawer_open.set(false);
                                                } else {
                                                    set_sidebar_collapsed.update(|c| *c = !*c);
                                                }
                                            }
                                        >
                                            <Icon
                                                name=if drawer_mode { IconName::Close } else { IconName::Sidebar }
                                                size=IconSize::Sm
                                            />
                                        </button>
                                    </div>
                                </div>

                                <nav class="rail-nav-scroll" aria-label="Library, spaces, connectors and AI access">
                                    <div class="rail-group">
                                        <div class="rail-group-label">"Library"</div>
                                        <button
                                            type="button"
                                            class="rail-nav-item"
                                            class:rail-nav-item-active=move || matches!(
                                                route.get(),
                                                ConsoleRoute::Documents { space: None, .. }
                                                    | ConsoleRoute::Document { .. }
                                            )
                                            aria-current=move || {
                                                matches!(
                                                    route.get(),
                                                    ConsoleRoute::Documents { space: None, .. }
                                                        | ConsoleRoute::Document { .. }
                                                )
                                                .then_some("page")
                                            }
                                            on:click=move |_| navigate(ConsoleRoute::documents_all())
                                        >
                                            <span class="rail-nav-left">
                                                <Icon name=IconName::FileText size=IconSize::Sm />
                                                <span class="rail-nav-label">"All documents"</span>
                                            </span>
                                        </button>
                                        <Show when=move || overview.get().and_then(Result::ok).is_none_or(|o| o.can_access_vault)>
                                            <button
                                                type="button"
                                                class="rail-nav-item"
                                                class:rail-nav-item-active=move || matches!(route.get(), ConsoleRoute::Files { .. })
                                                on:click=move |_| navigate(ConsoleRoute::Files {
                                                    kind: FileKindFilter::All,
                                                    space: None,
                                                    query: None,
                                                })
                                            >
                                                <span class="rail-nav-left">
                                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                    <span class="rail-nav-label">"Files"</span>
                                                </span>
                                            </button>
                                        </Show>
                                    </div>

                                    <div class="rail-group">
                                        <div class="rail-group-label">"Spaces"</div>
                                        {move || match overview.get() {
                                            None => view! { <div class="rail-child-empty">"Loading spaces..."</div> }.into_any(),
                                            Some(Err(err)) => {
                                                let token = retry_tok.clone();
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
                                                        Some((parsed, s.space, is_circle))
                                                    })
                                                    .map(|(sp, label, is_circle)| {
                                                        let sp_active = sp.clone();
                                                        let sp_click = sp.clone();
                                                        let sp_for_tag = sp;
                                                        let label_exp = label.clone();
                                                        let label_btn = label.clone();
                                                        let label_children = label.clone();
                                                        let label_aria = label.clone();
                                                        let kind_hint = if is_circle { "Circle" } else { "Personal" };
                                                        let is_exp = Signal::derive(move || expanded_spaces.get().contains(&label_exp));
                                                        let space_row_active = move || {
                                                            active_space().as_ref() == Some(&sp_active)
                                                                && active_doc_tags().is_empty()
                                                        };
                                                        view! {
                                                            <div class="rail-space-node">
                                                                <div
                                                                    class="rail-space-row"
                                                                    class:rail-nav-item-active=space_row_active
                                                                >
                                                                    <button
                                                                        type="button"
                                                                        class="rail-space-chevron"
                                                                        class:rail-space-chevron-open=move || is_exp.get()
                                                                        aria-expanded=move || if is_exp.get() { "true" } else { "false" }
                                                                        aria-label=move || {
                                                                            if is_exp.get() {
                                                                                format!("Collapse {label_aria} topics")
                                                                            } else {
                                                                                format!("Expand {label_aria} topics")
                                                                            }
                                                                        }
                                                                        on:click=move |_| toggle_space_expand.run(label_btn.clone())
                                                                    >
                                                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                                                    </button>
                                                                    <button
                                                                        type="button"
                                                                        class="rail-space-trigger"
                                                                        title=format!("{kind_hint} space")
                                                                        on:click=move |_| navigate(ConsoleRoute::Documents {
                                                                            space: Some(sp_click.clone()),
                                                                            query: None,
                                                                            tags: Vec::new(),
                                                                            origin: None,
                                                                            source_prefix: None,
                                                                            sort: None,
                                                                            expiring: false,
                                                                            archived: false,
                                                                        })
                                                                    >
                                                                        <span class="rail-nav-left">
                                                                            <Icon name=if is_circle { IconName::Users } else { IconName::User } size=IconSize::Sm />
                                                                            <span class="rail-nav-label">{label}</span>
                                                                        </span>
                                                                        <span class="rail-space-kind">{kind_hint}</span>
                                                                    </button>
                                                                </div>
                                                                <Show when=move || is_exp.get()>
                                                                    {
                                                                        let lc = label_children.clone();
                                                                        let sp_t = sp_for_tag.clone();
                                                                        move || {
                                                                            let is_loading = loading_space_tags.get().contains(&lc);
                                                                            let lower = lc.to_ascii_lowercase();
                                                                            let tags: Vec<String> = space_tags
                                                                                .get()
                                                                                .get(&lc)
                                                                                .cloned()
                                                                                .unwrap_or_default()
                                                                                .into_iter()
                                                                                .filter(|t| t.tag.to_ascii_lowercase() != lower)
                                                                                .take(6)
                                                                                .map(|t| t.tag)
                                                                                .collect();
                                                                            view! {
                                                                                <div class="rail-space-children" role="group">
                                                                                    {if is_loading && tags.is_empty() {
                                                                                        view! { <div class="rail-child-empty">"Loading..."</div> }.into_any()
                                                                                    } else if tags.is_empty() {
                                                                                        view! { <div class="rail-child-empty">"No topics"</div> }.into_any()
                                                                                    } else {
                                                                                        tags.into_iter().map(|tag_name| {
                                                                                            let sp_tag_click = sp_t.clone();
                                                                                            let sp_tag_act = sp_t.clone();
                                                                                            let t_click = tag_name.clone();
                                                                                            let t_act = tag_name.clone();
                                                                                            view! {
                                                                                                <button
                                                                                                    type="button"
                                                                                                    class="rail-child-item"
                                                                                                    class:rail-nav-item-active=move || {
                                                                                                        let t = active_doc_tags();
                                                                                                        active_space().as_ref() == Some(&sp_tag_act)
                                                                                                            && t.len() == 1
                                                                                                            && t[0] == t_act
                                                                                                    }
                                                                                                    on:click=move |_| navigate(ConsoleRoute::Documents {
                                                                                                        space: Some(sp_tag_click.clone()),
                                                                                                        query: None,
                                                                                                        tags: vec![t_click.clone()],
                                                                                                        origin: None,
                                                                                                        source_prefix: None,
                                                                                                        sort: None,
                                                                                                        expiring: false,
                                                                                                        archived: false,
                                                                                                    })
                                                                                                >
                                                                                                    <span class="rail-child-label">{format!("#{tag_name}")}</span>
                                                                                                </button>
                                                                                            }
                                                                                        }).collect_view().into_any()
                                                                                    }}
                                                                                </div>
                                                                            }
                                                                        }
                                                                    }
                                                                </Show>
                                                            </div>
                                                        }
                                                    })
                                                    .collect_view()
                                                    .into_any()
                                            }
                                        }}
                                    </div>

                                    <Show when=move || can_import.get()>
                                        <div class="rail-group">
                                            <div class="rail-group-label">"Connectors"</div>
                                            <div class="rail-space-node">
                                                <div
                                                    class="rail-space-row"
                                                    class:rail-nav-item-active=move || matches!(
                                                        route.get(),
                                                        ConsoleRoute::Feed { source: None, .. }
                                                    )
                                                >
                                                    <button
                                                        type="button"
                                                        class="rail-space-chevron"
                                                        class:rail-space-chevron-open=move || feed_expanded.get()
                                                        aria-expanded=move || if feed_expanded.get() { "true" } else { "false" }
                                                        aria-label=move || {
                                                            if feed_expanded.get() {
                                                                "Collapse connected sources"
                                                            } else {
                                                                "Expand connected sources"
                                                            }
                                                        }
                                                        on:click=move |_| set_feed_expanded.update(|v| *v = !*v)
                                                    >
                                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                                    </button>
                                                    <button
                                                        type="button"
                                                        class="rail-space-trigger"
                                                        on:click=move |_| navigate(ConsoleRoute::Feed {
                                                            source: None,
                                                            status: FeedStatusFilter::New,
                                                            query: None,
                                                            link: None,
                                                        })
                                                    >
                                                        <span class="rail-nav-left">
                                                            {move || if has_non_imap_source.get() {
                                                                view! { <Icon name=IconName::Layers size=IconSize::Sm /> }.into_any()
                                                            } else {
                                                                view! { <Icon name=IconName::Mail size=IconSize::Sm /> }.into_any()
                                                            }}
                                                            <span class="rail-nav-label">
                                                                {move || if has_non_imap_source.get() { "Feed" } else { "Email Feed" }}
                                                            </span>
                                                        </span>
                                                    </button>
                                                </div>
                                                <Show when=move || feed_expanded.get()>
                                                    <div class="rail-space-children" role="group" aria-label="Connected sources">
                                                        {move || sources.get().into_iter().map(|src| {
                                                            let sid = src.id;
                                                            let has_err = src.last_error.is_some();
                                                            let is_pl = src.kind == SourceKindWire::Paperless.as_str();
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="rail-child-item"
                                                                    class:rail-nav-item-active=move || matches!(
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
                                                                    <span class="rail-child-left">
                                                                        <Icon name=if is_pl { IconName::FileText } else { IconName::Mail } size=IconSize::Sm />
                                                                        <span class="rail-child-label">{src.name}</span>
                                                                    </span>
                                                                    {has_err.then(|| view! {
                                                                        <span class="status-dot status-dot-err" aria-label="Sync error"></span>
                                                                    })}
                                                                </button>
                                                            }
                                                        }).collect_view()}
                                                    </div>
                                                </Show>
                                            </div>
                                        </div>
                                    </Show>

                                    <div class="rail-group rail-group-separated">
                                        <div class="rail-group-label">"AI access"</div>
                                        <a
                                            href="/?tab=agents"
                                            class="rail-nav-item"
                                            class:rail-nav-item-active=move || matches!(
                                                route.get(),
                                                ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Agents, .. })
                                            )
                                            aria-current=move || matches!(
                                                route.get(),
                                                ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Agents, .. })
                                            ).then_some("page")
                                            title="Connected AI assistants and their document and file limits"
                                            on:click=move |ev: web_sys::MouseEvent| {
                                                if ev.button() != 0 || ev.meta_key() || ev.ctrl_key() || ev.shift_key() || ev.alt_key() {
                                                    return;
                                                }
                                                ev.prevent_default();
                                                navigate(ConsoleRoute::Settings(SettingsRoute::agents(None)));
                                            }
                                        >
                                            <span class="rail-nav-left">
                                                <Icon name=IconName::Shield size=IconSize::Sm />
                                                <span class="rail-nav-label">"Agents"</span>
                                            </span>
                                        </a>
                                        {allow_secrets.then(|| view! {
                                            <a
                                                href="/?tab=secrets"
                                                class="rail-nav-item"
                                                class:rail-nav-item-active=move || matches!(
                                                    route.get(),
                                                    ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Secrets, .. })
                                                )
                                                aria-current=move || matches!(
                                                    route.get(),
                                                    ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Secrets, .. })
                                                ).then_some("page")
                                                title="Pending requests and approved agent access to secret fields and secret files"
                                                on:click=move |ev: web_sys::MouseEvent| {
                                                    if ev.button() != 0 || ev.meta_key() || ev.ctrl_key() || ev.shift_key() || ev.alt_key() {
                                                        return;
                                                    }
                                                    ev.prevent_default();
                                                    navigate(ConsoleRoute::Settings(SettingsRoute::secrets(None, None)));
                                                }
                                            >
                                                <span class="rail-nav-left">
                                                    <Icon name=IconName::Key size=IconSize::Sm />
                                                    <span class="rail-nav-label">"Secret access"</span>
                                                </span>
                                                <Show when=move || secret_pending_count.get() != 0>
                                                    <span
                                                        class="rail-badge tabular"
                                                        aria-label=move || format!("{} pending", secret_pending_count.get())
                                                    >
                                                        {move || secret_pending_count.get()}
                                                    </span>
                                                </Show>
                                            </a>
                                        })}
                                    </div>
                                </nav>

                                <div class="rail-footer">
                                    <button
                                        type="button"
                                        class="rail-account-trigger"
                                        class:rail-nav-item-active=move || is_settings_rail.get()
                                        aria-label=format!("Settings and account for {acc_label}")
                                        title=format!("Settings \u{00B7} Signed in as {acc_label}")
                                        on:click=move |_| {
                                            navigate(ConsoleRoute::Settings(SettingsRoute::account()));
                                            if is_mobile.get_untracked() {
                                                set_mobile_settings_root.set(true);
                                            }
                                        }
                                    >
                                        <span class="rail-account-id">
                                            <span class="rail-avatar" aria-hidden="true">{acc_initial}</span>
                                            <span class="rail-account-name">{acc_label.clone()}</span>
                                        </span>
                                        <span class="rail-account-end">
                                            <Show when=move || sources_enabled && has_source_errors.get()>
                                                <span class="status-dot status-dot-err" aria-label="Source has sync error"></span>
                                            </Show>
                                            <span class="rail-account-gear" aria-hidden="true">
                                                <Icon name=IconName::Settings size=IconSize::Sm />
                                            </span>
                                        </span>
                                    </button>
                                </div>
                            </aside>
                        }
                    }
                };

                view! {
                    <div class="app-shell" inert=move || modal_open.get()>
                        <div class="workspace-shell">
                            {{
                                let render_rail_desktop = render_primary_rail.clone();
                                move || if is_desktop_rail.get() && is_settings_rail.get() {
                                view! {
                                    <aside class="app-rail settings-rail" aria-label="Settings navigation">
                                        <div class="rail-brand-bar">
                                            <button
                                                type="button"
                                                class="rail-brand-trigger settings-rail-back"
                                                on:click=move |_| {
                                                    let back = settings_return_route.get_value();
                                                    navigate(if back.is_settings_rail_route() {
                                                        ConsoleRoute::documents_all()
                                                    } else {
                                                        back
                                                    });
                                                }
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                <span>"Back"</span>
                                            </button>
                                        </div>

                                        <nav class="rail-nav-scroll" aria-label="Settings sections">
                                            <div class="rail-group">
                                                <div class="rail-group-label">"Settings"</div>
                                                <button
                                                    type="button"
                                                    class="rail-nav-item"
                                                    class:rail-nav-item-active=move || matches!(
                                                        route.get(),
                                                        ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Account, .. })
                                                    )
                                                    on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::account()))
                                                >
                                                    <span class="rail-nav-left">
                                                        <Icon name=IconName::User size=IconSize::Sm />
                                                        <span class="rail-nav-label">"Account"</span>
                                                    </span>
                                                </button>
                                                {sources_enabled.then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="rail-nav-item"
                                                        class:rail-nav-item-active=move || matches!(
                                                            route.get(),
                                                            ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Sources, .. })
                                                        )
                                                        on:click=move |_| navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)))
                                                    >
                                                        <span class="rail-nav-left">
                                                            <Icon name=IconName::Mail size=IconSize::Sm />
                                                            <span class="rail-nav-label">"Connectors"</span>
                                                        </span>
                                                        <Show when=move || has_source_errors.get()>
                                                            <span class="status-dot status-dot-err" aria-label="Connector has sync error"></span>
                                                        </Show>
                                                    </button>
                                                })}
                                                <button
                                                    type="button"
                                                    class="rail-nav-item"
                                                    class:rail-nav-item-active=move || matches!(route.get(), ConsoleRoute::Circles { .. })
                                                    on:click=move |_| navigate(ConsoleRoute::Circles { circle: None })
                                                >
                                                    <span class="rail-nav-left">
                                                        <Icon name=IconName::Users size=IconSize::Sm />
                                                        <span class="rail-nav-label">"Circles"</span>
                                                    </span>
                                                </button>
                                            </div>
                                        </nav>

                                        <div class="rail-footer settings-rail-footer">
                                            <button
                                                type="button"
                                                class="rail-nav-item"
                                                title="Keyboard shortcuts (?)"
                                                on:click=move |_| open_shortcuts_checked()
                                            >
                                                <span class="rail-nav-left">
                                                    <Icon name=IconName::Help size=IconSize::Sm />
                                                    <span class="rail-nav-label">"Shortcuts"</span>
                                                </span>
                                            </button>
                                            <button
                                                type="button"
                                                class="rail-nav-item"
                                                disabled=move || signing_out.get()
                                                on:click=move |_| handle_rail_logout.run(())
                                            >
                                                <span class="rail-nav-left">
                                                    <Icon name=IconName::Logout size=IconSize::Sm />
                                                    <span class="rail-nav-label">
                                                        {move || if signing_out.get() { "Signing out..." } else { "Sign out" }}
                                                    </span>
                                                </span>
                                            </button>
                                        </div>
                                    </aside>
                                }.into_any()
                            } else if is_desktop_rail.get() && !sidebar_collapsed.get() && !is_settings_rail.get() {
                                render_rail_desktop(false).into_any()
                            } else {
                                view! { <span class="u-hidden"></span> }.into_any()
                            }}}

                            <div class="workspace-body" inert=move || mobile_drawer_open.get()>
                                <Show when=move || show_mobile_topbar.get()>
                                    <header class="mobile-topbar">
                                        <div class="mobile-topbar-left">
                                            <button
                                                node_ref=mobile_menu_btn_ref
                                                type="button"
                                                class="rail-icon-btn"
                                                aria-label="Open navigation menu"
                                                aria-expanded=move || if mobile_drawer_open.get() { "true" } else { "false" }
                                                on:click=move |_| set_mobile_drawer_open.set(true)
                                            >
                                                <Icon name=IconName::Menu size=IconSize::Sm />
                                            </button>
                                            <span class="mobile-topbar-title">{move || mobile_bar_title.get()}</span>
                                        </div>
                                        <button
                                            type="button"
                                            class="rail-icon-btn"
                                            aria-label="Search everything and jump"
                                            title="Search everything & jump (\u{2318}K)"
                                            on:click=move |_| {
                                                if !has_blocking_dialog() && !shortcuts_open.get_untracked() {
                                                    open_palette_checked();
                                                }
                                            }
                                        >
                                            <Icon name=IconName::Search size=IconSize::Sm />
                                        </button>
                                    </header>
                                </Show>

                                <Show when=move || !is_settings_rail.get() && flash.get().is_some()>
                                    <div class="flash-inset">{render_flash_banner}</div>
                                </Show>

                                <main
                                    class="canvas-pane"
                                    class:feed-canvas-pane=move || active_page.get() == ActivePage::Feed
                                    class:settings-d2-shell=move || is_settings_rail.get()
                                >
                                    <Show when=move || is_settings_rail.get() && !is_desktop_rail.get()>
                                        <header class="canvas-topbar settings-d2-mobile-topbar">
                                            <div class="canvas-topbar-inner settings-d2-mobile-topbar-inner">
                                                <div class="canvas-topbar-left">
                                                    {move || {
                                                        if mobile_settings_root.get() {
                                                            view! {
                                                                <>
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-ghost btn-sm settings-back-btn"
                                                                        on:click=move |_| {
                                                                            set_mobile_settings_root.set(false);
                                                                            let back = settings_return_route.get_value();
                                                                            navigate(if back.is_settings_rail_route() {
                                                                                ConsoleRoute::documents_all()
                                                                            } else {
                                                                                back
                                                                            });
                                                                        }
                                                                    >
                                                                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                                        <span>"Back"</span>
                                                                    </button>
                                                                    <span class="topbar-divider" aria-hidden="true"></span>
                                                                    <h1 class="topbar-title">"Settings"</h1>
                                                                </>
                                                            }.into_any()
                                                        } else {
                                                            match route.get() {
                                                                ConsoleRoute::Settings(SettingsRoute {
                                                                    tab: SettingsTab::Sources,
                                                                    source: Some(src_target),
                                                                    ..
                                                                }) => {
                                                                    let sub_title = match src_target {
                                                                        crate::routes::SourceRouteTarget::New => "Add connector".to_string(),
                                                                        crate::routes::SourceRouteTarget::Edit(id) => sources
                                                                            .get()
                                                                            .into_iter()
                                                                            .find(|s| s.id == id)
                                                                            .map_or_else(|| "Edit connector".to_string(), |s| s.name),
                                                                    };
                                                                    view! {
                                                                        <>
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-ghost btn-sm settings-back-btn"
                                                                                on:click=move |_| {
                                                                                    navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)));
                                                                                }
                                                                            >
                                                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                                                <span>"Connectors"</span>
                                                                            </button>
                                                                            <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                                            <span class="topbar-crumb-title">{sub_title}</span>
                                                                        </>
                                                                    }.into_any()
                                                                }
                                                                ConsoleRoute::Circles { circle: Some(c_target) } => {
                                                                    let sub_title = match c_target {
                                                                        CircleRouteTarget::New => "New circle".to_string(),
                                                                        CircleRouteTarget::Detail(name) => name.into_inner(),
                                                                    };
                                                                    view! {
                                                                        <>
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-ghost btn-sm settings-back-btn"
                                                                                on:click=move |_| {
                                                                                    navigate(ConsoleRoute::Circles { circle: None });
                                                                                }
                                                                            >
                                                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                                                <span>"Circles"</span>
                                                                            </button>
                                                                            <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                                            <span class="topbar-crumb-title">{sub_title}</span>
                                                                        </>
                                                                    }.into_any()
                                                                }
                                                                _ => view! {
                                                                    <>
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-ghost btn-sm settings-back-btn"
                                                                            on:click=move |_| {
                                                                                set_mobile_settings_root.set(true);
                                                                            }
                                                                        >
                                                                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                                            <span>"Settings"</span>
                                                                        </button>
                                                                        <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                                        <span class="topbar-crumb-title">{move || mobile_bar_title.get()}</span>
                                                                    </>
                                                                }.into_any(),
                                                            }
                                                        }
                                                    }}
                                                </div>
                                            </div>
                                        </header>
                                    </Show>

                                    {move || {
                                        if show_mobile_settings_dir.get() {
                                            let m_initial = account_initial_mobile.clone();
                                            let m_label = account_label_mobile.clone();
                                            let m_space = target_space_mobile.clone();
                                            return view! {
                                                <div class="settings-d2-frame">
                                                    <div class="settings-d2-content">
                                                        <Show when=move || flash.get().is_some()>
                                                            <div class="settings-flash-wrap">{render_flash_banner}</div>
                                                        </Show>
                                                        <div class="settings-mobile-dir">
                                                            <section class="section-block" aria-label="Account">
                                                                <div class="surface-box">
                                                                    <button
                                                                        type="button"
                                                                        class="settings-dir-row"
                                                                        on:click=move |_| {
                                                                            set_mobile_settings_root.set(false);
                                                                            navigate(ConsoleRoute::Settings(SettingsRoute::account()));
                                                                        }
                                                                    >
                                                                        <span class="settings-dir-left">
                                                                            <span class="account-avatar" aria-hidden="true">{m_initial}</span>
                                                                            <span class="settings-dir-text">
                                                                                <span class="settings-dir-title">{m_label}</span>
                                                                                <span class="settings-dir-sub">
                                                                                    "Personal space: "
                                                                                    <code>{m_space}</code>
                                                                                </span>
                                                                            </span>
                                                                        </span>
                                                                        <span class="settings-dir-right">
                                                                            <Icon name=IconName::Chevron size=IconSize::Sm />
                                                                        </span>
                                                                    </button>
                                                                </div>
                                                            </section>

                                                            <section class="section-block" aria-label="Settings sections">
                                                                <div class="surface-box">
                                                                    {sources_enabled.then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="settings-dir-row"
                                                                            on:click=move |_| {
                                                                                set_mobile_settings_root.set(false);
                                                                                navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)));
                                                                            }
                                                                        >
                                                                            <span class="settings-dir-left">
                                                                                <span class="settings-dir-icon" aria-hidden="true">
                                                                                    <Icon name=IconName::Mail size=IconSize::Sm />
                                                                                </span>
                                                                                <span class="settings-dir-text">
                                                                                    <span class="settings-dir-title">"Connectors"</span>
                                                                                    <span class="settings-dir-sub">
                                                                                        {move || {
                                                                                            let list = sources.get();
                                                                                            if list.is_empty() {
                                                                                                "Connect email or Paperless-ngx".to_string()
                                                                                            } else {
                                                                                                list.into_iter().map(|s| s.name).collect::<Vec<_>>().join(", ")
                                                                                            }
                                                                                        }}
                                                                                    </span>
                                                                                </span>
                                                                            </span>
                                                                            <span class="settings-dir-right">
                                                                                <Show when=move || has_source_errors.get()>
                                                                                    <span class="status-dot status-dot-err" aria-label="Connector has sync error"></span>
                                                                                </Show>
                                                                                <Icon name=IconName::Chevron size=IconSize::Sm />
                                                                            </span>
                                                                        </button>
                                                                    })}
                                                                    <button
                                                                        type="button"
                                                                        class="settings-dir-row"
                                                                        on:click=move |_| {
                                                                            set_mobile_settings_root.set(false);
                                                                            navigate(ConsoleRoute::Circles { circle: None });
                                                                        }
                                                                    >
                                                                        <span class="settings-dir-left">
                                                                            <span class="settings-dir-icon" aria-hidden="true">
                                                                                <Icon name=IconName::Users size=IconSize::Sm />
                                                                            </span>
                                                                            <span class="settings-dir-text">
                                                                                <span class="settings-dir-title">"Circles"</span>
                                                                                <span class="settings-dir-sub">
                                                                                    {move || {
                                                                                        let names: Vec<String> = overview
                                                                                            .get()
                                                                                            .and_then(Result::ok)
                                                                                            .map(|o| o.circles.into_iter().map(|c| c.circle).collect())
                                                                                            .unwrap_or_default();
                                                                                        if names.is_empty() {
                                                                                            "Manage shared spaces".to_string()
                                                                                        } else {
                                                                                            names.join(", ")
                                                                                        }
                                                                                    }}
                                                                                </span>
                                                                            </span>
                                                                        </span>
                                                                        <span class="settings-dir-right">
                                                                            <Icon name=IconName::Chevron size=IconSize::Sm />
                                                                        </span>
                                                                    </button>
                                                                </div>
                                                            </section>

                                                            <section class="section-block" aria-label="Preferences">
                                                                <div class="surface-box">
                                                                    <button
                                                                        type="button"
                                                                        class="settings-dir-row"
                                                                        on:click=move |_| open_shortcuts_checked()
                                                                    >
                                                                        <span class="settings-dir-left">
                                                                            <span class="settings-dir-icon" aria-hidden="true">
                                                                                <Icon name=IconName::Help size=IconSize::Sm />
                                                                            </span>
                                                                            <span class="settings-dir-text">
                                                                                <span class="settings-dir-title">"Keyboard shortcuts"</span>
                                                                            </span>
                                                                        </span>
                                                                        <span class="settings-dir-right">
                                                                            <Icon name=IconName::Chevron size=IconSize::Sm />
                                                                        </span>
                                                                    </button>
                                                                </div>
                                                            </section>

                                                            <section class="section-block" aria-label="Session">
                                                                <div class="surface-box">
                                                                    <button
                                                                        type="button"
                                                                        class="settings-dir-row settings-dir-row-danger"
                                                                        disabled=move || signing_out.get()
                                                                        on:click=move |_| handle_rail_logout.run(())
                                                                    >
                                                                        <span class="settings-dir-left">
                                                                            <span class="settings-dir-icon" aria-hidden="true">
                                                                                <Icon name=IconName::Logout size=IconSize::Sm />
                                                                            </span>
                                                                            <span class="settings-dir-text">
                                                                                <span class="settings-dir-title">
                                                                                    {move || if signing_out.get() { "Signing out..." } else { "Sign out" }}
                                                                                </span>
                                                                            </span>
                                                                        </span>
                                                                    </button>
                                                                </div>
                                                            </section>
                                                        </div>
                                                    </div>
                                                </div>
                                            }.into_any();
                                        }
                                        let api = api_for_views.clone();
                                        let inner = match active_page.get() {
                                            ActivePage::Documents => view! {
                                                <DocumentsView
                                                    api=api
                                                    overview=overview_ok
                                                    sources_enabled=sources_enabled
                                                    space=doc_space
                                                    query=doc_query
                                                    tags=doc_tags
                                                    origin=doc_origin
                                                    source_prefix=doc_source_prefix
                                                    sort=doc_sort
                                                    expiring=doc_expiring
                                                    archived=doc_archived
                                                    preview_handoff=preview_handoff
                                                    on_update_route=update_route_cb
                                                    on_open=Callback::new(open_document_with_match)
                                                    on_recent_loaded=Callback::new(move |docs| set_recent_documents.set(docs))
                                                    on_flash=move |msg| set_flash(Some(msg))
                                                    on_auth_err=handle_auth_error
                                                />
                                            }.into_any(),
                                            ActivePage::Document { id } => {
                                                let focus_for_doc = Signal::derive(move || {
                                                    pending_doc_focus
                                                        .get()
                                                        .and_then(|(doc_id, target)| (doc_id == id).then_some(target))
                                                });
                                                let (init_view, init_hmode, init_ver, init_cmp) =
                                                    match route.get_untracked() {
                                                        ConsoleRoute::Document {
                                                            view,
                                                            hmode,
                                                            version,
                                                            compare_from,
                                                            ..
                                                        } => (view, hmode, version, compare_from),
                                                        _ => (None, None, None, None),
                                                    };
                                                let prev_doc_sig = Signal::derive(move || {
                                                    doc_traversal_stack.get().last().cloned()
                                                });
                                                view! {
                                                    <DocumentReaderView
                                                        api=api
                                                        id=id
                                                        user_id=current_user_id.clone()
                                                        current_username=current_username.clone()
                                                        secrets_enabled=allow_secrets
                                                        can_access_vault=can_access_vault
                                                        can_import_email=can_import
                                                        uploads=uploads.clone()
                                                        allowed_spaces=allowed_spaces
                                                        focus_target=focus_for_doc
                                                        initial_view=init_view
                                                        initial_hmode=init_hmode
                                                        initial_version=init_ver
                                                        initial_compare_from=init_cmp
                                                        previous_doc=prev_doc_sig
                                                        on_open_related_doc=Callback::new(move |(from_id, to_id, from_title): (Uuid, Uuid, String)| {
                                                            set_doc_traversal_stack.update(|stack| {
                                                                if stack.len() >= 10 {
                                                                    stack.remove(0);
                                                                }
                                                                stack.push((from_id, from_title));
                                                            });
                                                            navigate(ConsoleRoute::document(to_id));
                                                        })
                                                        on_pop_previous_doc=Callback::new(move |()| {
                                                            let mut prev_id = None;
                                                            set_doc_traversal_stack.update(|stack| {
                                                                prev_id = stack.pop().map(|(pid, _)| pid);
                                                            });
                                                            if let Some(pid) = prev_id {
                                                                navigate(ConsoleRoute::document(pid));
                                                            }
                                                        })
                                                        on_clear_focus=Callback::new(move |()| set_pending_doc_focus.set(None))
                                                        on_navigate=Callback::new(navigate)
                                                        on_replace_route=Callback::new(replace_route)
                                                        on_back=move |space| {
                                                            set_doc_traversal_stack.set(Vec::new());
                                                            navigate(ConsoleRoute::Documents {
                                                                space,
                                                                query: None,
                                                                tags: Vec::new(),
                                                                origin: None,
                                                                source_prefix: None,
                                                                sort: None,
                                                                expiring: false,
                                                                archived: false,
                                                            });
                                                        }
                                                        on_flash=move |msg| set_flash(Some(msg))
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
                                                    allowed_spaces=allowed_spaces
                                                    personal_space=current_username.clone()
                                                    secrets_enabled=allow_secrets
                                                    can_access_vault=can_access_vault
                                                    uploads=uploads.clone()
                                                    on_update_route=update_route_cb
                                                    on_open_doc=move |id| navigate(ConsoleRoute::document(id))
                                                    on_flash=move |msg| set_flash(Some(msg))
                                                    on_auth_err=handle_auth_error
                                                />
                                            }.into_any(),
                                            ActivePage::Feed => {
                                                if !sources_enabled {
                                                    return view! {
                                                        <div class="collection-canvas">
                                                            <section class="surface-box empty-state">
                                                                <h2>"Sources are disabled"</h2>
                                                                <p>"External sources are not enabled on this server."</p>
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| navigate(ConsoleRoute::documents_all())
                                                                >
                                                                    "Back to Documents"
                                                                </button>
                                                            </section>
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
                                                            replace_route(ConsoleRoute::Feed {
                                                                source: params.source,
                                                                status: params.status,
                                                                query: params.query,
                                                                link: params.link,
                                                            });
                                                        })
                                                        on_open_doc=Callback::new(move |id| navigate(ConsoleRoute::document(id)))
                                                        on_open_sources_settings=Callback::new(move |()| {
                                                            navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)));
                                                        })
                                                        on_imported_doc=on_sources_mutated
                                                        on_flash=move |msg| set_flash(Some(msg))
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
                                                            tags: Vec::new(),
                                                            origin: None,
                                                            source_prefix: None,
                                                            sort: None,
                                                            expiring: false,
                                                            archived: false,
                                                        })
                                                        on_mutated=on_circles_mutated
                                                        on_flash=move |msg| set_flash(Some(msg))
                                                        on_auth_err=handle_auth_error
                                                    />
                                                }.into_any()
                                            }
                                            ActivePage::Settings => view! {
                                                <SettingsView
                                                    api=api
                                                    username=current_username.clone()
                                                    display_name=raw_display_name.clone()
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
                                                    on_open_doc=Callback::new(move |id| navigate(ConsoleRoute::document(id)))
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
                                                    on_pending_count=Callback::new(move |count| set_secret_pending_count.set(count))
                                                    theme=theme
                                                    set_theme=set_theme
                                                    on_flash=move |msg| set_flash(Some(msg))
                                                    on_auth_err=handle_auth_error
                                                />
                                            }.into_any(),
                                        };
                                        if is_settings_rail.get() {
                                            view! {
                                                <div class="settings-d2-frame">
                                                    <div class="settings-d2-content">
                                                        <Show when=move || flash.get().is_some()>
                                                            <div class="settings-flash-wrap">{render_flash_banner}</div>
                                                        </Show>
                                                        {inner}
                                                    </div>
                                                </div>
                                            }.into_any()
                                        } else {
                                            inner
                                        }
                                    }}
                                </main>
                            </div>
                        </div>

                        <Show when=move || is_mobile.get() && mobile_drawer_open.get()>
                            <div class="drawer-layer">
                                <button
                                    type="button"
                                    class="scrim"
                                    tabindex="-1"
                                    aria-label="Close navigation menu"
                                    on:click=move |_| set_mobile_drawer_open.set(false)
                                ></button>
                                <div class="drawer-panel">
                                    {render_primary_rail(true)}
                                </div>
                            </div>
                        </Show>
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
                                    tags: Vec::new(),
                                    origin: None,
                                    source_prefix: None,
                                    sort: None,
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
