use std::collections::BTreeSet;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use myctx_types::DocumentUuid;
use myctx_wire::content::{ContentDocumentSummary, ContentOverviewResponse, SearchMatch};

use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::{
    ConsoleRoute, FeedStatusFilter, FileKindFilter, SettingsRoute, SettingsTab,
    is_auth_redirect_error,
};
use crate::search_preview::{PreviewFetchState, PreviewHandoffSlot, SearchPreviewHandle};
use crate::ui::{
    AliveGuard, Icon, IconName, IconSize, ModalShell, TimerSlot, capture_active_element,
    clean_browse_snippet, format_relative_past_ts, restore_focus_deferred, trap_dialog_tab,
};

const DEBOUNCE_DELAY: Duration = Duration::from_millis(180);
const MAX_RECENT_DOCS: usize = 5;
const MAX_SEARCH_RESULTS: usize = 8;
const MAX_MATCHES_PER_DOC: usize = 3;
const LISTBOX_ID: &str = "palette-listbox";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteSection {
    Recent,
    Results,
    Jump,
    Action,
}

impl PaletteSection {
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Recent => "Recent",
            Self::Results => "Results",
            Self::Jump => "Jump to",
            Self::Action => "Search",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PaletteEntryKind {
    Document {
        doc: Box<ContentDocumentSummary>,
        hit: Option<SearchMatch>,
    },
    Nav {
        label: String,
        badge: Option<String>,
        route: ConsoleRoute,
    },
    SearchAll {
        query: String,
    },
    SearchEmail {
        query: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct PaletteEntry {
    pub key: String,
    pub section: PaletteSection,
    pub kind: PaletteEntryKind,
}

#[derive(Debug, Clone, PartialEq)]
struct RenderedPaletteRow {
    entry: PaletteEntry,
    option_id: String,
    render_key: String,
}

fn option_dom_id(key: &str) -> String {
    let mut out = String::from("palette-opt-");
    key.bytes().for_each(|byte| {
        if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
            out.push(char::from(byte));
        } else {
            out.push('-');
            let hex = format!("{byte:02x}");
            out.push_str(&hex);
        }
    });
    out
}

#[derive(Debug, Clone)]
struct NavTarget {
    key: String,
    label: String,
    keywords: String,
    badge: Option<String>,
    route: ConsoleRoute,
}

fn build_nav_targets(
    overview: Option<&ContentOverviewResponse>,
    sources_enabled: bool,
    secrets_enabled: bool,
    can_import: bool,
) -> Vec<NavTarget> {
    let mut targets = vec![NavTarget {
        key: "nav:all".to_string(),
        label: "All documents".to_string(),
        keywords: "all spaces documents items library home overview".to_string(),
        badge: None,
        route: ConsoleRoute::documents_all(),
    }];

    if overview.is_none_or(|o| o.can_access_vault) {
        targets.push(NavTarget {
            key: "nav:files".to_string(),
            label: "Files".to_string(),
            keywords: "files attachments pdf uploads documents library".to_string(),
            badge: None,
            route: ConsoleRoute::Files {
                kind: FileKindFilter::All,
                space: None,
                query: None,
            },
        });
    }

    targets.push(NavTarget {
        key: "nav:agents".to_string(),
        label: "Agents".to_string(),
        keywords: "agents ai access mcp clients permissions tokens".to_string(),
        badge: None,
        route: ConsoleRoute::Settings(SettingsRoute::agents(None)),
    });

    if secrets_enabled {
        targets.push(NavTarget {
            key: "nav:secrets".to_string(),
            label: "Secret access".to_string(),
            keywords: "secret access approvals vault pending grants ai".to_string(),
            badge: None,
            route: ConsoleRoute::Settings(SettingsRoute::secrets(None, None)),
        });
    }

    if let Some(ov) = overview {
        if ov.expiring_soon_count > 0 {
            targets.push(NavTarget {
                key: "nav:expiring".to_string(),
                label: "Expiring soon".to_string(),
                keywords: "expiring soon attention deadline".to_string(),
                badge: None,
                route: ConsoleRoute::Documents {
                    space: None,
                    query: None,
                    tags: Vec::new(),
                    origin: None,
                    source_prefix: None,
                    sort: None,
                    expiring: true,
                    archived: false,
                },
            });
        }
        if ov.archived_count > 0 {
            targets.push(NavTarget {
                key: "nav:archived".to_string(),
                label: "Archived documents".to_string(),
                keywords: "archived archive include hidden deleted".to_string(),
                badge: None,
                route: ConsoleRoute::Documents {
                    space: None,
                    query: None,
                    tags: Vec::new(),
                    origin: None,
                    source_prefix: None,
                    sort: None,
                    expiring: false,
                    archived: true,
                },
            });
        }
    }

    if can_import {
        targets.push(NavTarget {
            key: "nav:feed".to_string(),
            label: "Feed".to_string(),
            keywords: "email feed triage import connector mailbox live imap paperless".to_string(),
            badge: None,
            route: ConsoleRoute::Feed {
                source: None,
                status: FeedStatusFilter::New,
                query: None,
                link: None,
            },
        });
    }

    if let Some(ov) = overview {
        let circles: BTreeSet<&str> = ov.circles.iter().map(|c| c.circle.as_str()).collect();
        ov.spaces.iter().for_each(|sp| {
            let kind_label = if circles.contains(sp.space.as_str()) {
                "Circle"
            } else {
                "Personal"
            };
            targets.push(NavTarget {
                key: format!("nav:space:{}", sp.space),
                label: format!("Spaces / {}", sp.space),
                keywords: format!("space circle personal {}", sp.space),
                badge: Some(kind_label.to_string()),
                route: ConsoleRoute::Documents {
                    space: Some(sp.space.clone()),
                    query: None,
                    tags: Vec::new(),
                    origin: None,
                    source_prefix: None,
                    sort: None,
                    expiring: false,
                    archived: false,
                },
            });
        });
    }

    targets.push(NavTarget {
        key: "nav:account".to_string(),
        label: "Account".to_string(),
        keywords: "settings account profile sso identity identities sessions mcp oauth endpoint activity audit logout sign out theme".to_string(),
        badge: None,
        route: ConsoleRoute::Settings(SettingsRoute::account()),
    });

    if sources_enabled {
        targets.push(NavTarget {
            key: "nav:sources".to_string(),
            label: "Connectors".to_string(),
            keywords: "settings connectors sources imap email paperless sync mailboxes accounts"
                .to_string(),
            badge: None,
            route: ConsoleRoute::Settings(SettingsRoute::sources(None)),
        });
    }

    targets.push(NavTarget {
        key: "nav:circles".to_string(),
        label: "Circles".to_string(),
        keywords: "settings circles sharing groups members access permissions joint".to_string(),
        badge: None,
        route: ConsoleRoute::Circles { circle: None },
    });

    targets
}

pub fn build_palette_entries(
    raw_query: &str,
    overview: Option<&ContentOverviewResponse>,
    recent_documents: &[ContentDocumentSummary],
    results: &[ContentDocumentSummary],
    sources_enabled: bool,
    secrets_enabled: bool,
    can_import: bool,
) -> Vec<PaletteEntry> {
    let trimmed = raw_query.trim();
    let nav_targets = build_nav_targets(overview, sources_enabled, secrets_enabled, can_import);
    let mut out = Vec::new();

    if trimmed.is_empty() {
        recent_documents
            .iter()
            .take(MAX_RECENT_DOCS)
            .for_each(|doc| {
                out.push(PaletteEntry {
                    key: format!("recent:{}", doc.id),
                    section: PaletteSection::Recent,
                    kind: PaletteEntryKind::Document {
                        doc: Box::new(doc.clone()),
                        hit: None,
                    },
                });
            });
        nav_targets.into_iter().for_each(|nav| {
            out.push(PaletteEntry {
                key: nav.key,
                section: PaletteSection::Jump,
                kind: PaletteEntryKind::Nav {
                    label: nav.label,
                    badge: nav.badge,
                    route: nav.route,
                },
            });
        });
        return out;
    }

    let lower = trimmed.to_ascii_lowercase();
    results.iter().take(MAX_SEARCH_RESULTS).for_each(|doc| {
        let hits = doc.parsed_matches();
        if hits.is_empty() || !doc.snippet.trim().is_empty() {
            out.push(PaletteEntry {
                key: format!("res:{}", doc.id),
                section: PaletteSection::Results,
                kind: PaletteEntryKind::Document {
                    doc: Box::new(doc.clone()),
                    hit: None,
                },
            });
        }
        hits.iter().take(MAX_MATCHES_PER_DOC).for_each(|hit| {
            out.push(PaletteEntry {
                key: format!("res:{}:{}", doc.id, hit.unique_key()),
                section: PaletteSection::Results,
                kind: PaletteEntryKind::Document {
                    doc: Box::new(doc.clone()),
                    hit: Some(hit.clone()),
                },
            });
        });
    });

    nav_targets.into_iter().for_each(|nav| {
        if nav.label.to_ascii_lowercase().contains(&lower)
            || nav.keywords.to_ascii_lowercase().contains(&lower)
        {
            out.push(PaletteEntry {
                key: nav.key,
                section: PaletteSection::Jump,
                kind: PaletteEntryKind::Nav {
                    label: nav.label,
                    badge: nav.badge,
                    route: nav.route,
                },
            });
        }
    });

    out.push(PaletteEntry {
        key: format!("search-all:{trimmed}"),
        section: PaletteSection::Action,
        kind: PaletteEntryKind::SearchAll {
            query: trimmed.to_string(),
        },
    });

    if can_import {
        out.push(PaletteEntry {
            key: format!("search-email:{trimmed}"),
            section: PaletteSection::Action,
            kind: PaletteEntryKind::SearchEmail {
                query: trimmed.to_string(),
            },
        });
    }

    out
}

/// Resolve the active entry key across list updates:
/// - If the user explicitly moved selection (`user_selected == true`) and that key still exists,
///   preserve it even as incoming live-search results arrive above it.
/// - Otherwise select the first entry (if any).
pub fn resolve_active_key(
    entries: &[PaletteEntry],
    selected_key: Option<&str>,
    user_selected: bool,
) -> Option<String> {
    if user_selected
        && let Some(key) = selected_key
        && entries.iter().any(|e| e.key == key)
    {
        return Some(key.to_string());
    }
    entries.first().map(|e| e.key.clone())
}

#[component]
pub fn CommandPalette(
    api: ConsoleApi,
    overview: Signal<Option<ContentOverviewResponse>>,
    recent_documents: Signal<Vec<ContentDocumentSummary>>,
    sources_enabled: bool,
    secrets_enabled: bool,
    can_import: Signal<bool>,
    preview_handoff: PreviewHandoffSlot,
    on_close: Callback<()>,
    on_open_document: Callback<(DocumentUuid, Option<SearchMatch>)>,
    on_search_all: Callback<String, bool>,
    on_search_email: Callback<String>,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let debounce_timer = TimerSlot::new();
    let active_preview = StoredValue::new_local(Option::<SearchPreviewHandle>::None);
    let last_trimmed = StoredValue::new(String::new());
    let dialog_ref = NodeRef::<leptos::html::Div>::new();
    let input_ref = NodeRef::<leptos::html::Input>::new();
    let previous_focus = StoredValue::new_local(capture_active_element());

    let (query, set_query) = signal(String::new());
    let (results, set_results) = signal(Vec::<ContentDocumentSummary>::new());
    let (searching, set_searching) = signal(false);
    let (search_error, set_search_error) = signal(Option::<String>::None);
    let (selected_key, set_selected_key) = signal(Option::<String>::None);
    let (user_selected, set_user_selected) = signal(false);
    let (preview_tick, set_preview_tick) = signal(0u64);

    let cancel_debounce = move || {
        debounce_timer.clear();
    };

    let abort_active_preview = move || {
        active_preview.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        });
    };

    let clear_search_state = move || {
        cancel_debounce();
        abort_active_preview();
        last_trimmed.set_value(String::new());
        set_query.set(String::new());
        set_results.set(Vec::new());
        set_searching.set(false);
        set_search_error.set(None);
        set_selected_key.set(None);
        set_user_selected.set(false);
    };

    Effect::new(move || {
        if let Some(input) = input_ref.get() {
            crate::ui::try_focus(&input);
        }
    });

    // Observe the active preview handle by handle identity (`handle.id`) so stale handles are
    // never applied even if an earlier future settles late.
    Effect::new(move || {
        let _ = preview_tick.get();
        let handle = active_preview.try_with_value(|slot| slot.clone()).flatten();
        let Some(handle) = handle else {
            return;
        };
        let state = handle.state.get();
        let still_active = active_preview
            .try_with_value(|slot| slot.as_ref().is_some_and(|cur| cur.id == handle.id))
            .unwrap_or(false);
        if !still_active {
            return;
        }
        match state {
            PreviewFetchState::Loading => {
                set_searching.set(true);
            }
            PreviewFetchState::Ready(resp) => {
                set_results.set(
                    resp.documents
                        .into_iter()
                        .take(MAX_SEARCH_RESULTS)
                        .collect(),
                );
                set_searching.set(false);
                set_search_error.set(None);
            }
            PreviewFetchState::Failed(err) => {
                if handle.is_aborted() {
                    return;
                }
                active_preview.update_value(|slot| {
                    if slot.as_ref().is_some_and(|cur| cur.id == handle.id) {
                        *slot = None;
                    }
                });
                set_searching.set(false);
                if is_auth_redirect_error(&err) {
                    preview_handoff.clear();
                    let _ = on_close.try_run(());
                    let _ = on_auth_err.try_run(err);
                    return;
                }
                set_search_error.set(Some(err.message));
            }
        }
    });

    let start_live_search = move |trimmed: String| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        abort_active_preview();
        let handle = SearchPreviewHandle::start(client, trimmed);
        active_preview.set_value(Some(handle));
        set_preview_tick.update(|n| *n = n.saturating_add(1));
    };

    let handle_input = move |next: String| {
        let trimmed = next.trim().to_string();
        let prev_trimmed = last_trimmed.get_value();
        if trimmed == prev_trimmed {
            set_query.set(next);
            return;
        }
        // Invalidate previous results immediately before debounce expires so pressing Enter
        // after extending a query never opens a stale document from the previous query.
        cancel_debounce();
        abort_active_preview();
        last_trimmed.set_value(trimmed.clone());
        set_query.set(next);
        set_results.set(Vec::new());
        set_search_error.set(None);
        set_selected_key.set(None);
        set_user_selected.set(false);

        if trimmed.is_empty() {
            set_searching.set(false);
            return;
        }
        set_searching.set(true);
        let alive_tok = alive.token();
        debounce_timer.schedule(DEBOUNCE_DELAY, move || {
            if alive_tok
                .as_ref()
                .is_some_and(|t| !t.load(std::sync::atomic::Ordering::Acquire))
            {
                return;
            }
            if last_trimmed.try_get_value().as_deref() == Some(trimmed.as_str()) {
                start_live_search(trimmed);
            }
        });
    };

    let entries = Memo::new(move |_| {
        let q = query.get();
        let ov = overview.get();
        let recent = recent_documents.get();
        let res = results.get();
        build_palette_entries(
            &q,
            ov.as_ref(),
            &recent,
            &res,
            sources_enabled,
            secrets_enabled,
            can_import.get(),
        )
    });

    let rendered_rows = Memo::new(move |_| {
        entries
            .get()
            .into_iter()
            .map(|entry| {
                let option_id = option_dom_id(&entry.key);
                // Include mutable visual fields in the `<For>` key so updated badges, titles,
                // or snippets always reconcile cleanly without stale cached row closures.
                let render_key = match &entry.kind {
                    PaletteEntryKind::Document { doc, hit } => format!(
                        "{}:{}:{}:{:?}",
                        entry.key,
                        doc.title,
                        doc.updated_at,
                        hit.as_ref().map(SearchMatch::label)
                    ),
                    PaletteEntryKind::Nav { label, badge, .. } => {
                        format!("{}:{}:{:?}", entry.key, label, badge)
                    }
                    PaletteEntryKind::SearchAll { query }
                    | PaletteEntryKind::SearchEmail { query } => {
                        format!("{}:{query}", entry.key)
                    }
                };
                RenderedPaletteRow {
                    entry,
                    option_id,
                    render_key,
                }
            })
            .collect::<Vec<_>>()
    });

    let active_key = Memo::new(move |_| {
        let list = entries.get();
        let sel = selected_key.get();
        let explicit = user_selected.get();
        resolve_active_key(&list, sel.as_deref(), explicit)
    });

    let active_descendant = Memo::new(move |_| active_key.get().map(|k| option_dom_id(&k)));
    let scroll_requested = StoredValue::new(false);
    let keyboard_navigating = StoredValue::new(false);
    let last_pointer = StoredValue::new(None::<(i32, i32)>);
    let prev_entries_len = StoredValue::new(0usize);

    // Keep active option visible inside the scrollable listbox when navigating via keyboard OR
    // when incoming search results insert rows above a preserved selection. Mouse hover never
    // scrolls the listbox under the cursor.
    Effect::new(move || {
        let cur_len = entries.get().len();
        let list_len_changed = prev_entries_len.get_value() != cur_len;
        prev_entries_len.set_value(cur_len);
        let Some(opt_id) = active_descendant.get() else {
            return;
        };
        if !user_selected.get_untracked() {
            return;
        }
        let should_scroll = scroll_requested.get_value() || list_len_changed;
        scroll_requested.set_value(false);
        if should_scroll {
            crate::ui::scroll_into_view_deferred(opt_id);
        }
    });

    let trigger_search_all = move |trimmed: String| {
        cancel_debounce();
        let mut handed_off = None;
        active_preview.update_value(|slot| {
            if let Some(handle) = slot.take() {
                let reusable = handle.query == trimmed
                    && !handle.is_aborted()
                    && !matches!(handle.state.get_untracked(), PreviewFetchState::Failed(_));
                if reusable {
                    handed_off = Some(handle);
                } else {
                    handle.abort();
                }
            }
        });
        let accepted = on_search_all.try_run(trimmed).unwrap_or(false);
        if accepted {
            preview_handoff.accept(handed_off);
        } else if let Some(handle) = handed_off {
            handle.abort();
        }
        let _ = on_close.try_run(());
    };

    let execute_entry = move |entry: PaletteEntry| match entry.kind {
        PaletteEntryKind::SearchAll { query } => {
            trigger_search_all(query);
        }
        PaletteEntryKind::Document { doc, hit } => {
            cancel_debounce();
            abort_active_preview();
            let _ = on_close.try_run(());
            let _ = on_open_document.try_run((doc.id, hit));
        }
        PaletteEntryKind::Nav { route, .. } => {
            cancel_debounce();
            abort_active_preview();
            let _ = on_close.try_run(());
            let _ = on_navigate.try_run(route);
        }
        PaletteEntryKind::SearchEmail { query } => {
            cancel_debounce();
            abort_active_preview();
            let _ = on_close.try_run(());
            let _ = on_search_email.try_run(query);
        }
    };

    // Global dialog keys (Escape, Cmd/Ctrl+K toggle, Tab focus trap).
    // Arrow/Enter result navigation is scoped to the combobox input so focused buttons (e.g. Clear)
    // keep their native Enter activation.
    let keydown_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        let key = ev.key();
        if (ev.meta_key() || ev.ctrl_key()) && !ev.alt_key() && key.eq_ignore_ascii_case("k") {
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
        if key == "Tab"
            && let Some(dialog) = dialog_ref.get_untracked()
        {
            trap_dialog_tab(dialog.as_ref(), &ev);
        }
    });

    on_cleanup(move || {
        keydown_handle.remove();
        abort_active_preview();
        restore_focus_deferred(previous_focus.try_get_value().flatten());
    });

    view! {
        <ModalShell
            layer_class="modal-layer palette-layer"
            dialog_class="palette-dialog"
            scrim_label="Close quick jump"
            aria_label="Quick jump and search"
            dialog_ref=dialog_ref
            on_close=on_close
        >
                <div class="palette-input-bar">
                    <span class="palette-search-icon" aria-hidden="true">
                        <Icon name=IconName::Search size=IconSize::Sm />
                    </span>
                    <input
                        node_ref=input_ref
                        type="text"
                        role="combobox"
                        aria-expanded="true"
                        aria-autocomplete="list"
                        aria-controls=LISTBOX_ID
                        aria-activedescendant=move || active_descendant.get()
                        class="palette-input"
                        placeholder="Search or jump..."
                        aria-label="Search all spaces or jump to view"
                        autocomplete="off"
                        spellcheck="false"
                        prop:value=move || query.get()
                        on:input=move |ev| handle_input(event_target_value(&ev))
                        on:keydown=move |ev: ev::KeyboardEvent| {
                            if ev.is_composing() {
                                return;
                            }
                            let key = ev.key();
                            if key == "ArrowDown" || key == "ArrowUp" {
                                ev.prevent_default();
                                let list = entries.get_untracked();
                                if list.is_empty() {
                                    return;
                                }
                                let cur_key = active_key.get_untracked();
                                let cur_idx = cur_key
                                    .as_deref()
                                    .and_then(|k| list.iter().position(|e| e.key == k))
                                    .unwrap_or(0);
                                let next_idx = if key == "ArrowDown" {
                                    (cur_idx + 1) % list.len()
                                } else {
                                    (cur_idx + list.len() - 1) % list.len()
                                };
                                keyboard_navigating.set_value(true);
                                scroll_requested.set_value(true);
                                set_selected_key.set(Some(list[next_idx].key.clone()));
                                set_user_selected.set(true);
                            } else if key == "Enter" {
                                ev.prevent_default();
                                let list = entries.get_untracked();
                                let cur_key = active_key.get_untracked();
                                let target = cur_key
                                    .as_deref()
                                    .and_then(|k| list.iter().find(|e| e.key == k))
                                    .cloned();
                                if let Some(entry) = target {
                                    execute_entry(entry);
                                } else {
                                    let trimmed = query.get_untracked().trim().to_string();
                                    if !trimmed.is_empty() {
                                        trigger_search_all(trimmed);
                                    }
                                }
                            }
                        }
                    />
                    <Show when=move || !query.get().is_empty()>
                        <button
                            type="button"
                            class="icon-btn"
                            aria-label="Clear query"
                            on:click=move |_| {
                                clear_search_state();
                                if let Some(input) = input_ref.get_untracked() {
                                    crate::ui::try_focus(&input);
                                }
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </Show>
                    <span class="palette-esc-hint" aria-hidden="true">"Esc"</span>
                </div>

                <div
                    id=LISTBOX_ID
                    class="palette-results"
                    role="listbox"
                    aria-label="Suggestions"
                >
                    {move || {
                        let trimmed = query.get().trim().to_string();
                        if let Some(err) = search_error.get() {
                            return view! {
                                <div class="palette-status palette-status-err" role="alert">{err}</div>
                            }.into_any();
                        }
                        if !trimmed.is_empty() && searching.get() && results.get().is_empty() {
                            return view! {
                                <div class="palette-status" role="status">"Searching..."</div>
                            }.into_any();
                        }
                        if !trimmed.is_empty() && !searching.get() && results.get().is_empty() {
                            return view! {
                                <div class="palette-status" role="status" aria-live="polite">
                                    {format!("No matches for \"{trimmed}\".")}
                                </div>
                            }.into_any();
                        }
                        view! { <span class="u-hidden"></span> }.into_any()
                    }}

                    {[
                        PaletteSection::Recent,
                        PaletteSection::Results,
                        PaletteSection::Jump,
                        PaletteSection::Action,
                    ]
                    .into_iter()
                    .map(|section| {
                        let section_rows = Memo::new(move |_| {
                            rendered_rows
                                .get()
                                .into_iter()
                                .filter(|r| r.entry.section == section)
                                .collect::<Vec<_>>()
                        });
                        view! {
                            <Show when=move || !section_rows.get().is_empty()>
                                <div class="palette-section-label">{section.heading()}</div>
                                <For
                                    each=move || section_rows.get()
                                    key=|row| row.render_key.clone()
                                    children=move |row| {
                                        let row_key = row.entry.key.clone();
                                        let row_key_sel = row_key.clone();
                                        let row_key_aria = row_key.clone();
                                        let row_key_hover = row_key;
                                        let opt_id = row.option_id;
                                        let entry_click = row.entry.clone();
                                        let is_active_class = move || {
                                            active_key.get().as_deref() == Some(row_key_sel.as_str())
                                        };
                                        let is_active_aria = move || {
                                            if active_key.get().as_deref() == Some(row_key_aria.as_str()) {
                                                "true"
                                            } else {
                                                "false"
                                            }
                                        };
                                        let on_hover = move |ev: ev::MouseEvent| {
                                            let pos = (ev.client_x(), ev.client_y());
                                            if keyboard_navigating.get_value() {
                                                match last_pointer.get_value() {
                                                    None => {
                                                        last_pointer.set_value(Some(pos));
                                                        return;
                                                    }
                                                    Some(prev) if prev == pos => return,
                                                    Some(_) => keyboard_navigating.set_value(false),
                                                }
                                            }
                                            last_pointer.set_value(Some(pos));
                                            if selected_key.get_untracked().as_deref()
                                                == Some(row_key_hover.as_str())
                                                && user_selected.get_untracked()
                                            {
                                                return;
                                            }
                                            scroll_requested.set_value(false);
                                            set_selected_key.set(Some(row_key_hover.clone()));
                                            set_user_selected.set(true);
                                        };

                                        match &row.entry.kind {
                                            PaletteEntryKind::Document { doc, hit } => {
                                                let title = match hit {
                                                    Some(h) => h.label(),
                                                    None => doc.title.clone(),
                                                };
                                                let item_icon = match hit {
                                                    Some(
                                                        SearchMatch::SecretField { .. }
                                                        | SearchMatch::SecretFile { .. },
                                                    ) => {
                                                        IconName::Lock
                                                    }
                                                    Some(SearchMatch::File { .. }) => {
                                                        IconName::Paperclip
                                                    }
                                                    None if doc.is_email_document() => {
                                                        IconName::Mail
                                                    }
                                                    None => IconName::FileText,
                                                };
                                                let snippet_view = if row.entry.section == PaletteSection::Results {
                                                    if let Some(h) = hit {
                                                        let sub = match h.excerpt() {
                                                            Some(ex) => format!("{} \u{00B7} {ex}", doc.title),
                                                            None => doc.title.clone(),
                                                        };
                                                        Some(view! { <span class="palette-item-snippet">{sub}</span> }.into_any())
                                                    } else if let Some(segs) = &doc.snippet_segments && !segs.is_empty() {
                                                        let segs_owned = segs.clone();
                                                        Some(view! {
                                                            <span class="palette-item-snippet">
                                                                {segs_owned.into_iter().map(|seg| {
                                                                    if seg.highlight {
                                                                        view! { <mark class="search-hit">{seg.text}</mark> }.into_any()
                                                                    } else {
                                                                        view! { <span>{seg.text}</span> }.into_any()
                                                                    }
                                                                }).collect_view()}
                                                            </span>
                                                        }.into_any())
                                                    } else if !doc.snippet.trim().is_empty() {
                                                        let cleaned = clean_browse_snippet(&doc.snippet);
                                                        Some(view! { <span class="palette-item-snippet">{cleaned}</span> }.into_any())
                                                    } else {
                                                        None
                                                    }
                                                } else {
                                                    None
                                                };
                                                let space = doc.space.clone();
                                                let updated = format_relative_past_ts(doc.updated_at);
                                                view! {
                                                    <button
                                                        id=opt_id
                                                        type="button"
                                                        tabindex="-1"
                                                        role="option"
                                                        aria-selected=is_active_aria
                                                        class="palette-row palette-row-item"
                                                        class:palette-row-active=is_active_class
                                                        on:mouseenter=on_hover.clone()
                                                        on:mousemove=on_hover
                                                        on:click=move |_| execute_entry(entry_click.clone())
                                                    >
                                                        <span class="palette-item-main">
                                                            <span class="palette-item-title-line">
                                                                <span class="palette-row-icon" aria-hidden="true">
                                                                    <Icon name=item_icon size=IconSize::Sm />
                                                                </span>
                                                                <span class="palette-item-title">{title}</span>
                                                            </span>
                                                            {snippet_view}
                                                        </span>
                                                        <span class="palette-item-meta tabular">
                                                            <code class="palette-space">{space.into_inner()}</code>
                                                            <span class="palette-when">{updated}</span>
                                                        </span>
                                                    </button>
                                                }.into_any()
                                            }
                                            PaletteEntryKind::Nav { label, badge, route, .. } => {
                                                let label_str = label.clone();
                                                let badge_str = badge.clone();
                                                let nav_icon = match route {
                                                    ConsoleRoute::Documents { expiring: true, .. } => IconName::Clock,
                                                    ConsoleRoute::Documents { archived: true, .. } => IconName::Archive,
                                                    ConsoleRoute::Documents { space: Some(_), .. } => {
                                                        if badge.as_deref() == Some("Circle") {
                                                            IconName::Users
                                                        } else {
                                                            IconName::User
                                                        }
                                                    }
                                                    ConsoleRoute::Documents { .. } | ConsoleRoute::Document { .. } => IconName::FileText,
                                                    ConsoleRoute::Files { .. } => IconName::Paperclip,
                                                    ConsoleRoute::Feed { .. } => IconName::Mail,
                                                    ConsoleRoute::Circles { .. } => IconName::Users,
                                                    ConsoleRoute::Settings(s) => match s.tab {
                                                        SettingsTab::Agents => IconName::Shield,
                                                        SettingsTab::Secrets => IconName::Key,
                                                        SettingsTab::Sources => IconName::Mail,
                                                        SettingsTab::Account => IconName::User,
                                                    },
                                                };
                                                view! {
                                                    <button
                                                        id=opt_id
                                                        type="button"
                                                        tabindex="-1"
                                                        role="option"
                                                        aria-selected=is_active_aria
                                                        class="palette-row"
                                                        class:palette-row-active=is_active_class
                                                        on:mouseenter=on_hover.clone()
                                                        on:mousemove=on_hover
                                                        on:click=move |_| execute_entry(entry_click.clone())
                                                    >
                                                        <span class="palette-nav-left">
                                                            <span class="palette-row-icon" aria-hidden="true">
                                                                <Icon name=nav_icon size=IconSize::Sm />
                                                            </span>
                                                            <span class="palette-nav-label">{label_str}</span>
                                                        </span>
                                                        {badge_str.filter(|b| b != "Personal" && b != "Circle").map(|b| view! { <span class="palette-when tabular">{b}</span> })}
                                                    </button>
                                                }.into_any()
                                            }
                                            PaletteEntryKind::SearchAll { query } => {
                                                let label = format!("Show all results for \"{query}\"");
                                                view! {
                                                    <button
                                                        id=opt_id
                                                        type="button"
                                                        tabindex="-1"
                                                        role="option"
                                                        aria-selected=is_active_aria
                                                        class="palette-row palette-row-search-all"
                                                        class:palette-row-active=is_active_class
                                                        on:mouseenter=on_hover.clone()
                                                        on:mousemove=on_hover
                                                        on:click=move |_| execute_entry(entry_click.clone())
                                                    >
                                                        <span class="palette-nav-left">
                                                            <span class="palette-row-icon" aria-hidden="true">
                                                                <Icon name=IconName::Search size=IconSize::Sm />
                                                            </span>
                                                            <span class="palette-nav-label">{label}</span>
                                                        </span>
                                                        <span class="palette-row-icon" aria-hidden="true">
                                                            <Icon name=IconName::ArrowRight size=IconSize::Sm />
                                                        </span>
                                                    </button>
                                                }.into_any()
                                            }
                                            PaletteEntryKind::SearchEmail { query } => {
                                                let label = format!("Search Feed for \"{query}\"");
                                                view! {
                                                    <button
                                                        id=opt_id
                                                        type="button"
                                                        tabindex="-1"
                                                        role="option"
                                                        aria-selected=is_active_aria
                                                        class="palette-row palette-row-search-all"
                                                        class:palette-row-active=is_active_class
                                                        on:mouseenter=on_hover.clone()
                                                        on:mousemove=on_hover
                                                        on:click=move |_| execute_entry(entry_click.clone())
                                                    >
                                                        <span class="palette-nav-left">
                                                            <span class="palette-row-icon" aria-hidden="true">
                                                                <Icon name=IconName::Mail size=IconSize::Sm />
                                                            </span>
                                                            <span class="palette-nav-label">{label}</span>
                                                        </span>
                                                        <span class="palette-row-icon" aria-hidden="true">
                                                            <Icon name=IconName::ArrowRight size=IconSize::Sm />
                                                        </span>
                                                    </button>
                                                }.into_any()
                                            }
                                        }
                                    }
                                />
                            </Show>
                        }
                    })
                    .collect_view()}
                </div>
        </ModalShell>
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::SpaceName;
    use myctx_wire::Timestamp;
    use myctx_wire::content::{AclRole, CircleSummary, SpaceSummary};

    use super::*;

    fn sample_doc(
        title: &str,
        matches: Option<Vec<SearchMatch>>,
    ) -> anyhow::Result<ContentDocumentSummary> {
        Ok(ContentDocumentSummary {
            id: DocumentUuid::now_v7(),
            space: SpaceName::try_new("alice")?,
            title: title.to_string(),
            snippet: "Sample snippet".to_string(),
            snippet_segments: None,
            tags: vec![],
            external_key: None,
            starts_on: None,
            ends_on: None,
            days_left: None,
            version: 1,
            updated_at: Timestamp::UNIX_EPOCH,
            archived_at: None,
            file_count: 0,
            has_secret: false,
            my_access: AclRole::Owner,
            score: None,
            matches,
            match_type: None,
        })
    }

    fn sample_overview() -> anyhow::Result<ContentOverviewResponse> {
        Ok(ContentOverviewResponse {
            allowed_spaces: vec![SpaceName::try_new("alice")?, SpaceName::try_new("family")?],
            can_access_vault: true,
            total_documents: 3,
            email_count: 1,
            archived_count: 2,
            expiring_soon_count: 1,
            circles: vec![CircleSummary {
                circle: myctx_types::CircleName::try_new("family")?,
                role: AclRole::Owner,
                auto_co_own: false,
                description: "Shared".to_string(),
                member_count: 2,
                document_count: 1,
            }],
            spaces: vec![
                SpaceSummary {
                    space: SpaceName::try_new("alice")?,
                    document_count: 2,
                    latest_updated_at: None,
                },
                SpaceSummary {
                    space: SpaceName::try_new("family")?,
                    document_count: 1,
                    latest_updated_at: None,
                },
            ],
            tags: vec![],
        })
    }

    #[test]
    fn empty_query_shows_recent_documents_and_jump_targets() -> anyhow::Result<()> {
        let ov = sample_overview()?;
        let recent = vec![sample_doc("Home insurance", None)?];
        let entries = build_palette_entries("", Some(&ov), &recent, &[], true, true, true);

        assert_eq!(entries[0].section, PaletteSection::Recent);
        assert!(entries.iter().any(|e| e.key == "nav:files"));
        assert!(entries.iter().any(|e| e.key == "nav:secrets"));
        assert!(entries.iter().any(|e| e.key == "nav:expiring"));
        assert!(entries.iter().any(|e| e.key == "nav:archived"));
        assert!(entries.iter().any(|e| e.key == "nav:feed"));
        assert!(entries.iter().any(|e| e.key == "nav:space:family"));
        assert!(entries.iter().any(|e| e.key == "nav:sources"));
        Ok(())
    }

    #[test]
    fn non_empty_query_expands_search_matches_and_actions() -> anyhow::Result<()> {
        let ov = sample_overview()?;
        let file_id = myctx_types::FileUuid::now_v7();
        let res = vec![sample_doc(
            "Router",
            Some(vec![
                SearchMatch::SecretField {
                    key: "wifi_pass".to_string(),
                },
                SearchMatch::File {
                    file_id,
                    filename: "manual.pdf".to_string(),
                    page: Some(3),
                    excerpt: None,
                },
            ]),
        )?];
        let entries = build_palette_entries("wifi", Some(&ov), &[], &res, true, false, true);

        let result_count = entries
            .iter()
            .filter(|e| e.section == PaletteSection::Results)
            .count();
        // 1 document row + 2 match rows
        assert_eq!(result_count, 3);
        assert!(
            entries.iter().any(
                |e| matches!(&e.kind, PaletteEntryKind::SearchAll { query } if query == "wifi")
            )
        );
        assert!(entries.iter().any(
            |e| matches!(&e.kind, PaletteEntryKind::SearchEmail { query } if query == "wifi")
        ));
        Ok(())
    }

    #[test]
    fn hides_files_nav_when_vault_disabled() -> anyhow::Result<()> {
        let mut ov = sample_overview()?;
        ov.can_access_vault = false;
        let entries = build_palette_entries("", Some(&ov), &[], &[], false, false, false);
        assert!(!entries.iter().any(|e| e.key == "nav:files"));
        assert!(!entries.iter().any(|e| e.key == "nav:secrets"));
        assert!(!entries.iter().any(|e| e.key == "nav:feed"));
        assert!(!entries.iter().any(|e| e.key == "nav:sources"));
        Ok(())
    }

    #[test]
    fn preserves_explicit_selection_when_live_results_arrive() -> anyhow::Result<()> {
        let ov = sample_overview()?;
        let res = vec![sample_doc("Boiler manual", None)?];
        let before = build_palette_entries("boiler", Some(&ov), &[], &[], false, false, false);
        let after = build_palette_entries("boiler", Some(&ov), &[], &res, false, false, false);
        let search_all_key = "search-all:boiler";
        assert_eq!(before[0].key, search_all_key);

        // User did not explicitly pick an entry -> incoming result becomes active.
        assert_eq!(
            resolve_active_key(&after, Some(search_all_key), false).as_deref(),
            Some(after[0].key.as_str())
        );
        // User explicitly navigated to Show all -> selection stays on Show all.
        assert_eq!(
            resolve_active_key(&after, Some(search_all_key), true).as_deref(),
            Some(search_all_key)
        );
        Ok(())
    }
}
