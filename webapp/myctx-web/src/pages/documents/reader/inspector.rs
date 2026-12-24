use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_text::email::ParsedEmailBody;
use myctx_text::markdown::{HeadingEntry, parse_markdown_with};
use myctx_types::{SecretFieldId, SpaceName};
use myctx_ui::{
    AliveGuard, GenCounter, Icon, IconName, IconSize, PreviewTarget, capture_active_element,
    consume_spa_click, format_bytes, format_relative_past, format_short_date_with_year,
    restore_focus_deferred, trap_dialog_tab, try_focus,
};
use myctx_wire::agents::ApprovalDecision;
use myctx_wire::content::ContentDocumentDetailResponse;
use uuid::Uuid;

use super::model::{
    DocPanel, build_heading_ancestors, default_inspector_open, load_initial_inspector_open,
    save_inspector_open_pref, source_prefix_from_external_key,
};
use crate::routes::{ConsoleRoute, SettingsRoute};

#[derive(Clone, Copy)]
pub(super) struct InspectorState {
    pub inspector_open: ReadSignal<bool>,
    pub set_inspector_open: WriteSignal<bool>,
    pub is_wide_inspector: ReadSignal<bool>,
    pub inspector_links: ReadSignal<Vec<(Uuid, String, String)>>,
    pub set_links_reload_nonce: WriteSignal<u64>,
    pub inspector_shared_agents: ReadSignal<Vec<(SecretFieldId, String, String)>>,
}

impl InspectorState {
    pub(super) fn new(
        api_store: StoredValue<ConsoleApi>,
        alive: AliveGuard,
        doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
        secrets_enabled: bool,
        on_auth_err: Callback<ApiClientError>,
    ) -> Self {
        let (inspector_open, set_inspector_open) = signal(load_initial_inspector_open());
        let (is_wide_inspector, set_is_wide_inspector) = signal(default_inspector_open());

        let inspector_resize_handle = window_event_listener(ev::resize, move |_| {
            let wide = default_inspector_open();
            let was_wide = is_wide_inspector.get_untracked();
            set_is_wide_inspector.set(wide);
            if was_wide && !wide {
                set_inspector_open.set(false);
            }
        });
        on_cleanup(move || inspector_resize_handle.remove());

        let (inspector_links, set_inspector_links) = signal(Vec::<(Uuid, String, String)>::new());
        let (links_reload_nonce, set_links_reload_nonce) = signal(0u64);
        let (inspector_shared_agents, set_inspector_shared_agents) =
            signal(Vec::<(SecretFieldId, String, String)>::new());
        let relations_gen = GenCounter::new();
        let approvals_gen = GenCounter::new();

        Effect::new(move || {
            let _ = links_reload_nonce.get();
            let loaded = doc_state.get().and_then(Result::ok);
            let Some(doc) = loaded else {
                relations_gen.bump();
                approvals_gen.bump();
                return;
            };
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let doc_id = doc.id;
            let has_sec = doc.has_secret && secrets_enabled;
            if let Some((rel_gen, rel_arc)) = relations_gen.next_token() {
                let client_rel = client.clone();
                let alive_rel = alive_tok.clone();
                spawn_local(async move {
                    let res = client_rel.document_relations(doc_id).await;
                    if !alive_rel.load(Ordering::Acquire)
                        || rel_arc.load(Ordering::Acquire) != rel_gen
                    {
                        return;
                    }
                    match res {
                        Ok(rel) => {
                            let mut rows: Vec<(Uuid, String, String)> = Vec::new();
                            let mut seen = BTreeSet::<Uuid>::new();
                            rel.links.into_iter().for_each(|l| {
                                if seen.insert(l.document.id) {
                                    let sub = format!(
                                        "{} \u{00B7} {}",
                                        l.relation.replace('_', " "),
                                        l.document.space
                                    );
                                    rows.push((l.document.id, l.document.title, sub));
                                }
                            });
                            rel.related.into_iter().for_each(|r| {
                                if seen.insert(r.id) {
                                    let sub = format!(
                                        "{} \u{00B7} {}",
                                        r.relation_kind.replace('_', " "),
                                        r.space
                                    );
                                    rows.push((r.id, r.title, sub));
                                }
                            });
                            let _ = set_inspector_links.try_set(rows);
                        }
                        Err(err) if err.requires_auth_redirect() => {
                            let _ = on_auth_err.try_run(err);
                        }
                        Err(_) => {}
                    }
                });
            }
            if has_sec {
                if let Some((app_gen, app_arc)) = approvals_gen.next_token() {
                    spawn_local(async move {
                        let res = client.secret_approvals(Some(doc_id)).await;
                        if !alive_tok.load(Ordering::Acquire)
                            || app_arc.load(Ordering::Acquire) != app_gen
                        {
                            return;
                        }
                        match res {
                            Ok(approvals) => {
                                let mut chips: Vec<(SecretFieldId, String, String)> = Vec::new();
                                approvals.into_iter().for_each(|a| {
                                    if a.document_id == doc_id
                                        && a.file_id.is_none()
                                        && matches!(
                                            a.decision,
                                            ApprovalDecision::Always | ApprovalDecision::Once
                                        )
                                    {
                                        let agent = a
                                            .custom_name
                                            .as_deref()
                                            .filter(|s| !s.trim().is_empty())
                                            .or_else(|| {
                                                a.default_name
                                                    .as_deref()
                                                    .filter(|s| !s.trim().is_empty())
                                            })
                                            .unwrap_or(&a.client_id)
                                            .to_string();
                                        if !chips
                                            .iter()
                                            .any(|(_, k, ag)| k == &a.key && ag == &agent)
                                        {
                                            chips.push((a.field_id, a.key, agent));
                                        }
                                    }
                                });
                                let _ = set_inspector_shared_agents.try_set(chips);
                            }
                            Err(err) if err.requires_auth_redirect() => {
                                let _ = on_auth_err.try_run(err);
                            }
                            Err(_) => {}
                        }
                    });
                }
            } else {
                approvals_gen.bump();
                set_inspector_shared_agents.set(Vec::new());
            }
        });

        Self {
            inspector_open,
            set_inspector_open,
            is_wide_inspector,
            inspector_links,
            set_links_reload_nonce,
            inspector_shared_agents,
        }
    }

    pub(super) fn toggle(self) {
        let next = !self.inspector_open.get_untracked();
        self.set_inspector_open.set(next);
        if self.is_wide_inspector.get_untracked() {
            save_inspector_open_pref(next);
        }
    }
}

fn has_other_blocking_dialog(self_el: &web_sys::Element) -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| {
            d.query_selector_all("[role=\"dialog\"][aria-modal=\"true\"]")
                .ok()
        })
        .is_some_and(|list| {
            let self_node: &web_sys::Node = self_el.as_ref();
            (0..list.length()).any(|idx| {
                list.item(idx)
                    .is_some_and(|node| !node.is_same_node(Some(self_node)))
            })
        })
}

#[component]
pub(super) fn ReaderInspector(
    id: Uuid,
    inspector: InspectorState,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    active_panel: ReadSignal<DocPanel>,
    parsed_email: Memo<Option<ParsedEmailBody>>,
    display_body: Signal<String>,
    collapsed_sections: ReadSignal<BTreeSet<String>>,
    set_collapsed_sections: WriteSignal<BTreeSet<String>>,
    can_access_vault: Signal<bool>,
    on_open_panel: Callback<DocPanel>,
    on_preview: Callback<PreviewTarget>,
    on_open_related_doc: Option<Callback<(Uuid, Uuid, String)>>,
    on_back: Callback<Option<SpaceName>>,
    on_navigate: Callback<ConsoleRoute>,
) -> impl IntoView {
    let toc_headings = Memo::new(move |_| -> Vec<HeadingEntry> {
        let body = display_body.get();
        parse_markdown_with(&body, Some(ConsoleRoute::canonicalize_search))
            .headings
            .into_iter()
            .filter(|h| h.level <= 3)
            .collect()
    });

    let toc_ancestors = Memo::new(move |_| build_heading_ancestors(&toc_headings.get()));

    let collapsible_heading_ids = Memo::new(move |_| -> Vec<String> {
        toc_headings
            .get()
            .into_iter()
            .filter(|h| h.level == 2 || h.level == 3)
            .map(|h| h.id)
            .collect()
    });

    let format_iso_date = |iso: &str| -> String { format_short_date_with_year(iso, None) };

    let drawer_alive = AliveGuard::new();
    let drawer_ref = NodeRef::<leptos::html::Aside>::new();
    let close_btn_ref = NodeRef::<leptos::html::Button>::new();
    let drawer_was_open = StoredValue::new(false);
    let previous_focus = StoredValue::new_local(Option::<web_sys::HtmlElement>::None);

    Effect::new(move || {
        let open = inspector.inspector_open.get() && !inspector.is_wide_inspector.get();
        let prev = drawer_was_open.get_value();
        drawer_was_open.set_value(open);
        if open && !prev {
            let _ = previous_focus.try_set_value(capture_active_element());
            let alive_tok = drawer_alive.token();
            request_animation_frame(move || {
                if alive_tok
                    .as_ref()
                    .is_some_and(|t| t.load(Ordering::Acquire))
                    && inspector
                        .inspector_open
                        .try_get_untracked()
                        .unwrap_or(false)
                    && !inspector
                        .is_wide_inspector
                        .try_get_untracked()
                        .unwrap_or(true)
                    && let Some(btn) = close_btn_ref.get_untracked()
                {
                    try_focus(&btn);
                }
            });
        } else if !open && prev {
            let mut prev_el = None;
            let _ = previous_focus.try_update_value(|slot| {
                prev_el = slot.take();
            });
            restore_focus_deferred(prev_el);
        }
    });

    let drawer_keydown_handle =
        window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
            if ev.default_prevented()
                || !inspector
                    .inspector_open
                    .try_get_untracked()
                    .unwrap_or(false)
                || inspector
                    .is_wide_inspector
                    .try_get_untracked()
                    .unwrap_or(true)
            {
                return;
            }
            let Some(aside) = drawer_ref.get_untracked() else {
                return;
            };
            if has_other_blocking_dialog(aside.as_ref()) {
                return;
            }
            let key = ev.key();
            if key == "Tab" {
                trap_dialog_tab(aside.as_ref(), &ev);
            } else if key == "Escape" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key() {
                ev.prevent_default();
                ev.stop_propagation();
                inspector.set_inspector_open.set(false);
            }
        });
    on_cleanup(move || drawer_keydown_handle.remove());

    view! {
        <Show when=move || inspector.inspector_open.get()>
            <div class=move || if inspector.is_wide_inspector.get() { "u-contents" } else { "inspector-drawer-layer" }>
                <Show when=move || !inspector.is_wide_inspector.get()>
                    <button
                        type="button"
                        class="scrim"
                        tabindex="-1"
                        aria-label="Close details inspector"
                        on:click=move |_| inspector.set_inspector_open.set(false)
                    ></button>
                </Show>
                <aside
                    node_ref=drawer_ref
                    class=move || {
                        if inspector.is_wide_inspector.get() {
                            "reader-inspector"
                        } else {
                            "reader-inspector reader-inspector-drawer"
                        }
                    }
                    role=move || (!inspector.is_wide_inspector.get()).then_some("dialog")
                    aria-modal=move || (!inspector.is_wide_inspector.get()).then_some("true")
                    aria-label="Document details"
                >
                    <Show when=move || !inspector.is_wide_inspector.get()>
                        <div class="inspector-drawer-head">
                            <span class="inspector-drawer-title">"Details"</span>
                            <button
                                node_ref=close_btn_ref
                                type="button"
                                class="icon-btn"
                                aria-label="Close details"
                                on:click=move |_| inspector.set_inspector_open.set(false)
                            >
                                <Icon name=IconName::Close size=IconSize::Sm />
                            </button>
                        </div>
                    </Show>
                    <div class="inspector-scroll">
                        <Show when=move || {
                            active_panel.get() == DocPanel::Reader && toc_headings.get().len() >= 2
                        }>
                            <section class="insp-section" aria-label="On this page">
                                <div class="insp-head">
                                    <span class="insp-label">"On this page"</span>
                                    <Show when=move || { collapsible_heading_ids.get().len() >= 3 }>
                                        <button
                                            type="button"
                                            class="insp-action-btn"
                                            on:click=move |_| {
                                                let all = collapsible_heading_ids.get_untracked();
                                                let cur = collapsed_sections.get_untracked();
                                                let all_collapsed = all.iter().all(|hid| cur.contains(hid));
                                                if all_collapsed {
                                                    set_collapsed_sections.set(BTreeSet::new());
                                                } else {
                                                    set_collapsed_sections.set(all.into_iter().collect());
                                                }
                                            }
                                        >
                                            {move || {
                                                let all = collapsible_heading_ids.get();
                                                let cur = collapsed_sections.get();
                                                if !all.is_empty() && all.iter().all(|hid| cur.contains(hid)) {
                                                    "Expand all"
                                                } else {
                                                    "Collapse all"
                                                }
                                            }}
                                        </button>
                                    </Show>
                                </div>
                                <nav class="insp-toc-list">
                                    {move || toc_headings
                                        .get()
                                        .into_iter()
                                        .map(|h| {
                                            let hid = h.id;
                                            let cls = format!("insp-toc-link toc-level-{}", h.level);
                                            view! {
                                                <button
                                                    type="button"
                                                    class=cls
                                                    on:click=move |_| {
                                                        let ancestors = toc_ancestors.get_untracked();
                                                        set_collapsed_sections.update(|set| {
                                                            if let Some(chain) = ancestors.get(&hid) {
                                                                chain.iter().for_each(|anc| {
                                                                    set.remove(anc);
                                                                });
                                                            } else {
                                                                set.remove(&hid);
                                                            }
                                                        });
                                                        if let Some(el) = web_sys::window()
                                                            .and_then(|w| w.document())
                                                            .and_then(|d| d.get_element_by_id(&hid))
                                                        {
                                                            el.scroll_into_view();
                                                        }
                                                    }
                                                >
                                                    {h.text}
                                                </button>
                                            }
                                        })
                                        .collect_view()}
                                </nav>
                            </section>
                        </Show>

                        {move || doc_state.get().and_then(Result::ok).map(|doc| {
                            let can_upload_insp = matches!(doc.my_access.as_str(), "owner" | "write")
                                && doc.archived_at.is_none()
                                && can_access_vault.get();
                            let file_count = doc.files.len();
                            let files_preview = doc.files.clone();
                            let space_str = doc.space.clone();
                            let space_for_nav = SpaceName::try_new(doc.space.clone()).ok();
                            let ver_str = format!("v{}", doc.version);
                            let updated_rel = format_relative_past(Some(&doc.updated_at), &doc.updated_at);
                            let date_range = match (&doc.starts_on, &doc.ends_on) {
                                (Some(s), Some(e)) if s == e => Some(format_iso_date(s)),
                                (Some(s), Some(e)) => Some(format!("{} - {}", format_iso_date(s), format_iso_date(e))),
                                (None, Some(e)) => Some(format_iso_date(e)),
                                (Some(s), None) => Some(format!("Starts {}", format_iso_date(s))),
                                (None, None) => None,
                            };
                            let exp_info: Option<(String, &'static str)> = match doc.days_left {
                                Some(d) if d < 0 => Some(("Expired".to_string(), "exp-cue exp-cue-danger")),
                                Some(0) => Some(("Expires today".to_string(), "exp-cue exp-cue-warn")),
                                Some(d) if d <= 30 => Some((format!("Expires in {d}d"), "exp-cue exp-cue-warn")),
                                Some(d) if d <= 90 => Some((format!("Expires in {d}d"), "exp-cue")),
                                _ => None,
                            };
                            let exp_key = if exp_info.is_some() { "Expires" } else { "Dates" };
                            let initials: Vec<String> = doc
                                .members
                                .iter()
                                .take(4)
                                .map(|m| {
                                    m.member
                                        .trim()
                                        .chars()
                                        .next()
                                        .map(|c| c.to_uppercase().to_string())
                                        .unwrap_or_else(|| "?".to_string())
                                })
                                .collect();
                            let people_n = doc.members.len();
                            let circle_n = doc.circles.len();
                            let owners = doc.members.iter().filter(|m| m.role == "owner").count();
                            let access_label = if circle_n == 0 && people_n <= 1 {
                                "Private".to_string()
                            } else {
                                let mut parts = Vec::new();
                                if owners > 1 {
                                    parts.push(format!("Joint ({owners} owners)"));
                                } else if people_n > 1 {
                                    parts.push(format!("{people_n} people"));
                                }
                                if circle_n > 0 {
                                    parts.push(format!(
                                        "{circle_n} {}",
                                        if circle_n == 1 { "circle" } else { "circles" }
                                    ));
                                }
                                if parts.is_empty() {
                                    "Shared".to_string()
                                } else {
                                    parts.join(" \u{00B7} ")
                                }
                            };
                            let access_btn_lbl = if doc.my_access == "owner" && doc.archived_at.is_none() {
                                "Manage"
                            } else {
                                "View"
                            };
                            let links_btn_lbl = if doc.my_access != "read" && doc.archived_at.is_none() {
                                "Manage"
                            } else {
                                "View all"
                            };
                            let tags_list = doc.tags.clone();
                            let ext_key = doc.external_key.clone();
                            let src_prefix = ext_key
                                .as_deref()
                                .and_then(source_prefix_from_external_key);
                            view! {
                                <>
                                    {(file_count > 0).then(|| view! {
                                        <section class="insp-section" aria-label="Attached files">
                                            <div class="insp-head">
                                                <span class="insp-label tabular">{format!("Files \u{00B7} {file_count}")}</span>
                                                <div class="insp-head-actions">
                                                    {can_upload_insp.then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="insp-action-btn"
                                                            on:click=move |_| {
                                                                let _ = on_open_panel.try_run(DocPanel::Files);
                                                            }
                                                        >
                                                            "+ Upload"
                                                        </button>
                                                    })}
                                                </div>
                                            </div>
                                            <div class="insp-file-list">
                                                {files_preview
                                                    .into_iter()
                                                    .take(5)
                                                    .map(|f| {
                                                        let fname = if f.is_secret {
                                                            format!("Secret \u{00B7} {}", f.filename)
                                                        } else {
                                                            f.filename.clone()
                                                        };
                                                        let fname_title = fname.clone();
                                                        let sz = f.size_bytes.map(format_bytes);
                                                        let is_img = f.mime_type.starts_with("image/");
                                                        let can_prev = f.downloadable && f.preview_kind.is_some();
                                                        let f_prev = f;
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="insp-file-row"
                                                                title=fname_title
                                                                on:click=move |_| {
                                                                    if can_prev {
                                                                        let _ = on_preview.try_run(PreviewTarget::new(f_prev.clone(), None));
                                                                    } else {
                                                                        let _ = on_open_panel.try_run(DocPanel::Files);
                                                                    }
                                                                }
                                                            >
                                                                <span class="insp-file-left">
                                                                    <span class="insp-file-icon" aria-hidden="true">
                                                                        <Icon name=if is_img { IconName::Image } else { IconName::FileText } size=IconSize::Sm />
                                                                    </span>
                                                                    <span class="insp-file-name">{fname}</span>
                                                                </span>
                                                                {sz.map(|s| view! { <span class="insp-file-size tabular">{s}</span> })}
                                                            </button>
                                                        }
                                                    })
                                                    .collect_view()}
                                                {(file_count > 5).then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="insp-more-btn"
                                                        on:click=move |_| {
                                                            let _ = on_open_panel.try_run(DocPanel::Files);
                                                        }
                                                    >
                                                        {format!("View all {file_count} files")}
                                                    </button>
                                                })}
                                            </div>
                                        </section>
                                    })}

                                    <section class="insp-section" aria-label="Document properties">
                                        <div class="insp-head">
                                            <span class="insp-label">"Details"</span>
                                        </div>
                                        <div class="insp-prop-list">
                                            <div class="insp-prop-row">
                                                <span class="insp-prop-key">"Space"</span>
                                                <span class="insp-prop-val">
                                                    <button
                                                        type="button"
                                                        class="space-chip space-chip-btn"
                                                        on:click=move |_| {
                                                            let _ = on_back.try_run(space_for_nav.clone());
                                                        }
                                                    >
                                                        <code>{space_str}</code>
                                                    </button>
                                                </span>
                                            </div>
                                            {(date_range.is_some() || exp_info.is_some()).then(|| view! {
                                                <div class="insp-prop-row">
                                                    <span class="insp-prop-key">{exp_key}</span>
                                                    <span class="insp-prop-val insp-prop-val-stack tabular">
                                                        {date_range.map(|r| view! { <span>{r}</span> })}
                                                        {exp_info.map(|(lbl, cls)| view! { <span class=cls>{lbl}</span> })}
                                                    </span>
                                                </div>
                                            })}
                                            <div class="insp-prop-row">
                                                <span class="insp-prop-key">"Updated"</span>
                                                <span class="insp-prop-val insp-prop-muted tabular" title=doc.updated_at>{updated_rel}</span>
                                            </div>
                                            <div class="insp-prop-row">
                                                <span class="insp-prop-key">"Version"</span>
                                                <span class="insp-prop-val tabular">
                                                    <span class="insp-prop-muted">{ver_str}</span>
                                                    <button
                                                        type="button"
                                                        class="insp-action-btn"
                                                        on:click=move |_| {
                                                            let _ = on_open_panel.try_run(DocPanel::History);
                                                        }
                                                    >
                                                        "History"
                                                    </button>
                                                </span>
                                            </div>
                                            {ext_key.map(|ek| {
                                                let is_email_key = ek.starts_with("email:");
                                                let pfx_opt = is_email_key.then(|| src_prefix.clone()).flatten();
                                                let prop_key = if pfx_opt.is_some() { "Source" } else { "Item key" };
                                                view! {
                                                    <div class="insp-prop-row">
                                                        <span class="insp-prop-key">{prop_key}</span>
                                                        <span class="insp-prop-val">
                                                            {match pfx_opt {
                                                                Some(pfx) => view! {
                                                                    <button
                                                                        type="button"
                                                                        class="provenance-link"
                                                                        on:click=move |_| {
                                                                            let _ = on_navigate.try_run(ConsoleRoute::Documents {
                                                                                space: None,
                                                                                query: None,
                                                                                tags: Vec::new(),
                                                                                origin: None,
                                                                                source_prefix: Some(pfx.clone()),
                                                                                sort: None,
                                                                                expiring: false,
                                                                                archived: false,
                                                                            });
                                                                        }
                                                                    >
                                                                        <Icon name=IconName::Mail size=IconSize::Sm />
                                                                        <span>"Synced email"</span>
                                                                    </button>
                                                                }
                                                                .into_any(),
                                                                None => view! { <code class="insp-mono-key">{ek}</code> }.into_any(),
                                                            }}
                                                        </span>
                                                    </div>
                                                }
                                            })}
                                        </div>
                                        {(!tags_list.is_empty()).then(|| view! {
                                            <div class="insp-tag-list">
                                                {tags_list
                                                    .into_iter()
                                                    .map(|tag| {
                                                        let t_click = tag.clone();
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="reader-tag-token"
                                                                on:click=move |_| {
                                                                    let _ = on_navigate.try_run(ConsoleRoute::Documents {
                                                                        space: None,
                                                                        query: None,
                                                                        tags: vec![t_click.clone()],
                                                                        origin: None,
                                                                        source_prefix: None,
                                                                        sort: None,
                                                                        expiring: false,
                                                                        archived: false,
                                                                    });
                                                                }
                                                            >
                                                                {format!("#{tag}")}
                                                            </button>
                                                        }
                                                    })
                                                    .collect_view()}
                                            </div>
                                        })}
                                    </section>

                                    <section class="insp-section" aria-label="Document access">
                                        <div class="insp-head">
                                            <span class="insp-label">"Access"</span>
                                            <button
                                                type="button"
                                                class="insp-action-btn"
                                                class:insp-action-btn-active=move || active_panel.get() == DocPanel::Access
                                                on:click=move |_| {
                                                    let _ = on_open_panel.try_run(DocPanel::Access);
                                                }
                                            >
                                                {access_btn_lbl}
                                            </button>
                                        </div>
                                        <div class="insp-access-row">
                                            {(!initials.is_empty()).then(|| view! {
                                                <span class="insp-avatar-stack" aria-hidden="true">
                                                    {initials
                                                        .into_iter()
                                                        .map(|ch| view! { <span class="insp-avatar-dot">{ch}</span> })
                                                        .collect_view()}
                                                </span>
                                            })}
                                            <span class="insp-access-label">{access_label}</span>
                                        </div>
                                        {move || {
                                            let chips = inspector.inspector_shared_agents.get();
                                            (!chips.is_empty()).then(|| view! {
                                                <div class="shared-fields">
                                                    <span>"Your agents with access"</span>
                                                    {chips
                                                        .into_iter()
                                                        .map(|(fid, k, ag)| {
                                                            let href = format!("/?tab=secrets&field={}", fid.as_str());
                                                            view! {
                                                                <a
                                                                    class="shared"
                                                                    href=href
                                                                    on:click=move |ev: ev::MouseEvent| {
                                                                        if !consume_spa_click(&ev) {
                                                                            return;
                                                                        }
                                                                        let _ = on_navigate.try_run(
                                                                            ConsoleRoute::Settings(
                                                                                SettingsRoute::secrets(Some(fid.clone()), None),
                                                                            ),
                                                                        );
                                                                    }
                                                                >
                                                                    {format!("{k} \u{00B7} {ag}")}
                                                                </a>
                                                            }
                                                        })
                                                        .collect_view()}
                                                </div>
                                            })
                                        }}
                                    </section>

                                    {move || {
                                        let links = inspector.inspector_links.get();
                                        let n = links.len();
                                        (n > 0).then(|| view! {
                                            <section class="insp-section" aria-label="Linked documents">
                                                <div class="insp-head">
                                                    <span class="insp-label tabular">{format!("Links \u{00B7} {n}")}</span>
                                                    <button
                                                        type="button"
                                                        class="insp-action-btn"
                                                        class:insp-action-btn-active=move || active_panel.get() == DocPanel::Relations
                                                        on:click=move |_| {
                                                            let _ = on_open_panel.try_run(DocPanel::Relations);
                                                        }
                                                    >
                                                        {links_btn_lbl}
                                                    </button>
                                                </div>
                                                <div class="insp-link-list">
                                                    {links
                                                        .into_iter()
                                                        .take(5)
                                                        .map(|(tid, title, sub)| view! {
                                                            <button
                                                                type="button"
                                                                class="insp-link-row"
                                                                on:click=move |_| {
                                                                    if let Some(cb) = on_open_related_doc {
                                                                        let cur_title = doc_state
                                                                            .get_untracked()
                                                                            .and_then(Result::ok)
                                                                            .map(|d| d.title)
                                                                            .unwrap_or_else(|| "Document".to_string());
                                                                        let _ = cb.try_run((id, tid, cur_title));
                                                                    } else {
                                                                        let _ = on_navigate.try_run(ConsoleRoute::document(tid));
                                                                    }
                                                                }
                                                            >
                                                                <span class="insp-link-title">{title}</span>
                                                                <span class="insp-link-sub">{sub}</span>
                                                            </button>
                                                        })
                                                        .collect_view()}
                                                </div>
                                            </section>
                                        })
                                    }}

                                    {move || {
                                        let env = parsed_email.get().and_then(|p| p.envelope)?;
                                        let has_any = env.to.is_some()
                                            || env.cc.is_some()
                                            || env.source.is_some()
                                            || env.folder.is_some()
                                            || env.account.is_some()
                                            || env.reply_to.is_some()
                                            || env.message_id.is_some();
                                        has_any.then(|| view! {
                                            <section class="insp-section" aria-label="Email headers">
                                                <details class="insp-email-details">
                                                    <summary class="insp-email-summary">
                                                        <span class="insp-label">"Email headers"</span>
                                                        <span class="disclosure-chevron"><Icon name=IconName::Chevron size=IconSize::Sm /></span>
                                                    </summary>
                                                    <div class="insp-email-grid">
                                                        {env.to.map(|v| view! {
                                                            <div class="insp-email-row">
                                                                <span class="insp-prop-key">"To"</span>
                                                                <span class="insp-prop-muted mono-wrap">{v}</span>
                                                            </div>
                                                        })}
                                                        {env.cc.map(|v| view! {
                                                            <div class="insp-email-row">
                                                                <span class="insp-prop-key">"Cc"</span>
                                                                <span class="insp-prop-muted mono-wrap">{v}</span>
                                                            </div>
                                                        })}
                                                        {env.source.map(|v| view! {
                                                            <div class="insp-email-row">
                                                                <span class="insp-prop-key">"Source"</span>
                                                                <span class="insp-prop-muted">{v}</span>
                                                            </div>
                                                        })}
                                                        {env.folder.map(|v| view! {
                                                            <div class="insp-email-row">
                                                                <span class="insp-prop-key">"Folder"</span>
                                                                <code class="insp-mono-key">{v}</code>
                                                            </div>
                                                        })}
                                                        {env.account.map(|v| view! {
                                                            <div class="insp-email-row">
                                                                <span class="insp-prop-key">"Account"</span>
                                                                <code class="insp-mono-key">{v}</code>
                                                            </div>
                                                        })}
                                                        {env.reply_to.map(|v| view! {
                                                            <div class="insp-email-row">
                                                                <span class="insp-prop-key">"Reply-To"</span>
                                                                <span class="insp-prop-muted mono-wrap">{v}</span>
                                                            </div>
                                                        })}
                                                        {env.message_id.map(|v| view! {
                                                            <div class="insp-email-row">
                                                                <span class="insp-prop-key">"Msg-ID"</span>
                                                                <code class="insp-mono-key mono-wrap">{v}</code>
                                                            </div>
                                                        })}
                                                    </div>
                                                </details>
                                            </section>
                                        })
                                    }}
                                </>
                            }
                        })}
                    </div>
                </aside>
            </div>
        </Show>
    }
}
