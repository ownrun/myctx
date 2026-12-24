use leptos::prelude::*;
use myctx_ui::{DestSplitButton, FlashError, Icon, IconName, IconSize, LoadingBox};
use myctx_wire::sources::{EmailImportStatusWire, SourceKindWire};

use super::model::{MAX_THREAD_IMPORT_MESSAGES, hit_key, is_email_chain};
use super::previews::{
    EmailThreadPreviewBody, FeedCustomizeForm, PaperlessPreviewBody, SingleEmailPreviewBody,
};
use super::state::FeedState;
use crate::components::{ResolvedShellTopbar, SidebarExpandButton, TopbarSearchButton};

#[component]
pub(super) fn FeedReaderPane(state: FeedState, shell: ResolvedShellTopbar) -> impl IntoView {
    let is_desktop_rail = shell.is_desktop_rail;
    let show_rail_expand = shell.show_rail_expand;
    let on_expand_rail = shell.on_expand_rail;
    let on_open_palette = shell.on_open_palette;

    view! {
        <section
            class=move || {
                if state.is_focused_reader.get() {
                    "u-contents"
                } else if !state.is_split_active.get() && state.selected_key.get().is_none() {
                    "feed-split-preview feed-pane-hidden"
                } else {
                    "feed-split-preview"
                }
            }
            aria-label="Email preview"
        >
            {move || {
                let Some(hit) = state.selected_hit.get() else {
                    return view! {
                        <div class="feed-split-preview-empty">
                            <p class="hint">
                                {if state.loading.get() {
                                    "Loading live mailboxes..."
                                } else {
                                    "Select an email from the list to read and import."
                                }}
                            </p>
                        </div>
                    }
                    .into_any();
                };
                let is_paperless = hit.kind == SourceKindWire::Paperless;
                let is_chain = is_email_chain(&hit);
                let total_chain_msgs = hit.thread_messages.len();
                let status = hit.import_status;
                let is_already_saved = matches!(
                    status,
                    EmailImportStatusWire::Imported | EmailImportStatusWire::Archived
                );
                let existing_doc = hit.existing_document_id;
                let existing_space = hit.existing_space.clone();
                let cur_k = hit_key(&hit);
                let hit_for_import = hit.clone();
                let hit_for_dismiss = hit.clone();
                let hit_for_restore = hit.clone();
                let hit_for_retry = hit.clone();
                let hit_subject = if hit.subject.trim().is_empty() {
                    "(No subject)".to_string()
                } else {
                    hit.subject.clone()
                };
                let hit_source_name = hit.source_name.clone();
                let hit_date_fallback = hit.date.clone();
                let feed_heading_label = if state
                    .sources
                    .get_untracked()
                    .iter()
                    .any(|s| s.kind.eq_ignore_ascii_case("paperless"))
                {
                    "Feed"
                } else {
                    "Email Feed"
                };

                let render_reader_nav = {
                    let cur_k_nav = cur_k;
                    move || {
                        let rows_now = state.visible_messages.get();
                        let pos = rows_now.iter().position(|m| hit_key(m) == cur_k_nav);
                        let total_visible = rows_now.len();
                        let prev_hit = pos
                            .and_then(|i| i.checked_sub(1))
                            .and_then(|i| rows_now.get(i))
                            .cloned();
                        let next_hit = pos.and_then(|i| rows_now.get(i + 1)).cloned();
                        view! {
                            <div class="feed-reader-nav">
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Previous email (k)"
                                    title="Previous email (k)"
                                    disabled=prev_hit.is_none()
                                    on:click=move |_| {
                                        if let Some(h) = prev_hit.clone() {
                                            state.select_hit(h);
                                        }
                                    }
                                >
                                    <Icon name=IconName::ArrowUp size=IconSize::Sm />
                                </button>
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Next email (j)"
                                    title="Next email (j)"
                                    disabled=next_hit.is_none()
                                    on:click=move |_| {
                                        if let Some(h) = next_hit.clone() {
                                            state.select_hit(h);
                                        }
                                    }
                                >
                                    <Icon name=IconName::ArrowDown size=IconSize::Sm />
                                </button>
                                {pos.map(|idx| view! {
                                    <span class="feed-reader-pos tabular">
                                        {format!("{} / {total_visible}", idx + 1)}
                                    </span>
                                })}
                            </div>
                        }
                    }
                };

                let render_dest_split = {
                    let hit_imp_base = hit_for_import.clone();
                    move |open_up: bool| {
                        let hit_imp_btn = hit_imp_base.clone();
                        view! {
                            <DestSplitButton
                                label=Signal::derive(move || {
                                    if state.mutating.get() {
                                        "Importing...".to_string()
                                    } else if is_chain {
                                        "Import chain".to_string()
                                    } else {
                                        "Import".to_string()
                                    }
                                })
                                current_space=state.import_space
                                allowed_spaces=state.allowed_spaces
                                personal_space=state.default_space_store.try_get_value().unwrap_or_default()
                                open=state.dest_menu_open
                                primary_disabled=Signal::derive(move || {
                                    state.mutating.get() || state.preview_loading.get()
                                })
                                caret_disabled=state.mutating
                                open_up=open_up
                                on_primary=Callback::new(move |()| {
                                    state.run_import(
                                        hit_imp_btn.clone(),
                                        state.customize_open.get_untracked(),
                                        true,
                                    );
                                })
                                on_toggle_menu=Callback::new(move |()| {
                                    state.set_dest_menu_open.update(|v| *v = !*v);
                                })
                                on_select_space=Callback::new(move |sp: String| {
                                    state.set_import_space.set(sp);
                                    state.set_dest_menu_open.set(false);
                                })
                            />
                        }
                    }
                };

                let render_triage_actions = {
                    let hit_d = hit_for_dismiss.clone();
                    let hit_r = hit_for_restore.clone();
                    let exist_sp = existing_space;
                    let render_split = render_dest_split.clone();
                    move || {
                        if is_already_saved {
                            let sp_opt = exist_sp.clone();
                            view! {
                                <>
                                    <span class="feed-reader-status-copy">
                                        {if status == EmailImportStatusWire::Archived { "Archived" } else { "Imported" }}
                                        {sp_opt.map(|sp| view! { <span>" in "<code>{sp}</code></span> })}
                                    </span>
                                    {existing_doc.map(|doc_id| view! {
                                        <button
                                            type="button"
                                            class="btn btn-primary btn-sm"
                                            on:click=move |_| {
                                                let _ = state.on_open_doc.try_run(doc_id);
                                            }
                                        >
                                            "Open document"
                                        </button>
                                    })}
                                </>
                            }
                            .into_any()
                        } else {
                            let hd = hit_d.clone();
                            let hr = hit_r.clone();
                            view! {
                                <>
                                    {(status == EmailImportStatusWire::New).then(|| view! {
                                        <button
                                            type="button"
                                            class="btn btn-ghost btn-sm"
                                            disabled=move || state.mutating.get()
                                            title="Skip item (s)"
                                            on:click=move |_| state.run_dismiss(hd.clone(), true)
                                        >
                                            "Skip"
                                        </button>
                                    })}
                                    {(status == EmailImportStatusWire::Dismissed).then(|| view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || state.mutating.get()
                                            title="Restore to New (u)"
                                            on:click=move |_| state.run_undismiss(hr.clone(), true)
                                        >
                                            "Restore"
                                        </button>
                                    })}
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        class:btn-active-subtle=move || state.customize_open.get()
                                        aria-expanded=move || if state.customize_open.get() { "true" } else { "false" }
                                        disabled=move || state.mutating.get()
                                        on:click=move |_| state.set_customize_open.update(|v| *v = !*v)
                                    >
                                        "Link..."
                                    </button>
                                    {render_split(false)}
                                </>
                            }
                            .into_any()
                        }
                    }
                };

                let render_nav_top = render_reader_nav.clone();
                let render_nav_split = render_reader_nav;
                let render_actions_top = render_triage_actions.clone();
                let render_actions_split = render_triage_actions;
                let dock_dismiss = hit_for_dismiss;
                let dock_restore = hit_for_restore;
                let dock_split = render_dest_split;

                view! {
                    <>
                        {move || if state.is_focused_reader.get() {
                            let nav_view = render_nav_top();
                            let acts_view = is_desktop_rail.get().then(&render_actions_top);
                            view! {
                                <header class="canvas-topbar">
                                    <div class="canvas-topbar-inner">
                                        <div class="canvas-topbar-left">
                                            <SidebarExpandButton
                                                show=Signal::derive(move || is_desktop_rail.get() && show_rail_expand.get())
                                                on_expand=on_expand_rail
                                            />
                                            <button
                                                type="button"
                                                class="btn btn-ghost btn-sm topbar-back-btn"
                                                on:click=move |_| state.clear_preview()
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                <span>{feed_heading_label}</span>
                                            </button>
                                            <span class="feed-topbar-sep" aria-hidden="true"></span>
                                            {nav_view}
                                        </div>
                                        <TopbarSearchButton on_open=on_open_palette />
                                        <div class="canvas-topbar-right">
                                            {acts_view}
                                        </div>
                                    </div>
                                </header>
                            }
                            .into_any()
                        } else {
                            let nav_view = render_nav_split();
                            let acts_view = render_actions_split();
                            view! {
                                <div class="feed-split-preview-bar">
                                    <div class="feed-split-preview-bar-left">
                                        {nav_view}
                                    </div>
                                    <div class="feed-split-preview-bar-right">
                                        {acts_view}
                                    </div>
                                </div>
                            }
                            .into_any()
                        }}

                        <div class=move || if state.is_focused_reader.get() { "u-contents" } else { "feed-split-preview-scroll" }>
                            <div class=move || if state.is_focused_reader.get() { "feed-reader-frame" } else { "feed-reader-frame feed-reader-frame-split" }>
                                {move || state.action_error.get().map(|err| view! {
                                    <FlashError message=err extra_class="feed-reader-alert" />
                                })}

                                <h1 class="feed-reader-title">{hit_subject}</h1>

                                {is_chain.then(|| {
                                    let participants = hit.thread_participants.join(", ");
                                    let src_lbl = hit.source_name.clone();
                                    view! {
                                        <div class="feed-thread-summary tabular">
                                            <span>{format!("{total_chain_msgs} messages")}</span>
                                            {(!participants.is_empty()).then(|| view! {
                                                <>
                                                    <span aria-hidden="true">"\u{00B7}"</span>
                                                    <span>{participants}</span>
                                                </>
                                            })}
                                            {(!src_lbl.is_empty()).then(|| view! {
                                                <>
                                                    <span aria-hidden="true">"\u{00B7}"</span>
                                                    <span>{src_lbl}</span>
                                                </>
                                            })}
                                        </div>
                                    }
                                })}

                                {(is_chain && total_chain_msgs > MAX_THREAD_IMPORT_MESSAGES).then(|| view! {
                                    <div class="flush-inline-note u-mb-10">
                                        <span>
                                            {format!(
                                                "Thread has {total_chain_msgs} messages; Import chain submits the first {MAX_THREAD_IMPORT_MESSAGES}."
                                            )}
                                        </span>
                                    </div>
                                })}

                                {move || state.customize_open.get().then(|| view! {
                                    <FeedCustomizeForm state=state hit=hit_for_import.clone() />
                                })}

                                {move || {
                                    if state.preview_loading.get() {
                                        return view! { <LoadingBox message="Loading preview..." /> }.into_any();
                                    }
                                    if let Some(err) = state.preview_error.get() {
                                        let h_retry = hit_for_retry.clone();
                                        return view! {
                                            <div class="flush-error-block">
                                                <FlashError message=err />
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| state.select_hit(h_retry.clone())
                                                >
                                                    "Retry"
                                                </button>
                                            </div>
                                        }
                                        .into_any();
                                    }
                                    if is_paperless {
                                        let Some(pl) = state.paperless_preview.get() else {
                                            return view! { <p class="hint">"Loading document preview..."</p> }.into_any();
                                        };
                                        return view! {
                                            <PaperlessPreviewBody
                                                state=state
                                                pl=pl
                                                hit_source_name=hit_source_name.clone()
                                                hit_date_fallback=hit_date_fallback.clone()
                                                is_already_saved=is_already_saved
                                            />
                                        }
                                        .into_any();
                                    }
                                    if is_chain {
                                        return view! {
                                            <EmailThreadPreviewBody state=state hit=hit.clone() />
                                        }
                                        .into_any();
                                    }
                                    let Some(prev) = state.email_preview.get() else {
                                        return view! { <p class="hint">"Loading message body..."</p> }.into_any();
                                    };
                                    view! {
                                        <SingleEmailPreviewBody
                                            state=state
                                            prev=prev
                                            hit_source_name=hit_source_name.clone()
                                            hit_date_fallback=hit_date_fallback.clone()
                                            is_already_saved=is_already_saved
                                        />
                                    }
                                    .into_any()
                                }}
                            </div>
                        </div>

                        {move || (!is_desktop_rail.get()).then(|| {
                            let hd = dock_dismiss.clone();
                            let hr = dock_restore.clone();
                            let split_view = dock_split(true);
                            view! {
                                <div class="mobile-triage-dock" role="region" aria-label="Email actions">
                                    {if is_already_saved {
                                        view! {
                                            <>
                                                <span class="feed-reader-status-copy">
                                                    {if status == EmailImportStatusWire::Archived { "Archived" } else { "Imported" }}
                                                </span>
                                                {existing_doc.map(|doc_id| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-primary btn-sm"
                                                        on:click=move |_| {
                                                            let _ = state.on_open_doc.try_run(doc_id);
                                                        }
                                                    >
                                                        "Open document"
                                                    </button>
                                                })}
                                            </>
                                        }
                                        .into_any()
                                    } else {
                                        view! {
                                            <>
                                                <div class="mobile-triage-dock-left">
                                                    {(status == EmailImportStatusWire::New).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || state.mutating.get()
                                                            on:click=move |_| state.run_dismiss(hd.clone(), true)
                                                        >
                                                            "Skip"
                                                        </button>
                                                    })}
                                                    {(status == EmailImportStatusWire::Dismissed).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || state.mutating.get()
                                                            on:click=move |_| state.run_undismiss(hr.clone(), true)
                                                        >
                                                            "Restore"
                                                        </button>
                                                    })}
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        class:btn-active-subtle=move || state.customize_open.get()
                                                        disabled=move || state.mutating.get()
                                                        on:click=move |_| state.set_customize_open.update(|v| *v = !*v)
                                                    >
                                                        "Link..."
                                                    </button>
                                                </div>
                                                <div class="mobile-triage-dock-right">
                                                    {split_view}
                                                </div>
                                            </>
                                        }
                                        .into_any()
                                    }}
                                </div>
                            }
                        })}
                    </>
                }
                .into_any()
            }}
        </section>
    }
}

#[component]
pub(super) fn FeedToastBanner(state: FeedState, is_desktop_rail: Signal<bool>) -> impl IntoView {
    view! {
        {move || state.toast.get().map(|t| {
            let undo_entries = t.undo_items.clone();
            let open_doc = t.open_document_id;
            let above_dock = state.selected_key.get().is_some() && !is_desktop_rail.get();
            view! {
                <div
                    class="feed-toast"
                    class:feed-toast-above-dock=above_dock
                    role="status"
                    aria-live="polite"
                >
                    <span>{t.text}</span>
                    <div class="feed-toast-actions">
                        {(!undo_entries.is_empty()).then(|| {
                            let u = undo_entries.clone();
                            view! {
                                <button
                                    type="button"
                                    class="feed-toast-btn"
                                    disabled=move || state.toast_undoing.get()
                                    on:click=move |_| {
                                        state.set_toast_undoing.set(true);
                                        state.run_undo_toast(u.clone());
                                        state.set_toast_undoing.set(false);
                                    }
                                >
                                    {move || if state.toast_undoing.get() { "Undoing..." } else { "Undo" }}
                                </button>
                            }
                        })}
                        {open_doc.map(|doc_id| view! {
                            <button
                                type="button"
                                class="feed-toast-btn"
                                on:click=move |_| {
                                    state.set_toast(None);
                                    let _ = state.on_open_doc.try_run(doc_id);
                                }
                            >
                                "Open"
                            </button>
                        })}
                        <button
                            type="button"
                            class="feed-toast-close"
                            aria-label="Dismiss"
                            on:click=move |_| state.set_toast(None)
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </div>
                </div>
            }
        })}
    }
}
