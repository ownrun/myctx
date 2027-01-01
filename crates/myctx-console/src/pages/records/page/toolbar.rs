use leptos::prelude::*;
use myctx_console_api::records::ContentDocumentDetailResponse;
use myctx_types::{RecordKind, RecordUuid, SpaceName};

use super::model::DocPanel;
use crate::api::ApiClientError;
use crate::components::{ResolvedShellTopbar, SidebarExpandButton, TopbarSearchButton};
use crate::pages::records::change::RecordChange;
use crate::pages::records::history::HistoryMode;
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::{CopyButton, CopyFeedback, Icon, IconName, IconSize};

#[component]
pub(super) fn ReaderTopbar(
    id: RecordUuid,
    kind: RecordKind,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    is_loaded_ok: Memo<bool>,
    active_panel: ReadSignal<DocPanel>,
    history_mode_state: ReadSignal<HistoryMode>,
    history_ver_state: ReadSignal<Option<i32>>,
    history_cmp_state: ReadSignal<Option<i32>>,
    inspector_open: ReadSignal<bool>,
    inspector_links: ReadSignal<Vec<(RecordUuid, String, String)>>,
    /// The text is being edited or loaded for that, an upload runs, or a file is chosen for one.
    blocked: Signal<bool>,
    change: RwSignal<Option<RecordChange>>,
    on_open_panel: Callback<DocPanel>,
    on_toggle_inspector: Callback<()>,
    on_back: Callback<Option<SpaceName>>,
    on_flash: Callback<FlashMessage>,
) -> impl IntoView {
    let shell = ResolvedShellTopbar::from_context();
    let is_desktop_rail = shell.is_desktop_rail;
    let show_rail_expand = shell.show_rail_expand;
    let on_expand_rail = shell.on_expand_rail;
    let on_open_mobile_menu = shell.on_open_mobile_menu;
    let on_open_palette = shell.on_open_palette;

    let noun = kind.as_str();
    let back = StoredValue::new(format!("Back to {noun}"));
    // What is attached: the files of a document, or the documents of a file.
    let (attached_label, attached_tab, attached_icon) = match kind {
        RecordKind::Document => ("Attached files", "Files", IconName::Paperclip),
        RecordKind::File => ("On these documents", "Documents", IconName::FileText),
    };
    let attached_count = Memo::new(move |_| {
        doc_state.with(|state| match state {
            Some(Ok(record)) => record.files.len() + record.attached_to.len(),
            _ => 0,
        })
    });
    let link_copy = CopyFeedback::new();
    let loaded = move || doc_state.get_untracked().and_then(Result::ok);

    let copy_permalink = Callback::new(move |()| {
        let Some(window) = web_sys::window() else {
            return;
        };
        let Ok(origin) = window.location().origin() else {
            return;
        };
        let panel = active_panel.get_untracked();
        let hmode = history_mode_state.get_untracked();
        let cur_route = ConsoleRoute::Record {
            id,
            kind,
            view: panel,
            hmode: if panel == DocPanel::History {
                hmode
            } else {
                HistoryMode::Diff
            },
            version: if panel == DocPanel::History {
                history_ver_state.get_untracked()
            } else {
                None
            },
            compare_from: if panel == DocPanel::History && hmode == HistoryMode::Diff {
                history_cmp_state.get_untracked()
            } else {
                None
            },
        };
        let url = format!("{origin}{}", cur_route.to_href());
        link_copy.copy(&url, move || {
            let _ = on_flash.try_run(FlashMessage::err("Unable to copy to clipboard."));
        });
    });

    view! {
        <div class="canvas-topbar reader-toolbar">
            <div class="canvas-topbar-inner reader-topbar-inner">
                <div class="canvas-topbar-left">
                    <Show
                        when=move || is_desktop_rail.get()
                        fallback=move || view! {
                            <button
                                type="button"
                                class="rail-icon-btn"
                                aria-label="Open navigation menu"
                                on:click=move |_| on_open_mobile_menu.run(())
                            >
                                <Icon name=IconName::Menu size=IconSize::Sm />
                            </button>
                        }
                    >
                        <SidebarExpandButton show=show_rail_expand on_expand=on_expand_rail />
                    </Show>
                    <Show when=move || !is_loaded_ok.get()>
                        <button
                            type="button"
                            class="toolbar-btn"
                            on:click=move |_| {
                                let _ = on_back.try_run(None);
                            }
                        >
                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                            <span>"All records"</span>
                        </button>
                    </Show>
                </div>

                <TopbarSearchButton on_open=on_open_palette />

                <div class="canvas-topbar-right">
                    <Show when=move || is_loaded_ok.get()>
                        <div class="topbar-view-group" role="group" aria-label=format!("Sections of the {noun}")>
                            <button
                                type="button"
                                class="topbar-view-btn tabular"
                                class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Files
                                aria-label=move || {
                                    if active_panel.get() == DocPanel::Files {
                                        back.get_value()
                                    } else {
                                        attached_label.to_string()
                                    }
                                }
                                aria-pressed=move || if active_panel.get() == DocPanel::Files { "true" } else { "false" }
                                title=attached_label
                                on:click=move |_| {
                                    let next = if active_panel.get_untracked() == DocPanel::Files {
                                        DocPanel::Reader
                                    } else {
                                        DocPanel::Files
                                    };
                                    let _ = on_open_panel.try_run(next);
                                }
                            >
                                <Icon name=attached_icon size=IconSize::Sm />
                                {move || {
                                    let count = attached_count.get();
                                    (count > 0).then(|| view! { <span>{count}</span> })
                                }}
                            </button>

                            <button
                                type="button"
                                class="topbar-view-btn tabular"
                                class:topbar-view-btn-active=move || active_panel.get() == DocPanel::History
                                aria-label=move || {
                                    if active_panel.get() == DocPanel::History {
                                        back.get_value()
                                    } else {
                                        doc_state
                                            .get()
                                            .and_then(Result::ok)
                                            .map_or_else(
                                                || "Version history".to_string(),
                                                |d| format!("Version history (v{})", d.version),
                                            )
                                    }
                                }
                                aria-pressed=move || if active_panel.get() == DocPanel::History { "true" } else { "false" }
                                title="Version history"
                                on:click=move |_| {
                                    let next = if active_panel.get_untracked() == DocPanel::History {
                                        DocPanel::Reader
                                    } else {
                                        DocPanel::History
                                    };
                                    let _ = on_open_panel.try_run(next);
                                }
                            >
                                <Icon name=IconName::History size=IconSize::Sm />
                                <span>
                                    {move || {
                                        doc_state
                                            .get()
                                            .and_then(Result::ok)
                                            .map(|d| format!("v{}", d.version))
                                            .unwrap_or_default()
                                    }}
                                </span>
                            </button>

                            {(kind == RecordKind::Document).then(|| view! {
                                <button
                                    type="button"
                                    class="topbar-view-btn tabular"
                                    class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Relations
                                    aria-label="Links"
                                    aria-pressed=move || if active_panel.get() == DocPanel::Relations { "true" } else { "false" }
                                    title="Links"
                                    on:click=move |_| {
                                        let next = if active_panel.get_untracked() == DocPanel::Relations {
                                            DocPanel::Reader
                                        } else {
                                            DocPanel::Relations
                                        };
                                        let _ = on_open_panel.try_run(next);
                                    }
                                >
                                    <Icon name=IconName::Link size=IconSize::Sm />
                                    {move || {
                                        let n = inspector_links.get().len();
                                        (n > 0).then(|| view! { <span>{n}</span> })
                                    }}
                                </button>
                            })}

                            <button
                                type="button"
                                class="topbar-view-btn"
                                class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Access
                                aria-label=move || {
                                    if active_panel.get() == DocPanel::Access {
                                        back.get_value()
                                    } else {
                                        "Access and sharing".to_string()
                                    }
                                }
                                aria-pressed=move || if active_panel.get() == DocPanel::Access { "true" } else { "false" }
                                title="Access and sharing"
                                on:click=move |_| {
                                    let next = if active_panel.get_untracked() == DocPanel::Access {
                                        DocPanel::Reader
                                    } else {
                                        DocPanel::Access
                                    };
                                    let _ = on_open_panel.try_run(next);
                                }
                            >
                                <Icon name=IconName::Users size=IconSize::Sm />
                            </button>
                        </div>

                        <CopyButton
                            copied=Signal::derive(move || link_copy.is_copied())
                            icon=IconName::Share
                            icon_only=true
                            class="rail-icon-btn"
                            copied_class="rail-icon-btn-active"
                            label="Copy link"
                            copied_label="Link copied"
                            on_click=copy_permalink
                        />

                        <Show when=move || {
                            doc_state
                                .get()
                                .and_then(Result::ok)
                                .is_some_and(|d| d.my_access.is_owner())
                        }>
                            <button
                                type="button"
                                class="rail-icon-btn"
                                aria-label=move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        format!("Restore {noun}")
                                    } else {
                                        format!("Archive {noun}")
                                    }
                                }
                                title=move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        format!("Restore {noun}")
                                    } else {
                                        format!("Archive {noun}")
                                    }
                                }
                                disabled=move || blocked.get()
                                on:click=move |_| change.set(loaded().as_ref().map(RecordChange::archive))
                            >
                                {move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        view! { <Icon name=IconName::Refresh size=IconSize::Sm /> }.into_any()
                                    } else {
                                        view! { <Icon name=IconName::Archive size=IconSize::Sm /> }.into_any()
                                    }
                                }}
                            </button>
                            <button
                                type="button"
                                class="rail-icon-btn"
                                aria-label=format!("Delete {noun}")
                                aria-busy=move || {
                                    let asks = change.with(|now| now.as_ref().is_some_and(RecordChange::deletes));
                                    asks.then_some("true")
                                }
                                title=format!("Delete {noun}")
                                disabled=move || blocked.get()
                                on:click=move |_| change.set(loaded().as_ref().map(RecordChange::delete))
                            >
                                <Icon name=IconName::Trash size=IconSize::Sm />
                            </button>
                        </Show>
                    </Show>

                    <button
                        type="button"
                        class="rail-icon-btn"
                        class:rail-icon-btn-active=move || inspector_open.get()
                        aria-label=move || {
                            if inspector_open.get() {
                                "Hide details inspector"
                            } else {
                                "Show details inspector"
                            }
                        }
                        aria-pressed=move || if inspector_open.get() { "true" } else { "false" }
                        title="Toggle details (])"
                        on:click=move |_| {
                            let _ = on_toggle_inspector.try_run(());
                        }
                    >
                        <Icon name=IconName::SidebarRight size=IconSize::Sm />
                    </button>
                </div>
            </div>
        </div>

        <Show when=move || is_loaded_ok.get()>
            <nav class="reader-mobile-tabs" aria-label=format!("Sections of the {noun}")>
                <button
                    type="button"
                    class="reader-mobile-tab"
                    class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Reader
                    on:click=move |_| {
                        let _ = on_open_panel.try_run(DocPanel::Reader);
                    }
                >
                    <span>
                        {match kind {
                            RecordKind::Document => "Document",
                            RecordKind::File => "File",
                        }}
                    </span>
                </button>
                <button
                    type="button"
                    class="reader-mobile-tab tabular"
                    class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Files
                    on:click=move |_| {
                        let _ = on_open_panel.try_run(DocPanel::Files);
                    }
                >
                    <Icon name=attached_icon size=IconSize::Sm />
                    <span>{attached_tab}</span>
                    {move || {
                        let n = attached_count.get();
                        (n > 0).then(|| view! {
                            <span class="reader-mobile-tab-count">{n}</span>
                        })
                    }}
                </button>
                <button
                    type="button"
                    class="reader-mobile-tab tabular"
                    class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::History
                    on:click=move |_| {
                        let _ = on_open_panel.try_run(DocPanel::History);
                    }
                >
                    <Icon name=IconName::History size=IconSize::Sm />
                    <span>
                        {move || {
                            doc_state
                                .get()
                                .and_then(Result::ok)
                                .map(|d| format!("v{}", d.version))
                                .unwrap_or_default()
                        }}
                    </span>
                </button>
                {(kind == RecordKind::Document).then(|| view! {
                    <button
                        type="button"
                        class="reader-mobile-tab tabular"
                        class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Relations
                        on:click=move |_| {
                            let _ = on_open_panel.try_run(DocPanel::Relations);
                        }
                    >
                        <Icon name=IconName::Link size=IconSize::Sm />
                        <span>"Links"</span>
                        {move || {
                            let n = inspector_links.get().len();
                            (n > 0).then(|| view! {
                                <span class="reader-mobile-tab-count">{n}</span>
                            })
                        }}
                    </button>
                })}
                <button
                    type="button"
                    class="reader-mobile-tab"
                    class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Access
                    on:click=move |_| {
                        let _ = on_open_panel.try_run(DocPanel::Access);
                    }
                >
                    <Icon name=IconName::Users size=IconSize::Sm />
                    <span>"Access"</span>
                </button>
            </nav>
        </Show>

    }
}
