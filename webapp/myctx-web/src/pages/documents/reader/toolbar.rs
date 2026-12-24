use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::{AliveGuard, CopyFeedback, GenCounter, Icon, IconName, IconSize};
use myctx_wire::content::{ContentDocumentDetailResponse, ContentDocumentMutationRequest};
use uuid::Uuid;

use super::model::DocPanel;
use crate::components::{ResolvedShellTopbar, SidebarExpandButton, TopbarSearchButton};
use crate::pages::documents::history::HistoryMode;
use crate::routes::{ConsoleRoute, FlashMessage};

#[component]
pub(super) fn ReaderTopbarAndConfirm(
    id: Uuid,
    api_store: StoredValue<ConsoleApi>,
    alive: AliveGuard,
    edit_load_gen: GenCounter,
    set_loading_full: WriteSignal<bool>,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    is_loaded_ok: Memo<bool>,
    active_panel: ReadSignal<DocPanel>,
    history_mode_state: ReadSignal<HistoryMode>,
    history_ver_state: ReadSignal<Option<i32>>,
    history_cmp_state: ReadSignal<Option<i32>>,
    inspector_open: ReadSignal<bool>,
    inspector_links: ReadSignal<Vec<(Uuid, String, String)>>,
    is_editing: Memo<bool>,
    secret_dirty: ReadSignal<bool>,
    upload_busy: ReadSignal<bool>,
    secrets_enabled: bool,
    confirming_archive: ReadSignal<bool>,
    set_confirming_archive: WriteSignal<bool>,
    archive_reason: ReadSignal<String>,
    set_archive_reason: WriteSignal<String>,
    lifecycle_busy: ReadSignal<bool>,
    set_lifecycle_busy: WriteSignal<bool>,
    on_open_panel: Callback<DocPanel>,
    on_toggle_inspector: Callback<()>,
    on_back: Callback<Option<SpaceName>>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let shell = ResolvedShellTopbar::from_context();
    let is_desktop_rail = shell.is_desktop_rail;
    let show_rail_expand = shell.show_rail_expand;
    let on_expand_rail = shell.on_expand_rail;
    let on_open_mobile_menu = shell.on_open_mobile_menu;
    let on_open_palette = shell.on_open_palette;

    let link_copy = CopyFeedback::new();

    let copy_permalink = move |_| {
        let Some(window) = web_sys::window() else {
            return;
        };
        let Ok(origin) = window.location().origin() else {
            return;
        };
        let panel = active_panel.get_untracked();
        let hmode = history_mode_state.get_untracked();
        let cur_route = ConsoleRoute::Document {
            id,
            view: panel.as_view_query().map(str::to_string),
            hmode: if panel == DocPanel::History && hmode == HistoryMode::Snapshot {
                Some("snapshot".to_string())
            } else {
                None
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
    };

    let execute_archive_toggle = move |reason: Option<String>| {
        if is_editing.get_untracked()
            || secret_dirty.get_untracked()
            || upload_busy.get_untracked()
            || lifecycle_busy.get_untracked()
        {
            return;
        }
        edit_load_gen.bump();
        set_loading_full.set(false);
        let Some(Ok(doc)) = doc_state.get_untracked() else {
            return;
        };
        if doc.my_access != "owner" {
            let _ = on_flash.try_run(FlashMessage::err(
                "Only document owners can archive or restore.",
            ));
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let is_archived = doc.archived_at.is_some();
        let req = ContentDocumentMutationRequest {
            expected_version: doc.version,
            reason,
        };
        set_lifecycle_busy.set(true);
        spawn_local(async move {
            let res = if is_archived {
                client.restore_document(id, &req).await
            } else {
                client.archive_document(id, &req).await
            };
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Could not archive or restore the document: {}",
                            err.message
                        )));
                    }
                }
                return;
            }
            let _ = set_confirming_archive.try_set(false);
            let _ = set_archive_reason.try_set(String::new());
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(FlashMessage::ok(if is_archived {
                        "Document restored."
                    } else {
                        "Document archived."
                    }));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
                    }
                }
            }
            let _ = set_lifecycle_busy.try_set(false);
        });
    };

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
                            <span>"Documents"</span>
                        </button>
                    </Show>
                </div>

                <TopbarSearchButton on_open=on_open_palette />

                <div class="canvas-topbar-right">
                    <Show when=move || is_loaded_ok.get()>
                        <div class="topbar-view-group" role="group" aria-label="Document sections">
                            <button
                                type="button"
                                class="topbar-view-btn tabular"
                                class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Files
                                aria-label=move || {
                                    if active_panel.get() == DocPanel::Files {
                                        "Back to document"
                                    } else {
                                        "Attached files"
                                    }
                                }
                                aria-pressed=move || if active_panel.get() == DocPanel::Files { "true" } else { "false" }
                                title="Attached files"
                                on:click=move |_| {
                                    let next = if active_panel.get_untracked() == DocPanel::Files {
                                        DocPanel::Reader
                                    } else {
                                        DocPanel::Files
                                    };
                                    let _ = on_open_panel.try_run(next);
                                }
                            >
                                <Icon name=IconName::Paperclip size=IconSize::Sm />
                                {move || {
                                    let count = doc_state
                                        .get()
                                        .and_then(Result::ok)
                                        .map(|d| d.files.len())
                                        .unwrap_or(0);
                                    (count > 0).then(|| view! { <span>{count}</span> })
                                }}
                            </button>

                            <Show when=move || {
                                secrets_enabled
                                    && doc_state
                                        .get()
                                        .and_then(Result::ok)
                                        .is_some_and(|d| d.can_manage_secret || d.can_reveal_secret)
                            }>
                                <button
                                    type="button"
                                    class="topbar-view-btn"
                                    class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Secret
                                    aria-label=move || {
                                        if active_panel.get() == DocPanel::Secret {
                                            "Back to document"
                                        } else {
                                            "Vault secret"
                                        }
                                    }
                                    aria-pressed=move || if active_panel.get() == DocPanel::Secret { "true" } else { "false" }
                                    title="Vault secret"
                                    on:click=move |_| {
                                        let next = if active_panel.get_untracked() == DocPanel::Secret {
                                            DocPanel::Reader
                                        } else {
                                            DocPanel::Secret
                                        };
                                        let _ = on_open_panel.try_run(next);
                                    }
                                >
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                </button>
                            </Show>

                            <button
                                type="button"
                                class="topbar-view-btn tabular"
                                class:topbar-view-btn-active=move || active_panel.get() == DocPanel::History
                                aria-label=move || {
                                    if active_panel.get() == DocPanel::History {
                                        "Back to document".to_string()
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

                            <button
                                type="button"
                                class="topbar-view-btn"
                                class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Access
                                aria-label=move || {
                                    if active_panel.get() == DocPanel::Access {
                                        "Back to document"
                                    } else {
                                        "Access and sharing"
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

                        <button
                            type="button"
                            class="rail-icon-btn"
                            class:rail-icon-btn-active=move || link_copy.is_copied()
                            aria-label=move || if link_copy.is_copied() { "Link copied" } else { "Copy link" }
                            title=move || if link_copy.is_copied() { "Link copied" } else { "Copy link" }
                            on:click=copy_permalink
                        >
                            {move || if link_copy.is_copied() {
                                view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any()
                            } else {
                                view! { <Icon name=IconName::Share size=IconSize::Sm /> }.into_any()
                            }}
                        </button>

                        <Show when=move || {
                            doc_state
                                .get()
                                .and_then(Result::ok)
                                .is_some_and(|d| d.my_access == "owner")
                        }>
                            <button
                                type="button"
                                class="rail-icon-btn"
                                class:rail-icon-btn-active=move || confirming_archive.get()
                                aria-label=move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        "Restore document"
                                    } else {
                                        "Archive document"
                                    }
                                }
                                title=move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        "Restore document"
                                    } else {
                                        "Archive document"
                                    }
                                }
                                disabled=move || {
                                    lifecycle_busy.get()
                                        || is_editing.get()
                                        || secret_dirty.get()
                                        || upload_busy.get()
                                }
                                on:click=move |_| set_confirming_archive.update(|v| *v = !*v)
                            >
                                {move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        view! { <Icon name=IconName::Refresh size=IconSize::Sm /> }.into_any()
                                    } else {
                                        view! { <Icon name=IconName::Archive size=IconSize::Sm /> }.into_any()
                                    }
                                }}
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
            <nav class="reader-mobile-tabs" aria-label="Document sections">
                <button
                    type="button"
                    class="reader-mobile-tab"
                    class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Reader
                    on:click=move |_| {
                        let _ = on_open_panel.try_run(DocPanel::Reader);
                    }
                >
                    <span>"Document"</span>
                </button>
                <button
                    type="button"
                    class="reader-mobile-tab tabular"
                    class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Files
                    on:click=move |_| {
                        let _ = on_open_panel.try_run(DocPanel::Files);
                    }
                >
                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                    <span>"Files"</span>
                    {move || {
                        let n = doc_state
                            .get()
                            .and_then(Result::ok)
                            .map_or(0, |d| d.files.len());
                        (n > 0).then(|| view! {
                            <span class="reader-mobile-tab-count">{n}</span>
                        })
                    }}
                </button>
                <Show when=move || {
                    secrets_enabled
                        && doc_state
                            .get()
                            .and_then(Result::ok)
                            .is_some_and(|d| d.can_manage_secret || d.can_reveal_secret)
                }>
                    <button
                        type="button"
                        class="reader-mobile-tab"
                        class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Secret
                        on:click=move |_| {
                            let _ = on_open_panel.try_run(DocPanel::Secret);
                        }
                    >
                        <Icon name=IconName::Lock size=IconSize::Sm />
                        <span>"Secret"</span>
                    </button>
                </Show>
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

        <Show when=move || confirming_archive.get()>
            <div
                class="reader-confirm-bar"
                role="region"
                aria-label=move || {
                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                        "Confirm restore"
                    } else {
                        "Confirm archive"
                    }
                }
            >
                <div class="reader-confirm-inner">
                    <form
                        class="reader-confirm-form"
                        on:submit=move |ev: ev::SubmitEvent| {
                            ev.prevent_default();
                            let r = archive_reason.get_untracked();
                            let reason = (!r.trim().is_empty()).then(|| r.trim().to_string());
                            execute_archive_toggle(reason);
                        }
                    >
                        <span class="reader-confirm-label">
                            {move || {
                                if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                    "Restore this document to active items?"
                                } else {
                                    "Archive this document?"
                                }
                            }}
                        </span>
                        <input
                            type="text"
                            class="reader-confirm-reason"
                            maxlength="500"
                            placeholder="Optional reason..."
                            aria-label="Audit reason (optional)"
                            disabled=move || lifecycle_busy.get()
                            prop:value=move || archive_reason.get()
                            on:input=move |ev| set_archive_reason.set(event_target_value(&ev))
                        />
                        <div class="reader-confirm-actions">
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || lifecycle_busy.get()
                                on:click=move |_| {
                                    set_confirming_archive.set(false);
                                    set_archive_reason.set(String::new());
                                }
                            >
                                "Cancel"
                            </button>
                            <button
                                type="submit"
                                class=move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        "btn btn-sm btn-primary"
                                    } else {
                                        "btn btn-sm btn-danger"
                                    }
                                }
                                disabled=move || lifecycle_busy.get()
                            >
                                {move || {
                                    let arch = doc_state
                                        .get()
                                        .and_then(Result::ok)
                                        .is_some_and(|d| d.archived_at.is_some());
                                    if lifecycle_busy.get() {
                                        if arch { "Restoring..." } else { "Archiving..." }
                                    } else if arch {
                                        "Confirm restore"
                                    } else {
                                        "Confirm archive"
                                    }
                                }}
                            </button>
                        </div>
                    </form>
                </div>
            </div>
        </Show>
    }
}
