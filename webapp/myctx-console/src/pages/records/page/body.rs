use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::ContentDocumentDetailResponse;
use myctx_types::{RecordKind, RecordUuid, SpaceName, Username};

use super::edit::EditorController;
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::RouteLink;
use crate::editor::SaveBanner;
use crate::pages::records::history::no_text;
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::{
    AliveGuard, CopyButton, CopyFeedback, GenCounter, Icon, IconName, IconSize, MarkdownBodyView,
    format_email_date_ts,
};

/// Leads back to the record whose link the person followed.
#[component]
pub(super) fn FollowBackButton(title: String, on_follow_back: Callback<()>) -> impl IntoView {
    view! {
        <button
            type="button"
            class="toolbar-btn traversal-back-btn"
            on:click=move |_| {
                let _ = on_follow_back.try_run(());
            }
        >
            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
            <span class="traversal-back-label">{format!("Back to {title}")}</span>
        </button>
    }
}

#[component]
pub(super) fn ReaderDocActionBar(
    edit: EditorController,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    username_store: StoredValue<Username>,
    display_body: Signal<String>,
    body_copy: CopyFeedback,
    previous_title: Signal<Option<String>>,
    on_follow_back: Callback<()>,
    on_back: Callback<Option<SpaceName>>,
    on_copy_body: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
) -> impl IntoView {
    view! {
        <div class="reader-doc-action-bar">
            <div class="reader-doc-crumb-group">
                {move || match previous_title.get() {
                    Some(prev_title) => view! {
                        <FollowBackButton title=prev_title on_follow_back=on_follow_back />
                    }
                    .into_any(),
                    None => {
                        let cur_space = doc_state.get().and_then(Result::ok).map(|d| d.space);
                        let is_personal = cur_space.as_ref().is_some_and(|sp| {
                            username_store.with_value(|u| sp.as_str() == u.as_str())
                        });
                        let sp_for_click = cur_space.clone();
                        let prefix = doc_state
                            .get()
                            .and_then(Result::ok)
                            .filter(|d| !d.prefix.as_str().is_empty())
                            .map(|d| (d.prefix.to_string(), ConsoleRoute::records_in(Some(d.space), Some(d.prefix))));
                        let cur_space_label = cur_space
                            .map(SpaceName::into_inner)
                            .unwrap_or_default();
                        view! {
                            <nav class="topbar-breadcrumbs" aria-label=match edit.kind {
                                RecordKind::Document => "Document location",
                                RecordKind::File => "File location",
                            }>
                                <button
                                    type="button"
                                    class="topbar-crumb-btn"
                                    on:click=move |_| {
                                        let _ = on_back.try_run(None);
                                    }
                                >
                                    "All records"
                                </button>
                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                <button
                                    type="button"
                                    class="topbar-crumb-btn topbar-crumb-space"
                                    on:click=move |_| {
                                        let _ = on_back.try_run(sp_for_click.clone());
                                    }
                                >
                                    <Icon name=if is_personal { IconName::User } else { IconName::Users } size=IconSize::Sm />
                                    <span>{cur_space_label}</span>
                                </button>
                                {prefix.map(|(prefix, route)| view! {
                                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                    <RouteLink route=route on_navigate=on_navigate class="topbar-crumb-btn topbar-crumb-prefix">
                                        {prefix}
                                    </RouteLink>
                                })}
                            </nav>
                        }
                        .into_any()
                    }
                }}

                <Show when=move || edit.is_editing.get()>
                    {move || {
                        let banner = edit.editor.get().map(|ed| ed.banner);
                        let is_saved = matches!(banner, Some(SaveBanner::Saved));
                        let lbl = banner.as_ref().map_or("", SaveBanner::label);
                        let cls = match banner {
                            Some(SaveBanner::Saved) => "reader-autosave-status reader-autosave-saved",
                            Some(SaveBanner::Conflict { .. } | SaveBanner::Error { .. }) => "reader-autosave-status reader-autosave-error",
                            Some(SaveBanner::ValidationError(_)) => "reader-autosave-status reader-autosave-warn",
                            _ => "reader-autosave-status",
                        };
                        (!lbl.is_empty() && lbl != "Ready").then(|| view! {
                            <span class=cls role="status">
                                {is_saved.then(|| view! { <Icon name=IconName::Check size=IconSize::Sm /> })}
                                <span>{lbl}</span>
                            </span>
                        })
                    }}
                </Show>
            </div>

            <div class="reader-doc-controls">
                <Show when=move || {
                    !edit.is_editing.get() && !display_body.get().trim().is_empty()
                }>
                    <CopyButton
                        copied=body_copy.signal()
                        class="reader-copy-body-btn"
                        copied_class="reader-copy-body-btn-done"
                        aria_label=match edit.kind {
                            RecordKind::Document => "Copy document body",
                            RecordKind::File => "Copy description",
                        }
                        title=match edit.kind {
                            RecordKind::Document => "Copy body",
                            RecordKind::File => "Copy description",
                        }
                        on_click=on_copy_body
                    />
                </Show>
                <Show when=move || {
                    doc_state.get().and_then(Result::ok).is_some_and(|d| {
                        d.my_access.can_write() && d.archived_at.is_none()
                    })
                }>
                    <Show
                        when=move || edit.is_editing.get()
                        fallback=move || view! {
                            <button
                                type="button"
                                class="reader-mode-toggle"
                                disabled=move || {
                                    edit.loading_full.get()
                                        || edit.reloads.get() > 0
                                        || edit.upload_busy.get()
                                        || edit.questions.any()
                                }
                                title=format!("Edit {} (e)", edit.kind.as_str())
                                on:click=move |_| edit.start_edit()
                            >
                                <Icon name=IconName::Edit size=IconSize::Sm />
                                <span>{move || if edit.loading_full.get() { "Loading..." } else { "Edit" }}</span>
                            </button>
                        }
                    >
                        <button
                            type="button"
                            class="reader-mode-toggle reader-mode-toggle-editing"
                            title="Finish editing (Esc)"
                            on:click=move |_| edit.finish_edit_now()
                        >
                            <Icon name=IconName::Check size=IconSize::Sm />
                            <span>{move || if edit.is_busy.get() { "Saving..." } else { "Done" }}</span>
                        </button>
                    </Show>
                </Show>
            </div>
        </div>
    }
}

#[component]
pub(super) fn ReaderReadContent(
    id: RecordUuid,
    kind: RecordKind,
    api_store: StoredValue<ConsoleApi>,
    alive: AliveGuard,
    load_gen: GenCounter,
    is_editing: Memo<bool>,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    set_doc_state: WriteSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    display_body: Signal<String>,
    collapsed_sections: ReadSignal<BTreeSet<String>>,
    set_collapsed_sections: WriteSignal<BTreeSet<String>>,
    loading_full: ReadSignal<bool>,
    set_loading_full: WriteSignal<bool>,
    on_navigate_href: Callback<String>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
    /// Between the title and the text.
    children: Children,
) -> impl IntoView {
    view! {
        <header class="reader-doc-header">
            <div class="reader-title-row">
                <h1>
                    {move || doc_state.get().and_then(Result::ok).map(|d| d.title).unwrap_or_default()}
                </h1>
                <Show when=move || doc_state.with(|doc| matches!(doc, Some(Ok(doc)) if doc.sensitive))>
                    <span class="reader-status-pill reader-status-pill-sensitive" title="Assistants have to ask before they read it">
                        <Icon name=IconName::Lock size=IconSize::Sm />
                        "Sensitive"
                    </span>
                </Show>
                {move || {
                    let d = doc_state.get().and_then(Result::ok)?.days_left?;
                    if d < 0 {
                        Some(view! {
                            <span class="reader-status-pill tabular reader-status-pill-danger">
                                {"Expired".to_string()}
                            </span>
                        })
                    } else if d == 0 {
                        Some(view! {
                            <span class="reader-status-pill tabular reader-status-pill-warn">
                                {"Expires today".to_string()}
                            </span>
                        })
                    } else if d <= 30 {
                        Some(view! {
                            <span class="reader-status-pill tabular reader-status-pill-warn">
                                {format!("Expires in {d}d")}
                            </span>
                        })
                    } else {
                        None
                    }
                }}
            </div>

            {move || doc_state.get().and_then(Result::ok).and_then(|doc| doc.mail).map(|mail| {
                let from_str = mail.from.unwrap_or_default();
                let date_str = mail.sent_at.map(format_email_date_ts).unwrap_or_default();
                let raw_date = mail.sent_at.map(|at| at.to_string()).unwrap_or_default();
                let has_from = !from_str.is_empty();
                let has_date = !date_str.is_empty();
                (has_from || has_date).then(|| view! {
                    <div class="reader-email-byline">
                        {has_from.then(|| view! {
                            <span class="reader-email-from">{from_str}</span>
                        })}
                        {(has_from && has_date).then(|| view! {
                            <span class="meta-sep" aria-hidden="true">"\u{00B7}"</span>
                        })}
                        {has_date.then(|| view! {
                            <span class="tabular" title=raw_date>{date_str}</span>
                        })}
                    </div>
                })
            })}
        </header>

        {children()}

        <article class="reader-prose">
            {move || if display_body.get().trim().is_empty() {
                view! { <p class="hint">{no_text(kind)}</p> }.into_any()
            } else {
                view! {
                    <MarkdownBodyView
                        source=display_body
                        on_navigate_href=on_navigate_href
                        canonicalize_internal=ConsoleRoute::canonicalize_search
                        collapsible=true
                        collapsed_sections=collapsed_sections.into()
                        on_toggle_section=Callback::new(move |hid: String| {
                            set_collapsed_sections.update(|set| {
                                if !set.remove(&hid) {
                                    set.insert(hid);
                                }
                            });
                        })
                    />
                }
                .into_any()
            }}
            <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.text_truncated)>
                <div class="reader-more">
                    <button
                        type="button"
                        class="btn"
                        disabled=move || loading_full.get()
                        on:click=move |_| {
                            let Some(Ok(doc)) = doc_state.get_untracked() else { return };
                            let Some(client) = api_store.try_get_value() else { return };
                            let Some(alive_tok) = alive.token() else { return };
                            let Some((req_gen, gen_arc)) = load_gen.next_token() else { return };
                            set_loading_full.set(true);
                            spawn_local(async move {
                                let res = client.document_full(id, None, Some(doc)).await;
                                if !alive_tok.load(Ordering::Acquire)
                                    || gen_arc.load(Ordering::Acquire) != req_gen
                                {
                                    return;
                                }
                                match res {
                                    Ok(full) => {
                                        if !is_editing.try_get_untracked().unwrap_or(false) {
                                            let _ = set_doc_state.try_set(Some(Ok(full)));
                                        }
                                    }
                                    Err(err) => {
                                        if err.requires_auth_redirect() {
                                            let _ = on_auth_err.try_run(err);
                                        } else {
                                            let _ = on_flash.try_run(FlashMessage::err(err.message));
                                        }
                                    }
                                }
                                let _ = set_loading_full.try_set(false);
                            });
                        }
                    >
                        {move || if loading_full.get() { "Loading..." } else { match kind {
                            RecordKind::Document => "Load full document",
                            RecordKind::File => "Load full description",
                        } }}
                    </button>
                </div>
            </Show>
        </article>
    }
}
