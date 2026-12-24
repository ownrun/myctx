use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_text::email::ParsedEmailBody;
use myctx_types::{SecretFieldId, SpaceName};
use myctx_ui::{
    AliveGuard, CopyFeedback, GenCounter, Icon, IconName, IconSize, MarkdownBodyView,
    format_email_date,
};
use myctx_wire::content::ContentDocumentDetailResponse;
use uuid::Uuid;

use super::edit::EditorController;
use super::model::DocPanel;
use super::secret_bar::{InlineSecretController, InlineSecretSection};
use crate::editor::SaveBanner;
use crate::routes::{ConsoleRoute, FlashMessage};

#[component]
pub(super) fn ReaderDocActionBar(
    edit: EditorController,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    username_store: StoredValue<String>,
    display_body: Signal<String>,
    body_copy: CopyFeedback,
    previous_doc: Option<Signal<Option<(Uuid, String)>>>,
    on_pop_previous_doc: Option<Callback<()>>,
    on_back: Callback<Option<SpaceName>>,
    on_copy_body: Callback<()>,
) -> impl IntoView {
    view! {
        <div class="reader-doc-action-bar">
            <div class="reader-doc-crumb-group">
                {move || match previous_doc.and_then(|sig| sig.get()) {
                    Some((_, prev_title)) => view! {
                        <button
                            type="button"
                            class="toolbar-btn traversal-back-btn"
                            on:click=move |_| {
                                if let Some(cb) = on_pop_previous_doc {
                                    let _ = cb.try_run(());
                                }
                            }
                        >
                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                            <span class="traversal-back-label">{format!("Back to {prev_title}")}</span>
                        </button>
                    }
                    .into_any(),
                    None => {
                        let cur_space = doc_state
                            .get()
                            .and_then(Result::ok)
                            .map(|d| d.space)
                            .unwrap_or_default();
                        let is_personal = cur_space == username_store.get_value();
                        let sp_for_click = SpaceName::try_new(cur_space.clone()).ok();
                        view! {
                            <nav class="topbar-breadcrumbs" aria-label="Document location">
                                <button
                                    type="button"
                                    class="topbar-crumb-btn"
                                    on:click=move |_| {
                                        let _ = on_back.try_run(None);
                                    }
                                >
                                    "Documents"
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
                                    <span>{cur_space}</span>
                                </button>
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
                    <button
                        type="button"
                        class="reader-copy-body-btn"
                        class:reader-copy-body-btn-done=move || body_copy.is_copied()
                        aria-label=move || if body_copy.is_copied() { "Body copied" } else { "Copy document body" }
                        title=move || if body_copy.is_copied() { "Copied" } else { "Copy body" }
                        on:click=move |_| {
                            let _ = on_copy_body.try_run(());
                        }
                    >
                        {move || if body_copy.is_copied() {
                            view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any()
                        } else {
                            view! { <Icon name=IconName::Copy size=IconSize::Sm /> }.into_any()
                        }}
                        <span>{move || if body_copy.is_copied() { "Copied" } else { "Copy" }}</span>
                    </button>
                </Show>
                <Show when=move || {
                    doc_state.get().and_then(Result::ok).is_some_and(|d| {
                        matches!(d.my_access.as_str(), "owner" | "write") && d.archived_at.is_none()
                    })
                }>
                    <Show
                        when=move || edit.is_editing.get()
                        fallback=move || view! {
                            <button
                                type="button"
                                class="reader-mode-toggle"
                                disabled=move || edit.loading_full.get() || edit.lifecycle_busy.get()
                                title="Edit document (e)"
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
                            disabled=move || edit.is_busy.get()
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
    id: Uuid,
    api_store: StoredValue<ConsoleApi>,
    alive: AliveGuard,
    load_gen: GenCounter,
    is_editing: Memo<bool>,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    set_doc_state: WriteSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    parsed_email: Memo<Option<ParsedEmailBody>>,
    display_body: Signal<String>,
    collapsed_sections: ReadSignal<BTreeSet<String>>,
    set_collapsed_sections: WriteSignal<BTreeSet<String>>,
    loading_full: ReadSignal<bool>,
    set_loading_full: WriteSignal<bool>,
    inline_secret: InlineSecretController,
    inspector_shared_agents: ReadSignal<Vec<(SecretFieldId, String, String)>>,
    secrets_enabled: bool,
    on_open_panel: Callback<DocPanel>,
    on_navigate_href: Callback<String>,
    on_navigate: Callback<ConsoleRoute>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    view! {
        <header class="reader-doc-header">
            <div class="reader-title-row">
                <h1>
                    {move || doc_state.get().and_then(Result::ok).map(|d| d.title).unwrap_or_default()}
                </h1>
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

            {move || parsed_email.get().and_then(|p| p.envelope).map(|env| {
                let from_str = env.from.unwrap_or_default();
                let raw_date = env.date.unwrap_or_default();
                let date_str = format_email_date(&raw_date);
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

        <InlineSecretSection
            secret=inline_secret
            doc_state=doc_state
            inspector_shared_agents=inspector_shared_agents
            secrets_enabled=secrets_enabled
            on_open_panel=on_open_panel
            on_navigate=on_navigate
            on_flash=on_flash
        />

        <article class="reader-prose">
            {move || if display_body.get().trim().is_empty() {
                view! { <p class="hint">"This item has no body text."</p> }.into_any()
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
            <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.body_truncated)>
                <div class="reader-more">
                    <span class="hint tabular">"Showing first part of a long document"</span>
                    <button
                        type="button"
                        class="btn"
                        disabled=move || loading_full.get()
                        on:click=move |_| {
                            let Some(Ok(doc)) = doc_state.get_untracked() else { return };
                            let Some(client) = api_store.try_get_value() else { return };
                            let Some(alive_tok) = alive.token() else { return };
                            let Some((req_gen, gen_arc)) = load_gen.next_token() else { return };
                            let include_arch = doc.archived_at.is_some();
                            set_loading_full.set(true);
                            spawn_local(async move {
                                let res = client.document_full(id, Some(doc), include_arch).await;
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
                        {move || if loading_full.get() { "Loading..." } else { "Load more content" }}
                    </button>
                </div>
            </Show>
        </article>
    }
}
