use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_wire::content::{ContentFileTextResponse, ContentFileView};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::format::format_bytes;
use crate::hooks::{AliveGuard, GenCounter, restore_focus_deferred, trap_dialog_tab};
use crate::icon::{Icon, IconName, IconSize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewTarget {
    pub file: ContentFileView,
    pub history_of: Option<Uuid>,
    pub page: Option<u32>,
}

impl PreviewTarget {
    pub const fn new(file: ContentFileView, history_of: Option<Uuid>) -> Self {
        Self {
            file,
            history_of,
            page: None,
        }
    }

    #[must_use]
    pub const fn with_page(mut self, page: Option<u32>) -> Self {
        self.page = page;
        self
    }
}

#[component]
pub fn FilePreviewModal(
    api: ConsoleApi,
    target: PreviewTarget,
    #[prop(optional)] gallery: Vec<PreviewTarget>,
    on_close: Callback<()>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let text_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let text_cache = StoredValue::new_local(HashMap::<Uuid, ContentFileTextResponse>::new());
    let copy_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let dialog_ref = NodeRef::<leptos::html::Div>::new();
    let close_btn_ref = NodeRef::<leptos::html::Button>::new();
    let previous_focus = StoredValue::new_local(
        web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element())
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok()),
    );

    let found_in_gallery = gallery
        .iter()
        .position(|t| t.file.id == target.file.id && t.history_of == target.history_of);
    let (items, initial_idx): (Vec<PreviewTarget>, usize) = match found_in_gallery {
        Some(idx) if gallery.len() > 1 => (gallery, idx),
        _ => (vec![target.clone()], 0),
    };
    let items_store = StoredValue::new_local(items);
    let total_items = items_store.try_with_value(Vec::len).unwrap_or(1);

    let (active_idx, set_active_idx) = signal(initial_idx);
    let (text_data, set_text_data) =
        signal(Option::<Result<ContentFileTextResponse, ApiClientError>>::None);
    let (copied, set_copied) = signal(false);

    let current_target = Memo::new(move |_| {
        let idx = active_idx.get();
        items_store
            .try_with_value(|list| list.get(idx).cloned())
            .flatten()
            .unwrap_or_else(|| target.clone())
    });

    let step_prev = move || {
        if total_items > 1 {
            set_active_idx.update(|i| {
                *i = if *i == 0 { total_items - 1 } else { *i - 1 };
            });
        }
    };

    let step_next = move || {
        if total_items > 1 {
            set_active_idx.update(|i| {
                *i = (*i + 1) % total_items;
            });
        }
    };

    Effect::new(move || {
        if let Some(btn) = close_btn_ref.get() {
            crate::hooks::try_focus(&btn);
        }
    });

    let key_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| match ev
        .key()
        .as_str()
    {
        "Escape" => {
            ev.prevent_default();
            ev.stop_propagation();
            let _ = on_close.try_run(());
        }
        "ArrowLeft" if total_items > 1 => {
            ev.prevent_default();
            step_prev();
        }
        "ArrowRight" if total_items > 1 => {
            ev.prevent_default();
            step_next();
        }
        "Tab" => {
            if let Some(dialog) = dialog_ref.get_untracked() {
                trap_dialog_tab(dialog.as_ref(), &ev);
            }
        }
        _ => {}
    });
    on_cleanup(move || {
        key_handle.remove();
        copy_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        restore_focus_deferred(previous_focus.try_get_value().flatten());
    });

    // Load or read cached text preview whenever active target changes to a text file.
    Effect::new(move || {
        let cur = current_target.get();
        set_copied.set(false);
        if cur.file.preview_kind.as_deref() != Some("text") {
            set_text_data.set(None);
            return;
        }
        let fid = cur.file.id;
        let history_of = cur.history_of;
        if let Some(cached) = text_cache
            .try_with_value(|m| m.get(&fid).cloned())
            .flatten()
        {
            set_text_data.set(Some(Ok(cached)));
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = text_gen.next_token() else {
            return;
        };
        set_text_data.set(None);
        spawn_local(async move {
            let res = client.file_text_preview(fid, history_of).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    text_cache.update_value(|m| {
                        m.insert(fid, resp.clone());
                    });
                    let _ = set_text_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_text_data.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    let copy_text_preview = move |_| {
        if let Some(Ok(resp)) = text_data.get_untracked()
            && let Some(window) = web_sys::window()
        {
            let alive_tok = alive.token();
            crate::copy_to_clipboard(
                window.navigator().clipboard().write_text(&resp.text),
                move |copied| {
                    if !copied
                        || alive_tok
                            .as_ref()
                            .is_some_and(|t| !t.load(Ordering::Acquire))
                    {
                        return;
                    }
                    let _ = set_copied.try_set(true);
                    let _ = copy_timer.try_update_value(|slot| {
                        if let Some(h) = slot.take() {
                            h.clear();
                        }
                        if let Ok(h) = set_timeout_with_handle(
                            move || {
                                let _ = set_copied.try_set(false);
                            },
                            Duration::from_millis(1500),
                        ) {
                            *slot = Some(h);
                        }
                    });
                },
            );
        }
    };

    view! {
        <div class="modal-layer lightbox-layer">
            <button
                type="button"
                class="scrim"
                tabindex="-1"
                aria-label="Close file preview"
                on:click=move |_| {
                    let _ = on_close.try_run(());
                }
            ></button>
            <div
                node_ref=dialog_ref
                class=move || {
                    let is_pdf = current_target
                        .get()
                        .file
                        .preview_kind
                        .as_deref()
                        == Some("pdf");
                    if is_pdf {
                        "lightbox-dialog file-preview-dialog file-preview-dialog-pdf"
                    } else {
                        "lightbox-dialog file-preview-dialog"
                    }
                }
                role="dialog"
                aria-modal="true"
                aria-label=move || current_target.get().file.filename
                on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
            >
                {move || {
                    let cur = current_target.get();
                    let file = cur.file;
                    let history_of = cur.history_of;
                    let page = cur.page;
                    let kind = file.preview_kind.clone().unwrap_or_default();
                    let base_inline_url = build_file_download_url(file.id, true, history_of);
                    let inline_url = if kind == "pdf"
                        && let Some(p) = page
                    {
                        format!("{base_inline_url}#page={p}")
                    } else {
                        base_inline_url
                    };
                    let download_url = build_file_download_url(file.id, false, history_of);
                    let size_label = file.size_bytes.map(format_bytes);
                    let filename = file.filename.clone();
                    let desc = file.description.trim().to_string();
                    let img_alt = if desc.is_empty() {
                        filename.clone()
                    } else {
                        desc.clone()
                    };
                    let can_dl = file.downloadable;
                    let is_pdf = kind == "pdf";
                    let is_text = kind == "text";
                    let sub_text = {
                        let mut parts = file.mime_type;
                        if let Some(sz) = size_label {
                            parts.push_str(" \u{00B7} ");
                            parts.push_str(&sz);
                        }
                        if total_items > 1 {
                            parts.push_str(&format!(" \u{00B7} {} / {total_items}", active_idx.get() + 1));
                        }
                        parts
                    };

                    view! {
                        <>
                            <div class="lightbox-head">
                                <div class="lightbox-title-group">
                                    <span class="lightbox-title mono-wrap">{filename.clone()}</span>
                                    <span class="lightbox-sub tabular">{sub_text}</span>
                                </div>
                                <div class="lightbox-actions">
                                    {(total_items > 1).then(|| view! {
                                        <>
                                            <button
                                                type="button"
                                                class="icon-btn"
                                                aria-label="Previous file"
                                                title="Previous (Left arrow)"
                                                on:click=move |_| step_prev()
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                            </button>
                                            <button
                                                type="button"
                                                class="icon-btn"
                                                aria-label="Next file"
                                                title="Next (Right arrow)"
                                                on:click=move |_| step_next()
                                            >
                                                <Icon name=IconName::ArrowRight size=IconSize::Sm />
                                            </button>
                                        </>
                                    })}
                                    {is_pdf.then(|| view! {
                                        <a
                                            href=inline_url.clone()
                                            target="_blank"
                                            rel="noopener noreferrer"
                                            class="btn btn-sm"
                                        >
                                            <Icon name=IconName::External size=IconSize::Sm />
                                            <span>"New tab"</span>
                                        </a>
                                    })}
                                    {is_text.then(|| view! {
                                        <Show when=move || matches!(text_data.get(), Some(Ok(_)))>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                class:btn-active-subtle=move || copied.get()
                                                on:click=copy_text_preview
                                            >
                                                {move || {
                                                    if copied.get() {
                                                        view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any()
                                                    } else {
                                                        view! { <Icon name=IconName::Copy size=IconSize::Sm /> }.into_any()
                                                    }
                                                }}
                                                <span>{move || if copied.get() { "Copied" } else { "Copy" }}</span>
                                            </button>
                                        </Show>
                                    })}
                                    {can_dl.then(|| view! {
                                        <a
                                            href=download_url.clone()
                                            download=filename.clone()
                                            class="btn btn-sm"
                                        >
                                            <Icon name=IconName::Download size=IconSize::Sm />
                                            <span>"Download"</span>
                                        </a>
                                    })}
                                    <button
                                        node_ref=close_btn_ref
                                        type="button"
                                        class="icon-btn"
                                        aria-label="Close preview"
                                        on:click=move |_| {
                                            let _ = on_close.try_run(());
                                        }
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </div>
                            </div>

                            <div class="file-preview-stage">
                                {if kind == "image" {
                                    view! {
                                        <img src=inline_url alt=img_alt class="lightbox-img" />
                                    }
                                    .into_any()
                                } else if kind == "pdf" {
                                    view! {
                                        <iframe src=inline_url title=filename class="file-preview-pdf"></iframe>
                                    }
                                    .into_any()
                                } else if kind == "text" {
                                    view! {
                                        {move || match text_data.get() {
                                            None => view! { <div class="preview-status">"Loading text preview..."</div> }.into_any(),
                                            Some(Err(err)) => view! {
                                                <div class="preview-status preview-status-err">{err.message}</div>
                                            }.into_any(),
                                            Some(Ok(resp)) => view! {
                                                <div class="file-preview-text-wrap">
                                                    <pre class="text-preview-pre file-preview-text"><code>{resp.text}</code></pre>
                                                    {resp.truncated.then(|| view! {
                                                        <div class="preview-truncated-note tabular">
                                                            {format!("Showing first 64 KB of {}. Download the file for complete contents.", format_bytes(resp.total_bytes))}
                                                        </div>
                                                    })}
                                                </div>
                                            }.into_any(),
                                        }}
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <div class="preview-status">
                                            "Inline preview is unavailable for this file type. Download to inspect locally."
                                        </div>
                                    }
                                    .into_any()
                                }}
                            </div>

                            {(!desc.is_empty()).then(|| view! {
                                <p class="lightbox-caption">{desc}</p>
                            })}
                        </>
                    }
                }}
            </div>
        </div>
    }
}
