use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_wire::content::{ContentFileTextResponse, ContentFileView};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::format::format_bytes;
use crate::hooks::{AliveGuard, restore_focus_deferred, trap_dialog_tab};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewTarget {
    pub file: ContentFileView,
    pub history_of: Option<Uuid>,
}

#[component]
pub fn FilePreviewModal(
    api: ConsoleApi,
    target: PreviewTarget,
    on_close: Callback<()>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let dialog_ref = NodeRef::<leptos::html::Div>::new();
    let close_btn_ref = NodeRef::<leptos::html::Button>::new();
    let previous_focus = StoredValue::new_local(
        web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element())
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok()),
    );
    let (text_data, set_text_data) =
        signal(Option::<Result<ContentFileTextResponse, ApiClientError>>::None);

    let file = target.file.clone();
    let history_of = target.history_of;
    let kind = file.preview_kind.clone().unwrap_or_default();
    let inline_url = build_file_download_url(file.id, true, history_of);
    let download_url = build_file_download_url(file.id, false, history_of);

    Effect::new(move || {
        if let Some(btn) = close_btn_ref.get() {
            let _ = btn.focus();
        }
    });

    let close_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if ev.key() == "Escape" {
            ev.prevent_default();
            ev.stop_propagation();
            let _ = on_close.try_run(());
            return;
        }
        if ev.key() == "Tab"
            && let Some(dialog) = dialog_ref.get_untracked()
        {
            trap_dialog_tab(dialog.as_ref(), &ev);
        }
    });
    on_cleanup(move || {
        close_handle.remove();
        restore_focus_deferred(previous_focus.try_get_value().flatten());
    });

    if kind == "text" {
        let client = api.clone();
        let fid = file.id;
        Effect::new(move || {
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let client = client.clone();
            spawn_local(async move {
                let res = client.file_text_preview(fid, history_of).await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(resp) => {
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
    }

    let size_text = file
        .size_bytes
        .map_or_else(|| "-".to_string(), format_bytes);
    let filename = file.filename.clone();
    let preview_label = format!("Preview {filename}");
    let mime = file.mime_type.clone();
    let is_secret = file.is_secret;

    view! {
        <div
            class="modal-backdrop"
            on:click=move |_| {
                let _ = on_close.try_run(());
            }
        >
            <div
                node_ref=dialog_ref
                class="modal-card modal-preview"
                role="dialog"
                aria-modal="true"
                aria-label=preview_label
                on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
            >
                <div class="sheet-header" style="margin-bottom:12px;">
                    <div>
                        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                            <strong>{filename.clone()}</strong>
                            {is_secret.then(|| view! { <span class="badge badge-warn">"Secret"</span> })}
                        </div>
                        <div class="muted mono" style="font-size:12px;margin-top:2px;">
                            {format!("{mime} - {size_text}")}
                        </div>
                    </div>
                    <div class="pill-group">
                        {file.downloadable.then(|| view! {
                            <a
                                href=download_url.clone()
                                download=filename.clone()
                                class="btn btn-sm"
                            >
                                "Download"
                            </a>
                        })}
                        <button
                            node_ref=close_btn_ref
                            type="button"
                            class="btn btn-sm"
                            aria-label="Close file preview"
                            on:click=move |_| {
                                let _ = on_close.try_run(());
                            }
                        >
                            "Close"
                        </button>
                    </div>
                </div>

                {if kind == "image" {
                    view! {
                        <div class="preview-stage">
                            <img src=inline_url alt=filename class="preview-image" />
                        </div>
                    }
                    .into_any()
                } else if kind == "pdf" {
                    view! {
                        <div class="preview-stage">
                            <iframe src=inline_url title=filename class="preview-pdf"></iframe>
                        </div>
                    }
                    .into_any()
                } else if kind == "text" {
                    view! {
                        <div class="preview-stage preview-text-stage">
                            {move || match text_data.get() {
                                None => view! { <p class="muted">"Loading text preview..."</p> }.into_any(),
                                Some(Err(err)) => view! {
                                    <div class="banner banner-err"><span>{err.message}</span></div>
                                }.into_any(),
                                Some(Ok(resp)) => view! {
                                    <div>
                                        {resp.truncated.then(|| view! {
                                            <div class="banner banner-warn">
                                                <span>{format!("Showing first excerpt of {} total.", format_bytes(resp.total_bytes))}</span>
                                            </div>
                                        })}
                                        <pre class="preview-pre">{resp.text}</pre>
                                    </div>
                                }.into_any(),
                            }}
                        </div>
                    }
                    .into_any()
                } else {
                    view! {
                        <div class="preview-stage">
                            <p class="muted">"Inline preview is unavailable for this file type. Download to inspect locally."</p>
                        </div>
                    }
                    .into_any()
                }}
            </div>
        </div>
    }
}
