use std::collections::HashMap;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{FileUuid, PageNumber};
use myctx_wire::content::{ContentFileTextResponse, ContentFileView, PreviewKind};

use crate::api::{ApiClientError, ConsoleApi, build_file_download_url};
use crate::ui::copy_button::{CopyButton, CopyFeedback};
use crate::ui::format::format_bytes;
use crate::ui::hooks::{
    AliveGuard, GenCounter, capture_active_element, restore_focus_deferred, trap_dialog_tab,
};
use crate::ui::icon::{Icon, IconName, IconSize};
use crate::ui::modal::ModalShell;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewTarget {
    pub file: ContentFileView,
    pub history_of: Option<FileUuid>,
    pub page: Option<PageNumber>,
}

impl PreviewTarget {
    pub const fn new(file: ContentFileView, history_of: Option<FileUuid>) -> Self {
        Self {
            file,
            history_of,
            page: None,
        }
    }

    #[must_use]
    pub const fn with_page(mut self, page: Option<PageNumber>) -> Self {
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
    let text_cache = StoredValue::new_local(HashMap::<FileUuid, ContentFileTextResponse>::new());
    let copy_feedback = CopyFeedback::new();
    let dialog_ref = NodeRef::<leptos::html::Div>::new();
    let close_btn_ref = NodeRef::<leptos::html::Button>::new();
    let previous_focus = StoredValue::new_local(capture_active_element());

    let (items, initial_idx) = resolve_gallery(target.clone(), gallery);
    let items_store = StoredValue::new_local(items);
    let total_items = items_store.try_with_value(Vec::len).unwrap_or(1);

    let (active_idx, set_active_idx) = signal(initial_idx);
    let (text_data, set_text_data) =
        signal(Option::<Result<ContentFileTextResponse, ApiClientError>>::None);

    let current_target = Memo::new(move |_| {
        let idx = active_idx.get();
        items_store
            .try_with_value(|list| list.get(idx).cloned())
            .flatten()
            .unwrap_or_else(|| target.clone())
    });

    let step_prev = move || {
        set_active_idx.update(|i| *i = wrap_gallery_index(*i, total_items, false));
    };

    let step_next = move || {
        set_active_idx.update(|i| *i = wrap_gallery_index(*i, total_items, true));
    };

    Effect::new(move || {
        if let Some(btn) = close_btn_ref.get() {
            crate::ui::hooks::try_focus(&btn);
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
        restore_focus_deferred(previous_focus.try_get_value().flatten());
    });

    // Load or read cached text preview whenever active target changes to a text file.
    Effect::new(move || {
        let cur = current_target.get();
        copy_feedback.reset();
        text_gen.bump();
        if cur.file.preview_kind != Some(PreviewKind::Text) {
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
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_text_data.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    let copy_text_preview = Callback::new(move |()| {
        if let Some(Ok(resp)) = text_data.get_untracked() {
            copy_feedback.copy(&resp.text, || {});
        }
    });

    let dialog_class = Signal::derive(move || {
        if current_target.get().file.preview_kind == Some(PreviewKind::Pdf) {
            "lightbox-dialog file-preview-dialog file-preview-dialog-pdf".to_string()
        } else {
            "lightbox-dialog file-preview-dialog".to_string()
        }
    });
    let dialog_aria_label = Signal::derive(move || current_target.get().file.filename);

    view! {
        <ModalShell
            layer_class="modal-layer lightbox-layer"
            dialog_class=dialog_class
            scrim_label="Close file preview"
            aria_label=dialog_aria_label
            dialog_ref=dialog_ref
            on_close=on_close
        >
                {move || {
                    let cur = current_target.get();
                    let file = cur.file;
                    let history_of = cur.history_of;
                    let page = cur.page;
                    let kind = file.preview_kind;
                    let base_inline_url = build_file_download_url(file.id, true, history_of);
                    let inline_url = if kind == Some(PreviewKind::Pdf)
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
                    let is_pdf = kind == Some(PreviewKind::Pdf);
                    let is_text = kind == Some(PreviewKind::Text);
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
                                            <CopyButton
                                                copied=copy_feedback.signal()
                                                on_click=copy_text_preview
                                            />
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
                                {if kind == Some(PreviewKind::Image) {
                                    view! {
                                        <img src=inline_url alt=img_alt class="lightbox-img" />
                                    }
                                    .into_any()
                                } else if kind == Some(PreviewKind::Pdf) {
                                    view! {
                                        <iframe src=inline_url title=filename class="file-preview-pdf"></iframe>
                                    }
                                    .into_any()
                                } else if kind == Some(PreviewKind::Text) {
                                    view! {
                                        {move || match text_data.get() {
                                            None => view! { <div class="preview-status" role="status">"Loading text preview..."</div> }.into_any(),
                                            Some(Err(err)) => view! {
                                                <div class="preview-status preview-status-err" role="alert">{err.message}</div>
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
        </ModalShell>
    }
}

fn resolve_gallery(
    target: PreviewTarget,
    gallery: Vec<PreviewTarget>,
) -> (Vec<PreviewTarget>, usize) {
    let found = gallery
        .iter()
        .position(|t| t.file.id == target.file.id && t.history_of == target.history_of);
    match found {
        Some(idx) if gallery.len() > 1 => (gallery, idx),
        _ => (vec![target], 0),
    }
}

fn wrap_gallery_index(current: usize, total: usize, forward: bool) -> usize {
    if total <= 1 {
        return 0;
    }
    if forward {
        (current + 1) % total
    } else if current == 0 {
        total - 1
    } else {
        current - 1
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::FileUuid;
    use myctx_wire::content::{ContentFileView, PreviewKind};
    use uuid::Uuid;

    use super::{PreviewTarget, resolve_gallery, wrap_gallery_index};

    fn sample_target(id: u128, history_of: Option<FileUuid>) -> anyhow::Result<PreviewTarget> {
        Ok(PreviewTarget::new(
            ContentFileView {
                revision: 1,
                is_secret: false,
                id: FileUuid::from_non_nil(Uuid::from_u128(id))?,
                filename: format!("file-{id}.pdf"),
                description: String::new(),
                mime_type: "application/pdf".to_string(),
                external_uri: None,
                size_bytes: Some(128),
                downloadable: true,
                preview_kind: Some(PreviewKind::Pdf),
                created_at: myctx_wire::Timestamp::from_second(1_797_724_800).unwrap_or_default(),
            },
            history_of,
        ))
    }

    #[test]
    fn resolves_gallery_index_distinguishing_history_of_and_single_fallback() -> anyhow::Result<()>
    {
        let root = FileUuid::from_non_nil(Uuid::from_u128(99))?;
        let a = sample_target(1, None)?;
        let b = sample_target(1, Some(root))?;
        let c = sample_target(2, None)?;

        let (items, idx) = resolve_gallery(b.clone(), vec![a.clone(), b.clone(), c.clone()]);
        assert_eq!(items.len(), 3);
        assert_eq!(idx, 1);

        // Target absent from gallery or singleton gallery collapses to target at index 0.
        let (single, idx_missing) = resolve_gallery(c.clone(), vec![a.clone(), b]);
        assert_eq!(single, vec![c]);
        assert_eq!(idx_missing, 0);

        let (one, idx_one) = resolve_gallery(a.clone(), vec![a.clone()]);
        assert_eq!(one, vec![a]);
        assert_eq!(idx_one, 0);
        Ok(())
    }

    #[test]
    fn wraps_gallery_index_in_both_directions() {
        assert_eq!(wrap_gallery_index(0, 3, true), 1);
        assert_eq!(wrap_gallery_index(2, 3, true), 0);
        assert_eq!(wrap_gallery_index(0, 3, false), 2);
        assert_eq!(wrap_gallery_index(2, 3, false), 1);
        assert_eq!(wrap_gallery_index(0, 1, true), 0);
        assert_eq!(wrap_gallery_index(0, 0, false), 0);
    }
}
