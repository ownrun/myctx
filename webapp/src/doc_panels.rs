use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::UploadFilename;
use myctx_wire::circles::{
    AddDocumentMemberRequest, LinkDocumentCircleRequest, MoveDocumentSpaceRequest,
    OptionalReasonRequest, SetCircleAccessRequest, SetRoleRequest,
};
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentRelationsResponse,
    ContentDocumentVersionsResponse, ContentFileTextResponse, ContentFileView,
    ContentVersionDetailResponse, CreateDocumentLinkRequest, DeleteDocumentLinkRequest,
    FileVersionsResponse, PutSecretRequest, SecretRevealRequest, SecretRevealResponse,
    SecretVersionsResponse,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use crate::api::{ApiClientError, ConsoleApi, build_file_download_url};
use crate::diff::{
    DiffLineKind, DiffRenderItem, VersionMetaSnapshot, compute_line_diff, compute_metadata_changes,
};
use crate::markdown::{BlockNode, InlineNode, parse_markdown};
use crate::routes::{ConsoleRoute, format_bytes};

/// `Copy` owner-scoped liveness guard. Snapshot `.token()` synchronously before `spawn_local`
/// and check `.load(Ordering::Acquire)` after every `.await` without touching disposed arenas.
#[derive(Clone, Copy)]
pub(crate) struct AliveGuard(StoredValue<Arc<AtomicBool>>);

impl AliveGuard {
    pub(crate) fn new() -> Self {
        let flag = Arc::new(AtomicBool::new(true));
        let cleanup = Arc::clone(&flag);
        on_cleanup(move || {
            cleanup.store(false, Ordering::Release);
        });
        Self(StoredValue::new(flag))
    }

    pub(crate) fn token(self) -> Option<Arc<AtomicBool>> {
        self.0.try_get_value()
    }
}

/// `Copy` monotonic request-generation counter for discarding stale out-of-order async replies.
#[derive(Clone, Copy)]
pub(crate) struct GenCounter(StoredValue<Arc<AtomicU64>>);

impl GenCounter {
    pub(crate) fn new() -> Self {
        Self(StoredValue::new(Arc::new(AtomicU64::new(0))))
    }

    pub(crate) fn next_token(self) -> Option<(u64, Arc<AtomicU64>)> {
        let arc = self.0.try_get_value()?;
        let next = arc.fetch_add(1, Ordering::AcqRel) + 1;
        Some((next, arc))
    }

    pub(crate) fn bump(self) {
        if let Some(arc) = self.0.try_get_value() {
            arc.fetch_add(1, Ordering::AcqRel);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewTarget {
    pub file: ContentFileView,
    pub history_of: Option<Uuid>,
}

// ============================================================================
// Safe Markdown Renderer (AST -> Leptos DOM, zero raw inner_html)
// ============================================================================

#[component]
pub fn MarkdownBodyView(
    source: Signal<String>,
    on_navigate: Callback<ConsoleRoute>,
) -> impl IntoView {
    view! {
        <div class="md-body">
            {move || {
                let parsed = parse_markdown(&source.get());
                let truncated = parsed.truncated;
                view! {
                    {truncated.then(|| view! {
                        <div class="banner banner-warn">
                            <span>"Rendered Markdown was truncated for display. Switch to Source view to inspect the full text."</span>
                        </div>
                    })}
                    {render_blocks(parsed.blocks, on_navigate)}
                }
            }}
        </div>
    }
}

fn render_blocks(blocks: Vec<BlockNode>, on_navigate: Callback<ConsoleRoute>) -> AnyView {
    blocks
        .into_iter()
        .map(|block| render_block(block, on_navigate))
        .collect_view()
        .into_any()
}

fn render_block(block: BlockNode, on_navigate: Callback<ConsoleRoute>) -> AnyView {
    match block {
        BlockNode::Heading { id, level, inlines } => {
            let children = render_inlines(inlines, on_navigate);
            match level {
                1 => view! { <h1 id=id class="md-h1">{children}</h1> }.into_any(),
                2 => view! { <h2 id=id class="md-h2">{children}</h2> }.into_any(),
                3 => view! { <h3 id=id class="md-h3">{children}</h3> }.into_any(),
                4 => view! { <h4 id=id class="md-h4">{children}</h4> }.into_any(),
                5 => view! { <h5 id=id class="md-h5">{children}</h5> }.into_any(),
                _ => view! { <h6 id=id class="md-h6">{children}</h6> }.into_any(),
            }
        }
        BlockNode::Paragraph(inlines) => {
            view! { <p class="md-p">{render_inlines(inlines, on_navigate)}</p> }.into_any()
        }
        BlockNode::Blockquote(inner) => {
            view! { <blockquote class="md-quote">{render_blocks(inner, on_navigate)}</blockquote> }
                .into_any()
        }
        BlockNode::List { ordered, items } => {
            let rendered_items = items
                .into_iter()
                .map(|item| {
                    let main = render_inlines(item.inlines, on_navigate);
                    let nested = if item.children.is_empty() {
                        None
                    } else {
                        Some(render_blocks(item.children, on_navigate))
                    };
                    view! { <li>{main}{nested}</li> }
                })
                .collect_view();
            if ordered {
                view! { <ol class="md-list">{rendered_items}</ol> }.into_any()
            } else {
                view! { <ul class="md-list">{rendered_items}</ul> }.into_any()
            }
        }
        BlockNode::Code { lang, code } => {
            let lang_label = (!lang.is_empty()).then_some(lang);
            view! {
                <div class="md-code-block">
                    {lang_label.map(|l| view! { <div class="md-code-lang mono">{l}</div> })}
                    <pre><code>{code}</code></pre>
                </div>
            }
            .into_any()
        }
        BlockNode::Hr => view! { <hr class="md-hr" /> }.into_any(),
        BlockNode::Table { headers, rows } => {
            let header_cells = headers
                .into_iter()
                .map(|cell| view! { <th>{render_inlines(cell, on_navigate)}</th> })
                .collect_view();
            let body_rows = rows
                .into_iter()
                .map(|row| {
                    let cells = row
                        .into_iter()
                        .map(|cell| view! { <td>{render_inlines(cell, on_navigate)}</td> })
                        .collect_view();
                    view! { <tr>{cells}</tr> }
                })
                .collect_view();
            view! {
                <div class="table-card md-table-wrap">
                    <table>
                        <thead><tr>{header_cells}</tr></thead>
                        <tbody>{body_rows}</tbody>
                    </table>
                </div>
            }
            .into_any()
        }
    }
}

fn render_inlines(inlines: Vec<InlineNode>, on_navigate: Callback<ConsoleRoute>) -> AnyView {
    inlines
        .into_iter()
        .map(|node| match node {
            InlineNode::Text(t) => view! { <span>{t}</span> }.into_any(),
            InlineNode::Code(c) => view! { <code class="md-inline-code">{c}</code> }.into_any(),
            InlineNode::Strong(children) => {
                view! { <strong>{render_inlines(children, on_navigate)}</strong> }.into_any()
            }
            InlineNode::Em(children) => {
                view! { <em>{render_inlines(children, on_navigate)}</em> }.into_any()
            }
            InlineNode::Strike(children) => {
                view! { <del>{render_inlines(children, on_navigate)}</del> }.into_any()
            }
            InlineNode::Link {
                href,
                internal,
                children,
            } => {
                let inner = render_inlines(children, on_navigate);
                if internal {
                    let click_href = href.clone();
                    view! {
                        <a
                            href=href
                            class="md-link"
                            on:click=move |ev: ev::MouseEvent| {
                                if ev.meta_key() || ev.ctrl_key() || ev.shift_key() || ev.alt_key() {
                                    return;
                                }
                                ev.prevent_default();
                                let search = click_href.strip_prefix('/').unwrap_or(&click_href);
                                let _ = on_navigate.try_run(ConsoleRoute::from_search(search));
                            }
                        >
                            {inner}
                        </a>
                    }
                    .into_any()
                } else {
                    view! {
                        <a
                            href=href
                            class="md-link"
                            target="_blank"
                            rel="noopener noreferrer"
                        >
                            {inner}
                        </a>
                    }
                    .into_any()
                }
            }
        })
        .collect_view()
        .into_any()
}

// ============================================================================
// File Preview Modal (Image, PDF iframe, Text preview, Download)
// ============================================================================

#[component]
pub fn FilePreviewModal(
    api: ConsoleApi,
    target: PreviewTarget,
    on_close: Callback<()>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let (text_data, set_text_data) =
        signal(Option::<Result<ContentFileTextResponse, ApiClientError>>::None);

    let file = target.file.clone();
    let history_of = target.history_of;
    let kind = file.preview_kind.clone().unwrap_or_default();
    let inline_url = build_file_download_url(file.id, true, history_of);
    let download_url = build_file_download_url(file.id, false, history_of);

    let close_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if ev.key() == "Escape" {
            let _ = on_close.try_run(());
        }
    });
    on_cleanup(move || close_handle.remove());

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
                class="modal-card modal-preview"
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
                            type="button"
                            class="btn btn-sm"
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

// ============================================================================
// Right-Side History Panel (Revision list + Diff / Snapshot viewer)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryMode {
    Diff,
    Snapshot,
}

#[derive(Debug, Clone)]
enum BaseVersionState {
    Initial,
    HiddenEarlier,
    Loaded(Box<ContentVersionDetailResponse>),
    Failed { version: i32, message: String },
}

#[component]
pub fn HistoryPanel(
    api: ConsoleApi,
    document_id: Uuid,
    current_version: i32,
    on_navigate: Callback<ConsoleRoute>,
    on_close: Callback<()>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let ver_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let (versions_res, set_versions_res) =
        signal(Option::<Result<ContentDocumentVersionsResponse, ApiClientError>>::None);
    let (selected_ver, set_selected_ver) = signal(Option::<i32>::None);
    let (view_mode, set_view_mode) = signal(HistoryMode::Diff);
    let (selected_detail, set_selected_detail) =
        signal(Option::<Result<ContentVersionDetailResponse, ApiClientError>>::None);
    let (base_state, set_base_state) = signal(BaseVersionState::Initial);
    let (loading_ver, set_loading_ver) = signal(false);
    let (expanded_chunks, set_expanded_chunks) = signal(BTreeSet::<usize>::new());

    Effect::new(move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            let res = client.document_versions(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let first_ver = resp.versions.first().map(|v| v.version);
                    let _ = set_versions_res.try_set(Some(Ok(resp)));
                    if let Some(v) = first_ver {
                        let _ = set_selected_ver.try_set(Some(v));
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_versions_res.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    // Load selected version and its predecessor (for diffing) whenever selected_ver changes.
    Effect::new(move || {
        let Some(ver) = selected_ver.get() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = ver_gen.next_token() else {
            return;
        };
        let (prev_ver, hidden_earlier) = versions_res
            .get_untracked()
            .and_then(Result::ok)
            .map(|list| {
                let pv = list
                    .versions
                    .iter()
                    .find(|v| v.version < ver)
                    .map(|v| v.version);
                (pv, list.hidden_earlier_versions)
            })
            .unwrap_or((None, false));

        set_loading_ver.set(true);
        set_expanded_chunks.set(BTreeSet::new());
        spawn_local(async move {
            let target = client.document_version_full(document_id, ver).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match target {
                Ok(detail) => {
                    let prev_state = match prev_ver {
                        Some(pv) => match client.document_version_full(document_id, pv).await {
                            Ok(prev_doc) => BaseVersionState::Loaded(Box::new(prev_doc)),
                            Err(err) => {
                                if !alive_tok.load(Ordering::Acquire)
                                    || gen_arc.load(Ordering::Acquire) != req_gen
                                {
                                    return;
                                }
                                if err.is_unauthorized() || err.reauth_url.is_some() {
                                    let _ = on_auth_err.try_run(err);
                                    return;
                                }
                                BaseVersionState::Failed {
                                    version: pv,
                                    message: err.message,
                                }
                            }
                        },
                        None if hidden_earlier || ver > 1 => BaseVersionState::HiddenEarlier,
                        None => BaseVersionState::Initial,
                    };
                    if !alive_tok.load(Ordering::Acquire)
                        || gen_arc.load(Ordering::Acquire) != req_gen
                    {
                        return;
                    }
                    let _ = set_base_state.try_set(prev_state);
                    let _ = set_selected_detail.try_set(Some(Ok(detail)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_selected_detail.try_set(Some(Err(err)));
                    }
                }
            }
            let _ = set_loading_ver.try_set(false);
        });
    });

    view! {
        <div class="history-split">
            <div class="sheet history-detail-pane">
                <div class="sheet-header">
                    <div class="crumb-row">
                        <strong>
                            {move || selected_ver.get().map_or_else(
                                || format!("History (current v{current_version})"),
                                |v| format!("Revision v{v}"),
                            )}
                        </strong>
                    </div>
                    <div class="pill-group">
                        <button
                            type="button"
                            class="btn btn-sm"
                            class:btn-primary=move || view_mode.get() == HistoryMode::Diff
                            on:click=move |_| set_view_mode.set(HistoryMode::Diff)
                        >
                            "Diff"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            class:btn-primary=move || view_mode.get() == HistoryMode::Snapshot
                            on:click=move |_| set_view_mode.set(HistoryMode::Snapshot)
                        >
                            "Snapshot"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = on_close.try_run(());
                            }
                        >
                            "Close"
                        </button>
                    </div>
                </div>

                <Show
                    when=move || !loading_ver.get()
                    fallback=|| view! { <p class="muted">"Loading revision..."</p> }
                >
                    {move || match selected_detail.get() {
                        None => view! { <p class="muted">"Select a revision from the panel on the right."</p> }.into_any(),
                        Some(Err(err)) => view! {
                            <div class="banner banner-err"><span>{err.message}</span></div>
                        }.into_any(),
                        Some(Ok(detail)) => {
                            let base = base_state.get();
                            let mode = view_mode.get();
                            view! {
                                <div>
                                    <div class="muted" style="font-size:13px;margin-bottom:12px;">
                                        <span>{format!("{} by {}", detail.changed_at, detail.changed_by)}</span>
                                        {detail.actor_app.as_ref().map(|a| view! { <span>{format!(" via {a}")}</span> })}
                                        {detail.change_reason.as_ref().map(|r| view! { <span>{format!(" - {r}")}</span> })}
                                    </div>

                                    {if mode == HistoryMode::Snapshot {
                                        let body_sig = Signal::derive(move || detail.body.clone());
                                        view! {
                                            <div>
                                                <h2 class="doc-title" style="font-size:22px;">{detail.title.clone()}</h2>
                                                <div class="tag-list">
                                                    {detail.tags.iter().cloned().map(|t| view! { <span class="tag">{t}</span> }).collect_view()}
                                                </div>
                                                <MarkdownBodyView source=body_sig on_navigate=on_navigate />
                                            </div>
                                        }.into_any()
                                    } else {
                                        match base {
                                            BaseVersionState::Failed { version: pv, message } => view! {
                                                <div class="banner banner-err">
                                                    <span>{format!("Could not load previous revision v{pv} for diff: {message}. Switch to Snapshot view to inspect v{}.", detail.version)}</span>
                                                </div>
                                            }.into_any(),
                                            BaseVersionState::HiddenEarlier => view! {
                                                <div class="banner banner-warn">
                                                    <span>{format!("Earlier revisions before v{} are hidden, so no diff is available. Switch to Snapshot view to inspect v{}.", detail.version, detail.version)}</span>
                                                </div>
                                            }.into_any(),
                                            BaseVersionState::Initial | BaseVersionState::Loaded(_) => {
                                                let prev = match base {
                                                    BaseVersionState::Loaded(p) => Some(*p),
                                                    _ => None,
                                                };
                                                let before_body = prev.as_ref().map(|p| p.body.as_str()).unwrap_or("");
                                                let diff = compute_line_diff(before_body, &detail.body);
                                                let meta_changes = prev.as_ref().map(|p| {
                                                    compute_metadata_changes(
                                                        &VersionMetaSnapshot {
                                                            title: &p.title,
                                                            space: &p.space,
                                                            tags: &p.tags,
                                                            starts_on: p.starts_on.as_deref(),
                                                            ends_on: p.ends_on.as_deref(),
                                                            archived_at: p.archived_at.as_deref(),
                                                        },
                                                        &VersionMetaSnapshot {
                                                            title: &detail.title,
                                                            space: &detail.space,
                                                            tags: &detail.tags,
                                                            starts_on: detail.starts_on.as_deref(),
                                                            ends_on: detail.ends_on.as_deref(),
                                                            archived_at: detail.archived_at.as_deref(),
                                                        },
                                                    )
                                                }).unwrap_or_default();

                                                view! {
                                                    <div>
                                                        <div class="pill-group" style="margin-bottom:10px;">
                                                            <span class="badge badge-ok">{format!("+{} lines", diff.added)}</span>
                                                            <span class="badge badge-warn">{format!("-{} lines", diff.removed)}</span>
                                                            <span class="muted" style="font-size:12px;">
                                                                {match prev.as_ref() {
                                                                    Some(p) => format!("Comparing v{} -> v{}", p.version, detail.version),
                                                                    None => format!("Initial revision v{}", detail.version),
                                                                }}
                                                            </span>
                                                        </div>

                                                        {(!meta_changes.is_empty()).then(|| view! {
                                                            <div class="meta-diff-box">
                                                                {meta_changes.into_iter().map(|c| view! {
                                                                    <div class="meta-diff-row">
                                                                        <strong>{c.field}</strong>
                                                                        <span class="diff-del-inline">{c.before}</span>
                                                                        <span class="muted">"->"</span>
                                                                        <span class="diff-add-inline">{c.after}</span>
                                                                    </div>
                                                                }).collect_view()}
                                                            </div>
                                                        })}

                                                        {if diff.too_large {
                                                            view! {
                                                                <div class="banner banner-warn">
                                                                    <span>"Document diff is too large to render line-by-line. Switch to Snapshot view."</span>
                                                                </div>
                                                            }.into_any()
                                                        } else {
                                                            view! {
                                                                <div class="diff-view mono">
                                                                    {diff.items.into_iter().map(|item| match item {
                                                                        DiffRenderItem::Line(line) => render_diff_line(line),
                                                                        DiffRenderItem::Collapsed { id: chunk_id, lines } => {
                                                                            let count = lines.len();
                                                                            view! {
                                                                                <div>
                                                                                    {move || {
                                                                                        if expanded_chunks.get().contains(&chunk_id) {
                                                                                            lines.iter().cloned().map(render_diff_line).collect_view().into_any()
                                                                                        } else {
                                                                                            view! {
                                                                                                <button
                                                                                                    type="button"
                                                                                                    class="diff-collapse-btn"
                                                                                                    on:click=move |_| {
                                                                                                        set_expanded_chunks.update(|set| {
                                                                                                            set.insert(chunk_id);
                                                                                                        });
                                                                                                    }
                                                                                                >
                                                                                                    {format!("Show {count} unchanged lines")}
                                                                                                </button>
                                                                                            }.into_any()
                                                                                        }
                                                                                    }}
                                                                                </div>
                                                                            }.into_any()
                                                                        }
                                                                    }).collect_view()}
                                                                </div>
                                                            }.into_any()
                                                        }}
                                                    </div>
                                                }.into_any()
                                            }
                                        }
                                    }}
                                </div>
                            }.into_any()
                        }
                    }}
                </Show>
            </div>

            <aside class="sheet history-rail">
                <div class="nav-label" style="padding:0 0 8px;">"Revisions"</div>
                {move || match versions_res.get() {
                    None => view! { <p class="muted">"Loading revisions..."</p> }.into_any(),
                    Some(Err(err)) => view! {
                        <div class="banner banner-err"><span>{err.message}</span></div>
                    }.into_any(),
                    Some(Ok(resp)) => view! {
                        <div class="revision-list">
                            {resp.hidden_earlier_versions.then(|| view! {
                                <div class="muted" style="font-size:12px;margin-bottom:8px;">
                                    "Earlier revisions before your access grant are hidden."
                                </div>
                            })}
                            {resp.versions.into_iter().map(|ver| {
                                let vnum = ver.version;
                                let fields = if ver.changed_fields.is_empty() {
                                    "updated".to_string()
                                } else {
                                    ver.changed_fields.join(", ")
                                };
                                view! {
                                    <button
                                        type="button"
                                        class="revision-item"
                                        class:active=move || selected_ver.get() == Some(vnum)
                                        on:click=move |_| set_selected_ver.set(Some(vnum))
                                    >
                                        <div style="display:flex;justify-content:space-between;align-items:center;">
                                            <strong class="mono">{format!("v{vnum}")}</strong>
                                            <span class="muted" style="font-size:11px;">{ver.changed_by}</span>
                                        </div>
                                        <div class="muted" style="font-size:12px;margin-top:2px;">{ver.changed_at}</div>
                                        <div class="muted" style="font-size:11px;margin-top:2px;">{fields}</div>
                                    </button>
                                }
                            }).collect_view()}
                        </div>
                    }.into_any(),
                }}
            </aside>
        </div>
    }
}

fn render_diff_line(line: crate::diff::DiffLine) -> AnyView {
    let (cls, prefix) = match line.kind {
        DiffLineKind::Context => ("diff-line", " "),
        DiffLineKind::Add => ("diff-line diff-add", "+"),
        DiffLineKind::Del => ("diff-line diff-del", "-"),
    };
    let old_s = line.old_line.map_or_else(String::new, |n| n.to_string());
    let new_s = line.new_line.map_or_else(String::new, |n| n.to_string());
    view! {
        <div class=cls>
            <span class="diff-num">{old_s}</span>
            <span class="diff-num">{new_s}</span>
            <span class="diff-sign">{prefix}</span>
            <span class="diff-text">{line.text}</span>
        </div>
    }
    .into_any()
}

// ============================================================================
// Document Attachments Panel (Upload, Replace, Secret Toggle, Versions, Preview)
// ============================================================================

#[component]
pub fn AttachmentsPanel(
    api: ConsoleApi,
    document_id: Uuid,
    files: Signal<Vec<ContentFileView>>,
    can_write: bool,
    is_owner: bool,
    secrets_enabled: bool,
    on_preview: Callback<PreviewTarget>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let hist_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let (uploading, set_uploading) = signal(false);
    let (drag_over, set_drag_over) = signal(false);
    let (upload_secret, set_upload_secret) = signal(false);
    let (upload_desc, set_upload_desc) = signal(String::new());
    let (busy_file, set_busy_file) = signal(Option::<Uuid>::None);
    let (open_history_file, set_open_history_file) = signal(Option::<Uuid>::None);
    let (file_history, set_file_history) =
        signal(Option::<Result<FileVersionsResponse, ApiClientError>>::None);
    let (loading_more_hist, set_loading_more_hist) = signal(false);

    let do_upload = move |file_list: web_sys::FileList, replace_target: Option<(Uuid, bool)>| {
        if !can_write {
            return;
        }
        let mut files_to_send = Vec::new();
        for idx in 0..file_list.length() {
            if let Some(f) = file_list.get(idx) {
                if let Err(err) = UploadFilename::try_new(f.name()) {
                    let _ = on_flash.try_run(format!("Rejected filename '{}': {err}", f.name()));
                    continue;
                }
                files_to_send.push(f);
            }
        }
        if files_to_send.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let default_secret = upload_secret.get_untracked();
        let desc = upload_desc.get_untracked();
        set_uploading.set(true);
        spawn_local(async move {
            let mut uploaded_count = 0usize;
            for (i, file) in files_to_send.into_iter().enumerate() {
                let (target_replace, is_secret) = if i == 0 {
                    match replace_target {
                        Some((rid, existing_secret)) => (Some(rid), existing_secret),
                        None => (None, default_secret),
                    }
                } else {
                    (None, default_secret)
                };
                let res = client
                    .upload_document_file(
                        document_id,
                        &file,
                        if desc.trim().is_empty() {
                            None
                        } else {
                            Some(desc.as_str())
                        },
                        is_secret,
                        target_replace,
                    )
                    .await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(_) => uploaded_count += 1,
                    Err(err) => {
                        if err.is_unauthorized() || err.reauth_url.is_some() {
                            let _ = on_auth_err.try_run(err);
                            let _ = set_uploading.try_set(false);
                            return;
                        }
                        let _ = on_flash.try_run(format!(
                            "Upload failed for '{}': {}",
                            file.name(),
                            err.message
                        ));
                    }
                }
            }
            let _ = set_uploading.try_set(false);
            if uploaded_count > 0 {
                let _ = set_upload_desc.try_set(String::new());
                let _ = on_flash.try_run(format!("Uploaded {uploaded_count} file(s)."));
                let _ = on_reload_doc.try_run(());
            }
        });
    };

    let load_file_history = move |file_id: Uuid, before: Option<i32>, append: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = hist_gen.next_token() else {
            return;
        };
        if append {
            set_loading_more_hist.set(true);
        } else {
            set_open_history_file.set(Some(file_id));
            set_file_history.set(None);
        }
        spawn_local(async move {
            let res = client.file_versions(file_id, before).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(mut resp) => {
                    if append {
                        let _ = set_file_history.try_update(|slot| {
                            if let Some(Ok(existing)) = slot.as_mut() {
                                existing.versions.append(&mut resp.versions);
                                existing.more = resp.more;
                            } else {
                                *slot = Some(Ok(resp));
                            }
                        });
                    } else {
                        let _ = set_file_history.try_set(Some(Ok(resp)));
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if append {
                        let _ = on_flash.try_run(err.message);
                    } else {
                        let _ = set_file_history.try_set(Some(Err(err)));
                    }
                }
            }
            let _ = set_loading_more_hist.try_set(false);
        });
    };

    let toggle_history = move |file_id: Uuid| {
        if open_history_file.get_untracked() == Some(file_id) {
            hist_gen.bump();
            set_open_history_file.set(None);
            set_file_history.set(None);
            return;
        }
        load_file_history(file_id, None, false);
    };

    view! {
        <div class="panel-box">
            <div class="sheet-header" style="margin-bottom:12px;">
                <h3 style="margin:0;">"Attached files"</h3>
            </div>

            {can_write.then(|| view! {
                <div
                    class="dropzone"
                    class:over=move || drag_over.get()
                    on:dragover=move |ev: ev::DragEvent| {
                        ev.prevent_default();
                        set_drag_over.set(true);
                    }
                    on:dragleave=move |_| set_drag_over.set(false)
                    on:drop=move |ev: ev::DragEvent| {
                        ev.prevent_default();
                        set_drag_over.set(false);
                        if let Some(dt) = ev.data_transfer()
                            && let Some(list) = dt.files()
                        {
                            do_upload(list, None);
                        }
                    }
                >
                    <div style="display:flex;gap:10px;align-items:center;justify-content:center;flex-wrap:wrap;margin-bottom:8px;">
                        <input
                            type="text"
                            placeholder="Optional file description..."
                            class="text-input"
                            prop:value=move || upload_desc.get()
                            on:input=move |ev| set_upload_desc.set(event_target_value(&ev))
                        />
                        {secrets_enabled.then(|| view! {
                            <label class="checkbox-label">
                                <input
                                    type="checkbox"
                                    prop:checked=move || upload_secret.get()
                                    on:change=move |ev| {
                                        if let Some(target) = ev.target()
                                            && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                        {
                                            set_upload_secret.set(input.checked());
                                        }
                                    }
                                />
                                <span>"Secret file"</span>
                            </label>
                        })}
                        <label class="btn btn-primary btn-sm">
                            <span>{move || if uploading.get() { "Uploading..." } else { "Upload file" }}</span>
                            <input
                                type="file"
                                multiple=true
                                disabled=move || uploading.get()
                                style="display:none;"
                                on:change=move |ev: ev::Event| {
                                    if let Some(target) = ev.target()
                                        && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                        && let Some(list) = input.files()
                                    {
                                        do_upload(list, None);
                                        input.set_value("");
                                    }
                                }
                            />
                        </label>
                    </div>
                    <div class="muted" style="font-size:12px;">
                        "Drop files here or choose from disk to attach directly to this document."
                    </div>
                </div>
            })}

            {move || {
                let list = files.get();
                if list.is_empty() {
                    return view! { <p class="muted">"No files attached to this document."</p> }.into_any();
                }
                view! {
                    <div class="table-card">
                        <table>
                            <thead>
                                <tr>
                                    <th>"Filename"</th>
                                    <th>"MIME"</th>
                                    <th>"Size"</th>
                                    <th>"Actions"</th>
                                </tr>
                            </thead>
                            <tbody>
                                {list.into_iter().map(|file| {
                                    let fid = file.id;
                                    let is_secret = file.is_secret;
                                    let rev = file.revision;
                                    let size = file.size_bytes.map_or_else(|| "-".to_string(), format_bytes);
                                    let dl_url = build_file_download_url(fid, false, None);
                                    let preview_file = file.clone();
                                    let can_preview = file.preview_kind.is_some();
                                    view! {
                                        <tr>
                                            <td>
                                                <div>
                                                    <strong>{file.filename.clone()}</strong>
                                                    {is_secret.then(|| view! {
                                                        <span class="badge badge-warn" style="margin-left:6px;">"Secret"</span>
                                                    })}
                                                    {(rev > 1).then(|| view! {
                                                        <span class="badge" style="margin-left:6px;">{format!("rev {rev}")}</span>
                                                    })}
                                                </div>
                                                {(!file.description.is_empty()).then(|| view! {
                                                    <div class="muted" style="font-size:12px;">{file.description.clone()}</div>
                                                })}
                                            </td>
                                            <td class="mono muted">{file.mime_type.clone()}</td>
                                            <td class="mono muted">{size}</td>
                                            <td>
                                                <div class="pill-group">
                                                    {can_preview.then(|| {
                                                        let pf = preview_file.clone();
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    let _ = on_preview.try_run(PreviewTarget { file: pf.clone(), history_of: None });
                                                                }
                                                            >
                                                                "Preview"
                                                            </button>
                                                        }
                                                    })}
                                                    {file.downloadable.then(|| view! {
                                                        <a href=dl_url download=file.filename.clone() class="btn btn-sm">
                                                            "Download"
                                                        </a>
                                                    })}
                                                    {(is_owner && secrets_enabled).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || busy_file.get() == Some(fid)
                                                            on:click=move |_| {
                                                                let Some(client) = api_store.try_get_value() else {
                                                                    return;
                                                                };
                                                                let Some(alive_tok) = alive.token() else {
                                                                    return;
                                                                };
                                                                set_busy_file.set(Some(fid));
                                                                spawn_local(async move {
                                                                    let res = client.set_file_protection(fid, !is_secret).await;
                                                                    if !alive_tok.load(Ordering::Acquire) {
                                                                        return;
                                                                    }
                                                                    match res {
                                                                        Ok(_) => {
                                                                            let _ = on_flash.try_run(if is_secret {
                                                                                "Removed secret protection from file.".to_string()
                                                                            } else {
                                                                                "Marked file as secret.".to_string()
                                                                            });
                                                                            let _ = on_reload_doc.try_run(());
                                                                        }
                                                                        Err(err) => {
                                                                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                                let _ = on_auth_err.try_run(err);
                                                                            } else {
                                                                                let _ = on_flash.try_run(err.message);
                                                                            }
                                                                        }
                                                                    }
                                                                    let _ = set_busy_file.try_set(None);
                                                                });
                                                            }
                                                        >
                                                            {if is_secret { "Unprotect" } else { "Make secret" }}
                                                        </button>
                                                    })}
                                                    {can_write.then(|| view! {
                                                        <label class="btn btn-sm">
                                                            <span>"Replace"</span>
                                                            <input
                                                                type="file"
                                                                style="display:none;"
                                                                on:change=move |ev: ev::Event| {
                                                                    if let Some(target) = ev.target()
                                                                        && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                                        && let Some(list) = input.files()
                                                                    {
                                                                        do_upload(list, Some((fid, is_secret)));
                                                                        input.set_value("");
                                                                    }
                                                                }
                                                            />
                                                        </label>
                                                    })}
                                                    {(rev > 1).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| toggle_history(fid)
                                                        >
                                                            "Versions"
                                                        </button>
                                                    })}
                                                </div>
                                            </td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                }.into_any()
            }}

            {move || open_history_file.get().map(|root_fid| view! {
                <div class="subpanel">
                    <div class="sheet-header" style="margin-bottom:8px;">
                        <strong>"File revision history"</strong>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                hist_gen.bump();
                                set_open_history_file.set(None);
                                set_file_history.set(None);
                            }
                        >
                            "Close"
                        </button>
                    </div>
                    {move || match file_history.get() {
                        None => view! { <p class="muted">"Loading versions..."</p> }.into_any(),
                        Some(Err(err)) => view! { <div class="banner banner-err"><span>{err.message}</span></div> }.into_any(),
                        Some(Ok(resp)) => {
                            let has_more = resp.more;
                            let oldest_rev = resp.versions.last().map(|v| v.revision);
                            view! {
                                <div>
                                    <div class="table-card">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>"Revision"</th>
                                                    <th>"Filename"</th>
                                                    <th>"Added"</th>
                                                    <th>"Actions"</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {resp.versions.into_iter().map(|v| {
                                                    let src_id = v.id;
                                                    let dl = build_file_download_url(src_id, false, Some(root_fid));
                                                    view! {
                                                        <tr>
                                                            <td class="mono">{format!("rev {}", v.revision)}</td>
                                                            <td>{v.filename.clone()}</td>
                                                            <td class="muted">{v.created_at}</td>
                                                            <td>
                                                                <div class="pill-group">
                                                                    <a href=dl download=v.filename class="btn btn-sm">"Download"</a>
                                                                    {(can_write && src_id != root_fid).then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            on:click=move |_| {
                                                                                let Some(client) = api_store.try_get_value() else {
                                                                                    return;
                                                                                };
                                                                                let Some(alive_tok) = alive.token() else {
                                                                                    return;
                                                                                };
                                                                                spawn_local(async move {
                                                                                    let res = client.restore_file_version(root_fid, src_id).await;
                                                                                    if !alive_tok.load(Ordering::Acquire) {
                                                                                        return;
                                                                                    }
                                                                                    match res {
                                                                                        Ok(_) => {
                                                                                            let _ = on_flash.try_run("Restored file revision.".to_string());
                                                                                            let _ = set_open_history_file.try_set(None);
                                                                                            let _ = on_reload_doc.try_run(());
                                                                                        }
                                                                                        Err(err) => {
                                                                                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                                                let _ = on_auth_err.try_run(err);
                                                                                            } else {
                                                                                                let _ = on_flash.try_run(err.message);
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                });
                                                                            }
                                                                        >
                                                                            "Restore"
                                                                        </button>
                                                                    })}
                                                                </div>
                                                            </td>
                                                        </tr>
                                                    }
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    </div>
                                    {(has_more && oldest_rev.is_some()).then(|| view! {
                                        <div style="margin-top:8px;text-align:center;">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || loading_more_hist.get()
                                                on:click=move |_| load_file_history(root_fid, oldest_rev, true)
                                            >
                                                {move || if loading_more_hist.get() { "Loading..." } else { "Load older revisions" }}
                                            </button>
                                        </div>
                                    })}
                                </div>
                            }.into_any()
                        }
                    }}
                </div>
            })}
        </div>
    }
}

// ============================================================================
// Document Relations & Links Panel
// ============================================================================

#[component]
pub fn RelationsPanel(
    api: ConsoleApi,
    document_id: Uuid,
    can_write: bool,
    on_open_doc: Callback<Uuid>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let (data, set_data) =
        signal(Option::<Result<ContentDocumentRelationsResponse, ApiClientError>>::None);
    let (target_id_input, set_target_id_input) = signal(String::new());
    let (relation_input, set_relation_input) = signal("related".to_string());
    let (note_input, set_note_input) = signal(String::new());
    let (busy, set_busy) = signal(false);

    let reload = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            let res = client.document_relations(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_data.try_set(Some(Err(err)));
                    }
                }
            }
        });
    };

    Effect::new(reload);

    let add_link = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let raw_id = target_id_input.get();
        let Ok(to_id) = Uuid::parse_str(raw_id.trim()) else {
            let _ = on_flash.try_run("Enter a valid target document UUID.".to_string());
            return;
        };
        let relation = relation_input.get().trim().to_string();
        if relation.is_empty() {
            let _ = on_flash.try_run("Relation label is required.".to_string());
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let note = note_input.get();
        let req = CreateDocumentLinkRequest {
            to_id,
            relation,
            note: (!note.trim().is_empty()).then(|| note.trim().to_string()),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.create_document_link(document_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_target_id_input.try_set(String::new());
                    let _ = set_note_input.try_set(String::new());
                    let _ = on_flash.try_run("Link added.".to_string());
                    reload();
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    view! {
        <div class="panel-box">
            <h3 style="margin-top:0;">"Links & Related Documents"</h3>

            {can_write.then(|| view! {
                <form on:submit=add_link class="inline-form">
                    <input
                        type="text"
                        placeholder="Target document UUID..."
                        class="text-input"
                        prop:value=move || target_id_input.get()
                        on:input=move |ev| set_target_id_input.set(event_target_value(&ev))
                    />
                    <input
                        type="text"
                        placeholder="Relation (e.g. related, supersedes)"
                        class="text-input"
                        prop:value=move || relation_input.get()
                        on:input=move |ev| set_relation_input.set(event_target_value(&ev))
                    />
                    <input
                        type="text"
                        placeholder="Optional note..."
                        class="text-input"
                        prop:value=move || note_input.get()
                        on:input=move |ev| set_note_input.set(event_target_value(&ev))
                    />
                    <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                        "Add link"
                    </button>
                </form>
            })}

            {move || match data.get() {
                None => view! { <p class="muted">"Loading relations..."</p> }.into_any(),
                Some(Err(err)) => view! { <div class="banner banner-err"><span>{err.message}</span></div> }.into_any(),
                Some(Ok(resp)) => view! {
                    <div>
                        <h4 style="margin:14px 0 8px;">"Explicit links"</h4>
                        {if resp.links.is_empty() {
                            view! { <p class="muted">"No explicit links yet."</p> }.into_any()
                        } else {
                            view! {
                                <div class="table-card" style="margin-bottom:14px;">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>"Direction"</th>
                                                <th>"Relation"</th>
                                                <th>"Document"</th>
                                                <th>"Note"</th>
                                                <th></th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {resp.links.into_iter().map(|link| {
                                                let tid = link.document.id;
                                                let rel = link.relation.clone();
                                                let dir = link.direction.clone();
                                                view! {
                                                    <tr>
                                                        <td><span class="badge">{link.direction.clone()}</span></td>
                                                        <td class="mono">{link.relation.clone()}</td>
                                                        <td>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    let _ = on_open_doc.try_run(tid);
                                                                }
                                                            >
                                                                {link.document.title}
                                                            </button>
                                                        </td>
                                                        <td class="muted">{link.note}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        let Some(client) = api_store.try_get_value() else {
                                                                            return;
                                                                        };
                                                                        let Some(alive_tok) = alive.token() else {
                                                                            return;
                                                                        };
                                                                        let req = DeleteDocumentLinkRequest {
                                                                            to_id: tid,
                                                                            relation: rel.clone(),
                                                                            direction: Some(dir.clone()),
                                                                            reason: None,
                                                                        };
                                                                        spawn_local(async move {
                                                                            let res = client.delete_document_link(document_id, &req).await;
                                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                                return;
                                                                            }
                                                                            match res {
                                                                                Ok(_) => {
                                                                                    let _ = on_flash.try_run("Link removed.".to_string());
                                                                                    reload();
                                                                                }
                                                                                Err(err) => {
                                                                                    if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                                        let _ = on_auth_err.try_run(err);
                                                                                    } else {
                                                                                        let _ = on_flash.try_run(err.message);
                                                                                    }
                                                                                }
                                                                            }
                                                                        });
                                                                    }
                                                                >
                                                                    "Remove"
                                                                </button>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }}

                        <h4 style="margin:14px 0 8px;">"Related by tags & context"</h4>
                        {if resp.related.is_empty() {
                            view! { <p class="muted">"No related documents found."</p> }.into_any()
                        } else {
                            view! {
                                <div class="table-card">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>"Document"</th>
                                                <th>"Space"</th>
                                                <th>"Why related"</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {resp.related.into_iter().map(|r| {
                                                let rid = r.id;
                                                let shared = if r.shared_tags.is_empty() {
                                                    r.relation_kind
                                                } else {
                                                    format!("shared tags: {}", r.shared_tags.join(", "))
                                                };
                                                view! {
                                                    <tr>
                                                        <td>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    let _ = on_open_doc.try_run(rid);
                                                                }
                                                            >
                                                                {r.title}
                                                            </button>
                                                        </td>
                                                        <td class="muted">{r.space}</td>
                                                        <td class="muted">{shared}</td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }}
                    </div>
                }.into_any(),
            }}
        </div>
    }
}

// ============================================================================
// Document Access & Sharing Panel (Space move, Members, Circles, Secret confirm)
// ============================================================================

#[component]
pub fn AccessPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    allowed_spaces: Signal<Vec<String>>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let (target_space, set_target_space) = signal(String::new());
    let (member_name, set_member_name) = signal(String::new());
    let (member_role, set_member_role) = signal("read".to_string());
    let (circle_name, set_circle_name) = signal(String::new());
    let (circle_access, set_circle_access) = signal("read".to_string());
    let (confirm_secret, set_confirm_secret) = signal(false);
    let (busy, set_busy) = signal(false);

    let is_owner = move || doc.get().my_access == "owner";
    let has_secret = move || doc.get().has_secret;

    let move_space = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let sp = target_space.get().trim().to_string();
        if sp.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let req = MoveDocumentSpaceRequest {
            space: sp,
            confirm_share_secret: confirm_secret.get_untracked().then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.move_document_space(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_confirm_secret.try_set(false);
                    let _ = on_flash.try_run("Moved document to new space.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() {
                        let _ = on_flash.try_run(
                            "Document contains a secret: check 'Confirm sharing secret' and retry."
                                .to_string(),
                        );
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let add_member = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let member = member_name.get().trim().to_string();
        if member.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let req = AddDocumentMemberRequest {
            member,
            role: member_role.get(),
            confirm_share_secret: confirm_secret.get_untracked().then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.add_document_member(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_member_name.try_set(String::new());
                    let _ = set_confirm_secret.try_set(false);
                    let _ = on_flash.try_run("Member added.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() {
                        let _ = on_flash.try_run(
                            "Document contains a secret: check 'Confirm sharing secret' and retry."
                                .to_string(),
                        );
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let link_circle = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let circle = circle_name.get().trim().to_string();
        if circle.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let req = LinkDocumentCircleRequest {
            circle,
            access: Some(circle_access.get()),
            confirm_share_secret: confirm_secret.get_untracked().then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.link_document_circle(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_circle_name.try_set(String::new());
                    let _ = set_confirm_secret.try_set(false);
                    let _ = on_flash.try_run("Circle linked.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() {
                        let _ = on_flash.try_run(
                            "Document contains a secret: check 'Confirm sharing secret' and retry."
                                .to_string(),
                        );
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    view! {
        <div class="panel-box">
            <h3 style="margin-top:0;">"Access & Sharing"</h3>
            <p class="muted" style="margin-top:0;">
                {move || {
                    let d = doc.get();
                    format!("Space: {} - Your access: {}", d.space, d.my_access)
                }}
            </p>

            <Show when=move || is_owner() && has_secret()>
                <div class="banner banner-warn">
                    <label class="checkbox-label">
                        <input
                            type="checkbox"
                            prop:checked=move || confirm_secret.get()
                            on:change=move |ev| {
                                if let Some(target) = ev.target()
                                    && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                {
                                    set_confirm_secret.set(input.checked());
                                }
                            }
                        />
                        <span>"Confirm sharing secret when moving space or adding members/circles"</span>
                    </label>
                </div>
            </Show>

            <Show when=is_owner>
                <form on:submit=move_space class="inline-form">
                    <select
                        class="text-input"
                        on:change=move |ev| set_target_space.set(event_target_value(&ev))
                    >
                        <option value="">"Move to space..."</option>
                        {move || allowed_spaces.get().into_iter().map(|sp| {
                            let val = sp.clone();
                            view! {
                                <option value=val>{sp}</option>
                            }
                        }).collect_view()}
                    </select>
                    <button type="submit" class="btn btn-sm" disabled=move || busy.get()>
                        "Move space"
                    </button>
                </form>
            </Show>

            <h4 style="margin:14px 0 8px;">"Members"</h4>
            <Show when=is_owner>
                <form on:submit=add_member class="inline-form">
                    <input
                        type="text"
                        placeholder="Username (e.g. alice)"
                        class="text-input"
                        prop:value=move || member_name.get()
                        on:input=move |ev| set_member_name.set(event_target_value(&ev))
                    />
                    <select
                        class="text-input"
                        prop:value=move || member_role.get()
                        on:change=move |ev| set_member_role.set(event_target_value(&ev))
                    >
                        <option value="read">"read"</option>
                        <option value="write">"write"</option>
                        <option value="owner">"owner"</option>
                    </select>
                    <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                        "Add member"
                    </button>
                </form>
            </Show>

            <div class="table-card" style="margin-bottom:14px;">
                <table>
                    <thead>
                        <tr>
                            <th>"Member"</th>
                            <th>"Role"</th>
                            <th>"From version"</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || {
                            let d = doc.get();
                            let doc_id = d.id;
                            let owner = d.my_access == "owner";
                            d.members.into_iter().map(|m| {
                                let name_role = m.member.clone();
                                let name_rm = m.member.clone();
                                let cur_role = m.role.clone();
                                view! {
                                    <tr>
                                        <td><strong>{m.member}</strong></td>
                                        <td>
                                            {if owner {
                                                let prev_role = cur_role.clone();
                                                view! {
                                                    <select
                                                        class="text-input"
                                                        prop:value=cur_role
                                                        on:change=move |ev| {
                                                            let select_el = ev
                                                                .target()
                                                                .and_then(|t| t.dyn_into::<web_sys::HtmlSelectElement>().ok());
                                                            let Some(client) = api_store.try_get_value() else {
                                                                return;
                                                            };
                                                            let Some(alive_tok) = alive.token() else {
                                                                return;
                                                            };
                                                            let new_role = event_target_value(&ev);
                                                            let member = name_role.clone();
                                                            let revert_to = prev_role.clone();
                                                            spawn_local(async move {
                                                                let res = client.set_document_member_role(
                                                                    doc_id,
                                                                    &member,
                                                                    &SetRoleRequest { role: new_role, reason: None },
                                                                ).await;
                                                                if !alive_tok.load(Ordering::Acquire) {
                                                                    return;
                                                                }
                                                                match res {
                                                                    Ok(_) => {
                                                                        let _ = on_flash.try_run("Updated member role.".to_string());
                                                                        let _ = on_reload_doc.try_run(());
                                                                    }
                                                                    Err(err) => {
                                                                        if let Some(el) = select_el {
                                                                            el.set_value(&revert_to);
                                                                        }
                                                                        if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                            let _ = on_auth_err.try_run(err);
                                                                        } else {
                                                                            let _ = on_flash.try_run(err.message);
                                                                        }
                                                                    }
                                                                }
                                                            });
                                                        }
                                                    >
                                                        <option value="read">"read"</option>
                                                        <option value="write">"write"</option>
                                                        <option value="owner">"owner"</option>
                                                    </select>
                                                }.into_any()
                                            } else {
                                                view! { <span class="badge">{cur_role}</span> }.into_any()
                                            }}
                                        </td>
                                        <td class="mono muted">{format!("v{}", m.from_version)}</td>
                                        <td>
                                            {owner.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| {
                                                        let Some(client) = api_store.try_get_value() else {
                                                            return;
                                                        };
                                                        let Some(alive_tok) = alive.token() else {
                                                            return;
                                                        };
                                                        let member = name_rm.clone();
                                                        spawn_local(async move {
                                                            let res = client.remove_document_member(
                                                                doc_id,
                                                                &member,
                                                                &OptionalReasonRequest::default(),
                                                            ).await;
                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                return;
                                                            }
                                                            match res {
                                                                Ok(_) => {
                                                                    let _ = on_flash.try_run("Removed member.".to_string());
                                                                    let _ = on_reload_doc.try_run(());
                                                                }
                                                                Err(err) => {
                                                                    if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                        let _ = on_auth_err.try_run(err);
                                                                    } else {
                                                                        let _ = on_flash.try_run(err.message);
                                                                    }
                                                                }
                                                            }
                                                        });
                                                    }
                                                >
                                                    "Remove"
                                                </button>
                                            })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()
                        }}
                    </tbody>
                </table>
            </div>

            <h4 style="margin:14px 0 8px;">"Linked circles"</h4>
            <Show when=is_owner>
                <form on:submit=link_circle class="inline-form">
                    <input
                        type="text"
                        placeholder="Circle name (e.g. family)"
                        class="text-input"
                        prop:value=move || circle_name.get()
                        on:input=move |ev| set_circle_name.set(event_target_value(&ev))
                    />
                    <select
                        class="text-input"
                        prop:value=move || circle_access.get()
                        on:change=move |ev| set_circle_access.set(event_target_value(&ev))
                    >
                        <option value="read">"read"</option>
                        <option value="write">"write"</option>
                    </select>
                    <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                        "Link circle"
                    </button>
                </form>
            </Show>

            <div class="table-card">
                <table>
                    <thead>
                        <tr>
                            <th>"Circle"</th>
                            <th>"Access"</th>
                            <th>"From version"</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || {
                            let d = doc.get();
                            let doc_id = d.id;
                            let owner = d.my_access == "owner";
                            d.circles.into_iter().map(|c| {
                                let cname_acc = c.circle.clone();
                                let cname_rm = c.circle.clone();
                                let cur_acc = c.access.clone();
                                view! {
                                    <tr>
                                        <td><strong>{c.circle}</strong></td>
                                        <td>
                                            {if owner {
                                                let prev_acc = cur_acc.clone();
                                                view! {
                                                    <select
                                                        class="text-input"
                                                        prop:value=cur_acc
                                                        on:change=move |ev| {
                                                            let select_el = ev
                                                                .target()
                                                                .and_then(|t| t.dyn_into::<web_sys::HtmlSelectElement>().ok());
                                                            let Some(client) = api_store.try_get_value() else {
                                                                return;
                                                            };
                                                            let Some(alive_tok) = alive.token() else {
                                                                return;
                                                            };
                                                            let new_acc = event_target_value(&ev);
                                                            let circle = cname_acc.clone();
                                                            let revert_to = prev_acc.clone();
                                                            spawn_local(async move {
                                                                let res = client.set_document_circle_access(
                                                                    doc_id,
                                                                    &circle,
                                                                    &SetCircleAccessRequest { access: new_acc, reason: None },
                                                                ).await;
                                                                if !alive_tok.load(Ordering::Acquire) {
                                                                    return;
                                                                }
                                                                match res {
                                                                    Ok(_) => {
                                                                        let _ = on_flash.try_run("Updated circle access.".to_string());
                                                                        let _ = on_reload_doc.try_run(());
                                                                    }
                                                                    Err(err) => {
                                                                        if let Some(el) = select_el {
                                                                            el.set_value(&revert_to);
                                                                        }
                                                                        if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                            let _ = on_auth_err.try_run(err);
                                                                        } else {
                                                                            let _ = on_flash.try_run(err.message);
                                                                        }
                                                                    }
                                                                }
                                                            });
                                                        }
                                                    >
                                                        <option value="read">"read"</option>
                                                        <option value="write">"write"</option>
                                                    </select>
                                                }.into_any()
                                            } else {
                                                view! { <span class="badge">{cur_acc}</span> }.into_any()
                                            }}
                                        </td>
                                        <td class="mono muted">{format!("v{}", c.from_version)}</td>
                                        <td>
                                            {owner.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| {
                                                        let Some(client) = api_store.try_get_value() else {
                                                            return;
                                                        };
                                                        let Some(alive_tok) = alive.token() else {
                                                            return;
                                                        };
                                                        let circle = cname_rm.clone();
                                                        spawn_local(async move {
                                                            let res = client.unlink_document_circle(
                                                                doc_id,
                                                                &circle,
                                                                &OptionalReasonRequest::default(),
                                                            ).await;
                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                return;
                                                            }
                                                            match res {
                                                                Ok(_) => {
                                                                    let _ = on_flash.try_run("Unlinked circle.".to_string());
                                                                    let _ = on_reload_doc.try_run(());
                                                                }
                                                                Err(err) => {
                                                                    if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                        let _ = on_auth_err.try_run(err);
                                                                    } else {
                                                                        let _ = on_flash.try_run(err.message);
                                                                    }
                                                                }
                                                            }
                                                        });
                                                    }
                                                >
                                                    "Unlink"
                                                </button>
                                            })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()
                        }}
                    </tbody>
                </table>
            </div>
        </div>
    }
}

// ============================================================================
// Document Secret Panel (Explicit audited Reveal, Set/Rotate, Version history)
// ============================================================================

const EMPTY_SECRET_TEMPLATE: &str = "{\n  \n}";

#[component]
pub fn SecretPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let reveal_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let (revealed, set_revealed) = signal(Option::<SecretRevealResponse>::None);
    let (versions, set_versions) = signal(Option::<SecretVersionsResponse>::None);
    let (draft_json, set_draft_json) = signal(EMPTY_SECRET_TEMPLATE.to_string());
    let (draft_from_reveal, set_draft_from_reveal) = signal(false);
    let (reason, set_reason) = signal(String::new());
    let (busy, set_busy) = signal(false);

    let do_reveal = move |version: Option<i32>| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = reveal_gen.next_token() else {
            return;
        };
        let doc_id = doc.get_untracked().id;
        set_busy.set(true);
        spawn_local(async move {
            let res = client
                .reveal_document_secret(
                    doc_id,
                    &SecretRevealRequest {
                        version,
                        reason: Some("Console secret reveal".to_string()),
                    },
                )
                .await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_revealed.try_set(Some(resp));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let load_versions = move |_| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_id = doc.get_untracked().id;
        spawn_local(async move {
            let res = client.document_secret_versions(doc_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_versions.try_set(Some(resp));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
        });
    };

    let save_secret = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let raw = draft_json.get();
        let data: serde_json::Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                let _ = on_flash.try_run(format!("Secret must be valid JSON: {err}"));
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let d = doc.get_untracked();
        let r = reason.get();
        // Use expected_version = Some(0) on create so concurrent creation fails closed with 409.
        let req = PutSecretRequest {
            data,
            expected_version: Some(d.secret_version.unwrap_or(0)),
            reason: (!r.trim().is_empty()).then(|| r.trim().to_string()),
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.put_document_secret(d.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    reveal_gen.bump();
                    let _ = set_reason.try_set(String::new());
                    let _ = set_revealed.try_set(None);
                    let _ = set_draft_json.try_set(EMPTY_SECRET_TEMPLATE.to_string());
                    let _ = set_draft_from_reveal.try_set(false);
                    let _ = on_flash.try_run(format!("Saved secret v{}.", resp.version));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    view! {
        <div class="panel-box">
            <div class="sheet-header" style="margin-bottom:10px;">
                <h3 style="margin:0;">"Vault Secret"</h3>
                <div class="pill-group">
                    <Show when=move || doc.get().has_secret && doc.get().can_reveal_secret>
                        <button
                            type="button"
                            class="btn btn-primary btn-sm"
                            disabled=move || busy.get()
                            on:click=move |_| do_reveal(None)
                        >
                            "Reveal secret"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=load_versions
                        >
                            "Secret versions"
                        </button>
                    </Show>
                </div>
            </div>

            <p class="muted" style="margin-top:0;">
                {move || {
                    let d = doc.get();
                    if d.has_secret {
                        format!(
                            "Encrypted secret stored (v{}). Revealing is explicitly audited.",
                            d.secret_version.unwrap_or(1)
                        )
                    } else {
                        "No secret attached to this document yet.".to_string()
                    }
                }}
            </p>

            {move || revealed.get().map(|sec| {
                let pretty = serde_json::to_string_pretty(&sec.data).unwrap_or_default();
                let copy_val = pretty.clone();
                let load_val = pretty.clone();
                let can_load = !sec.is_historical && doc.get().can_manage_secret;
                view! {
                    <div class="subpanel" style="margin-bottom:14px;">
                        <div class="sheet-header" style="margin-bottom:8px;">
                            <span class="badge badge-warn">
                                {format!("Secret v{} (updated {} by {})", sec.version, sec.updated_at, sec.updated_by)}
                            </span>
                            <div class="pill-group">
                                {can_load.then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            set_draft_json.set(load_val.clone());
                                            set_draft_from_reveal.set(true);
                                        }
                                    >
                                        "Load into editor"
                                    </button>
                                })}
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        let Some(alive_tok) = alive.token() else {
                                            return;
                                        };
                                        if let Some(w) = web_sys::window() {
                                            let p = w.navigator().clipboard().write_text(&copy_val);
                                            spawn_local(async move {
                                                let res = JsFuture::from(p).await;
                                                if !alive_tok.load(Ordering::Acquire) {
                                                    return;
                                                }
                                                match res {
                                                    Ok(_) => {
                                                        let _ = on_flash.try_run("Secret copied to clipboard.".to_string());
                                                    }
                                                    Err(_) => {
                                                        let _ = on_flash.try_run("Clipboard permission denied.".to_string());
                                                    }
                                                }
                                            });
                                        }
                                    }
                                >
                                    "Copy"
                                </button>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        reveal_gen.bump();
                                        set_busy.set(false);
                                        set_revealed.set(None);
                                        if draft_from_reveal.get_untracked() {
                                            set_draft_json.set(EMPTY_SECRET_TEMPLATE.to_string());
                                            set_draft_from_reveal.set(false);
                                        }
                                    }
                                >
                                    "Hide"
                                </button>
                            </div>
                        </div>
                        <pre class="preview-pre">{pretty}</pre>
                    </div>
                }
            })}

            {move || versions.get().map(|vresp| view! {
                <div class="subpanel" style="margin-bottom:14px;">
                    <div class="sheet-header" style="margin-bottom:6px;">
                        <strong>"Secret version history"</strong>
                        <button type="button" class="btn btn-sm" on:click=move |_| set_versions.set(None)>
                            "Close"
                        </button>
                    </div>
                    <div class="pill-group">
                        {vresp.versions.into_iter().map(|v| {
                            let ver = v.version;
                            view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| do_reveal(Some(ver))
                                >
                                    {format!("v{ver} ({})", v.changed_at)}
                                </button>
                            }
                        }).collect_view()}
                    </div>
                </div>
            })}

            <Show when=move || doc.get().can_manage_secret>
                <form on:submit=save_secret style="margin-top:12px;">
                    <div class="nav-label" style="padding:0 0 6px;">
                        {move || if doc.get().has_secret { "Rotate secret (JSON)" } else { "Store secret (JSON)" }}
                    </div>
                    <textarea
                        class="body-textarea"
                        style="min-height:140px;"
                        prop:value=move || draft_json.get()
                        on:input=move |ev| {
                            set_draft_json.set(event_target_value(&ev));
                        }
                    />
                    <div class="inline-form" style="margin-top:8px;">
                        <input
                            type="text"
                            placeholder="Optional audit reason..."
                            class="text-input"
                            prop:value=move || reason.get()
                            on:input=move |ev| set_reason.set(event_target_value(&ev))
                        />
                        <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                            "Save secret"
                        </button>
                    </div>
                </form>
            </Show>
        </div>
    }
}
