use std::collections::BTreeSet;

use leptos::prelude::*;
use myctx_text::diff::{DiffLine, DiffLineKind, DiffRenderItem, LineDiffResult, MetadataChange};

#[component]
pub fn DiffView(
    diff: LineDiffResult,
    meta_changes: Vec<MetadataChange>,
    comparison_label: String,
) -> impl IntoView {
    let (expanded_chunks, set_expanded_chunks) = signal(BTreeSet::<usize>::new());

    view! {
        <div>
            <div class="pill-group u-mb-10">
                <span class="badge badge-ok">{format!("+{} lines", diff.added)}</span>
                <span class="badge badge-warn">{format!("-{} lines", diff.removed)}</span>
                <span class="muted u-text-12">{comparison_label}</span>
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
            } else if diff.added == 0 && diff.removed == 0 {
                view! {
                    <div class="banner">
                        <span>"No body text changes between these versions."</span>
                    </div>
                }.into_any()
            } else {
                let fallback = diff.fallback_used;
                view! {
                    <div>
                        {fallback.then(|| view! {
                            <div class="banner banner-warn u-mb-10">
                                <span>"Changes exceeded exact diff budget; showing full before and after lines."</span>
                            </div>
                        })}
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
                    </div>
                }.into_any()
            }}
        </div>
    }
}

fn render_diff_line(line: DiffLine) -> AnyView {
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
