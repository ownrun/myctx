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
    let empty_diff_copy = if comparison_label.trim().is_empty() {
        "No differences between these versions.".to_string()
    } else {
        format!("No differences between {comparison_label}.")
    };

    let has_meta = !meta_changes.is_empty();
    view! {
        <>
            {has_meta.then(|| view! {
                <div class="diff-meta-changes">
                    {meta_changes.into_iter().map(|c| view! {
                        <div class="diff-meta-row">
                            <span class="diff-meta-field">{c.field}</span>
                            <span class="diff-meta-del mono-wrap">{c.before}</span>
                            <span class="diff-meta-arrow" aria-hidden="true">"\u{2192}"</span>
                            <span class="diff-meta-add mono-wrap">{c.after}</span>
                        </div>
                    }).collect_view()}
                </div>
            })}

            {if diff.too_large {
                view! {
                    <div class="empty-row">
                        "This document exceeds 1,500 lines for inline diff. Switch to "
                        <strong>"Version"</strong>
                        " view to inspect each revision."
                    </div>
                }.into_any()
            } else if diff.added == 0 && diff.removed == 0 && !has_meta {
                view! {
                    <div class="empty-row">{empty_diff_copy}</div>
                }.into_any()
            } else if diff.added == 0 && diff.removed == 0 {
                view! {
                    <div class="empty-row">"Body text unchanged (metadata updated above)."</div>
                }.into_any()
            } else {
                let fallback = diff.fallback_used;
                view! {
                    <>
                        {fallback.then(|| view! {
                            <div class="diff-notice">
                                "Large edit between revisions - showing full before/after blocks."
                            </div>
                        })}
                        <div class="diff-lines" role="region" aria-label="Line diff">
                            {diff.items.into_iter().map(|item| match item {
                                DiffRenderItem::Line(line) => render_diff_line(line),
                                DiffRenderItem::Collapsed { id: chunk_id, lines } => {
                                    let count = lines.len();
                                    view! {
                                        <>
                                            {move || {
                                                if expanded_chunks.get().contains(&chunk_id) {
                                                    lines.iter().cloned().map(render_diff_line).collect_view().into_any()
                                                } else {
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="diff-collapse-btn tabular"
                                                            on:click=move |_| {
                                                                set_expanded_chunks.update(|set| {
                                                                    set.insert(chunk_id);
                                                                });
                                                            }
                                                        >
                                                            {format!("\u{22EF} {count} unchanged lines")}
                                                        </button>
                                                    }.into_any()
                                                }
                                            }}
                                        </>
                                    }.into_any()
                                }
                            }).collect_view()}
                        </div>
                    </>
                }.into_any()
            }}
        </>
    }
}

fn render_diff_line(line: DiffLine) -> AnyView {
    let (cls, prefix) = match line.kind {
        DiffLineKind::Context => ("diff-line diff-line-context", " "),
        DiffLineKind::Add => ("diff-line diff-line-add", "+"),
        DiffLineKind::Del => ("diff-line diff-line-del", "\u{2212}"),
    };
    let old_s = line.old_line.map_or_else(String::new, |n| n.to_string());
    let new_s = line.new_line.map_or_else(String::new, |n| n.to_string());
    view! {
        <div class=cls>
            <span class="diff-ln tabular">{old_s}</span>
            <span class="diff-ln tabular">{new_s}</span>
            <span class="diff-sign" aria-hidden="true">{prefix}</span>
            <span class="diff-code">{line.text}</span>
        </div>
    }
    .into_any()
}
