use leptos::ev;
use leptos::prelude::*;
use myctx_text::markdown::{BlockNode, InlineNode, InternalLinkCanonicalizer, parse_markdown_with};

/// Safe Markdown renderer converting `myctx_text::markdown` AST directly to Leptos DOM nodes
/// with zero raw `inner_html`.
#[component]
pub fn MarkdownBodyView(
    source: Signal<String>,
    on_navigate_href: Callback<String>,
    #[prop(optional)] canonicalize_internal: Option<InternalLinkCanonicalizer>,
) -> impl IntoView {
    view! {
        <div class="md-body">
            {move || {
                let parsed = parse_markdown_with(&source.get(), canonicalize_internal);
                let truncated = parsed.truncated;
                view! {
                    {truncated.then(|| view! {
                        <div class="banner banner-warn">
                            <span>"Rendered Markdown was truncated for display. Switch to Source view to inspect the full text."</span>
                        </div>
                    })}
                    {render_blocks(parsed.blocks, on_navigate_href)}
                }
            }}
        </div>
    }
}

fn render_blocks(blocks: Vec<BlockNode>, on_navigate_href: Callback<String>) -> AnyView {
    blocks
        .into_iter()
        .map(|block| render_block(block, on_navigate_href))
        .collect_view()
        .into_any()
}

fn render_block(block: BlockNode, on_navigate_href: Callback<String>) -> AnyView {
    match block {
        BlockNode::Heading { id, level, inlines } => {
            let children = render_inlines(inlines, on_navigate_href);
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
            view! { <p class="md-p">{render_inlines(inlines, on_navigate_href)}</p> }.into_any()
        }
        BlockNode::Blockquote(inner) => view! {
            <blockquote class="md-quote">{render_blocks(inner, on_navigate_href)}</blockquote>
        }
        .into_any(),
        BlockNode::List { ordered, items } => {
            let rendered_items = items
                .into_iter()
                .map(|item| {
                    let main = render_inlines(item.inlines, on_navigate_href);
                    let nested = if item.children.is_empty() {
                        None
                    } else {
                        Some(render_blocks(item.children, on_navigate_href))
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
                .map(|cell| view! { <th>{render_inlines(cell, on_navigate_href)}</th> })
                .collect_view();
            let body_rows = rows
                .into_iter()
                .map(|row| {
                    let cells = row
                        .into_iter()
                        .map(|cell| view! { <td>{render_inlines(cell, on_navigate_href)}</td> })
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

fn render_inlines(inlines: Vec<InlineNode>, on_navigate_href: Callback<String>) -> AnyView {
    inlines
        .into_iter()
        .map(|node| match node {
            InlineNode::Text(t) => view! { <span>{t}</span> }.into_any(),
            InlineNode::Code(c) => view! { <code class="md-inline-code">{c}</code> }.into_any(),
            InlineNode::Strong(children) => {
                view! { <strong>{render_inlines(children, on_navigate_href)}</strong> }.into_any()
            }
            InlineNode::Em(children) => {
                view! { <em>{render_inlines(children, on_navigate_href)}</em> }.into_any()
            }
            InlineNode::Strike(children) => {
                view! { <del>{render_inlines(children, on_navigate_href)}</del> }.into_any()
            }
            InlineNode::Link {
                href,
                internal,
                children,
            } => {
                let inner = render_inlines(children, on_navigate_href);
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
                                let _ = on_navigate_href.try_run(click_href.clone());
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
