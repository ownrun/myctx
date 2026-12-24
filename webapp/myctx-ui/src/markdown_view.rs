use std::collections::BTreeSet;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use myctx_text::markdown::{BlockNode, InlineNode, InternalLinkCanonicalizer, parse_markdown_with};

use crate::icon::{Icon, IconName, IconSize};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedLink {
    Internal(String),
    External(String),
    Blocked,
}

fn current_browser_origin() -> Option<String> {
    web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .filter(|o| !o.is_empty() && o != "null")
}

/// Canonicalize same-origin absolute Console links through the same internal canonicalizer used
/// for relative links so absolute links like `https://console.example/?draft=...` cannot bypass
/// draft stripping or smuggle `/api/draft/...` URLs.
fn resolve_markdown_link(
    href: &str,
    internal: bool,
    current_origin: Option<&str>,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
) -> ResolvedLink {
    if internal {
        return ResolvedLink::Internal(href.to_string());
    }
    let Some(origin) = current_origin.map(str::trim).filter(|o| !o.is_empty()) else {
        return ResolvedLink::External(href.to_string());
    };
    let origin_no_slash = origin.trim_end_matches('/');
    if href.len() < origin_no_slash.len()
        || !href
            .get(..origin_no_slash.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(origin_no_slash))
    {
        return ResolvedLink::External(href.to_string());
    }
    let rest = &href[origin_no_slash.len()..];
    if !rest.is_empty() && !matches!(rest.as_bytes()[0], b'/' | b'?' | b'#') {
        // Different host sharing a prefix (e.g. `https://app.example.evil`).
        return ResolvedLink::External(href.to_string());
    }
    let without_hash = rest.split_once('#').map_or(rest, |(before, _)| before);
    let (path, query) = without_hash
        .split_once('?')
        .map_or((without_hash, ""), |(p, q)| (p, q));
    if path.to_ascii_lowercase().starts_with("/api/draft") {
        return ResolvedLink::Blocked;
    }
    if path.is_empty() || path == "/" {
        if let Some(canon_fn) = canonicalize_internal {
            return match canon_fn(query) {
                Some(canon) => ResolvedLink::Internal(canon),
                None => ResolvedLink::Blocked,
            };
        }
        return ResolvedLink::Blocked;
    }
    // Non-root same-origin path: block if query mentions `draft` (raw or percent-encoded).
    let query_lower = query.to_ascii_lowercase();
    if query_lower.contains("draft=") || query_lower.contains("draft%3d") {
        return ResolvedLink::Blocked;
    }
    ResolvedLink::External(href.to_string())
}

/// Safe Markdown renderer converting `myctx_text::markdown` AST directly to Leptos DOM nodes
/// with zero raw `inner_html`.
#[component]
pub fn MarkdownBodyView(
    source: Signal<String>,
    on_navigate_href: Callback<String>,
    #[prop(optional)] canonicalize_internal: Option<InternalLinkCanonicalizer>,
    #[prop(optional)] collapsible: bool,
    #[prop(optional)] collapsed_sections: Option<Signal<BTreeSet<String>>>,
    #[prop(optional)] on_toggle_section: Option<Callback<String>>,
) -> impl IntoView {
    let origin = current_browser_origin();
    let (local_collapsed, set_local_collapsed) = signal(BTreeSet::<String>::new());
    let collapsed_sig: Signal<BTreeSet<String>> =
        collapsed_sections.unwrap_or_else(|| local_collapsed.into());
    let toggle_cb = on_toggle_section.unwrap_or_else(|| {
        Callback::new(move |id: String| {
            set_local_collapsed.update(|set| {
                if !set.remove(&id) {
                    set.insert(id);
                }
            });
        })
    });

    view! {
        <div class="md-body">
            {move || {
                let parsed = parse_markdown_with(&source.get(), canonicalize_internal);
                let truncated = parsed.truncated;
                let content = if collapsible {
                    render_collapsible_blocks(
                        parsed.blocks,
                        on_navigate_href,
                        origin.as_deref(),
                        canonicalize_internal,
                        collapsed_sig,
                        toggle_cb,
                    )
                } else {
                    render_blocks(
                        parsed.blocks,
                        on_navigate_href,
                        origin.as_deref(),
                        canonicalize_internal,
                    )
                };
                view! {
                    {truncated.then(|| view! {
                        <div class="banner banner-warn">
                            <span>"Rendered Markdown was truncated for display."</span>
                        </div>
                    })}
                    {content}
                }
            }}
        </div>
    }
}

enum MarkdownSection {
    Loose(BlockNode),
    Collapsible {
        id: String,
        level: u8,
        inlines: Vec<InlineNode>,
        children: Vec<MarkdownSection>,
    },
}

fn group_collapsible_sections(blocks: Vec<BlockNode>) -> Vec<MarkdownSection> {
    let mut sections: Vec<MarkdownSection> = Vec::new();
    for block in blocks {
        match block {
            BlockNode::Heading {
                id,
                level: 2,
                inlines,
            } => {
                sections.push(MarkdownSection::Collapsible {
                    id,
                    level: 2,
                    inlines,
                    children: Vec::new(),
                });
            }
            BlockNode::Heading {
                id,
                level: 3,
                inlines,
            } => {
                let sub = MarkdownSection::Collapsible {
                    id,
                    level: 3,
                    inlines,
                    children: Vec::new(),
                };
                if let Some(MarkdownSection::Collapsible {
                    level: 2, children, ..
                }) = sections.last_mut()
                {
                    children.push(sub);
                } else {
                    sections.push(sub);
                }
            }
            BlockNode::Heading {
                id,
                level: 1,
                inlines,
            } => {
                sections.push(MarkdownSection::Loose(BlockNode::Heading {
                    id,
                    level: 1,
                    inlines,
                }));
            }
            other => {
                if let Some(MarkdownSection::Collapsible {
                    level: 2, children, ..
                }) = sections.last_mut()
                {
                    if let Some(MarkdownSection::Collapsible {
                        level: 3,
                        children: sub_children,
                        ..
                    }) = children.last_mut()
                    {
                        sub_children.push(MarkdownSection::Loose(other));
                    } else {
                        children.push(MarkdownSection::Loose(other));
                    }
                } else if let Some(MarkdownSection::Collapsible { children, .. }) =
                    sections.last_mut()
                {
                    children.push(MarkdownSection::Loose(other));
                } else {
                    sections.push(MarkdownSection::Loose(other));
                }
            }
        }
    }
    sections
}

fn render_collapsible_sections(
    sections: Vec<MarkdownSection>,
    on_navigate_href: Callback<String>,
    origin: Option<&str>,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
    collapsed_sections: Signal<BTreeSet<String>>,
    on_toggle_section: Callback<String>,
) -> AnyView {
    sections
        .into_iter()
        .map(|sec| match sec {
            MarkdownSection::Loose(block) => {
                render_block(block, on_navigate_href, origin, canonicalize_internal, false)
            }
            MarkdownSection::Collapsible {
                id,
                level,
                inlines,
                children,
            } => {
                let heading_children =
                    render_inlines(inlines, on_navigate_href, origin, canonicalize_internal);
                let body_view = render_collapsible_sections(
                    children,
                    on_navigate_href,
                    origin,
                    canonicalize_internal,
                    collapsed_sections,
                    on_toggle_section,
                );
                let id_toggle = id.clone();
                let id_check = id.clone();
                let is_collapsed =
                    Signal::derive(move || collapsed_sections.get().contains(&id_check));
                let toggle_btn = view! {
                    <button
                        type="button"
                        class="md-section-toggle"
                        aria-label=move || {
                            if is_collapsed.get() {
                                "Expand section"
                            } else {
                                "Collapse section"
                            }
                        }
                        aria-expanded=move || if is_collapsed.get() { "false" } else { "true" }
                        on:click=move |_| {
                            let _ = on_toggle_section.try_run(id_toggle.clone());
                        }
                    >
                        <span
                            class="md-section-chevron"
                            class:md-section-chevron-collapsed=move || is_collapsed.get()
                            aria-hidden="true"
                        >
                            <Icon name=IconName::ChevronDown size=IconSize::Sm />
                        </span>
                    </button>
                };
                let heading_tag = if level == 2 {
                    view! {
                        <h2 id=id class="md-h2 md-section-heading md-heading-collapsible">
                            {toggle_btn}
                            <span>{heading_children}</span>
                        </h2>
                    }
                    .into_any()
                } else {
                    view! {
                        <h3 id=id class="md-h3 md-section-heading md-heading-collapsible">
                            {toggle_btn}
                            <span>{heading_children}</span>
                        </h3>
                    }
                    .into_any()
                };
                view! {
                    <section class="md-section" class:md-section-collapsed=move || is_collapsed.get()>
                        {heading_tag}
                        <div class="md-section-body" class:u-hidden=move || is_collapsed.get()>
                            {body_view}
                        </div>
                    </section>
                }
                .into_any()
            }
        })
        .collect_view()
        .into_any()
}

fn render_collapsible_blocks(
    blocks: Vec<BlockNode>,
    on_navigate_href: Callback<String>,
    origin: Option<&str>,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
    collapsed_sections: Signal<BTreeSet<String>>,
    on_toggle_section: Callback<String>,
) -> AnyView {
    let sections = group_collapsible_sections(blocks);
    render_collapsible_sections(
        sections,
        on_navigate_href,
        origin,
        canonicalize_internal,
        collapsed_sections,
        on_toggle_section,
    )
}

fn render_blocks(
    blocks: Vec<BlockNode>,
    on_navigate_href: Callback<String>,
    origin: Option<&str>,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
) -> AnyView {
    render_blocks_nested(
        blocks,
        on_navigate_href,
        origin,
        canonicalize_internal,
        false,
    )
}

fn render_blocks_nested(
    blocks: Vec<BlockNode>,
    on_navigate_href: Callback<String>,
    origin: Option<&str>,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
    nested: bool,
) -> AnyView {
    blocks
        .into_iter()
        .map(|block| {
            render_block(
                block,
                on_navigate_href,
                origin,
                canonicalize_internal,
                nested,
            )
        })
        .collect_view()
        .into_any()
}

fn render_block(
    block: BlockNode,
    on_navigate_href: Callback<String>,
    origin: Option<&str>,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
    nested: bool,
) -> AnyView {
    match block {
        BlockNode::Heading { id, level, inlines } => {
            let children = render_inlines(inlines, on_navigate_href, origin, canonicalize_internal);
            let id_attr = (!nested && !id.is_empty()).then_some(id);
            match level {
                1 => view! { <h1 id=id_attr class="md-h1">{children}</h1> }.into_any(),
                2 => view! { <h2 id=id_attr class="md-h2">{children}</h2> }.into_any(),
                3 => view! { <h3 id=id_attr class="md-h3">{children}</h3> }.into_any(),
                4 => view! { <h4 id=id_attr class="md-h4">{children}</h4> }.into_any(),
                5 => view! { <h5 id=id_attr class="md-h5">{children}</h5> }.into_any(),
                _ => view! { <h6 id=id_attr class="md-h6">{children}</h6> }.into_any(),
            }
        }
        BlockNode::Paragraph(inlines) => view! {
            <p class="md-p">{render_inlines(inlines, on_navigate_href, origin, canonicalize_internal)}</p>
        }
        .into_any(),
        BlockNode::Blockquote(inner) => view! {
            <blockquote class="md-quote">{render_blocks_nested(inner, on_navigate_href, origin, canonicalize_internal, true)}</blockquote>
        }
        .into_any(),
        BlockNode::List { ordered, items } => {
            let rendered_items = items
                .into_iter()
                .map(|item| {
                    let main =
                        render_inlines(item.inlines, on_navigate_href, origin, canonicalize_internal);
                    let nested = if item.children.is_empty() {
                        None
                    } else {
                        Some(render_blocks_nested(
                            item.children,
                            on_navigate_href,
                            origin,
                            canonicalize_internal,
                            true,
                        ))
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
            view! { <MarkdownCodeBlock lang=lang code=code /> }.into_any()
        }
        BlockNode::Hr => view! { <hr class="md-hr" /> }.into_any(),
        BlockNode::Table { headers, rows } => {
            let header_cells = headers
                .into_iter()
                .map(|cell| {
                    view! { <th>{render_inlines(cell, on_navigate_href, origin, canonicalize_internal)}</th> }
                })
                .collect_view();
            let body_rows = rows
                .into_iter()
                .map(|row| {
                    let cells = row
                        .into_iter()
                        .map(|cell| {
                            view! { <td>{render_inlines(cell, on_navigate_href, origin, canonicalize_internal)}</td> }
                        })
                        .collect_view();
                    view! { <tr>{cells}</tr> }
                })
                .collect_view();
            view! {
                <div class="md-table-wrap">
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

#[component]
fn MarkdownCodeBlock(lang: String, code: String) -> impl IntoView {
    let alive = crate::hooks::AliveGuard::new();
    let (copied, set_copied) = signal(false);
    let timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    on_cleanup(move || {
        let _ = timer.try_update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
    });
    let code_copy = code.clone();
    let lang_label = (!lang.is_empty()).then_some(lang);
    view! {
        <div class="md-code-block">
            <div class="md-code-head">
                <span class="md-code-lang mono">
                    {lang_label.unwrap_or_else(|| "text".to_string())}
                </span>
                <button
                    type="button"
                    class="md-code-copy"
                    class:md-code-copy-done=move || copied.get()
                    aria-label="Copy code block"
                    on:click=move |_| {
                        if let Some(window) = web_sys::window() {
                            let clipboard = window.navigator().clipboard();
                            let alive_tok = alive.token();
                            crate::copy_to_clipboard(clipboard.write_text(&code_copy), move |copied| {
                                if !copied
                                    || alive_tok.as_ref().is_some_and(|t| {
                                        !t.load(std::sync::atomic::Ordering::Acquire)
                                    })
                                {
                                    return;
                                }
                                let _ = set_copied.try_set(true);
                                let _ = timer.try_update_value(|slot| {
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
                            });
                        }
                    }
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
            </div>
            <pre><code>{code}</code></pre>
        </div>
    }
}

fn render_inlines(
    inlines: Vec<InlineNode>,
    on_navigate_href: Callback<String>,
    origin: Option<&str>,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
) -> AnyView {
    inlines
        .into_iter()
        .map(|node| match node {
            InlineNode::Text(t) => view! { <span>{t}</span> }.into_any(),
            InlineNode::Code(c) => view! { <code class="md-inline-code">{c}</code> }.into_any(),
            InlineNode::Strong(children) => view! {
                <strong>{render_inlines(children, on_navigate_href, origin, canonicalize_internal)}</strong>
            }
            .into_any(),
            InlineNode::Em(children) => view! {
                <em>{render_inlines(children, on_navigate_href, origin, canonicalize_internal)}</em>
            }
            .into_any(),
            InlineNode::Strike(children) => view! {
                <del>{render_inlines(children, on_navigate_href, origin, canonicalize_internal)}</del>
            }
            .into_any(),
            InlineNode::Link {
                href,
                internal,
                children,
            } => {
                let inner = render_inlines(children, on_navigate_href, origin, canonicalize_internal);
                match resolve_markdown_link(&href, internal, origin, canonicalize_internal) {
                    ResolvedLink::Internal(canon_href) => {
                        let click_href = canon_href.clone();
                        view! {
                            <a
                                href=canon_href
                                class="md-doc-link"
                                on:click=move |ev: ev::MouseEvent| {
                                    if ev.button() != 0
                                        || ev.default_prevented()
                                        || ev.meta_key()
                                        || ev.ctrl_key()
                                        || ev.shift_key()
                                        || ev.alt_key()
                                    {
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
                    }
                    ResolvedLink::External(ext_href) => view! {
                        <a
                            href=ext_href
                            class="md-link"
                            target="_blank"
                            rel="noopener noreferrer"
                        >
                            {inner}
                        </a>
                    }
                    .into_any(),
                    ResolvedLink::Blocked => view! { <span>{inner}</span> }.into_any(),
                }
            }
        })
        .collect_view()
        .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_canonicalizer(query: &str) -> Option<String> {
        let mut kept = Vec::new();
        query.split('&').for_each(|pair| {
            if pair.is_empty() || pair.starts_with("draft=") {
                return;
            }
            if pair.starts_with("tab=") || pair.starts_with("q=") {
                kept.push(pair);
            }
        });
        if kept.is_empty() {
            None
        } else {
            Some(format!("/?{}", kept.join("&")))
        }
    }

    #[test]
    fn same_origin_absolute_links_strip_draft_tokens_and_keep_external_links() {
        let origin = Some("https://console.example.com");
        let canon = Some(mock_canonicalizer as InternalLinkCanonicalizer);

        // Pure draft link on same origin is blocked.
        assert_eq!(
            resolve_markdown_link(
                "https://console.example.com/?draft=secret",
                false,
                origin,
                canon
            ),
            ResolvedLink::Blocked
        );
        // Mixed query on same origin strips draft and becomes internal SPA route.
        assert_eq!(
            resolve_markdown_link(
                "https://console.example.com/?tab=feed&q=a%20b&draft=secret",
                false,
                origin,
                canon,
            ),
            ResolvedLink::Internal("/?tab=feed&q=a%20b".to_string())
        );
        // Direct /api/draft/ on same origin is blocked.
        assert_eq!(
            resolve_markdown_link(
                "https://console.example.com/api/draft/tok123",
                false,
                origin,
                canon
            ),
            ResolvedLink::Blocked
        );
        // Host prefix spoof stays external (does not match same origin).
        assert_eq!(
            resolve_markdown_link(
                "https://console.example.com.evil.example/?draft=1",
                false,
                origin,
                canon
            ),
            ResolvedLink::External("https://console.example.com.evil.example/?draft=1".to_string())
        );
        // Relative internal link already canonicalized stays internal.
        assert_eq!(
            resolve_markdown_link("/?tab=feed", true, origin, canon),
            ResolvedLink::Internal("/?tab=feed".to_string())
        );
    }
}
