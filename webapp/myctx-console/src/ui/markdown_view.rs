use std::collections::BTreeSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_markdown::{
    BlockNode, ConsoleLinks, HeadingLevel, InlineNode, LinkTarget, parse_markdown_with,
};
use percent_encoding::percent_decode_str;
use url::{Origin, Position, Url};

use crate::routes::ConsoleRoute;
use crate::ui::copy_button::{CopyButton, CopyFeedback};
use crate::ui::hooks::consume_spa_click;
use crate::ui::icon::{Icon, IconName, IconSize};

/// Reads a text with the rules for links to this console.
pub(crate) fn read_markdown(text: &str) -> Vec<BlockNode> {
    let origin = web_sys::window()
        .and_then(|window| window.location().origin().ok())
        .and_then(|address| Url::parse(&address).ok())
        .map_or_else(Origin::new_opaque, |address| address.origin());
    parse_markdown_with(text, &ConsoleLinks { origin, own_link })
}

/// What a link to this console may open. A page keeps only what the console knows, and no link may
/// carry the secret of a plugin draft.
fn own_link(url: &Url) -> Option<LinkTarget> {
    if url.path() == "/" {
        let query = url.query().unwrap_or_default();
        return ConsoleRoute::canonicalize_search(query).map(LinkTarget::Page);
    }
    // A proxy can decode the path and remove double slashes before our server sees it.
    let address = percent_decode_str(&url[Position::BeforePath..Position::AfterQuery])
        .decode_utf8_lossy()
        .to_ascii_lowercase();
    let parts: Vec<&str> = address.split('/').filter(|part| !part.is_empty()).collect();
    if address.contains("draft=") || parts.join("/").contains("api/plugins/draft") {
        return None;
    }
    Some(LinkTarget::External(url.clone()))
}

/// Safe Markdown renderer converting `myctx_markdown` AST directly to Leptos DOM nodes
/// with zero raw `inner_html`.
#[component]
pub fn MarkdownBodyView(
    source: Signal<String>,
    on_navigate_href: Callback<String>,
    #[prop(optional)] collapsible: bool,
    #[prop(optional)] collapsed_sections: Option<Signal<BTreeSet<String>>>,
    #[prop(optional)] on_toggle_section: Option<Callback<String>>,
) -> impl IntoView {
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
                let blocks = read_markdown(&source.get());
                if collapsible {
                    render_collapsible_blocks(
                        blocks,
                        on_navigate_href,
                        collapsed_sig,
                        toggle_cb,
                    )
                } else {
                    render_blocks(
                        blocks,
                        on_navigate_href,
                    )
                }
            }}
        </div>
    }
}

enum MarkdownSection {
    Loose(BlockNode),
    Collapsible {
        id: String,
        level: HeadingLevel,
        inlines: Vec<InlineNode>,
        children: Vec<MarkdownSection>,
    },
}

fn group_collapsible_sections(blocks: Vec<BlockNode>) -> Vec<MarkdownSection> {
    let mut sections: Vec<MarkdownSection> = Vec::new();
    blocks.into_iter().for_each(|block| match block {
        BlockNode::Heading {
            id: Some(id),
            level: HeadingLevel::H2,
            inlines,
        } => {
            sections.push(MarkdownSection::Collapsible {
                id,
                level: HeadingLevel::H2,
                inlines,
                children: Vec::new(),
            });
        }
        BlockNode::Heading {
            id: Some(id),
            level: HeadingLevel::H3,
            inlines,
        } => {
            let sub = MarkdownSection::Collapsible {
                id,
                level: HeadingLevel::H3,
                inlines,
                children: Vec::new(),
            };
            if let Some(MarkdownSection::Collapsible {
                level: HeadingLevel::H2,
                children,
                ..
            }) = sections.last_mut()
            {
                children.push(sub);
            } else {
                sections.push(sub);
            }
        }
        BlockNode::Heading {
            level: HeadingLevel::H1,
            ..
        } => sections.push(MarkdownSection::Loose(block)),
        other => {
            if let Some(MarkdownSection::Collapsible {
                level: HeadingLevel::H2,
                children,
                ..
            }) = sections.last_mut()
            {
                if let Some(MarkdownSection::Collapsible {
                    level: HeadingLevel::H3,
                    children: sub_children,
                    ..
                }) = children.last_mut()
                {
                    sub_children.push(MarkdownSection::Loose(other));
                } else {
                    children.push(MarkdownSection::Loose(other));
                }
            } else if let Some(MarkdownSection::Collapsible { children, .. }) = sections.last_mut()
            {
                children.push(MarkdownSection::Loose(other));
            } else {
                sections.push(MarkdownSection::Loose(other));
            }
        }
    });
    sections
}

fn render_collapsible_sections(
    sections: Vec<MarkdownSection>,
    on_navigate_href: Callback<String>,
    collapsed_sections: Signal<BTreeSet<String>>,
    on_toggle_section: Callback<String>,
) -> AnyView {
    sections
        .into_iter()
        .map(|sec| match sec {
            MarkdownSection::Loose(block) => {
                render_block(block, on_navigate_href)
            }
            MarkdownSection::Collapsible {
                id,
                level,
                inlines,
                children,
            } => {
                let heading_children =
                    render_inlines(inlines, on_navigate_href);
                let body_view = render_collapsible_sections(
                    children,
                    on_navigate_href,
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
                let heading_tag = if level == HeadingLevel::H2 {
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
    collapsed_sections: Signal<BTreeSet<String>>,
    on_toggle_section: Callback<String>,
) -> AnyView {
    let sections = group_collapsible_sections(blocks);
    render_collapsible_sections(
        sections,
        on_navigate_href,
        collapsed_sections,
        on_toggle_section,
    )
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
                HeadingLevel::H1 => view! { <h1 id=id class="md-h1">{children}</h1> }.into_any(),
                HeadingLevel::H2 => view! { <h2 id=id class="md-h2">{children}</h2> }.into_any(),
                HeadingLevel::H3 => view! { <h3 id=id class="md-h3">{children}</h3> }.into_any(),
                HeadingLevel::H4 => view! { <h4 id=id class="md-h4">{children}</h4> }.into_any(),
                HeadingLevel::H5 => view! { <h5 id=id class="md-h5">{children}</h5> }.into_any(),
                HeadingLevel::H6 => view! { <h6 id=id class="md-h6">{children}</h6> }.into_any(),
            }
        }
        BlockNode::Paragraph(inlines) => view! {
            <p class="md-p">{render_inlines(inlines, on_navigate_href)}</p>
        }
        .into_any(),
        BlockNode::Blockquote(inner) => view! {
            <blockquote class="md-quote">{render_blocks(inner, on_navigate_href)}</blockquote>
        }
        .into_any(),
        BlockNode::List { start, items } => {
            let items = items
                .into_iter()
                .map(|item| view! { <li>{render_blocks(item, on_navigate_href)}</li> })
                .collect_view();
            if start.is_some() {
                view! { <ol class="md-list" start=start>{items}</ol> }.into_any()
            } else {
                view! { <ul class="md-list">{items}</ul> }.into_any()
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
                    view! { <th>{render_inlines(cell, on_navigate_href)}</th> }
                })
                .collect_view();
            let body_rows = rows
                .into_iter()
                .map(|row| {
                    let cells = row
                        .into_iter()
                        .map(|cell| {
                            view! { <td>{render_inlines(cell, on_navigate_href)}</td> }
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
    let copy_feedback = CopyFeedback::new();
    let code_copy = code.clone();
    let lang_label = (!lang.is_empty()).then_some(lang);
    view! {
        <div class="md-code-block">
            <div class="md-code-head">
                <span class="md-code-lang mono">
                    {lang_label.unwrap_or_else(|| "text".to_string())}
                </span>
                <CopyButton
                    copied=copy_feedback.signal()
                    class="md-code-copy"
                    copied_class="md-code-copy-done"
                    aria_label="Copy code block"
                    on_click=Callback::new(move |()| {
                        copy_feedback.copy(&code_copy, || {});
                    })
                />
            </div>
            <pre><code>{code}</code></pre>
        </div>
    }
}

fn render_inlines(inlines: Vec<InlineNode>, on_navigate_href: Callback<String>) -> AnyView {
    inlines
        .into_iter()
        .map(|node| match node {
            InlineNode::Text(t) => view! { <span>{t}</span> }.into_any(),
            InlineNode::Code(c) => view! { <code class="md-inline-code">{c}</code> }.into_any(),
            InlineNode::LineBreak => view! { <br /> }.into_any(),
            InlineNode::Address(address) => view! {
                <span class="md-address">" (" {address} ")"</span>
            }
            .into_any(),
            InlineNode::Strong(children) => view! {
                <strong>{render_inlines(children, on_navigate_href)}</strong>
            }
            .into_any(),
            InlineNode::Em(children) => view! {
                <em>{render_inlines(children, on_navigate_href)}</em>
            }
            .into_any(),
            InlineNode::Strike(children) => view! {
                <del>{render_inlines(children, on_navigate_href)}</del>
            }
            .into_any(),
            InlineNode::Link {
                target: LinkTarget::External(url),
                children,
            } => {
                let href = String::from(url);
                view! {
                    <a href=href class="md-link" target="_blank" rel="noopener noreferrer">
                        {render_inlines(children, on_navigate_href)}
                    </a>
                }
                .into_any()
            }
            InlineNode::Link {
                target: LinkTarget::Page(href),
                children,
            } => {
                let click_href = href.clone();
                view! {
                    <a
                        href=href
                        class="md-doc-link"
                        on:click=move |ev: ev::MouseEvent| {
                            if ev.default_prevented() || !consume_spa_click(&ev) {
                                return;
                            }
                            let _ = on_navigate_href.try_run(click_href.clone());
                        }
                    >
                        {render_inlines(children, on_navigate_href)}
                    </a>
                }
                .into_any()
            }
        })
        .collect_view()
        .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn console() -> anyhow::Result<ConsoleLinks> {
        Ok(ConsoleLinks {
            origin: Url::parse("https://console.example.com")?.origin(),
            own_link,
        })
    }

    #[test]
    fn no_link_to_the_console_carries_the_secret_of_a_draft() -> anyhow::Result<()> {
        let console = console()?;
        let is_text = |text: &str| {
            matches!(
                parse_markdown_with(text, &console).as_slice(),
                [BlockNode::Paragraph(nodes)]
                    if matches!(nodes.as_slice(), [InlineNode::Text(_), InlineNode::Address(_)])
            )
        };
        [
            "",
            "/",
            "/?draft=secret",
            "/?dr%61ft=secret",
            "/api/plugins/draft/tok",
            "/API/plugins/Draft/tok",
            "/api/plugins/%64raft/tok",
            "/%61pi%2Fplugins/draft/tok",
            "/&#97;pi/plugins/draft/tok",
            "//api//plugins/draft/tok",
            "//?draft=secret",
            "/docs/1?foo=1&draft=secret",
            "/docs/1?foo=1&DRAFT%3Dsecret",
            "/docs/1?dr%61ft=secret",
            "/docs/1?draft&#61;secret",
            "/login?return_to=%2F%3Fdraft%3Dsecret",
        ]
        .into_iter()
        .for_each(|rest| {
            let text = format!("[label](https://console.example.com{rest})");
            assert!(is_text(&text), "{rest}");
        });
        assert!(is_text("[label](/?draft=secret)"));

        let file = Url::parse("https://console.example.com/download/file.pdf")?;
        assert_eq!(own_link(&file), Some(LinkTarget::External(file)));
        Ok(())
    }

    #[test]
    fn a_link_in_a_text_keeps_the_filters_of_the_list() -> anyhow::Result<()> {
        let list = "/?kind=file&attached=0&sensitive=1&space=family&prefix=House&archived=only";
        let console = console()?;
        ["", "https://console.example.com"]
            .into_iter()
            .for_each(|address| {
                let text = format!("[Old files]({address}{list}&draft=secret)");
                let link = InlineNode::Link {
                    target: LinkTarget::Page(list.to_string()),
                    children: vec![InlineNode::Text("Old files".to_string())],
                };
                assert_eq!(
                    parse_markdown_with(&text, &console),
                    [BlockNode::Paragraph(vec![link])]
                );
            });
        Ok(())
    }

    #[test]
    fn groups_h2_and_nested_h3_blocks_into_collapsible_sections() -> anyhow::Result<()> {
        let blocks = parse_markdown_with(
            "Intro paragraph\n\n## Section A\n\nBody A\n\n### Sub A1\n\nBody A1\n\n## Section B\n\nBody B\n",
            &console()?,
        );
        let sections = group_collapsible_sections(blocks);
        assert_eq!(sections.len(), 3);
        assert!(matches!(sections[0], MarkdownSection::Loose(_)));
        assert!(matches!(
            &sections[1],
            MarkdownSection::Collapsible {
                level: HeadingLevel::H2,
                children,
                ..
            } if children.len() == 2
                && matches!(children[0], MarkdownSection::Loose(_))
                && matches!(children[1], MarkdownSection::Collapsible { level: HeadingLevel::H3, .. })
        ));
        assert!(matches!(
            sections[2],
            MarkdownSection::Collapsible {
                level: HeadingLevel::H2,
                ..
            }
        ));
        Ok(())
    }
}
