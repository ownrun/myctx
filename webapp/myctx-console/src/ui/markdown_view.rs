use std::collections::BTreeSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_markdown::{
    BlockNode, ConsoleLinks, HeadingLevel, InlineNode, Limits, LinkTarget, parse_markdown,
    plain_text,
};
use url::{Origin, Url};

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
    let console = ConsoleLinks {
        origin,
        page: ConsoleRoute::canonicalize_search,
    };
    parse_markdown(text, &console, Limits::default())
}

/// Reads a text for a place that shows no links.
pub(crate) fn read_without_links(text: &str) -> Vec<BlockNode> {
    let console = ConsoleLinks {
        origin: Origin::new_opaque(),
        page: |_| None,
    };
    parse_markdown(text, &console, Limits::default())
}

/// The start of a Markdown text as one line, for lists.
pub(crate) fn preview_line(text: &str) -> String {
    let shown = blocks_text(&read_without_links(text));
    shown.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn blocks_text(blocks: &[BlockNode]) -> String {
    let texts: Vec<String> = blocks
        .iter()
        .map(|block| match block {
            BlockNode::Heading { inlines, .. } | BlockNode::Paragraph(inlines) => {
                plain_text(inlines, image_text)
            }
            BlockNode::Blockquote(inner) => blocks_text(inner),
            BlockNode::List {
                start: Some(first),
                items,
            } => (*first..)
                .zip(items)
                .map(|(number, item)| format!("{number}. {} ", blocks_text(item)))
                .collect(),
            BlockNode::List { start: None, items } => {
                items.iter().map(|item| blocks_text(item) + " ").collect()
            }
            BlockNode::Code { code, .. } => code.clone(),
            BlockNode::Hr => String::new(),
            BlockNode::Table { headers, rows } => std::iter::once(headers)
                .chain(rows)
                .flatten()
                .map(|cell| plain_text(cell, image_text) + " ")
                .collect(),
        })
        .collect();
    texts.join(" ")
}

/// What a reader sees in the place of an image, which the console does not load.
pub(crate) fn image_text(name: &str) -> String {
    if name.is_empty() {
        "[Image]".to_string()
    } else {
        format!("[Image: {name}]")
    }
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
        BlockNode::Code { label, code } => {
            view! { <MarkdownCodeBlock label=label code=code /> }.into_any()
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
fn MarkdownCodeBlock(label: String, code: String) -> impl IntoView {
    let copy_feedback = CopyFeedback::new();
    let code_copy = code.clone();
    let label = (!label.is_empty()).then_some(label);
    view! {
        <div class="md-code-block">
            <div class="md-code-head">
                <span class="md-code-lang mono">
                    {label.unwrap_or_else(|| "text".to_string())}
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
            InlineNode::Image { name } => view! { <span>{image_text(&name)}</span> }.into_any(),
            InlineNode::Address { shown, left_out } => {
                let more = (left_out > 0).then(|| format!("... and {left_out} more characters"));
                view! { <span class="md-address">" (" {shown} {more} ")"</span> }.into_any()
            }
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
            page: ConsoleRoute::canonicalize_search,
        })
    }

    #[test]
    fn only_pages_of_the_console_are_links_to_it() -> anyhow::Result<()> {
        let console = console()?;
        let is_text = |text: &str| {
            matches!(
                parse_markdown(text, &console, Limits::default()).as_slice(),
                [BlockNode::Paragraph(nodes)]
                    if matches!(nodes.as_slice(), [InlineNode::Text(_), InlineNode::Address { .. }])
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
            "//?space=family",
            "/%2f.%2f?space=family",
            "/dr%2561ft",
            "/u/token",
            "/f/token",
            "/a/token",
            "/index.html?space=family",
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
                    parse_markdown(&text, &console, Limits::default()),
                    [BlockNode::Paragraph(vec![link])]
                );
            });
        Ok(())
    }

    #[test]
    fn a_preview_is_one_line_without_formatting() -> anyhow::Result<()> {
        [
            ("  plain   text  ", "plain text"),
            (
                "## **Policy** [details](https://example.com)\n\n---\n\n`active`",
                "Policy details active",
            ),
            (
                "# Italy\n| City | Dates |\n|---|---|\n| Rome | Jun 1 |",
                "Italy City Dates Rome Jun 1",
            ),
            ("- a\n- b\n\n3. c\n4. d", "a b 3. c 4. d"),
            ("> a_b * c | d #1\n\n```sh\n# x\n```", "a_b * c | d #1 # x"),
            ("![Map](a.png)", "[Image: Map]"),
            ("---\n\n", ""),
        ]
        .into_iter()
        .for_each(|(source, line)| assert_eq!(preview_line(source), line, "{source}"));
        Ok(())
    }

    #[test]
    fn an_image_shows_as_its_name() -> anyhow::Result<()> {
        assert_eq!(image_text("Map"), "[Image: Map]");
        assert_eq!(image_text(""), "[Image]");
        Ok(())
    }

    #[test]
    fn groups_h2_and_nested_h3_blocks_into_collapsible_sections() -> anyhow::Result<()> {
        let blocks = parse_markdown(
            "Intro paragraph\n\n## Section A\n\nBody A\n\n### Sub A1\n\nBody A1\n\n## Section B\n\nBody B\n",
            &console()?,
            Limits::default(),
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
