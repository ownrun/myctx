//! Reads many random texts, always the same ones, and checks what must be true for every text. The
//! pieces are those that the parser or our rules treat in a special way.

use std::iter;

use anyhow::Context;
use myctx_markdown::{
    BlockNode, ConsoleLinks, InlineNode, LinkTarget, mark_hidden, parse_markdown, plain_text,
};
use url::Url;

const TEXTS: usize = 100_000;

/// More levels could stop the program.
const MAX_NESTING: usize = 8;

/// Must show as often as it is in the text.
const WORD: &str = "WORD";

const PIECES: &[&str] = &[
    "](https://x.example/_a_/b)",
    "](https://x.example/_a_/b \"WORD\")",
    "[<https://x.example/>",
    "[https://bank.example",
    "> > > > > ",
    "*a _b *a _b *a _b *a _b *a _b ",
    "b_ a* b_ a* b_ a* b_ a* b_ a*",
    WORD,
    WORD,
    " WORD",
    "b c",
    " ",
    "  ",
    "    ",
    "\t",
    "\n",
    "\n\n",
    "\r\n",
    "*",
    "**",
    "_",
    "~~",
    "`",
    "``",
    "\n```",
    "\n```\n",
    "[",
    "]",
    "(",
    ")",
    "](",
    "][",
    "![",
    "<",
    ">",
    "!",
    "|",
    ":",
    "\"",
    "'",
    "\\",
    "&amp;",
    "\n- ",
    "\n1. ",
    "\n> ",
    "> ",
    "# ",
    "\n===\n",
    "\n|a|\n|-|\n",
    "\n|-|-|\n",
    "<b>",
    "<!--",
    "-->",
    "[a]",
    "[a]: x",
    "[a]: x\n",
    "]: ",
    "[a]: https://x.example \"WORD\"\n",
    " \"WORD\")",
    "https://",
    "https://x.example/_a_/b",
    "https://bank.example",
    "www.bank.example",
    "<https://x.example/>",
    "https://console.example.com/?draft=1",
    "/?space=a",
    "javascript:x",
    "mailto:a@x.example",
    "<a@x.example>",
    "\u{202E}",
    "&#x202E;",
    "&#8237;",
    "\u{E0041}",
    "&#xE0041;",
    "\u{FE0F}",
    "&#xFE0F;",
];

#[test]
fn every_text_shows_all_of_it_and_only_safe_links() -> anyhow::Result<()> {
    let console = ConsoleLinks {
        origin: Url::parse("https://console.example.com")?.origin(),
        page: |query| query.starts_with("space=").then(|| format!("/?{query}")),
    };
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    // Xorshift, so that the texts never change.
    let mut random = |below: usize| -> anyhow::Result<usize> {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        Ok(usize::try_from(state >> 33)? % below)
    };
    iter::repeat_n((), TEXTS).try_for_each(|()| {
        let pieces = 1 + random(16)?;
        let source = iter::repeat_n((), pieces)
            .map(|()| Ok(PIECES[random(PIECES.len())?]))
            .collect::<anyhow::Result<String>>()?;
        let blocks = parse_markdown(&source, &console);
        check(&source, &blocks, &console).with_context(|| format!("{source:?} gives {blocks:?}"))
    })
}

fn check(source: &str, blocks: &[BlockNode], console: &ConsoleLinks) -> anyhow::Result<()> {
    let mut shown = String::new();
    check_blocks(blocks, 0, console, &mut shown)?;
    // The browser shows the path of a link, but the page shows only its host.
    let in_addresses: usize = source
        .split("](")
        .skip(1)
        .filter_map(|rest| {
            rest.split(|ch: char| ch == ')' || ch.is_whitespace())
                .next()
        })
        .map(|address| address.matches(WORD).count())
        .sum();
    anyhow::ensure!(
        shown.matches(WORD).count() + in_addresses >= source.matches(WORD).count(),
        "some of the text does not show"
    );
    Ok(())
}

fn check_blocks(
    blocks: &[BlockNode],
    depth: usize,
    console: &ConsoleLinks,
    shown: &mut String,
) -> anyhow::Result<()> {
    check_depth(depth)?;
    blocks.iter().try_for_each(|block| match block {
        BlockNode::Heading { inlines, .. } | BlockNode::Paragraph(inlines) => {
            check_inlines(inlines, 0, false, console, shown)
        }
        BlockNode::Blockquote(blocks) => check_blocks(blocks, depth + 1, console, shown),
        BlockNode::List { items, .. } => items
            .iter()
            .try_for_each(|item| check_blocks(item, depth + 1, console, shown)),
        BlockNode::Code { label, code } => {
            show(label, shown)?;
            show(code, shown)
        }
        BlockNode::Hr => Ok(()),
        BlockNode::Table { headers, rows } => iter::once(headers)
            .chain(rows)
            .flatten()
            .try_for_each(|cell| check_inlines(cell, 0, false, console, shown)),
    })
}

fn check_inlines(
    nodes: &[InlineNode],
    depth: usize,
    in_link: bool,
    console: &ConsoleLinks,
    shown: &mut String,
) -> anyhow::Result<()> {
    check_depth(depth)?;
    nodes
        .iter()
        .enumerate()
        .try_for_each(|(at, node)| match node {
            InlineNode::Text(text)
            | InlineNode::Code(text)
            | InlineNode::Image { name: text }
            | InlineNode::Address { shown: text, .. } => show(text, shown),
            InlineNode::LineBreak => Ok(()),
            InlineNode::Strong(children)
            | InlineNode::Em(children)
            | InlineNode::Strike(children) => {
                check_inlines(children, depth + 1, in_link, console, shown)
            }
            InlineNode::Link { target, children } => {
                anyhow::ensure!(!in_link, "a link is in another link");
                check_inlines(children, depth + 1, true, console, shown)?;
                check_target(
                    target,
                    &plain_text(children, str::to_string),
                    nodes.get(at + 1),
                    console,
                )
            }
        })
}

fn show(text: &str, shown: &mut String) -> anyhow::Result<()> {
    anyhow::ensure!(mark_hidden(text) == text, "{text:?} hides something");
    shown.push_str(text);
    Ok(())
}

fn check_depth(depth: usize) -> anyhow::Result<()> {
    anyhow::ensure!(depth <= MAX_NESTING, "nested too deep");
    Ok(())
}

fn check_target(
    target: &LinkTarget,
    label: &str,
    next: Option<&InlineNode>,
    console: &ConsoleLinks,
) -> anyhow::Result<()> {
    let url = match target {
        LinkTarget::Page(href) => {
            anyhow::ensure!(href.starts_with("/?space="), "{href} is no page");
            return Ok(());
        }
        LinkTarget::External(url) => url,
    };
    anyhow::ensure!(
        matches!(url.scheme(), "https" | "http" | "mailto") && url.origin() != console.origin,
        "{url} is not allowed"
    );
    let place = url.host_str().unwrap_or(url.path()).to_lowercase();
    let is_beside = matches!(next, Some(InlineNode::Address { shown, .. }) if shown.to_lowercase().contains(&place));
    anyhow::ensure!(
        is_beside || label.to_lowercase().contains(&place),
        "nothing shows that the link leads to {place}"
    );
    let is_bank = label
        .split_whitespace()
        .any(|word| word.starts_with("https://bank.example"));
    anyhow::ensure!(
        !is_bank || url.as_str().contains("bank.example"),
        "the label shows another website than {place}"
    );
    Ok(())
}
