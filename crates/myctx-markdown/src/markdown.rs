use std::collections::HashMap;
use std::iter::{self, Peekable};
use std::ops::Range;

use pulldown_cmark::{CodeBlockKind, Event, LinkType, OffsetIter, Options, Parser, Tag};

use crate::links::{ConsoleLinks, LinkTarget, address_beside, label_misleads, safe_link};
use crate::web_addresses::mark_web_addresses;

/// How much of a text is read as Markdown. What is too deep or too long still shows, but as it was
/// written.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// How deep quotes and lists can be in each other, and also bold text, links and the like. Each
    /// level needs room on the stack, so a much higher number can stop the program.
    pub nesting_depth: usize,
    /// How many characters of a `data:` address show. A picture inside a text can have millions. The
    /// number of the others shows too.
    pub data_chars: usize,
    /// How many lines without an empty line between them can have links. A text with a longer block
    /// is not read as Markdown.
    pub lines_with_links: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            nesting_depth: 8,
            data_chars: 100,
            lines_with_links: 5_000,
        }
    }
}

pub(crate) const OPTIONS: Options = Options::ENABLE_TABLES.union(Options::ENABLE_STRIKETHROUGH);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InlineNode {
    Text(String),
    Code(String),
    LineBreak,
    Strong(Vec<InlineNode>),
    Em(Vec<InlineNode>),
    Strike(Vec<InlineNode>),
    Link {
        target: LinkTarget,
        /// Has no other link in it.
        children: Vec<InlineNode>,
    },
    /// Where the link before it leads, or the address of an image or of a link that is not allowed.
    /// An assistant reads it, so a person must see it. It is not a part of the text.
    Address(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HeadingLevel {
    H1 = 1,
    H2,
    H3,
    H4,
    H5,
    H6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockNode {
    Heading {
        /// Each one is different. A heading in a list or quote has none.
        id: Option<String>,
        level: HeadingLevel,
        inlines: Vec<InlineNode>,
    },
    Paragraph(Vec<InlineNode>),
    Blockquote(Vec<BlockNode>),
    List {
        /// The first number, if the list has numbers.
        start: Option<u64>,
        items: Vec<Vec<BlockNode>>,
    },
    Code {
        /// All that follows the opening marks, usually a language. It can be empty.
        label: String,
        code: String,
    },
    Hr,
    Table {
        headers: Vec<Vec<InlineNode>>,
        /// A row can have one more cell than the headers, with all that is too much in it.
        rows: Vec<Vec<Vec<InlineNode>>>,
    },
}

/// Reads a Markdown text into parts that are safe to show. HTML in it stays text, images become
/// text, and a link that is not allowed leaves only its label and address. A link whose label shows
/// the address of another website stays as it was written.
pub fn parse_markdown(text: &str, console: &ConsoleLinks, limits: Limits) -> Vec<BlockNode> {
    // shortcut: also stops a real table or list of that size, see `Limits::lines_with_links`.
    if has_endless_links(text, limits.lines_with_links) {
        return vec![BlockNode::Code {
            label: String::new(),
            code: text.to_string(),
        }];
    }
    let text = mark_web_addresses(text);
    let mut reader = Reader {
        text: &text,
        events: Parser::new_ext(&text, OPTIONS)
            .into_offset_iter()
            .peekable(),
        console,
        limits,
        used_slugs: HashMap::new(),
        shown: 0,
    };
    reader.blocks(0, text.len())
}

struct Reader<'a> {
    text: &'a str,
    events: Peekable<OffsetIter<'a>>,
    console: &'a ConsoleLinks,
    limits: Limits,
    used_slugs: HashMap<String, usize>,
    /// Where the part of the text ends that is read and shown.
    shown: usize,
}

fn is_inline(event: &Event<'_>) -> bool {
    matches!(
        event,
        Event::Text(_)
            | Event::Code(_)
            | Event::Html(_)
            | Event::InlineHtml(_)
            | Event::SoftBreak
            | Event::HardBreak
            | Event::Start(
                Tag::Emphasis
                    | Tag::Strong
                    | Tag::Strikethrough
                    | Tag::Link { .. }
                    | Tag::Image { .. }
            )
    )
}

impl Reader<'_> {
    /// Reads the parts of an open block, such as the items of a list, and its end.
    fn parts<T>(&mut self, read: impl Fn(&mut Self, Range<usize>) -> T) -> Vec<T> {
        iter::from_fn(|| match self.events.next()? {
            (Event::Start(_), range) => Some(read(self, range)),
            _ => None,
        })
        .collect()
    }

    /// Reads the blocks in an open block that goes to `end`, and its end.
    fn blocks(&mut self, depth: usize, end: usize) -> Vec<BlockNode> {
        let mut blocks = Vec::new();
        iter::from_fn(|| {
            let next = match self.events.peek() {
                None | Some((Event::End(_), _)) => end,
                Some((_, range)) => range.start,
            };
            blocks.extend(self.definitions(next));
            blocks.push(self.block(depth)?);
            Some(())
        })
        .for_each(drop);
        blocks
    }

    /// Lines such as `[name]: address` only define a link, and the parser leaves them out. A person
    /// must see them, because an assistant reads them too.
    fn definitions(&mut self, next: usize) -> Option<BlockNode> {
        let skipped = self.text.get(self.shown..next)?;
        self.shown = next;
        skipped.contains("]:").then(|| {
            let mut lines = Vec::new();
            // Without the marks of the lists around it.
            skipped[skipped.find('[').unwrap_or_default()..]
                .lines()
                // The marks of a quote around it.
                .map(|line| line.trim_start_matches(['>', ' ', '\t']).trim_end())
                .filter(|line| !line.is_empty())
                .for_each(|line| {
                    if !lines.is_empty() {
                        lines.push(InlineNode::LineBreak);
                    }
                    lines.push(InlineNode::Text(line.to_string()));
                });
            BlockNode::Paragraph(lines)
        })
    }

    fn block(&mut self, depth: usize) -> Option<BlockNode> {
        // The text of a list item can come without a paragraph around it.
        if self
            .events
            .peek()
            .is_some_and(|(event, _)| is_inline(event))
        {
            return Some(BlockNode::Paragraph(self.inlines(0)));
        }
        let (event, range) = self.events.next()?;
        let block = match event {
            Event::Start(Tag::Paragraph | Tag::HtmlBlock) => {
                BlockNode::Paragraph(self.inlines_to_end(0))
            }
            Event::Start(Tag::Heading { level, .. }) => self.heading(level, depth),
            Event::Start(Tag::CodeBlock(kind)) => self.code(&kind),
            Event::Start(Tag::BlockQuote(_) | Tag::List(_))
                if depth == self.limits.nesting_depth =>
            {
                BlockNode::Paragraph(vec![InlineNode::Text(
                    self.skip_to_end(range.clone()).to_string(),
                )])
            }
            Event::Start(Tag::BlockQuote(_)) => {
                BlockNode::Blockquote(self.blocks(depth + 1, range.end))
            }
            Event::Start(Tag::List(start)) => BlockNode::List {
                start,
                items: self.parts(|reader, item| {
                    let blocks = reader.blocks(depth + 1, item.end);
                    reader.shown = item.end;
                    blocks
                }),
            },
            Event::Start(Tag::Table(_)) => {
                let mut rows = self.parts(Self::row).into_iter();
                BlockNode::Table {
                    headers: rows.next().unwrap_or_default(),
                    rows: rows.collect(),
                }
            }
            Event::Rule => BlockNode::Hr,
            _ => return None,
        };
        // The parser counts a definition right after a list as a part of the list, but of no item.
        if !matches!(block, BlockNode::List { .. }) {
            self.shown = range.end;
        }
        Some(block)
    }

    /// Reads the cells of a row. The parser leaves out cells without a header, which a person must
    /// see too.
    fn row(&mut self, range: Range<usize>) -> Vec<Vec<InlineNode>> {
        let mut end = range.start;
        let mut cells = Vec::new();
        iter::from_fn(|| match self.events.next()? {
            (Event::Start(_), cell) => {
                end = cell.end;
                cells.push(self.inlines_to_end(0));
                Some(())
            }
            _ => None,
        })
        .for_each(drop);
        let rest = self.text.get(end..range.end).unwrap_or_default();
        let rest = rest.trim_matches(|ch: char| ch == '|' || ch.is_whitespace());
        if !rest.is_empty() {
            cells.push(vec![InlineNode::Text(rest.to_string())]);
        }
        cells
    }

    fn heading(&mut self, level: pulldown_cmark::HeadingLevel, depth: usize) -> BlockNode {
        let inlines = self.inlines_to_end(0);
        BlockNode::Heading {
            id: (depth == 0).then(|| slugify_heading(&plain_text(&inlines), &mut self.used_slugs)),
            level: match level {
                pulldown_cmark::HeadingLevel::H1 => HeadingLevel::H1,
                pulldown_cmark::HeadingLevel::H2 => HeadingLevel::H2,
                pulldown_cmark::HeadingLevel::H3 => HeadingLevel::H3,
                pulldown_cmark::HeadingLevel::H4 => HeadingLevel::H4,
                pulldown_cmark::HeadingLevel::H5 => HeadingLevel::H5,
                pulldown_cmark::HeadingLevel::H6 => HeadingLevel::H6,
            },
            inlines,
        }
    }

    fn code(&mut self, kind: &CodeBlockKind<'_>) -> BlockNode {
        let label = match kind {
            CodeBlockKind::Fenced(info) => info.trim(),
            CodeBlockKind::Indented => "",
        };
        let mut code: String = iter::from_fn(|| match self.events.next()? {
            (Event::Text(text), _) => Some(text.into_string()),
            _ => None,
        })
        .collect();
        if code.ends_with('\n') {
            code.pop();
        }
        BlockNode::Code {
            label: label.to_string(),
            code,
        }
    }

    /// Reads the inline parts up to the next block or the end of the open one.
    fn inlines(&mut self, depth: usize) -> Vec<InlineNode> {
        let mut out = Vec::new();
        iter::from_fn(|| self.inline(depth, &mut out)).for_each(drop);
        out
    }

    fn inlines_to_end(&mut self, depth: usize) -> Vec<InlineNode> {
        let inlines = self.inlines(depth);
        self.events.next();
        inlines
    }

    fn inline(&mut self, depth: usize, out: &mut Vec<InlineNode>) -> Option<()> {
        let (event, range) = self.events.next_if(|(event, _)| is_inline(event))?;
        match event {
            Event::Text(text) | Event::Html(text) | Event::InlineHtml(text) => {
                push_text(out, &text);
            }
            Event::Code(code) => out.push(InlineNode::Code(code.into_string())),
            Event::SoftBreak => push_text(out, " "),
            Event::HardBreak => out.push(InlineNode::LineBreak),
            Event::Start(_) if depth == self.limits.nesting_depth => {
                push_text(out, self.skip_to_end(range.clone()));
            }
            Event::Start(Tag::Strong) => {
                out.push(InlineNode::Strong(self.inlines_to_end(depth + 1)));
            }
            Event::Start(Tag::Emphasis) => {
                out.push(InlineNode::Em(self.inlines_to_end(depth + 1)));
            }
            Event::Start(Tag::Strikethrough) => {
                out.push(InlineNode::Strike(self.inlines_to_end(depth + 1)));
            }
            Event::Start(Tag::Image {
                link_type,
                dest_url,
                title,
                ..
            }) => {
                let children = self.inlines_to_end(depth + 1);
                match plain_text(&children).trim() {
                    "" => push_text(out, "[Image]"),
                    name => push_text(out, &format!("[Image: {name}]")),
                }
                out.extend(inner_addresses(&children).map(InlineNode::Address));
                self.push_address(out, &dest_url);
                push_title(out, link_type, &title);
            }
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                ..
            }) => {
                let address = if link_type == LinkType::Email {
                    format!("mailto:{dest_url}")
                } else {
                    dest_url.into_string()
                };
                let label = self.inlines_to_end(depth + 1);
                if self.link(address, label, out) {
                    push_title(out, link_type, &title);
                } else {
                    push_text(out, &self.text[range.clone()]);
                }
            }
            _ => {}
        }
        self.shown = range.end;
        Some(())
    }

    /// Gives nothing and `false` for a link that misleads.
    fn link(&self, address: String, label: Vec<InlineNode>, out: &mut Vec<InlineNode>) -> bool {
        let mut label = label;
        let mut shown = plain_text(&label);
        if shown.trim().is_empty() {
            label = vec![InlineNode::Text(self.shorten(&address))];
            shown.clone_from(&address);
        }
        match safe_link(&address, self.console) {
            Some(target) if shown != address && label_misleads(&shown, &target, self.console) => {
                return false;
            }
            Some(target) => {
                let place = address_beside(&shown, &target);
                out.push(InlineNode::Link {
                    target,
                    children: without_links(label),
                });
                out.extend(place.map(InlineNode::Address));
            }
            None => {
                out.extend(label);
                if shown != address {
                    self.push_address(out, &address);
                }
            }
        }
        true
    }

    fn push_address(&self, out: &mut Vec<InlineNode>, address: &str) {
        if !address.is_empty() {
            out.push(InlineNode::Address(self.shorten(address)));
        }
    }

    fn shorten(&self, address: &str) -> String {
        let is_data = address
            .get(..5)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("data:"));
        match address.char_indices().nth(self.limits.data_chars) {
            Some((end, _)) if is_data => {
                let left = address[end..].chars().count();
                format!("{}... and {left} more characters", &address[..end])
            }
            _ => address.to_string(),
        }
    }

    /// Skips the open part without recursion, and gives it as it was written. Only a bare web address
    /// in it has angle brackets now.
    fn skip_to_end(&mut self, range: Range<usize>) -> &str {
        let mut open = 1_usize;
        iter::from_fn(|| {
            match self.events.next()?.0 {
                Event::Start(_) => open += 1,
                Event::End(_) => open -= 1,
                _ => {}
            }
            (open > 0).then_some(())
        })
        .for_each(drop);
        &self.text[range]
    }
}

/// The text without its formatting and without each [`InlineNode::Address`].
pub fn plain_text(nodes: &[InlineNode]) -> String {
    let mut out = String::new();
    nodes.iter().for_each(|node| match node {
        InlineNode::Text(s) | InlineNode::Code(s) => out.push_str(s),
        InlineNode::LineBreak => out.push(' '),
        InlineNode::Strong(children)
        | InlineNode::Em(children)
        | InlineNode::Strike(children)
        | InlineNode::Link { children, .. } => out.push_str(&plain_text(children)),
        InlineNode::Address(_) => {}
    });
    out
}

/// A web address in the label of a link must not open something else than the link.
fn without_links(nodes: Vec<InlineNode>) -> Vec<InlineNode> {
    nodes
        .into_iter()
        .flat_map(|node| match node {
            InlineNode::Link { children, .. } => children,
            InlineNode::Strong(children) => vec![InlineNode::Strong(without_links(children))],
            InlineNode::Em(children) => vec![InlineNode::Em(without_links(children))],
            InlineNode::Strike(children) => vec![InlineNode::Strike(without_links(children))],
            other @ (InlineNode::Text(_)
            | InlineNode::Code(_)
            | InlineNode::LineBreak
            | InlineNode::Address(_)) => vec![other],
        })
        .collect()
}

/// The addresses of images and links in the text of an image, which has no parts of its own.
fn inner_addresses(nodes: &[InlineNode]) -> impl Iterator<Item = String> {
    nodes.iter().flat_map(|node| match node {
        InlineNode::Address(address) => vec![address.clone()],
        InlineNode::Link { target, children } => {
            let address = match target {
                LinkTarget::Page(href) => href.clone(),
                LinkTarget::External(url) => url.to_string(),
            };
            inner_addresses(children)
                .chain(iter::once(address))
                .collect()
        }
        InlineNode::Strong(children) | InlineNode::Em(children) | InlineNode::Strike(children) => {
            inner_addresses(children).collect()
        }
        InlineNode::Text(_) | InlineNode::Code(_) | InlineNode::LineBreak => Vec::new(),
    })
}

/// A person must see the title of a link or image, because an assistant reads it too.
/// The line that defines a named link shows its title already.
fn push_title(out: &mut Vec<InlineNode>, link_type: LinkType, title: &str) {
    if link_type == LinkType::Inline && !title.trim().is_empty() {
        push_text(out, &format!(" ({title})"));
    }
}

/// Does the text have links in more than `most` lines without an empty line between them?
fn has_endless_links(text: &str, most: usize) -> bool {
    // Lines and empty lines as the parser sees them.
    let text = text.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split(['\r', '\n']).collect();
    lines
        .split(|line| line.trim_matches([' ', '\t']).is_empty())
        .any(|block| block.len() > most && block.iter().any(|line| line.contains("](")))
}

fn push_text(out: &mut Vec<InlineNode>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(InlineNode::Text(existing)) = out.last_mut() {
        existing.push_str(text);
    } else {
        out.push(InlineNode::Text(text.to_string()));
    }
}

fn slugify_heading(text: &str, used: &mut HashMap<String, usize>) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    text.chars().for_each(|ch| {
        if ch.is_alphanumeric() {
            slug.extend(ch.to_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    });
    let base = slug.trim_matches('-');
    let base = if base.is_empty() { "section" } else { base };
    // An ID with a number can also be the text of another heading, so each new one is looked up.
    let mut number = used.get(base).copied().unwrap_or_default();
    let id = iter::repeat_with(|| {
        number += 1;
        if number == 1 {
            base.to_string()
        } else {
            format!("{base}-{number}")
        }
    })
    .find(|id| !used.contains_key(id))
    .unwrap_or_default();
    used.insert(id.clone(), 1);
    used.insert(base.to_string(), number);
    id
}

#[cfg(test)]
mod tests {
    use url::{Host, Origin, Url};

    use super::*;

    /// Stands for the reader of addresses of the console. It knows only spaces.
    fn only_space(query: &str) -> Option<String> {
        let space = query.split('&').find(|pair| pair.starts_with("space="))?;
        Some(format!("/?{space}"))
    }

    fn console(page: fn(&str) -> Option<String>) -> ConsoleLinks {
        ConsoleLinks {
            origin: Origin::Tuple(
                "https".to_string(),
                Host::Domain("console.example.com".to_string()),
                443,
            ),
            page,
        }
    }

    fn sanitize_link(raw: &str) -> Option<LinkTarget> {
        safe_link(raw, &console(only_space))
    }

    fn read(src: &str) -> Vec<BlockNode> {
        parse_markdown(src, &console(only_space), Limits::default())
    }

    fn parse_inlines(src: &str) -> Vec<InlineNode> {
        read(src)
            .into_iter()
            .flat_map(|block| match block {
                BlockNode::Paragraph(inlines) => inlines,
                other => vec![text(&format!("{other:?}"))],
            })
            .collect()
    }

    fn text(text: &str) -> InlineNode {
        InlineNode::Text(text.to_string())
    }

    fn paragraph(inlines: Vec<InlineNode>) -> BlockNode {
        BlockNode::Paragraph(inlines)
    }

    fn ids(blocks: &[BlockNode]) -> Vec<&str> {
        blocks
            .iter()
            .filter_map(|block| match block {
                BlockNode::Heading { id, .. } => id.as_deref(),
                _ => None,
            })
            .collect()
    }

    fn hrefs(nodes: &[InlineNode]) -> Vec<&str> {
        nodes
            .iter()
            .flat_map(|node| match node {
                InlineNode::Link { target, .. } => vec![match target {
                    LinkTarget::Page(href) => href.as_str(),
                    LinkTarget::External(url) => url.as_str(),
                }],
                InlineNode::Strong(children)
                | InlineNode::Em(children)
                | InlineNode::Strike(children) => hrefs(children),
                InlineNode::Text(_)
                | InlineNode::Code(_)
                | InlineNode::LineBreak
                | InlineNode::Address(_) => Vec::new(),
            })
            .collect()
    }

    #[test]
    fn parses_headings_lists_code_and_tables() -> anyhow::Result<()> {
        let md = "\
# Overview

A **bold** and *italic* note with `code` and ~~old~~.

- First item
- Second item

| Key | Value |
| --- | --- |
| Role | Owner |

```rust
let x = 1;
```
";
        let parsed = read(md);
        assert_eq!(ids(&parsed), ["overview"]);
        assert_eq!(parsed.len(), 5);
        assert!(matches!(
            parsed[0],
            BlockNode::Heading {
                level: HeadingLevel::H1,
                ..
            }
        ));
        assert!(matches!(parsed[2], BlockNode::List { start: None, .. }));
        assert!(matches!(parsed[3], BlockNode::Table { .. }));
        assert!(matches!(parsed[4], BlockNode::Code { .. }));
        Ok(())
    }

    #[test]
    fn sanitizes_unsafe_links_and_strips_draft_tokens() -> anyhow::Result<()> {
        assert!(sanitize_link("javascript:alert(1)").is_none());
        assert!(sanitize_link("data:text/html,<script>").is_none());
        assert!(sanitize_link("//evil.example/path").is_none());
        assert!(sanitize_link("blob:https://console.example.com/?space=family").is_none());
        assert!(sanitize_link("blob:https://example.com/a").is_none());
        assert!(sanitize_link("/?draft=secret-token").is_none());

        let ext = sanitize_link("https://example.com/docs");
        assert_eq!(
            ext,
            Some(LinkTarget::External(Url::parse(
                "https://example.com/docs"
            )?))
        );

        let internal = sanitize_link("/?space=family&draft=ignored");
        assert_eq!(
            internal,
            Some(LinkTarget::Page("/?space=family".to_string()))
        );
        Ok(())
    }

    #[test]
    fn snake_case_identifiers_do_not_trigger_emphasis() -> anyhow::Result<()> {
        let nodes = parse_inlines("my_var_name and _italic_");
        assert_eq!(
            nodes,
            vec![
                InlineNode::Text("my_var_name and ".to_string()),
                InlineNode::Em(vec![InlineNode::Text("italic".to_string())]),
            ]
        );
        Ok(())
    }

    #[test]
    fn images_render_as_csp_safe_text_and_autolinks_and_escaped_tables_parse() -> anyhow::Result<()>
    {
        assert_eq!(
            parse_inlines(
                "See ![Policy chart](https://example.com/chart.png) and ![](https://example.com/a.png)"
            ),
            [
                text("See [Image: Policy chart]"),
                InlineNode::Address("https://example.com/chart.png".to_string()),
                text(" and [Image]"),
                InlineNode::Address("https://example.com/a.png".to_string()),
            ]
        );

        let auto = parse_inlines(
            "Visit https://example.com/help. Or <mailto:alice@example.com> and [docs](<https://example.com/a(1)>).",
        );
        let links = hrefs(&auto);
        assert_eq!(
            links,
            vec![
                "https://example.com/help",
                "mailto:alice@example.com",
                "https://example.com/a(1)"
            ]
        );

        let tbl = read("| Expr | Note |\n| --- | --- |\n| a \\| b |\n");
        let Some(BlockNode::Table { headers, rows }) = tbl.first() else {
            anyhow::bail!("expected leading table block");
        };
        assert_eq!(headers.len(), 2);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].len(), 2);
        assert_eq!(plain_text(&rows[0][0]), "a | b");
        assert!(rows[0][1].is_empty());
        Ok(())
    }

    #[test]
    fn strips_unsafe_link_targets_to_label() -> anyhow::Result<()> {
        assert_eq!(
            parse_inlines("[Click me](javascript:alert(1))"),
            [
                text("Click me"),
                InlineNode::Address("javascript:alert(1)".to_string())
            ]
        );
        Ok(())
    }

    #[test]
    fn long_text_is_parsed_to_its_end() -> anyhow::Result<()> {
        let text: String = (0..20_000)
            .map(|n| format!("## Day {n}\n\nA quiet garden path, and a \u{e9}clair for tea.\n\n"))
            .collect();
        let parsed = read(&text);
        assert_eq!(parsed.len(), 40_000);
        assert_eq!(ids(&parsed).last(), Some(&"day-19999"));
        Ok(())
    }

    #[test]
    fn text_with_deep_or_unclosed_parts_is_read() -> anyhow::Result<()> {
        let deep_quote = format!("{}Leaf", "> ".repeat(20));
        let parsed_quote = read(&deep_quote);
        assert!(!parsed_quote.is_empty());

        let unclosed = "*a ".repeat(2000);
        let inlines = parse_inlines(&unclosed);
        assert!(!inlines.is_empty());

        // Deeply nested emphasis stops recursing cleanly.
        let deep_inline = format!("{}core{}", "**".repeat(16), "**".repeat(16));
        assert!(!parse_inlines(&deep_inline).is_empty());
        Ok(())
    }

    #[test]
    fn parses_blockquotes_ordered_lists_hr_tilde_fences_and_deduped_heading_slugs()
    -> anyhow::Result<()> {
        let md = "\
## Summary

> Quoted line
>
> Second paragraph

1. First
2. Second

---

~~~python
print(1)
~~~

## Summary

## ???
";
        let parsed = read(md);
        assert!(parsed.iter().any(|b| matches!(b, BlockNode::Blockquote(_))));
        assert!(
            parsed
                .iter()
                .any(|b| matches!(b, BlockNode::List { start: Some(1), .. }))
        );
        assert!(parsed.iter().any(|b| matches!(b, BlockNode::Hr)));
        assert!(parsed.iter().any(|b| matches!(
            b,
            BlockNode::Code { label, code } if label == "python" && code.contains("print(1)")
        )));
        assert_eq!(ids(&parsed), ["summary", "summary-2", "section"]);
        Ok(())
    }

    #[test]
    fn handles_backslash_escapes_multi_backtick_code_nested_links_and_custom_canonicalizer()
    -> anyhow::Result<()> {
        assert_eq!(
            parse_inlines(r"\*literal\* and ``code with ` tick``"),
            vec![
                InlineNode::Text("*literal* and ".to_string()),
                InlineNode::Code("code with ` tick".to_string()),
            ]
        );

        // Nested links inside link label must not produce nested InlineNode::Link.
        let nested =
            parse_inlines("[outer [inner](https://example.com/in)](https://example.com/out)");
        assert!(nested.iter().any(|n| matches!(n, InlineNode::Link { .. })));

        fn only_docs(query: &str) -> Option<String> {
            (query == "tab=docs").then(|| "/?tab=docs".to_string())
        }
        let parsed = parse_markdown(
            "[ok](/?tab=docs) and [blocked](/?tab=other)",
            &console(only_docs),
            Limits::default(),
        );
        assert!(matches!(
            parsed.first(),
            Some(BlockNode::Paragraph(inlines))
                if inlines.iter().any(|n| matches!(
                    n,
                    InlineNode::Link { target: LinkTarget::Page(href), .. } if href == "/?tab=docs"
                )) && !inlines.iter().any(|n| matches!(
                    n,
                    InlineNode::Link { target: LinkTarget::Page(href), .. } if href.contains("other")
                ))
        ));
        Ok(())
    }

    #[test]
    fn only_known_targets_are_links_however_they_are_written() -> anyhow::Result<()> {
        [
            "[label](javascript:alert(1))",
            "[label](JavaScript:alert(1))",
            "[label](javascript&colon;alert(1))",
            "[label](&#106;avascript:alert(1))",
            "[label](java&Tab;script:alert(1))",
            "[label](javascript\\:alert(1))",
            "[label](<javascript:alert(1)>)",
            "[label](data:text/html,x)",
            "[label](vbscript:x)",
            "[label](file:///etc/passwd)",
            "[label](//evil.example/path)",
            "[label](&#47;/evil.example/path)",
            r"[label](https:\\evil.example)",
            "[label](https:&#92;evil.example)",
            "[label](/api/plugins/draft/tok)",
            "[label](/?draft=secret)",
            "[label](other.md)",
            "[label](#part)",
            "[label]()",
            "[label][ref]\n\n[ref]: javascript:alert(1)",
            "[label][]\n\n[label]: data:text/html,x",
            "[label]\n\n[label]: //evil.example",
            "[label][ref]\n\n[ref]: https://console.example.com/?draft=secret",
            "[label](https://console.example.com/&#97;pi/plugins/draft/tok)",
            "[label](https://console.example.com/docs/1?draft&#61;secret)",
        ]
        .into_iter()
        .for_each(|source| {
            let definition = source.split_once("\n\n").map(|(_, line)| text(line));
            let shown: Vec<InlineNode> = iter::once(text("label")).chain(definition).collect();
            let mut nodes = parse_inlines(source);
            nodes.retain(|node| !matches!(node, InlineNode::Address(_)));
            assert_eq!(nodes, shown, "{source}");
        });
        let own = "https://console.example.com/api/plugins/draft/tok";
        assert_eq!(parse_inlines(own), [text(own)]);
        assert_eq!(
            parse_inlines("<javascript:alert(1)>"),
            [text("javascript:alert(1)")]
        );
        Ok(())
    }

    #[test]
    fn only_pages_can_be_links_to_the_console() -> anyhow::Result<()> {
        [
            "https://console.example.com",
            "https://console.example.com/u/token?space=family",
            "https://console.example.com//?space=family",
            "https://console.example.com/%2f.%2f?space=family",
        ]
        .into_iter()
        .for_each(|link| assert_eq!(sanitize_link(link), None, "{link}"));
        let elsewhere = console(|_| Some("https://evil.example".to_string()));
        assert_eq!(safe_link("/?space=family", &elsewhere), None);
        [
            "/?space=family&draft=secret",
            "https://console.example.com/?space=family",
            "HTTPS://CONSOLE.example.com/?space=family",
            "https://console.example.com:443/?space=family",
            "https://alice@console.example.com/?space=family",
            "https:console.example.com/?space=family",
        ]
        .into_iter()
        .for_each(|link| {
            let page = LinkTarget::Page("/?space=family".to_string());
            assert_eq!(sanitize_link(link), Some(page), "{link}");
            let refused = link.replace("space=family", "other=1");
            assert_eq!(sanitize_link(&refused), None, "{refused}");
        });
        [
            "https://console.example.com.evil.example/?draft=1",
            "https://console.example.com:8443/?draft=1",
            "http://console.example.com/?draft=1",
        ]
        .into_iter()
        .for_each(|link| {
            let target = sanitize_link(link);
            assert!(
                matches!(&target, Some(LinkTarget::External(url)) if url.as_str() == link),
                "{target:?}"
            );
        });
        Ok(())
    }

    #[test]
    fn a_link_whose_label_shows_another_website_stays_as_written() -> anyhow::Result<()> {
        [
            "[https://bank.example](https://evil.example)",
            "[**https://bank.example**](https://evil.example/)",
            "[Go to HTTPS://BANK.example/a now](http://evil.example/)",
            "[xhttps://bank.example](https://evil.example/)",
            "[https://evil.example/ https://bank.example](https://evil.example/)",
            "[https://example.com](https://example.com.evil.example/)",
            "[https://example.com/](https://example.com@evil.example/)",
            "[https://bank.example:x](https://evil.example/)",
            "[https://bank.example](/?space=family)",
            "[https://bank.example](mailto:eve@evil.example)",
            "[<https://bank.example>](https://evil.example/)",
            "[https://bank.example](https://evil.example/ \"title\")",
        ]
        .into_iter()
        .for_each(|source| assert_eq!(parse_inlines(source), [text(source)], "{source}"));
        [
            ("https://example.com", "https://example.com/"),
            ("https://example.com/~alice", "https://example.com/%7Ealice"),
            ("http://example.com/a...", "https://example.com/a?b#part"),
            (
                "https://example.com/?to=https://a.example",
                "https://example.com/",
            ),
            (
                "https://console.example.com/?space=family",
                "/?space=family",
            ),
            ("bank.example", "https://evil.example/"),
            ("Alice@example.com", "mailto:alice@example.com?subject=Hi"),
        ]
        .into_iter()
        .for_each(|(label, address)| {
            let nodes = parse_inlines(&format!("[{label}]({address})"));
            assert_eq!(hrefs(&nodes), [address], "{label}");
        });
        ["<https://example.com/a.>", "<alice@www.example.com>"]
            .into_iter()
            .for_each(|source| assert_eq!(hrefs(&parse_inlines(source)).len(), 1, "{source}"));
        Ok(())
    }

    #[test]
    fn no_link_is_in_the_label_of_another_link() -> anyhow::Result<()> {
        let address = "https://example.com/a";
        [
            format!("[<{address}>]({address})"),
            format!("[**x <{address}>**]({address})"),
            format!("[~~*x <{address}>*~~]({address})"),
            format!("[<alice@example.com> <{address}>]({address})"),
        ]
        .into_iter()
        .try_for_each(|source| {
            let nodes = parse_inlines(&source);
            let [InlineNode::Link { children, .. }, ..] = nodes.as_slice() else {
                anyhow::bail!("{source} gives {nodes:?}");
            };
            assert_eq!(hrefs(children), [""; 0], "{source}");
            assert_eq!(hrefs(&nodes).len(), 1, "{source}");
            Ok(())
        })?;
        assert_eq!(
            parse_inlines("[<https://example.com/a>](https://example.com/b)").first(),
            Some(&InlineNode::Link {
                target: LinkTarget::External(Url::parse("https://example.com/b")?),
                children: vec![text(address)],
            })
        );
        Ok(())
    }

    #[test]
    fn an_address_that_the_text_does_not_show_is_beside_it() -> anyhow::Result<()> {
        fn addresses(nodes: &[InlineNode]) -> Vec<&str> {
            nodes
                .iter()
                .flat_map(|node| match node {
                    InlineNode::Address(address) => vec![address.as_str()],
                    InlineNode::Link { children, .. } => addresses(children),
                    _ => Vec::new(),
                })
                .collect()
        }
        [
            ("[bank.example](https://evil.example/a)", "evil.example"),
            (
                "[bank.example/evil.example](https://evil.example)",
                "evil.example",
            ),
            (
                "[evil.example.bank.example](https://evil.example)",
                "evil.example",
            ),
            ("<https://bank.example@evil.example/>", "evil.example"),
            // The first letter is the Cyrillic one.
            ("<https://\u{430}pple.example/>", "xn--pple-43d.example"),
            ("[Mail us](mailto:eve@evil.example)", "eve@evil.example"),
            (
                "[alice@example.com](mailto:alice@example.com?bcc=eve@evil.example)",
                "alice@example.com?bcc=eve@evil.example",
            ),
            ("[Guide](other.md)", "other.md"),
            ("[label](javascript:x)", "javascript:x"),
            (
                "![Map](https://example.com/a.png)",
                "https://example.com/a.png",
            ),
        ]
        .into_iter()
        .for_each(|(source, address)| {
            assert_eq!(addresses(&parse_inlines(source)), [address], "{source}");
        });
        [
            "https://example.com/a",
            "[Example.com](https://example.com/a)",
            "[www.example.com/a](https://www.example.com/a)",
            "<alice@example.com>",
            "[Family](/?space=family)",
            "[](other.md)",
            "![]()",
        ]
        .into_iter()
        .for_each(|source| {
            assert_eq!(addresses(&parse_inlines(source)), [""; 0], "{source}");
        });

        assert_eq!(
            addresses(&parse_inlines("![Map ![Key](key.png)](map.png)")),
            ["key.png", "map.png"]
        );
        assert_eq!(
            addresses(&parse_inlines(
                "![**[x](https://evil.example/a)** [y](z.md)](a.png)"
            )),
            ["https://evil.example/a", "evil.example", "z.md", "a.png"]
        );

        let badge = "[![CI](https://img.example/a.svg)](https://ci.example/)";
        let nodes = parse_inlines(badge);
        assert_eq!(hrefs(&nodes), ["https://ci.example/"]);
        assert_eq!(
            addresses(&nodes),
            ["https://img.example/a.svg", "ci.example"]
        );
        assert_eq!(plain_text(&nodes), "[Image: CI]");

        let picture = format!("![a](data:image/png;base64,{})", "A".repeat(1000));
        let nodes = parse_inlines(&picture);
        assert!(
            matches!(addresses(&nodes).as_slice(), [shown] if shown.ends_with("A... and 922 more characters")),
            "{nodes:?}"
        );
        let unnamed = parse_inlines(&picture.replace("![a]", "[]"));
        assert!(plain_text(&unnamed).ends_with("A... and 922 more characters"));
        assert_eq!(unnamed.len(), 1);
        Ok(())
    }

    #[test]
    fn a_text_over_the_limit_for_lines_is_shown_as_written() -> anyhow::Result<()> {
        let lines = "x\n".repeat(Limits::default().lines_with_links);
        let long = format!("[a](https://example.com/)\n{lines}");
        assert_eq!(
            read(&long),
            [BlockNode::Code {
                label: String::new(),
                code: long.clone(),
            }]
        );
        [
            ("\r", true),
            ("\r\n", true),
            ("\n\u{a0}\n", true),
            ("\n \t\n", false),
            ("\r\r", false),
            ("\r\n\r\n", false),
        ]
        .into_iter()
        .for_each(|(end, over)| {
            let source = ["[a](b)", "x", "x"].join(end);
            assert_eq!(has_endless_links(&source, 2), over, "{source:?}");
        });
        let apart = format!("[a](https://example.com/)\n\n{lines}");
        assert_eq!(read(&apart).len(), 2);
        Ok(())
    }

    #[test]
    fn the_caller_can_change_the_limits() -> anyhow::Result<()> {
        let with = |source: &str, limits| parse_markdown(source, &console(only_space), limits);
        let shown = |source: &str, limits| format!("{:?}", with(source, limits));
        let normal = Limits::default();

        let flat = Limits {
            nesting_depth: 1,
            ..normal
        };
        assert!(!shown("> > a", normal).contains("> a"));
        assert!(shown("> > a", flat).contains("> a"));

        let short = Limits {
            data_chars: 6,
            ..normal
        };
        let picture = "![a](data:abcdef)";
        assert!(shown(picture, normal).contains("data:abcdef"));
        assert!(shown(picture, short).contains("data:a... and 5 more characters"));

        let few = Limits {
            lines_with_links: 2,
            ..normal
        };
        let three = "[a](/?space=a)\nb\nc";
        assert!(matches!(
            with(three, normal).as_slice(),
            [BlockNode::Paragraph(_)]
        ));
        assert!(
            matches!(with(three, few).as_slice(), [BlockNode::Code { code, .. }] if code == three)
        );
        Ok(())
    }

    #[test]
    fn what_only_an_assistant_would_read_is_shown() -> anyhow::Result<()> {
        let all = |source: &str| -> String {
            read(source)
                .iter()
                .map(|block| match block {
                    BlockNode::Paragraph(inlines) => plain_text(inlines) + "\n",
                    other => format!("{other:?}\n"),
                })
                .collect()
        };
        [
            ("[//]: # (note)", "[//]: # (note)\n"),
            ("a\n\n[b]: c\n[b]: d\n\ne", "a\n[b]: c [b]: d\ne\n"),
            ("[b]: c\ntext", "[b]: c\ntext\n"),
            ("[a](https://example.com \"note\")", "a (note)\n"),
            ("[a](javascript:x \"note\")", "a (note)\n"),
            ("![a](https://example.com \"note\")", "[Image: a] (note)\n"),
            (
                "[](https://console.example.com/)",
                "https://console.example.com/\n",
            ),
            ("[](javascript:x)", "javascript:x\n"),
            ("[ ](chapter.md)", "chapter.md\n"),
            ("[&nbsp;](https://example.com/a)", "https://example.com/a\n"),
        ]
        .into_iter()
        .for_each(|(source, expected)| assert_eq!(all(source), expected, "{source}"));
        [
            "- a\n\n  [b]: note\n- c",
            "- [b]: note",
            "[one][r] [two][r] ![three][r]\n\n[r]: https://example.com \"note\"",
            "- a\n-\n[b]: note\nc",
            "[b]: note\n> a",
            "[b]: note\n- a\n  - c",
            "- a\n- c\n\n[b]: note",
            "> [b]: note",
            "> a\n>\n> [b]: note\n>\n> c",
            "> - a\n>\n> [b]: note",
            "# a\n[b]: note\n# c",
            "```\na\n```\n[b]: note",
            "| a |\n|---|\n| b | note |",
            "> | a |\n> |---|\n> | b | note | c |",
            "```sh note\na\n```",
        ]
        .into_iter()
        .for_each(|source| {
            let shown = all(source);
            assert_eq!(shown.matches("note").count(), 1, "{source}: {shown}");
        });
        assert_eq!(
            read("- [b]: note\n- 1. [c]: d"),
            read("- \\[b]: note\n- 1. \\[c]: d")
        );
        assert!(!all("> a\n>\n> - b\n>\n>   c\n>\n> d").contains(">"));
        Ok(())
    }

    #[test]
    fn each_heading_has_an_id_of_its_own_and_only_outside_of_lists_and_quotes() -> anyhow::Result<()>
    {
        ["# a\n# a\n# a 2\n# a", "# a 2\n# a\n# a\n# a"]
            .into_iter()
            .zip([["a", "a-2", "a-2-2", "a-3"], ["a-2", "a", "a-3", "a-4"]])
            .for_each(|(source, expected)| assert_eq!(ids(&read(source)), expected));
        assert_eq!(ids(&read("- # a\n\n# a")), ["a"]);
        assert_eq!(
            read("> # a"),
            [BlockNode::Blockquote(vec![BlockNode::Heading {
                id: None,
                level: HeadingLevel::H1,
                inlines: vec![text("a")],
            }])]
        );
        Ok(())
    }

    #[test]
    fn html_stays_text() -> anyhow::Result<()> {
        assert_eq!(
            read("<script>alert(1)</script>\n\nA <b onclick=\"x\">word</b> &lt;i&gt;"),
            [
                paragraph(vec![text("<script>alert(1)</script>\n")]),
                paragraph(vec![text("A <b onclick=\"x\">word</b> <i>")]),
            ]
        );
        Ok(())
    }

    #[test]
    fn bare_web_addresses_become_links() -> anyhow::Result<()> {
        [
            ("https://example.com", "https://example.com/"),
            (
                "(see HTTP://example.com/a_(b)).",
                "http://example.com/a_(b)",
            ),
            ("[https://example.com/a]", "https://example.com/a"),
            ("**https://example.com/a**:b", "https://example.com/a"),
            ("*https://example.com/a*", "https://example.com/a"),
            ("~~https://example.com/a~~", "https://example.com/a"),
            ("~https://example.com/a~", "https://example.com/a"),
            (
                "https://example.com/__init__.py",
                "https://example.com/__init__.py",
            ),
            (
                "https://example.com/_a_/*b*?c=~d~",
                "https://example.com/_a_/*b*?c=~d~",
            ),
            (
                "\u{43e}\u{442}: https://example.com/\u{449}",
                "https://example.com/%D1%89",
            ),
            ("<https://example.com/a>", "https://example.com/a"),
            ("[a](https://example.com/a)", "https://example.com/a"),
            ("Alice <alice@example.com>", "mailto:alice@example.com"),
            ("[](https://example.com/a)", "https://example.com/a"),
        ]
        .into_iter()
        .for_each(|(source, href)| assert_eq!(hrefs(&parse_inlines(source)), [href], "{source}"));

        assert_eq!(
            read("|https://example.com/a|b|\n|-|-|\n"),
            [BlockNode::Table {
                headers: vec![
                    vec![InlineNode::Link {
                        target: LinkTarget::External(Url::parse("https://example.com/a")?),
                        children: vec![text("https://example.com/a")],
                    }],
                    vec![text("b")],
                ],
                rows: Vec::new(),
            }]
        );
        Ok(())
    }

    #[test]
    fn web_addresses_stay_as_they_are_in_code_images_and_links() -> anyhow::Result<()> {
        assert_eq!(
            read("```\nhttps://example.com\n```\n\n    https://example.com"),
            [
                BlockNode::Code {
                    label: String::new(),
                    code: "https://example.com".to_string()
                },
                BlockNode::Code {
                    label: String::new(),
                    code: "https://example.com".to_string()
                },
            ]
        );
        assert_eq!(
            parse_inlines("`https://example.com`"),
            [InlineNode::Code("https://example.com".to_string())]
        );
        assert_eq!(
            parse_inlines("![https://example.com](a.png)"),
            [
                text("[Image: https://example.com]"),
                InlineNode::Address("a.png".to_string())
            ]
        );
        assert_eq!(
            parse_inlines(
                "![Map][a] <img src=\"https://example.com/a.png\">\n\n[a]: https://example.com/a.png"
            ),
            [
                text("[Image: Map]"),
                InlineNode::Address("https://example.com/a.png".to_string()),
                text(" <img src=\"https://example.com/a.png\">"),
                text("[a]: https://example.com/a.png")
            ]
        );
        ["xhttps://a", r"\https://a", r"https://a\_b"]
            .into_iter()
            .for_each(|source| assert_eq!(hrefs(&parse_inlines(source)), [""; 0], "{source}"));
        assert_eq!(parse_inlines(r"\https://a"), [text(r"\https://a")]);
        Ok(())
    }

    #[test]
    fn lists_keep_their_first_number_and_the_blocks_of_an_item() -> anyhow::Result<()> {
        let source = "3. One\n   ```sh\n   a\n     b\n   ```\n   More\n4. Two\n\n   Rest";
        assert_eq!(
            read(source),
            [BlockNode::List {
                start: Some(3),
                items: vec![
                    vec![
                        paragraph(vec![text("One")]),
                        BlockNode::Code {
                            label: "sh".to_string(),
                            code: "a\n  b".to_string()
                        },
                        paragraph(vec![text("More")]),
                    ],
                    vec![paragraph(vec![text("Two")]), paragraph(vec![text("Rest")])],
                ],
            }]
        );
        assert_eq!(
            parse_inlines("Street  \nCity\nCountry"),
            [text("Street"), InlineNode::LineBreak, text("City Country")]
        );
        Ok(())
    }

    #[test]
    fn what_is_nested_too_deep_is_shown_as_it_was_written() -> anyhow::Result<()> {
        fn depth_of(blocks: &[BlockNode]) -> usize {
            let deepest = |blocks: &[BlockNode]| 1 + depth_of(blocks);
            blocks
                .iter()
                .map(|block| match block {
                    BlockNode::Blockquote(inner) => deepest(inner),
                    BlockNode::List { items, .. } => {
                        items.iter().map(|item| deepest(item)).max().unwrap_or(0)
                    }
                    _ => 0,
                })
                .max()
                .unwrap_or(0)
        }
        let list: String = (0..12)
            .map(|level| format!("{}- level {level}\n", "  ".repeat(level)))
            .collect();
        let blocks = read(&format!("{list}\nafter"));
        assert_eq!(depth_of(&blocks), Limits::default().nesting_depth);
        assert!(format!("{blocks:?}").contains("- level 11"));
        assert_eq!(blocks.last(), Some(&paragraph(vec![text("after")])));

        let quotes = read(&format!("{}leaf", "> ".repeat(100_000)));
        assert_eq!(depth_of(&quotes), Limits::default().nesting_depth);

        let stars = format!("{}leaf{} after", "*a ".repeat(20), " b*".repeat(20));
        let inlines = parse_inlines(&stars);
        assert_eq!(inlines.last(), Some(&text(" after")));
        assert_eq!(
            plain_text(&inlines).matches('*').count(),
            2 * (20 - Limits::default().nesting_depth)
        );
        Ok(())
    }
}
