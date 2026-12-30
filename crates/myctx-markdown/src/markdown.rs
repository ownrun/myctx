use std::collections::HashMap;
use std::iter::{self, Peekable};
use std::ops::Range;

use pulldown_cmark::{CodeBlockKind, Event, LinkType, OffsetIter, Options, Parser, Tag};

use crate::links::{ConsoleLinks, LinkTarget, address_beside, allowed_target, label_misleads};
use crate::parts::{BlockNode, HeadingLevel, InlineNode, plain_text};
use crate::web_addresses::mark_web_addresses;

/// How deep quotes and lists can be in each other, and also bold text, links and the like. What is
/// deeper shows as it was written. Each level needs room on the stack, so a much higher number can
/// stop the program.
const MAX_NESTING: usize = 8;

/// How many characters of a `data:` address show. A picture inside a text can have millions. The
/// number of the others shows too.
const MAX_DATA_CHARS: usize = 100;

/// How many lines a block with a link can have, because the parser is slow for a link title over very
/// many lines. A block is all between two empty lines.
const MAX_LINES_WITH_LINK: usize = 5_000;

pub(crate) const OPTIONS: Options = Options::ENABLE_TABLES.union(Options::ENABLE_STRIKETHROUGH);

/// Reads a Markdown text into parts that are safe to show. HTML in it stays text, images become
/// text, and a link that is not allowed leaves only its label and address. A link whose label shows
/// the address of another website stays as it was written. A character that turns text around shows as
/// U+FFFD.
pub fn parse_markdown(text: &str, console: &ConsoleLinks) -> Vec<BlockNode> {
    let text = without_overrides(text);
    // shortcut: also stops a real table, list or block of code of that size, until the parser is faster.
    if has_link_in_long_block(&text) {
        return vec![BlockNode::Code {
            label: String::new(),
            code: text,
        }];
    }
    let text = mark_web_addresses(&text);
    let mut reader = Reader {
        text: &text,
        events: Parser::new_ext(&text, OPTIONS)
            .into_offset_iter()
            .peekable(),
        console,
        used_slugs: HashMap::new(),
        shown: 0,
    };
    reader.blocks(0, text.len())
}

struct Reader<'a> {
    text: &'a str,
    events: Peekable<OffsetIter<'a>>,
    console: &'a ConsoleLinks,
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
            Event::Start(Tag::BlockQuote(_) | Tag::List(_)) if depth == MAX_NESTING => {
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
            id: (depth == 0)
                .then(|| slugify_heading(&plain_text(&inlines, image_in_id), &mut self.used_slugs)),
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
            label: without_overrides(label),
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
            Event::Start(_) if depth == MAX_NESTING => {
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
                let name = plain_text(&children, str::to_string).trim().to_string();
                out.push(InlineNode::Image { name });
                out.extend(inner_addresses(&children));
                push_address(out, &dest_url);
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
        let mut shown = plain_text(&label, image_in_id);
        if shown.trim().is_empty() {
            label = vec![match shorten(&address) {
                (all, 0) => InlineNode::Text(all),
                (shown, left_out) => InlineNode::Address { shown, left_out },
            }];
            shown.clone_from(&address);
        }
        match allowed_target(&address, self.console) {
            Some(target) if shown != address && label_misleads(&shown, &target, self.console) => {
                return false;
            }
            Some(target) => {
                let place = address_beside(&shown, &target);
                out.push(InlineNode::Link {
                    target,
                    children: without_links(label),
                });
                out.extend(place.map(whole_address));
            }
            None => {
                out.extend(label);
                if shown != address {
                    push_address(out, &address);
                }
            }
        }
        true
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

/// What to show of an address, and how many characters that leaves out.
fn shorten(address: &str) -> (String, usize) {
    let address = without_overrides(address);
    let is_data = address
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("data:"));
    match address.char_indices().nth(MAX_DATA_CHARS) {
        Some((end, _)) if is_data => (address[..end].to_string(), address[end..].chars().count()),
        _ => (address, 0),
    }
}

fn push_address(out: &mut Vec<InlineNode>, address: &str) {
    if !address.is_empty() {
        let (shown, left_out) = shorten(address);
        out.push(InlineNode::Address { shown, left_out });
    }
}

fn whole_address(shown: String) -> InlineNode {
    InlineNode::Address { shown, left_out: 0 }
}

/// The IDs of headings have this word, and links to them must keep working. Nobody sees it.
fn image_in_id(name: &str) -> String {
    format!("[Image: {name}]")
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
            | InlineNode::Image { .. }
            | InlineNode::Address { .. }) => vec![other],
        })
        .collect()
}

/// The addresses of images and links in the text of an image, which has no parts of its own.
fn inner_addresses(nodes: &[InlineNode]) -> impl Iterator<Item = InlineNode> {
    nodes.iter().flat_map(|node| match node {
        InlineNode::Address { .. } => vec![node.clone()],
        InlineNode::Link { target, children } => {
            let address = match target {
                LinkTarget::Page(href) => href.clone(),
                LinkTarget::External(url) => url.to_string(),
            };
            inner_addresses(children)
                .chain(iter::once(whole_address(address)))
                .collect()
        }
        InlineNode::Strong(children) | InlineNode::Em(children) | InlineNode::Strike(children) => {
            inner_addresses(children).collect()
        }
        InlineNode::Text(_)
        | InlineNode::Code(_)
        | InlineNode::LineBreak
        | InlineNode::Image { .. } => Vec::new(),
    })
}

/// A person must see the title of a link or image, because an assistant reads it too.
/// The line that defines a named link shows its title already.
fn push_title(out: &mut Vec<InlineNode>, link_type: LinkType, title: &str) {
    if link_type == LinkType::Inline && !title.trim().is_empty() {
        push_text(out, &format!(" ({title})"));
    }
}

/// Makes the two characters visible that turn the letters after them around, up to the end of the
/// paragraph: with one before it, `moc.knab.dev` shows as `ved.bank.com`. The parser also decodes
/// `&#x202E;`, so what it gives must go through here again.
fn without_overrides(text: &str) -> String {
    text.replace(['\u{202D}', '\u{202E}'], "\u{FFFD}")
}

/// Does a block with more than [`MAX_LINES_WITH_LINK`] lines have a link in any of them?
fn has_link_in_long_block(text: &str) -> bool {
    // Lines and empty lines as the parser sees them.
    let text = text.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split(['\r', '\n']).collect();
    lines
        .split(|line| line.trim_matches([' ', '\t']).is_empty())
        .any(|block| {
            block.len() > MAX_LINES_WITH_LINK && block.iter().any(|line| line.contains("]("))
        })
}

fn push_text(out: &mut Vec<InlineNode>, text: &str) {
    if text.is_empty() {
        return;
    }
    let text = without_overrides(text);
    if let Some(InlineNode::Text(existing)) = out.last_mut() {
        existing.push_str(&text);
    } else {
        out.push(InlineNode::Text(text));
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
mod tests;
