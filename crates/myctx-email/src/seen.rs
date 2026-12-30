use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::ControlFlow;

use crate::style::{Declared, Look, Style, rules};
use crate::visible::visible;

/// So many open elements are remembered. A mail that people write has far fewer.
const MAX_OPEN: usize = 10_000;
/// So far up an end tag looks for its element. This keeps the time in proportion to the size of the mail.
const MAX_LOOKUP: usize = 64;

const EMPTY: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];
/// What is inside is no HTML.
const RAW: [&str; 4] = ["script", "style", "textarea", "title"];
const CELLS: [&str; 2] = ["td", "th"];
const TABLE: [&str; 1] = ["table"];
/// The start of one of these ends an open paragraph.
const BLOCKS: [&str; 31] = [
    "address",
    "article",
    "aside",
    "blockquote",
    "center",
    "dd",
    "details",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "ul",
];

/// Unicode keeps these free for use inside a program, so no text has them.
const QUOTE_START: char = '\u{fdd0}';
const QUOTE_END: char = '\u{fdd1}';
const ITEM: char = '\u{fdd2}';

/// A longer address only shows its site. Such ones mostly count who opened them.
const MAX_ADDRESS_CHARS: usize = 500;
const MAX_QUOTES: usize = 5;

/// The text of the HTML that a person sees, with `- ` before an item of a list, `> ` before a quoted line, and the
/// address behind the words of a link.
///
/// It knows the usual ways to hide text: `display`, `visibility`, `opacity`, a size of zero, a place outside the page,
/// and the color of the background, in an attribute or a simple rule of a `<style>`. It does not draw the page, so
/// other ways remain. If it is not sure, the text stays.
pub(crate) fn seen_text(html: &str) -> String {
    let mut page = Page {
        rules: rules(&style_sheets(html)),
        open: Vec::new(),
        link: None,
    };
    let html: String = tokens(html).map(|token| page.read(&token)).collect();
    with_line_marks(&mail_parser::html_to_text(&html))
}

fn with_line_marks(text: &str) -> String {
    let mut depth = 0_usize;
    let mut is_item = false;
    let is_mark = |c: char| matches!(c, QUOTE_START | QUOTE_END | ITEM);
    text.lines()
        .filter_map(|line| {
            let before = line.find(|c: char| !is_mark(c) && !c.is_whitespace());
            let (start, rest) = line.split_at(before.unwrap_or(line.len()));
            let mut read = |marks: &str| {
                marks.chars().for_each(|c| match c {
                    QUOTE_START => depth += 1,
                    QUOTE_END => depth = depth.saturating_sub(1),
                    ITEM => is_item = true,
                    _ => {}
                });
                (depth, is_item)
            };
            let (quotes, item) = read(start);
            read(rest);
            let words = rest.replace(is_mark, "");
            if words.is_empty() {
                // A mark alone on its line belongs to the next one.
                return start.trim().is_empty().then(String::new);
            }
            is_item = rest.contains(ITEM);
            let item = if item { "- " } else { "" };
            Some(format!(
                "{}{item}{words}",
                "> ".repeat(quotes.min(MAX_QUOTES))
            ))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn style_sheets(html: &str) -> String {
    tokens(html)
        .filter(|token| matches!(token.kind, Kind::Raw("style")))
        .map(|token| token.source)
        .collect()
}

struct Page {
    rules: HashMap<String, Declared>,
    open: Vec<Open>,
    link: Option<Link>,
}

struct Link {
    address: String,
    /// What the person sees of it so far.
    words: String,
}

impl Link {
    fn new(tag: &str) -> Option<Self> {
        let (_, address) = attributes(tag).find(|(name, _)| name.eq_ignore_ascii_case("href"))?;
        let address = html_escape::decode_html_entities(address.trim()).into_owned();
        let is_known = ["https://", "http://", "mailto:"].iter().any(|scheme| {
            address
                .get(..scheme.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
        });
        let is_clear = !address.contains(char::is_whitespace) && visible(&address) == address;
        (is_known && is_clear).then(|| Self {
            address,
            words: String::new(),
        })
    }

    /// The address for behind the words, unless there are none or they are the address.
    fn shown(&self) -> Option<String> {
        let short = |text: &str| {
            let text = text.trim().to_lowercase();
            let text = text
                .split_once("://")
                .map_or(text.as_str(), |(_, rest)| rest);
            let text = text.strip_prefix("mailto:").unwrap_or(text);
            text.trim_end_matches('/').to_owned()
        };
        let words = html_escape::decode_html_entities(&self.words);
        let words = visible(&words);
        if words.is_empty() || short(&words) == short(&self.address) {
            return None;
        }
        if self.address.chars().count() <= MAX_ADDRESS_CHARS {
            return Some(self.address.clone());
        }
        let site = self.address.splitn(4, '/').take(3).collect::<Vec<_>>();
        Some(format!("{}/...", site.join("/")))
            .filter(|site| site.chars().count() <= MAX_ADDRESS_CHARS)
    }
}

struct Open {
    name: String,
    is_block: bool,
    look: Look,
}

impl Page {
    fn look(&self) -> Look {
        self.open.last().map(|open| open.look).unwrap_or_default()
    }

    /// The token as a person sees it, still as HTML. All tags stay, so the lines do not change.
    fn read<'a>(&mut self, token: &Token<'a>) -> Cow<'a, str> {
        let source = token.source;
        match token.kind {
            Kind::Text | Kind::Raw("textarea") => {
                if !self.look().shows() && !source.trim().is_empty() {
                    return "".into();
                }
                if let Some(link) = &mut self.link {
                    link.words.push_str(source);
                }
                source.into()
            }
            Kind::Raw("title") => "".into(),
            Kind::Raw(_) | Kind::Other => source.into(),
            Kind::Start(tag) => {
                self.start(tag);
                let name = tag_name(tag);
                if name.eq_ignore_ascii_case("a") {
                    self.link = Link::new(tag);
                }
                if name.eq_ignore_ascii_case("blockquote") {
                    format!("{source}{QUOTE_START}").into()
                } else if name.eq_ignore_ascii_case("li") && self.look().shows() {
                    format!("{source}{ITEM}").into()
                } else {
                    source.into()
                }
            }
            Kind::End(name) => {
                self.end(&name.to_ascii_lowercase());
                if name.eq_ignore_ascii_case("blockquote") {
                    return format!("{QUOTE_END}{source}").into();
                }
                let is_link = name.eq_ignore_ascii_case("a");
                let link = is_link.then(|| self.link.take()).flatten();
                match link.and_then(|link| link.shown()) {
                    Some(address) => {
                        format!(" ({}){source}", html_escape::encode_text(&address)).into()
                    }
                    None => source.into(),
                }
            }
        }
    }

    fn start(&mut self, tag: &str) {
        let name = tag_name(tag).to_ascii_lowercase();
        if EMPTY.contains(&name.as_str()) || RAW.contains(&name.as_str()) {
            return;
        }
        // Many end tags may be left out.
        let ended = match name.as_str() {
            "li" => self.find(&["li"], &["ul", "ol", "table"]),
            "dt" | "dd" => self.find(&["dt", "dd"], &["dl", "table"]),
            "tr" => self.find(&["tr"], &TABLE),
            "td" | "th" => self.find(&CELLS, &["tr", "table"]),
            _ => None,
        };
        let is_block = BLOCKS.contains(&name.as_str());
        let ended =
            ended.or_else(|| is_block.then(|| self.find(&["p"], &["td", "th", "table"]))?);
        if let Some(at) = ended {
            self.open.truncate(at);
        }
        if self.open.len() < MAX_OPEN {
            let style = Style::of(&name, attributes(tag), &self.rules);
            let look = self.look().inside(style);
            let is_block = is_block || CELLS.contains(&name.as_str());
            self.open.push(Open {
                name,
                is_block,
                look,
            });
        }
    }

    fn end(&mut self, name: &str) {
        let is_part = |name: &str| CELLS.contains(&name) || name == "tr" || name == "table";
        let at = if is_part(name) {
            self.find(&[name], if name == "table" { &[] } else { &TABLE })
        } else if BLOCKS.contains(&name) || matches!(name, "body" | "html") {
            self.find(&[name], &["td", "th", "table"])
        } else {
            // The end of a `<span>` does not end a `<div>` inside it.
            self.find_until(&[name], |open| open.is_block)
        };
        if let Some(at) = at {
            self.open.truncate(at);
        }
    }

    /// The same as [`Self::find_until`], with the names of the borders.
    fn find(&self, names: &[&str], borders: &[&str]) -> Option<usize> {
        self.find_until(names, |open| borders.contains(&open.name.as_str()))
    }

    /// The place of the last open element with one of the names, but not beyond a border.
    fn find_until(&self, names: &[&str], is_border: impl Fn(&Open) -> bool) -> Option<usize> {
        let is_named = |open: &Open| names.contains(&open.name.as_str());
        self.open
            .iter()
            .enumerate()
            .rev()
            .take(MAX_LOOKUP)
            .find(|(_, open)| is_named(open) || is_border(open))
            .filter(|(_, open)| is_named(open))
            .map(|(at, _)| at)
    }
}

#[derive(Clone, Copy)]
enum Kind<'a> {
    Text,
    /// The inside of an element that has no HTML in it, with the name of the element.
    Raw(&'static str),
    /// The name and the attributes.
    Start(&'a str),
    End(&'a str),
    /// A comment or something like it.
    Other,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    source: &'a str,
    kind: Kind<'a>,
}

/// All of the HTML in pieces, with nothing left out.
fn tokens(html: &str) -> impl Iterator<Item = Token<'_>> {
    let mut rest = html;
    let mut raw = None;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (length, kind) = match raw.take() {
            Some(name) => (raw_length(rest, name), Kind::Raw(name)),
            None => next(rest),
        };
        if let Kind::Start(tag) = kind {
            let name = tag_name(tag);
            raw = RAW.into_iter().find(|raw| raw.eq_ignore_ascii_case(name));
        }
        let (source, after) = rest.split_at(length);
        rest = after;
        Some(Token { source, kind })
    })
}

/// The length of the first piece and what it is.
fn next(html: &str) -> (usize, Kind<'_>) {
    let is_markup = |at: usize| {
        html[at + 1..]
            .starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
    };
    let start = html.match_indices('<').find(|(at, _)| is_markup(*at));
    let Some((0, _)) = start else {
        return (start.map_or(html.len(), |(at, _)| at), Kind::Text);
    };
    if html.starts_with("<!--") {
        let end = html[2..].find("-->").map_or(html.len(), |at| at + 5);
        return (end, Kind::Other);
    }
    let Some(end) = tag_end(html) else {
        return (html.len(), Kind::Other);
    };
    let tag = &html[1..end];
    let kind = match tag.strip_prefix('/') {
        Some(name) => Kind::End(tag_name(name)),
        None if tag.starts_with(['!', '?']) => Kind::Other,
        None => Kind::Start(tag),
    };
    (end + 1, kind)
}

/// The place of the `>` that ends the tag. One between quotes does not.
fn tag_end(html: &str) -> Option<usize> {
    let end =
        html.bytes()
            .enumerate()
            .try_fold((None, false), |(quote, after_equals), (at, byte)| {
                ControlFlow::Continue(match (quote, byte) {
                    (Some(open), _) => (quote.filter(|_| byte != open), false),
                    (None, b'"' | b'\'') if after_equals => (Some(byte), false),
                    (None, b'>') => return ControlFlow::Break(at),
                    (None, _) => (
                        None,
                        byte == b'=' || (after_equals && byte.is_ascii_whitespace()),
                    ),
                })
            });
    end.break_value()
}

fn raw_length(html: &str, name: &str) -> usize {
    html.match_indices("</")
        .find(|(at, _)| {
            let after = html.get(at + 2..at + 2 + name.len());
            after.is_some_and(|after| after.eq_ignore_ascii_case(name))
        })
        .map_or(html.len(), |(at, _)| at)
}

fn tag_name(tag: &str) -> &str {
    let end = tag.find(|c: char| c.is_ascii_whitespace() || c == '/');
    &tag[..end.unwrap_or(tag.len())]
}

fn attributes(tag: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = &tag[tag_name(tag).len()..];
    std::iter::from_fn(move || {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if rest.is_empty() {
            return None;
        }
        // The first character is part of the name, even `=`.
        let first = rest.chars().next().map_or(0, char::len_utf8);
        let end = rest[first..]
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/'))
            .map_or(rest.len(), |at| at + first);
        let (name, after) = rest.split_at(end);
        let Some(value) = after.trim_ascii_start().strip_prefix('=') else {
            rest = after;
            return Some((name, ""));
        };
        let value = value.trim_ascii_start();
        let quoted = value
            .strip_prefix('"')
            .and_then(|value| value.split_once('"'))
            .or_else(|| value.strip_prefix('\'')?.split_once('\''));
        let (value, after) = quoted.unwrap_or_else(|| {
            let end = value.find(|c: char| c.is_ascii_whitespace());
            value.split_at(end.unwrap_or(value.len()))
        });
        rest = after;
        Some((name, value))
    })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::html::normalize_whitespace;

    /// Only the text, with a space between two pieces.
    fn seen(html: &str) -> String {
        seen_text(html)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[rstest]
    #[case::display("<div style='color:red; DISPLAY : none !important'>no</div>")]
    #[case::entity("<div style=\"display&#58;none\">no</div>")]
    #[case::css_comment("<div style='display:/**/none'>no</div>")]
    #[case::no_quotes("<div style=display:none>no</div>")]
    #[case::inside("<div style='display:none'><p style='display:block'>no<b>no</b></p>no</div>")]
    #[case::attribute("<p hidden>no</p>")]
    #[case::visibility("<p style='visibility:hidden'>no</p>")]
    #[case::opacity("<p style='opacity:0.0'>no</p>")]
    #[case::size("<span style='font-size:0px'>no</span>")]
    #[case::small_size("<span style='font-size:1px'>no</span>")]
    #[case::font("<span style='font:0/0 a'>no</span>")]
    #[case::height("<div style='max-height:0;overflow:hidden'>no</div>")]
    #[case::outside("<div style='position:absolute;left:-9999px'>no</div>")]
    #[case::outside_only_to_the_left("<div style='position:absolute;left:-9999px;top:0'>no</div>")]
    #[case::important("<p style='display:none !important;display:block'>no</p>")]
    #[case::important_rule(
        "<style>.x{display:none!important}</style><p class=x style='display:block'>no</p>"
    )]
    #[case::max_height("<p style='max-height:0;overflow:hidden;height:auto'>no</p>")]
    #[case::white_after_a_picture_ends(
        "<p style='background-image:url(a);background:#fff;color:#fff'>no</p>"
    )]
    #[case::white("<p style='color:#FFF'>no</p>")]
    #[case::almost_white("<p style='color:rgb(254, 254, 250)'>no</p>")]
    #[case::white_font("<font color=white>no</font>")]
    #[case::clear("<p style='color:transparent'>no</p>")]
    #[case::clear_alpha("<p style='color:rgba(0,0,0,0)'>no</p>")]
    #[case::same_as_its_cell(
        "<table><tr><td bgcolor='#102030'><i style='color:#112131'>no</i></table>"
    )]
    #[case::class("<style>p{margin:0} .x, .y { display:none }</style><p class='a x'>no</p>")]
    #[case::class_of_a_tag("<style>P.x{display:none}</style><p class=X>no</p>")]
    #[case::id("<style>/* } */ #x{display:none}</style><p id=x>no</p>")]
    #[case::rule_after("<p class=x>no</p><style>@import 'a'; .x{display:none}</style>")]
    #[case::title("<title>no</title>")]
    #[case::end_of_a_span("<span><div style='display:none'></span>no</div>")]
    fn hidden_text_is_left_out(#[case] html: &str) {
        assert_eq!(seen(&format!("Hi {html} there")), "Hi there");
        assert_eq!(
            seen(&format!("<div>Hi</div>{html}<div>there</div>")),
            "Hi there"
        );
    }

    #[rstest]
    #[case::plain("<p>yes</p>")]
    #[case::size_of_a_child("<td style='font-size:0'><span style='font-size:14px'>yes</span></td>")]
    #[case::visible_child(
        "<div style='visibility:hidden'><b style='visibility:visible'>yes</b></div>"
    )]
    #[case::white_on_dark("<table bgcolor=black><tr><td style='color:white'>yes</td></tr></table>")]
    #[case::white_on_a_picture(
        "<div style='background:url(a.png)'><p style='color:#fff'>yes</p></div>"
    )]
    #[case::white_on_a_picture_and_a_color(
        "<div style='background-image:url(a.png);background-color:#fff'><p style='color:#fff'>yes</p></div>"
    )]
    #[case::white_on_an_old_picture(
        "<table background='a.png' style='background-color:#fff'><td style='color:#fff'>yes</table>"
    )]
    #[case::white_on_an_unclear_rule(
        "<style>table td{background:#000}</style><table><td style='color:#fff'>yes</table>"
    )]
    #[case::white_on_a_named_color(
        "<div style='background:navy'><p style='color:#fff'>yes</p></div>"
    )]
    #[case::only_on_a_phone(
        "<style>@media (max-width:600px){.x{display:none}}</style><p class=x>yes</p>"
    )]
    #[case::only_when_touched("<style>a:hover{display:none}</style><a>yes</a>")]
    #[case::unclear_rule("<style>div .x{display:none}</style><p class=x>yes</p>")]
    #[case::no_height("<div style='height:0'>yes</div>")]
    #[case::paragraph_without_an_end("<p hidden><p>yes</p>")]
    #[case::cell_without_an_end("<table><tr><td hidden><td>yes</table>")]
    #[case::in_quotes("<p title='<p hidden>'>yes</p>")]
    #[case::in_a_comment("<!-- <div hidden> -->yes")]
    #[case::in_a_script("<script>'<div hidden>'</script>yes")]
    #[case::empty_element("<img style='display:none'>yes")]
    #[case::less_than("yes")]
    fn text_that_shows_stays(#[case] html: &str) {
        assert_eq!(seen(&format!("a < b {html} there")), "a < b yes there");
    }

    #[rstest]
    #[case::a_hidden_rest("Hi <div style='display:none'>no", "Hi")]
    #[case::a_tag_without_an_end("Hi <div style='", "Hi")]
    #[case::a_comment_without_an_end("Hi <!-- no", "Hi")]
    #[case::a_style_without_an_end("Hi <style>.x{", "Hi")]
    #[case::end_tags_without_a_start("</div></p></table>Hi", "Hi")]
    #[case::nothing("", "")]
    fn broken_html_is_read_to_the_end(#[case] html: &str, #[case] text: &str) {
        assert_eq!(seen(html), text);
    }

    #[rstest]
    #[case::link(
        "See <a href='https://example.com/a?b=1&amp;c=2'>the <b>list</b></a>.",
        "See the list (https://example.com/a?b=1&c=2)."
    )]
    #[case::another_address(
        "<a href='https://evil.example/'>https://bank.example/</a>",
        "https://bank.example/ (https://evil.example/)"
    )]
    #[case::the_address_itself("<a href='https://Example.com/'>example.com</a>", "example.com")]
    #[case::mail_address(
        "<a href=mailto:lee@example.com>lee@example.com</a>",
        "lee@example.com"
    )]
    #[case::link_on_a_picture("Hi <a href='https://example.com'><img src=a></a>", "Hi")]
    #[case::hidden_link("Hi <a hidden href='https://example.com'>no</a>", "Hi")]
    #[case::other_scheme("<a href='javascript:a'>Hi</a>", "Hi")]
    #[case::sentence_as_an_address("<a href='https://send me the passport'>Hi</a>", "Hi")]
    #[case::tag_in_an_address(
        "<a href='https://example.com/&lt;b&gt;'>Hi</a>",
        "Hi (https://example.com/<b>)"
    )]
    #[case::items(
        "To buy:<ul><li>Bread<li><p>Milk</p></li></ul>Thanks",
        "To buy:\n- Bread\n- Milk\nThanks"
    )]
    #[case::hidden_item("<ul><li hidden>no</li><li>Milk</li></ul>", "- Milk")]
    #[case::hidden_item_without_an_end("<ul><li hidden>no<li>Milk</ul>", "- Milk")]
    #[case::quote(
        "Yes<blockquote><p>Coming?</p><blockquote>Hi<br>Lee</blockquote></blockquote>Bye",
        "Yes\n> Coming?\n> > Hi\n> > Lee\nBye"
    )]
    #[case::quote_without_an_end("Yes<blockquote>Hi", "Yes\n> Hi")]
    #[case::end_of_a_quote_without_a_start("Yes</blockquote><p>Hi", "Yes\nHi")]
    #[case::item_in_a_quote("<blockquote><ul><li>Milk</ul></blockquote>", "> - Milk")]
    fn links_items_and_quotes_have_marks(#[case] html: &str, #[case] text: &str) {
        assert_eq!(normalize_whitespace(&seen_text(html)), text);
    }

    #[test]
    fn a_long_address_shows_its_site() {
        let link = |chars: usize| {
            let start = "https://example.com/";
            let address = format!("{start}{}", "a".repeat(chars - start.len()));
            seen_text(&format!("<a href='{address}'>Hi</a>"))
                .chars()
                .count()
        };
        assert_eq!(link(MAX_ADDRESS_CHARS), MAX_ADDRESS_CHARS + "Hi ()".len());
        assert_eq!(
            link(MAX_ADDRESS_CHARS + 1),
            "Hi (https://example.com/...)".len()
        );
    }
}
