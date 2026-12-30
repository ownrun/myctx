use std::borrow::Cow;

use pulldown_cmark::{Event, Parser, Tag};

use crate::markdown::OPTIONS;

/// Puts bare web addresses into angle brackets, because the parser makes links only of those. This
/// happens before the text is read, so that `https://example.com/_a_/b` stays in one piece.
pub(crate) fn bracket_web_addresses(text: &str) -> Cow<'_, str> {
    if !text.contains("://") {
        return Cow::Borrowed(text);
    }
    let mut bracketed = String::with_capacity(text.len());
    let mut copied = 0;
    let mut seen = 0;
    // Where an address must end in each open part. It is 0 where none may become a link.
    let mut ends: Vec<usize> = Vec::new();
    Parser::new_ext(text, OPTIONS)
        .into_offset_iter()
        .for_each(|(event, range)| match event {
            Event::Start(tag) => {
                let end = match tag {
                    Tag::CodeBlock(_) | Tag::Link { .. } | Tag::Image { .. } => 0,
                    Tag::Emphasis => range.end - 1,
                    Tag::Strikethrough if !text[range.clone()].starts_with("~~") => range.end - 1,
                    Tag::Strong | Tag::Strikethrough => range.end - 2,
                    _ => range.end,
                };
                ends.push(ends.last().map_or(end, |&outer| end.min(outer)));
            }
            Event::End(_) => {
                ends.pop();
            }
            Event::Text(_) => {
                let end = ends.last().copied().unwrap_or_default();
                text[range.clone()]
                    .match_indices("://")
                    .for_each(|(at, _)| {
                        // Not at the end of a longer word, and not after a backslash, which would escape the
                        // bracket.
                        let starts_word = |&start: &usize| {
                            !text[..start].ends_with(|ch: char| {
                                ch.is_alphanumeric() || matches!(ch, '/' | '\\')
                            })
                        };
                        let Some(start) = scheme_start(text, range.start + at).filter(starts_word)
                        else {
                            return;
                        };
                        let Some(rest) = text.get(start..end).filter(|_| start >= seen) else {
                            return;
                        };
                        let address = address_at_start(rest);
                        seen = start + address.len();
                        // Angle brackets would show the backslash of `\_`.
                        if !address.contains('\\') {
                            bracketed.push_str(&text[copied..start]);
                            bracketed.push('<');
                            bracketed.push_str(address);
                            bracketed.push('>');
                            copied = seen;
                        }
                    });
            }
            _ => {}
        });
    bracketed.push_str(&text[copied..]);
    Cow::Owned(bracketed)
}

/// The first web address in each word of a label, also inside a word: a person sees it there too.
pub(crate) fn addresses_in_label(label: &str) -> impl Iterator<Item = &str> {
    label.split(ends_address).filter_map(|word| {
        let start = word
            .match_indices("://")
            .find_map(|(colon, _)| scheme_start(word, colon))?;
        Some(address_at_start(&word[start..]))
    })
}

fn ends_address(ch: char) -> bool {
    ch.is_whitespace() || ch.is_control() || matches!(ch, '<' | '>' | '"' | '\'' | '`')
}

/// Where `http` or `https` before the colon starts.
fn scheme_start(text: &str, colon: usize) -> Option<usize> {
    ["https", "http"].into_iter().find_map(|scheme| {
        let start = colon.checked_sub(scheme.len())?;
        let word = text.get(start..colon)?;
        word.eq_ignore_ascii_case(scheme).then_some(start)
    })
}

/// The address without the punctuation of the sentence around it.
fn address_at_start(text: &str) -> &str {
    let address = text.split(ends_address).next().unwrap_or_default();
    let unmatched = |open: char, close: char| {
        address
            .matches(close)
            .count()
            .saturating_sub(address.matches(open).count())
    };
    let mut round = unmatched('(', ')');
    let mut square = unmatched('[', ']');
    address.trim_end_matches(|ch: char| {
        let extra = match ch {
            '.' | ',' | ';' | ':' | '!' | '?' | '}' => return true,
            ')' => &mut round,
            ']' => &mut square,
            _ => return false,
        };
        let trim = *extra > 0;
        *extra = extra.saturating_sub(1);
        trim
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_web_addresses_get_angle_brackets() -> anyhow::Result<()> {
        [
            ("https://example.com", "<https://example.com>"),
            (
                "(see HTTP://example.com/a_(b)).",
                "(see <HTTP://example.com/a_(b)>).",
            ),
            ("[https://example.com/a]", "[<https://example.com/a>]"),
            (
                "**https://example.com/a**:b",
                "**<https://example.com/a>**:b",
            ),
            ("*https://example.com/a*", "*<https://example.com/a>*"),
            ("~~https://example.com/a~~", "~~<https://example.com/a>~~"),
            ("~https://example.com/a~", "~<https://example.com/a>~"),
            (
                "https://example.com/__init__.py",
                "<https://example.com/__init__.py>",
            ),
        ]
        .into_iter()
        .for_each(|(source, bracketed)| assert_eq!(bracket_web_addresses(source), bracketed));
        [
            "example.com",
            "<https://example.com/a>",
            "[a](https://example.com/a)",
            "`https://example.com`",
            "xhttps://a",
            r"\https://a",
            r"https://a\_b",
        ]
        .into_iter()
        .for_each(|source| assert_eq!(bracket_web_addresses(source), source));
        Ok(())
    }

    #[test]
    fn a_label_shows_the_first_address_of_each_word() -> anyhow::Result<()> {
        let found: Vec<&str> = addresses_in_label(
            "Go to xhttps://a.example, or <http://b.example/?to=https://c.example>.",
        )
        .collect();
        assert_eq!(
            found,
            [
                "https://a.example",
                "http://b.example/?to=https://c.example"
            ]
        );
        Ok(())
    }
}
