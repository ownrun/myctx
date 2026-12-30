use pulldown_cmark::{Event, Parser, Tag};

use crate::markdown::OPTIONS;

/// Puts bare web addresses into angle brackets, because the parser makes links only of those. This
/// happens before the text is read, so that `https://example.com/_a_/b` stays in one piece.
pub(crate) fn mark_web_addresses(text: &str) -> String {
    let mut marked = String::with_capacity(text.len());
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
                        let Some(start) = scheme_start(text, range.start + at) else {
                            return;
                        };
                        let Some(rest) = text.get(start..end).filter(|_| start >= seen) else {
                            return;
                        };
                        let address = address_at_start(rest);
                        seen = start + address.len();
                        // Angle brackets would show the backslash of `\_`.
                        if !address.contains('\\') {
                            marked.push_str(&text[copied..start]);
                            marked.push('<');
                            marked.push_str(address);
                            marked.push('>');
                            copied = seen;
                        }
                    });
            }
            _ => {}
        });
    marked.push_str(&text[copied..]);
    marked
}

/// Where `http` or `https` before the colon starts, unless it is the end of a longer word or comes after a
/// backslash, which would escape the bracket.
fn scheme_start(text: &str, colon: usize) -> Option<usize> {
    ["https", "http"]
        .into_iter()
        .find_map(|scheme| {
            let start = colon.checked_sub(scheme.len())?;
            let word = text.get(start..colon)?;
            word.eq_ignore_ascii_case(scheme).then_some(start)
        })
        .filter(|&start| {
            !text[..start].ends_with(|ch: char| ch.is_alphanumeric() || matches!(ch, '/' | '\\'))
        })
}

/// The address without the punctuation of the sentence around it.
fn address_at_start(text: &str) -> &str {
    let address = text
        .split(|ch: char| {
            ch.is_whitespace() || ch.is_control() || matches!(ch, '<' | '>' | '"' | '\'')
        })
        .next()
        .unwrap_or_default();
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
