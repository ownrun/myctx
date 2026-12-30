use crate::html::normalize_whitespace;

/// The text without characters that nobody sees, such as those that hide a message or turn the direction of the text.
/// Some scripts and emoji need joiners, so they stay after a character that shows, but not more than two in a row.
pub fn visible(text: &str) -> String {
    let mut joiners_left = 0;
    let shown: String = text
        .chars()
        .filter(|&c| {
            if is_joiner(c) {
                let stays = joiners_left > 0;
                joiners_left -= i32::from(stays);
                return stays;
            }
            if is_hidden(c) {
                return false;
            }
            joiners_left = if c.is_whitespace() { 0 } else { 2 };
            true
        })
        .collect();
    normalize_whitespace(&shown)
}

/// An address with a sign in the place of each hidden character. Without them, it could look like the address of
/// somebody else.
pub(crate) fn marked(address: &str) -> String {
    address
        .chars()
        .map(|c| {
            if is_hidden(c) || is_joiner(c) {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect()
}

/// The joiners, and the characters that choose the shape of the one before.
fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200c}' | '\u{200d}' | '\u{180b}'..='\u{180f}' | '\u{fe00}'..='\u{fe0f}')
}

/// Control characters except for line breaks and tabs, and what Unicode calls `Default_Ignorable_Code_Point`.
fn is_hidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{200b}'
                | '\u{200e}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::zero_width("Pay\u{200b}pal\u{feff}", "Paypal")]
    #[case::direction("\u{202e}abc\u{202c} \u{2066}d\u{2069}\u{61c}", "abc d")]
    #[case::tags("Hi\u{e0049}\u{e0067}\u{e006e}\u{e01ef}", "Hi")]
    #[case::control("a\u{1b}[31mb\u{8}\u{85}c", "a[31mbc")]
    #[case::soft_hyphen("news\u{ad}letter", "newsletter")]
    #[case::lines("a\tb\r\n\u{200b}\r\n\u{34f}\r\nc ", "a\tb\n\nc")]
    #[case::only_hidden("\u{200b}\u{3164}\u{200d}", "")]
    #[case::persian("می\u{200c}خواهم", "می\u{200c}خواهم")]
    #[case::emoji(
        "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
        "\u{2764}\u{fe0f}\u{200d}\u{1f525}"
    )]
    #[case::many_joiners("a\u{200c}\u{200d}\u{200c}\u{200d}b", "a\u{200c}\u{200d}b")]
    #[case::joiners_between_spaces("a \u{200c} \u{200d} b", "a   b")]
    fn only_what_shows_stays(#[case] raw: &str, #[case] expected: &str) {
        let shown = visible(raw);
        assert_eq!(shown, expected);
        assert_eq!(visible(&shown), shown);
    }

    #[test]
    fn a_hidden_character_shows_in_an_address() {
        assert_eq!(
            marked("lee@sch\u{200b}ool\u{200d}.example"),
            "lee@sch\u{fffd}ool\u{fffd}.example"
        );
    }
}
