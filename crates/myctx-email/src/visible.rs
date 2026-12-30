use crate::html::normalize_whitespace;

/// The flags of England, Scotland and Wales. Only here do the letters that nobody sees have a use.
const FLAGS: [&str; 3] = [
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0077}\u{e006c}\u{e0073}\u{e007f}",
];
const MAX_MARKS: usize = 2;

/// The text without characters that nobody sees, such as those that hide a message or turn the letters around.
/// What languages and emoji need stays, but only two marks for each character that shows. More could hide a code.
pub fn visible(text: &str) -> String {
    let mut marks_left = MAX_MARKS;
    let mut flag_end = 0;
    let mut shows = false;
    let shown: String = text
        .char_indices()
        .filter(|&(at, c)| {
            if let Some(flag) = FLAGS.iter().find(|flag| text[at..].starts_with(**flag)) {
                flag_end = at + flag.len();
            }
            if is_mark(c) {
                let stays = marks_left > 0;
                marks_left = marks_left.saturating_sub(1);
                return stays;
            }
            if is_hidden(c) {
                return at < flag_end;
            }
            if !c.is_whitespace() {
                marks_left = MAX_MARKS;
                shows = true;
            }
            true
        })
        .map(|(_, c)| c)
        .collect();
    if shows {
        normalize_whitespace(&shown)
    } else {
        String::new()
    }
}

/// An address with a sign in the place of each hidden character. Without them, it could look like the address of
/// somebody else.
pub(crate) fn marked(address: &str) -> String {
    address
        .chars()
        .map(|c| {
            if is_hidden(c) || is_mark(c) {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect()
}

/// What joins letters or emoji, marks the direction of a text, or chooses the look of the character before.
fn is_mark(c: char) -> bool {
    matches!(
        c,
        '\u{61c}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200c}'..='\u{200f}'
            | '\u{202a}'..='\u{202c}'
            | '\u{2066}'..='\u{2069}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

/// Control characters except for line breaks and tabs, and what Unicode calls `Default_Ignorable_Code_Point`. This
/// includes some marks, so ask [`is_mark`] first.
fn is_hidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{200b}'
                | '\u{202d}'..='\u{202e}'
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
    #[case::turned_around("\u{202e}abc\u{202d}d", "abcd")]
    #[case::direction(
        "\u{200f}a\u{200e} \u{2067}b\u{2069} \u{202b}c\u{202c}",
        "\u{200f}a\u{200e} \u{2067}b\u{2069} \u{202b}c\u{202c}"
    )]
    #[case::flag(FLAGS[0], FLAGS[0])]
    #[case::letters_after_a_flag("\u{1f3f4}\u{e0061}\u{e007f}", "\u{1f3f4}")]
    #[case::japanese_name("\u{845b}\u{e0100}\u{57ce}", "\u{845b}\u{e0100}\u{57ce}")]
    #[case::tags("Hi\u{e0049}\u{e0067}\u{e006e}", "Hi")]
    #[case::control("a\u{1b}[31mb\u{8}\u{85}c", "a[31mbc")]
    #[case::soft_hyphen("news\u{ad}letter", "newsletter")]
    #[case::lines("a\tb\r\n\u{200b}\r\n\u{34f}\r\nc ", "a\tb\n\nc")]
    #[case::only_hidden("\u{200b}\u{3164}\u{200d}", "")]
    #[case::persian("می\u{200c}خواهم", "می\u{200c}خواهم")]
    #[case::emoji(
        "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
        "\u{2764}\u{fe0f}\u{200d}\u{1f525}"
    )]
    #[case::many_marks("a\u{200c}\u{200d}\u{200c}\u{200d}b", "a\u{200c}\u{200d}b")]
    #[case::marks_between_spaces("a \u{200c} \u{200d} \u{200c}b", "a \u{200c} \u{200d} b")]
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
