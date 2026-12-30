/// The flags of England, Scotland and Wales. Only here do the letters that nobody sees have a use.
const FLAGS: [&str; 3] = [
    "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
    "\u{1F3F4}\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
];

/// Puts U+FFFD in the place of each character that shows a person something else than an assistant
/// reads. It works for any text, also for JSON, because it adds and removes no other character.
///
/// - U+202D and U+202E turn the letters after them around, up to the end of the paragraph:
///   `moc.knab.dev` shows as `ved.bank.com`.
/// - The characters from U+E0000 on include a copy of all English letters that no browser shows.
/// - A variation selector chooses the look of the character before it, so a second one can only hide
///   something.
///
/// Characters that languages and emoji need stay, such as those that join letters or mark the
/// direction. One alone says nothing, but many of them could still hold a code.
pub fn mark_hidden(text: &str) -> String {
    let mut flag_end = 0;
    let mut after_selector = false;
    text.char_indices()
        .map(|(at, ch)| {
            if let Some(flag) = FLAGS.iter().find(|flag| text[at..].starts_with(**flag)) {
                flag_end = at + flag.len();
            }
            let hides = match ch {
                '\u{202D}' | '\u{202E}' => true,
                _ if is_variation_selector(ch) => after_selector,
                '\u{E0000}'..='\u{E0FFF}' => at >= flag_end,
                _ => false,
            };
            after_selector = is_variation_selector(ch);
            if hides { '\u{FFFD}' } else { ch }
        })
        .collect()
}

pub(crate) fn is_variation_selector(ch: char) -> bool {
    matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_hides_or_turns_text_around_is_marked() -> anyhow::Result<()> {
        [
            ("invoice\u{202E}fdp.exe", "invoice\u{FFFD}fdp.exe"),
            ("\u{202D}a", "\u{FFFD}a"),
            (
                "a\u{E0000}\u{E0048}\u{E0069}\u{E0FFF}",
                "a\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}",
            ),
            ("a\u{FE00}\u{FE0F}\u{E0100}b", "a\u{FE00}\u{FFFD}\u{FFFD}b"),
            ("a\u{E01EF}\u{E01EF}", "a\u{E01EF}\u{FFFD}"),
            // Not a flag that anybody shows, and more letters after a flag.
            ("\u{1F3F4}\u{E0061}\u{E007F}", "\u{1F3F4}\u{FFFD}\u{FFFD}"),
        ]
        .into_iter()
        .for_each(|(text, marked)| assert_eq!(mark_hidden(text), marked, "{text:?}"));
        let flag = FLAGS[0];
        assert_eq!(
            mark_hidden(&format!("{flag}\u{E0061}")),
            format!("{flag}\u{FFFD}")
        );
        Ok(())
    }

    #[test]
    fn what_languages_and_emoji_need_stays() -> anyhow::Result<()> {
        [
            "caf\u{e9}",
            // A heart on fire, a family and a key.
            "\u{2764}\u{FE0F}\u{200D}\u{1F525}",
            "\u{1F469}\u{200D}\u{1F467}",
            "1\u{FE0F}\u{20E3}",
            // Persian with a sign that keeps two letters apart, marks of direction, and a Japanese name.
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            "\u{200F}a\u{200E} \u{2067}b\u{2069} \u{202B}c\u{202C}",
            "\u{845B}\u{E0100}\u{57CE}",
            // Signs beside the ranges.
            "\u{202C}\u{202F}\u{FE10}\u{E1000}",
        ]
        .into_iter()
        .chain(FLAGS)
        .for_each(|text| assert_eq!(mark_hidden(text), text));
        Ok(())
    }
}
