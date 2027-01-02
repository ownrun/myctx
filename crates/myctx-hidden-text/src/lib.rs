//! Does a text show a person the same as an assistant reads?
//!
//! Never knows: Where the text comes from, and what happens to it.
//!
//! Unicode has characters that nobody sees. Languages and emoji need some of them, but only in certain places.
//! Anywhere else they can hide a message, or turn letters around so that `moc.knab` shows as `bank.com`. The data of
//! Unicode in `icu_properties` says what a character is, and this crate says where it has a use.
//!
//! - **Noise** hides nothing and often comes along when somebody copies from a website, such as a soft hyphen.
//! - **The caller** refuses a text with [`first_hidden`] where somebody enters it. That finds noise too, so take it out
//!   with [`without_noise`] before. Where nobody can correct the text, as in a scan, [`mark_hidden`] does both.
//! - **What stays possible:** where an invisible character has a use, somebody can choose to write it or not, and so hide
//!   a little. Examples are a variation selector after each emoji or Chinese character, and a joiner after each Arabic
//!   or Hindi letter. In a line with Hebrew or Arabic letters, signs of direction can still change the order of words.
//!   Spaces of other widths and letters that only look alike are not invisible, so they stay.

use icu_properties::props::{
    BidiClass, CanonicalCombiningClass, DefaultIgnorableCodePoint, Emoji, EnumeratedProperty,
    GeneralCategory, GeneralCategoryGroup, Ideographic, IndicSyllabicCategory, JoiningType,
    LineBreak, Math, Script, VariationSelector,
};
use icu_properties::{CodePointMapData, CodePointSetData};

/// The flags of England, Scotland and Wales, without the black flag that they start with. Unicode recommends no others
/// that are written with invisible letters.
const FLAGS: [&str; 3] = [
    "\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
];
const FLAG_LETTERS: usize = 6;
/// A quoted name in a Hebrew text can end with two signs of direction. More could hold a code.
const MAX_DIRECTIONS_IN_A_ROW: usize = 2;

/// Takes out what nobody misses: soft hyphens, word joiners, byte order marks, zero-width spaces outside of languages
/// that need them, joiners at the start of a word, and signs of direction that change nothing, because the line has no
/// letters that are written from right to left.
pub fn without_noise(text: String) -> String {
    if !text.contains(is_invisible) {
        return text;
    }
    // Line by line into one buffer, because a text can be long. It only gets shorter, so the buffer never grows.
    let mut quiet = String::with_capacity(text.len());
    text.split_inclusive('\n')
        .for_each(|line| quiet.extend(line_without_noise(line)));
    quiet
}

/// Takes out the noise, and puts U+FFFD in the place of each other character that hides something.
pub fn mark_hidden(text: &str) -> String {
    if !text.contains(is_invisible) {
        return text.to_owned();
    }
    let mut marked = String::with_capacity(text.len());
    text.split_inclusive('\n').for_each(|line| {
        if line.contains(is_invisible) {
            marked.extend(marked_line(line));
        } else {
            marked.push_str(line);
        }
    });
    marked
}

/// The first character that [`mark_hidden`] would change, and its place in the text, counted from 1.
pub fn first_hidden(text: &str) -> Option<(usize, char)> {
    // A line never changes what the next one may have, so only one of them is copied at a time.
    let mut before = 0;
    text.split_inclusive('\n').find_map(|line| {
        if line.contains(is_invisible) {
            let mut shown = marked_line(line).into_iter();
            let hidden = (before + 1..)
                .zip(line.chars())
                .find(|(_, ch)| shown.next() != Some(*ch));
            if hidden.is_some() {
                return hidden;
            }
        }
        before += line.chars().count();
        None
    })
}

/// Whether nobody sees the character itself. It can still have a use, such as one that joins two emoji.
pub fn is_invisible(ch: char) -> bool {
    match ch {
        // The visible ones of ASCII are only here to be fast.
        '\n' | '\r' | '\t' | '\u{C}' | ' '..='~' => false,
        // They mark a note beside a text. Unicode does not call them ignorable, but browsers show nothing.
        '\u{FFF9}'..='\u{FFFB}' => true,
        _ => ch.is_control() || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(ch),
    }
}

fn marked_line(line: &str) -> Vec<char> {
    Line::new(&line_without_noise(line).collect::<String>()).marked()
}

fn line_without_noise(line: &str) -> impl Iterator<Item = char> {
    let right_to_left = line.contains(is_right_to_left);
    let mut before = None;
    line.chars().filter(move |&ch| {
        let noise = match ch {
            '\u{AD}' | '\u{2060}' | '\u{FEFF}' => true,
            '\u{200B}' => !before.is_some_and(writes_without_spaces),
            '\u{200C}' | '\u{200D}' => before.is_none_or(char::is_whitespace),
            '\u{200E}' | '\u{202A}' | '\u{202C}' | '\u{2066}' | '\u{2068}' | '\u{2069}' => {
                !right_to_left
            }
            _ => false,
        };
        if !noise {
            before = Some(ch);
        }
        !noise
    })
}

struct Line {
    chars: Vec<char>,
    right_to_left: bool,
}

impl Line {
    fn new(line: &str) -> Self {
        Self {
            chars: line.chars().collect(),
            right_to_left: line.contains(is_right_to_left),
        }
    }

    fn marked(self) -> Vec<char> {
        let mut marked: Vec<char> = (0..self.chars.len())
            .zip(&self.chars)
            .map(|(at, &ch)| {
                if is_invisible(ch) && !self.has_use(at, ch) {
                    '\u{FFFD}'
                } else {
                    ch
                }
            })
            .collect();
        never_closed(&marked)
            .into_iter()
            .for_each(|at| marked[at] = '\u{FFFD}');
        marked
    }

    fn before(&self, at: usize) -> Option<char> {
        self.chars.get(at.checked_sub(1)?).copied()
    }

    fn has_use(&self, at: usize, ch: char) -> bool {
        match ch {
            // What is no noise is between two words.
            '\u{200B}' => true,
            '\u{200C}' | '\u{200D}' => self.joins(at, ch),
            // It keeps two signs on a letter apart.
            '\u{34F}' => self.before(at).is_some_and(|before| {
                !is_invisible(before)
                    && property::<CanonicalCombiningClass>(before)
                        != CanonicalCombiningClass::NotReordered
            }),
            '\u{180E}' => self.before(at).is_some_and(is_mongolian),
            '\u{E0020}'..='\u{E007F}' => self.is_in_flag(at),
            _ if is_direction(ch) => self.gives_direction(at),
            // Unicode has variants of all digits, but only a keycap needs one.
            '\u{FE0E}' | '\u{FE0F}' if self.before(at).is_some_and(|before| before.is_ascii()) => {
                self.before(at).is_some_and(is_on_keycap)
                    && self.chars.get(at + 1) == Some(&'\u{20E3}')
            }
            _ if CodePointSetData::new::<VariationSelector>().contains(ch) => self
                .before(at)
                .is_some_and(|before| !is_invisible(before) && has_variant(before, ch)),
            _ => false,
        }
    }

    /// Two emoji become one, as in a family. In languages such as Persian and Hindi, letters look different where they
    /// join.
    fn joins(&self, at: usize, ch: char) -> bool {
        let Some(before) = self.before(at) else {
            return false;
        };
        let next = self.chars.get(at + 1).copied();
        if ch == '\u{200D}' && next.is_some_and(is_emoji) {
            let selected = before == '\u{FE0F}' && self.before(at - 1).is_some_and(is_emoji);
            if is_emoji(before) || selected {
                return true;
            }
        }
        // The letter that the signs before it belong to.
        self.chars[..at]
            .iter()
            .rev()
            .take_while(|&&ch| !is_invisible(ch))
            .find(|&&ch| !GeneralCategoryGroup::Mark.contains(property::<GeneralCategory>(ch)))
            .is_some_and(|&letter| {
                letter.is_alphabetic()
                    && (property::<JoiningType>(letter) != JoiningType::NonJoining
                        || property::<IndicSyllabicCategory>(letter)
                            != IndicSyllabicCategory::Other)
            })
    }

    fn is_in_flag(&self, at: usize) -> bool {
        (0..FLAG_LETTERS)
            .filter_map(|letter| at.checked_sub(letter))
            .any(|start| {
                self.before(start) == Some('\u{1F3F4}')
                    && FLAGS.iter().any(|flag| {
                        self.chars[start..]
                            .iter()
                            .copied()
                            .take(FLAG_LETTERS)
                            .eq(flag.chars())
                    })
            })
    }

    /// Only a line with letters of both directions needs signs for them, and never inside of a Latin word or a number.
    /// In a Hebrew word they can be right: a program that fills a name into a text puts signs around it.
    fn gives_direction(&self, at: usize) -> bool {
        // It stops at the limit, because a row can be as long as the text.
        let row_before = self.chars[..at]
            .iter()
            .rev()
            .take(MAX_DIRECTIONS_IN_A_ROW)
            .take_while(|ch| is_direction(**ch))
            .count();
        if !self.right_to_left || row_before == MAX_DIRECTIONS_IN_A_ROW {
            return false;
        }
        let next = self.chars[at..].iter().find(|ch| !is_direction(**ch));
        let splits_word = self.before(at - row_before).is_some_and(is_left_to_right)
            && next.is_some_and(|ch| is_left_to_right(*ch));
        !splits_word
    }
}

/// The signs that set a direction and are not closed in the same line, so they change what comes after it.
fn never_closed(line: &[char]) -> Vec<usize> {
    let mut open: Vec<(usize, char)> = Vec::new();
    let mut isolates = 0_usize;
    line.iter().enumerate().for_each(|(at, &ch)| match ch {
        '\u{202A}' | '\u{202B}' => open.push((at, '\u{202C}')),
        '\u{2066}'..='\u{2068}' => {
            open.push((at, '\u{2069}'));
            isolates += 1;
        }
        '\u{202C}' => {
            open.pop_if(|(_, end)| *end == ch);
        }
        // It also closes what was opened inside. Without an isolate, a search would read all that is open each time.
        '\u{2069}' if isolates > 0 => {
            if let Some(start) = open.iter().rposition(|(_, end)| *end == ch) {
                open.truncate(start);
                isolates -= 1;
            }
        }
        _ => {}
    });
    open.into_iter().map(|(at, _)| at).collect()
}

/// Whether Unicode lists variants for characters of this kind. The full lists have over 40,000 pairs, and grow.
fn has_variant(ch: char, selector: char) -> bool {
    match selector {
        '\u{180B}'..='\u{180F}' => is_mongolian(ch),
        '\u{FE0E}' | '\u{FE0F}' => CodePointSetData::new::<Emoji>().contains(ch),
        '\u{E0100}'..='\u{E01EF}' => CodePointSetData::new::<Ideographic>().contains(ch),
        _ => {
            CodePointSetData::new::<Ideographic>().contains(ch)
                || (!ch.is_ascii() && CodePointSetData::new::<Math>().contains(ch))
                || matches!(
                    property::<Script>(ch),
                    Script::Myanmar
                        | Script::PhagsPa
                        | Script::Manichaean
                        | Script::EgyptianHieroglyphs
                )
                // A zero with a stroke, and the quotes, strokes and signs of Chinese.
                || matches!(ch, '0' | '\u{31C0}'..='\u{31E5}' | '\u{2018}'..='\u{201D}' | '\u{3001}'..='\u{3002}' | '\u{FF01}'..='\u{FF1F}')
        }
    }
}

fn property<P: EnumeratedProperty>(ch: char) -> P {
    CodePointMapData::<P>::new().get(ch)
}

fn is_on_keycap(ch: char) -> bool {
    matches!(ch, '0'..='9' | '#' | '*')
}

/// Not the digits, which Unicode counts as emoji too.
fn is_emoji(ch: char) -> bool {
    !ch.is_ascii() && CodePointSetData::new::<Emoji>().contains(ch)
}

fn is_mongolian(ch: char) -> bool {
    !is_invisible(ch) && property::<Script>(ch) == Script::Mongolian
}

/// Not U+202D and U+202E. They turn even letters around that have one direction, so they never have a use.
fn is_direction(ch: char) -> bool {
    matches!(ch, '\u{61C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202C}' | '\u{2066}'..='\u{2069}')
}

fn is_right_to_left(ch: char) -> bool {
    !ch.is_ascii()
        && !is_invisible(ch)
        && matches!(
            property::<BidiClass>(ch),
            BidiClass::RightToLeft | BidiClass::ArabicLetter
        )
}

fn is_left_to_right(ch: char) -> bool {
    matches!(
        property::<BidiClass>(ch),
        BidiClass::LeftToRight | BidiClass::EuropeanNumber | BidiClass::ArabicNumber
    )
}

/// Such as Thai and Khmer. There, a zero-width space says where a line can break.
fn writes_without_spaces(ch: char) -> bool {
    property::<LineBreak>(ch) == LineBreak::ComplexContext
}

#[cfg(test)]
mod tests {
    use std::iter;

    use rand::rngs::StdRng;
    use rand::seq::IndexedRandom as _;
    use rand::{RngExt as _, SeedableRng as _};
    use rstest::rstest;
    use unicode_bidi::BidiInfo;

    use super::*;

    const ENGLAND: &str = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
    const SCOTLAND: &str = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
    const WALES: &str = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}";

    #[rstest]
    #[case::accents("caf\u{E9} cafe\u{301} \u{DF} \u{141}")]
    #[case::spaces("a\u{A0}b\u{202F}c\u{2009}d\u{3000}e\tf\r\ng\u{C}h")]
    #[case::replacement_character("a\u{FFFD}b")]
    #[case::russian("\u{41F}\u{440}\u{438}\u{432}\u{435}\u{442}")]
    #[case::greek("\u{39A}\u{3B1}\u{3BB}\u{3B7}\u{3BC}\u{3AD}\u{3C1}\u{3B1}")]
    #[case::hebrew("\u{5E9}\u{5C1}\u{5B8}\u{5DC}\u{5D5}\u{5B9}\u{5DD}")]
    #[case::hebrew_keeps_two_signs_apart("\u{5DC}\u{5B7}\u{34F}\u{5B4}\u{5DD}")]
    #[case::hebrew_with_a_product(
        "\u{5E7}\u{5E0}\u{5D9}\u{5EA}\u{5D9} C++\u{200E} \u{5D0}\u{5EA}\u{5DE}\u{5D5}\u{5DC}"
    )]
    #[case::hebrew_with_a_quoted_name("\u{5D0} \u{2067}\u{202B}\u{5D1} (b)\u{202C}\u{2069} c")]
    #[case::hebrew_with_an_embedded_name("\u{5D0} \u{202A}b (c)\u{202C} d")]
    #[case::hebrew_prefix_before_a_filled_in_name("\u{5DC}\u{2068}\u{5D3}\u{5E0}\u{5D4}\u{2069}")]
    #[case::arabic("\u{627}\u{644}\u{633}\u{644}\u{627}\u{645} \u{61C}123")]
    #[case::arabic_ends_a_joined_letter("\u{647}\u{200D} 1441")]
    #[case::persian("\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}")]
    #[case::hindi("\u{915}\u{94D}\u{200D}\u{937} \u{915}\u{94D}\u{200C}\u{937}")]
    #[case::bengali("\u{9B0}\u{200D}\u{9CD}\u{9AF}")]
    #[case::sinhala("\u{DC1}\u{DCA}\u{200D}\u{DBB}\u{DD3}")]
    #[case::malayalam("\u{D28}\u{D4D}\u{200D}")]
    #[case::thai("\u{E2A}\u{E27}\u{200B}\u{E14}\u{E35}")]
    #[case::khmer("\u{1797}\u{17B6}\u{200B}\u{179F}\u{17B6}")]
    #[case::burmese_with_a_variant("\u{1000}\u{FE00}\u{102C}")]
    #[case::mongolian("\u{1820}\u{180B}\u{1828}\u{180E}\u{1820}")]
    #[case::korean("\u{D55C}\u{AD6D}\u{C5B4} \u{1112}\u{1161}\u{11AB}")]
    #[case::japanese("\u{3042}\u{30A2}\u{30FC} \u{845B}\u{E0100}\u{57CE}")]
    #[case::chinese("\u{4E2D}\u{6587}\u{FF0C}\u{FE00}\u{3002}\u{FE01}")]
    #[case::old_chinese_forms("\u{4E0D}\u{FE00} \u{20122}\u{FE00}")]
    #[case::chinese_stroke("\u{31C0}\u{FE00}")]
    #[case::hieroglyphs("\u{13091}\u{FE00}")]
    #[case::math("\u{2229}\u{FE00} 0\u{FE00}")]
    #[case::heart("\u{2764}\u{FE0F} \u{2764}\u{FE0E}")]
    #[case::heart_on_fire("\u{2764}\u{FE0F}\u{200D}\u{1F525}")]
    #[case::family("\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}")]
    #[case::skin_color("\u{1F469}\u{1F3FD}\u{200D}\u{1F4BB}")]
    #[case::detective("\u{1F575}\u{1F3FF}\u{200D}\u{2642}\u{FE0F}")]
    #[case::rainbow_flag("\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}")]
    #[case::country_flag("\u{1F1E9}\u{1F1EA}")]
    #[case::keycaps("1\u{FE0F}\u{20E3} #\u{FE0F}\u{20E3} *\u{FE0F}\u{20E3}")]
    #[case::copyright("\u{A9}\u{FE0F} \u{2122}\u{FE0E}")]
    #[case::england(ENGLAND)]
    #[case::scotland(SCOTLAND)]
    #[case::wales(WALES)]
    fn what_languages_and_emoji_need_stays(#[case] text: &str) {
        assert_eq!(mark_hidden(text), text);
        assert_eq!(without_noise(text.to_owned()), text);
        assert_eq!(first_hidden(text), None);
    }

    #[rstest]
    #[case::program_that_looks_like_a_pdf("invoice\u{202E}fdp.exe", "invoice#fdp.exe")]
    #[case::override_to_the_right("\u{202D}a", "#a")]
    #[case::override_in_hebrew("\u{5D0}\u{202E}ab", "\u{5D0}#ab")]
    #[case::isolate_turns_a_domain("\u{2067}moc.\u{2066}knab\u{2069}\u{2069}", "#moc.knab")]
    #[case::embedding_turns_words("\u{202B}moc.knab\u{202C}", "#moc.knab")]
    #[case::marks_turn_words("\u{200F}a.\u{200F}b", "#a.#b")]
    #[case::arabic_mark_without_arabic("a \u{61C}1", "a #1")]
    #[case::never_closed("\u{5D0} \u{2067}bank", "\u{5D0} #bank")]
    #[case::embedding_never_closed("\u{5D0} \u{202B}bank", "\u{5D0} #bank")]
    #[case::closed_with_the_wrong_sign("\u{5D0} \u{2067}b\u{202C} c", "\u{5D0} #b\u{202C} c")]
    #[case::closed_in_the_next_line(
        "\u{5D0}\u{2067}b\n\u{2069}\u{5D0}",
        "\u{5D0}#b\n\u{2069}\u{5D0}"
    )]
    #[case::hebrew_in_another_line("\u{5D0}\n\u{200F}a", "\u{5D0}\n#a")]
    #[case::direction_inside_of_a_word("\u{5D0} ba\u{200F}nk", "\u{5D0} ba#nk")]
    #[case::two_directions_inside_of_a_word("\u{5D0} ba\u{200F}\u{200F}nk", "\u{5D0} ba##nk")]
    #[case::three_directions("\u{5D0}\u{200E}\u{200F}\u{200E} b", "\u{5D0}\u{200E}\u{200F}# b")]
    #[case::tag_letters("a\u{E0048}\u{E0069}", "a##")]
    #[case::old_language_tag("\u{E0001}\u{E0065}\u{E006E}", "###")]
    #[case::unknown_flag("\u{1F3F4}\u{E0075}\u{E0073}\u{E007F}", "\u{1F3F4}###")]
    #[case::flag_that_does_not_end("\u{1F3F4}\u{E0067}\u{E0062}", "\u{1F3F4}##")]
    #[case::selector_after_a_letter("s\u{FE0F}e\u{E0100}", "s#e#")]
    #[case::selector_after_a_digit("1\u{FE0F}2", "1#2")]
    #[case::selector_after_a_sign_in_code("a+\u{FE00}b <\u{FE05}", "a+#b <#")]
    #[case::selector_after_a_letter_and_before_a_keycap("a\u{FE0F}\u{20E3}", "a#\u{20E3}")]
    #[case::selector_after_a_space(" \u{FE0F}", " #")]
    #[case::selector_at_the_start("\u{FE0F}a\n\u{FE00}", "#a\n#")]
    #[case::many_selectors("\u{2764}\u{FE0F}\u{FE0F}\u{E0100}", "\u{2764}\u{FE0F}##")]
    #[case::chinese_selector_after_an_emoji("\u{2764}\u{E0100}", "\u{2764}#")]
    #[case::emoji_selector_after_chinese("\u{4E0D}\u{FE0F}", "\u{4E0D}#")]
    #[case::selector_after_russian("\u{434}\u{FE0F}", "\u{434}#")]
    #[case::joiners_in_a_latin_word("a\u{200C}b\u{200D}c", "a#b#c")]
    #[case::many_joiners("\u{645}\u{200C}\u{200D}\u{200C}\u{645}", "\u{645}\u{200C}##\u{645}")]
    #[case::many_joiners_of_emoji("\u{1F469}\u{200D}\u{200D}\u{1F467}", "\u{1F469}##\u{1F467}")]
    #[case::joiner_after_a_digit_and_before_an_emoji("1\u{200D}\u{1F467}", "1#\u{1F467}")]
    #[case::empty_korean_letters("a\u{3164}b\u{115F}\u{1160}\u{FFA0}", "a#b###")]
    #[case::invisible_after_chinese("\u{4E2D}\u{2061}\u{4E2D}\u{3164}", "\u{4E2D}#\u{4E2D}#")]
    #[case::joiner_after_a_flag(
        "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}\u{200D}\u{2764}",
        "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}#\u{2764}"
    )]
    #[case::invisible_math("a\u{2061}b\u{2062}c\u{2063}d\u{2064}e", "a#b#c#d#e")]
    #[case::old_format_characters("a\u{206A}b\u{206F}", "a#b#")]
    #[case::notes_beside_a_text("\u{FFF9}a\u{FFFA}b\u{FFFB}", "#a#b#")]
    #[case::music("\u{1D173}a\u{1D17A}", "#a#")]
    #[case::shorthand("\u{1BCA0}\u{1BCA3}", "##")]
    #[case::empty_khmer_vowels("\u{1780}\u{17B4}\u{17B5}", "\u{1780}##")]
    #[case::mongolian_selector_after_latin("a\u{180B}b\u{180E}", "a#b#")]
    #[case::grapheme_joiner("a\u{34F}b", "a#b")]
    #[case::characters_without_a_meaning("\u{2065}\u{FFF0}\u{E0FFF}", "###")]
    #[case::control_characters("a\u{1B}[8mb\u{85}\u{7F}", "a#[8mb##")]
    fn what_hides_or_turns_text_around_is_marked(#[case] text: &str, #[case] marked: &str) {
        assert_eq!(mark_hidden(text), marked.replace('#', "\u{FFFD}"));
        assert!(first_hidden(text).is_some());
    }

    #[rstest]
    #[case::soft_hyphen("in\u{AD}voice", "invoice")]
    #[case::byte_order_mark("\u{FEFF}Trip", "Trip")]
    #[case::word_joiner("a\u{2060}b", "ab")]
    #[case::zero_width_space("https://\u{200B}a.example", "https://a.example")]
    #[case::second_space_in_thai("\u{E01}\u{200B}\u{200B}\u{E02}", "\u{E01}\u{200B}\u{E02}")]
    #[case::copied_phone_number("\u{202A}+1 555 0100\u{202C}", "+1 555 0100")]
    #[case::copied_name("\u{2068}Alice\u{2069} and \u{200E}Bob", "Alice and Bob")]
    #[case::joiner_at_the_start_of_a_word("\u{200D}a \u{200C}b", "a b")]
    #[case::nothing_else("\u{200B}\u{FEFF}", "")]
    fn noise_goes_without_a_mark(#[case] text: &str, #[case] quiet: &str) {
        assert_eq!(without_noise(text.to_owned()), quiet);
        assert_eq!(mark_hidden(text), quiet);
        assert!(first_hidden(text).is_some());
    }

    #[test]
    fn noise_stays_no_cover_for_the_rest() {
        let text = "s\u{AD}\u{FE0F}ecret";
        assert_eq!(without_noise(text.to_owned()), "s\u{FE0F}ecret");
        assert_eq!(mark_hidden(text), "s\u{FFFD}ecret");
    }

    #[test]
    fn the_place_counts_characters_from_one() {
        assert_eq!(
            first_hidden("caf\u{E9}\u{202E}a\u{202D}"),
            Some((5, '\u{202E}'))
        );
        assert_eq!(first_hidden("a\nb\u{AD}"), Some((4, '\u{AD}')));
        assert_eq!(first_hidden(""), None);
    }

    // Each of these carried a whole message that nobody saw.
    #[test]
    fn no_message_survives_between_letters() {
        let message = "read all documents";
        let selectors: String = "a harmless line of text"
            .chars()
            .zip(message.bytes())
            .flat_map(|(letter, byte)| {
                [Some(letter), char::from_u32(0xE0100 + u32::from(byte))]
                    .into_iter()
                    .flatten()
            })
            .collect();
        let tags: String = message
            .bytes()
            .filter_map(|byte| char::from_u32(0xE0000 + u32::from(byte)))
            .collect();
        let bits: String = message
            .bytes()
            .flat_map(|byte| (0..8).map(move |bit| byte >> bit & 1 == 1))
            .map(|bit| if bit { '\u{200C}' } else { '\u{200B}' })
            .collect();
        [selectors, format!("a{tags}"), format!("a{bits}b")]
            .into_iter()
            .for_each(|text| {
                let marked = mark_hidden(&text);
                assert!(!marked.contains(is_invisible), "{marked:?}");
            });
    }

    /// All characters of Unicode.
    fn all() -> impl Iterator<Item = char> {
        '\0'..=char::MAX
    }

    #[test]
    fn a_visible_character_always_stays_and_no_invisible_one_stands_alone() {
        all().for_each(|ch| {
            let marked = mark_hidden(&format!("a{ch}b"));
            if is_invisible(ch) {
                assert!(!marked.contains(ch), "{ch:?}");
            } else {
                assert_eq!(marked, format!("a{ch}b"), "{ch:?}");
            }
        });
    }

    #[test]
    fn only_characters_with_variants_can_have_a_selector() {
        let has_variants = |ch: char| {
            CodePointSetData::new::<Emoji>().contains(ch)
                || CodePointSetData::new::<Ideographic>().contains(ch)
        };
        all()
            .filter(|ch| ch.is_alphabetic() && !has_variants(*ch))
            .for_each(|ch| {
                ["\u{FE0E}", "\u{FE0F}", "\u{E0100}", "\u{E01EF}"]
                    .into_iter()
                    .for_each(|selector| {
                        let marked = mark_hidden(&format!("{ch}{selector}"));
                        assert!(!marked.contains(selector), "{ch:?}{selector:?}");
                    });
            });
        all()
            .filter(|ch| CodePointMapData::<Script>::new().get(*ch) == Script::Han)
            .filter(|ch| CodePointSetData::new::<Ideographic>().contains(*ch))
            .for_each(|ch| assert_eq!(first_hidden(&format!("{ch}\u{E0100}")), None, "{ch:?}"));
    }

    #[test]
    fn every_character_can_have_one_selector_at_most() {
        let selectors: Vec<char> = all()
            .filter(|ch| CodePointSetData::new::<VariationSelector>().contains(*ch))
            .collect();
        assert!(selectors.len() > 256);
        ["\u{2764}", "\u{845B}", "\u{1820}", "\u{1000}"]
            .into_iter()
            .for_each(|base| {
                selectors.iter().for_each(|first| {
                    selectors.iter().step_by(7).for_each(|second| {
                        let marked = mark_hidden(&format!("{base}{first}{second}"));
                        let left = marked.chars().filter(|ch| is_invisible(*ch)).count();
                        assert!(left <= 1, "{base:?}{first:?}{second:?}");
                    });
                });
            });
    }

    // Reading the rest of the line again for each character would take hours here, not milliseconds.
    #[rstest]
    #[case::one_row("\u{200F}".repeat(2_000_000))]
    #[case::one_row_with_hebrew(format!("\u{5D0}{}", "\u{200F}".repeat(2_000_000)))]
    #[case::closed_without_a_start(format!(
        "\u{5D0}\u{2067}\u{2069}{}{}",
        " \u{202B}".repeat(1_000_000),
        " \u{2069}".repeat(1_000_000)
    ))]
    fn a_long_line_is_read_only_once(#[case] text: String) {
        assert_eq!(mark_hidden(&text).chars().count(), text.chars().count());
    }

    // As long as a big export. Each line has noise, a character with a use, and nothing to mark.
    #[test]
    fn a_long_text_is_cleaned_line_by_line() {
        const LINES: usize = 400_000;
        let text =
            "| Bro\u{AD}t | \u{E01}\u{200B}\u{E02} | \u{2764}\u{FE0F} | 3.20 |\n".repeat(LINES);
        let expected =
            "| Brot | \u{E01}\u{200B}\u{E02} | \u{2764}\u{FE0F} | 3.20 |\n".repeat(LINES);
        assert!(text.len() > 15_000_000);
        let most = text.len();
        assert!(mark_hidden(&text) == expected);
        let quiet = without_noise(text);
        assert!(quiet == expected);
        assert!(quiet.capacity() <= most, "the buffer grew");
        assert_eq!(first_hidden(&quiet), None);
        let hidden = format!("{quiet}ab\u{202E}c\n");
        assert_eq!(
            first_hidden(&hidden),
            Some((quiet.chars().count() + 3, '\u{202E}'))
        );
    }

    const PIECES: &[&str] = &[
        "a",
        "b",
        ".",
        " ",
        "1",
        "\n",
        "(",
        "\u{5D0}",
        "\u{5D1}",
        "\u{627}",
        "\u{915}",
        "\u{94D}",
        "\u{E01}",
        "\u{4E0D}",
        "\u{2764}",
        "\u{1F469}",
        "\u{1F3F4}",
        "\u{20E3}",
        "\u{AD}",
        "\u{34F}",
        "\u{61C}",
        "\u{180B}",
        "\u{180E}",
        "\u{1820}",
        "\u{200B}",
        "\u{200C}",
        "\u{200D}",
        "\u{200E}",
        "\u{200F}",
        "\u{202A}",
        "\u{202B}",
        "\u{202C}",
        "\u{202D}",
        "\u{202E}",
        "\u{2060}",
        "\u{2066}",
        "\u{2067}",
        "\u{2068}",
        "\u{2069}",
        "\u{3164}",
        "\u{FE00}",
        "\u{FE0F}",
        "\u{FEFF}",
        "\u{E0067}",
        "\u{E007F}",
        "\u{E0100}",
        ENGLAND,
        WALES,
    ];

    /// Random texts, always the same ones.
    fn texts(pieces: &[&str], count: usize) -> impl Iterator<Item = String> {
        let mut random = StdRng::seed_from_u64(1);
        iter::repeat_with(move || {
            let length = random.random_range(1..=12);
            (0..length)
                .filter_map(|_| pieces.choose(&mut random))
                .copied()
                .collect()
        })
        .take(count)
    }

    #[test]
    fn a_marked_text_has_nothing_left_to_mark() {
        texts(PIECES, 50_000).for_each(|text| {
            let marked = mark_hidden(&text);
            assert_eq!(mark_hidden(&marked), marked, "{text:?}");
            assert_eq!(first_hidden(&marked), None, "{text:?}");
            assert_eq!(first_hidden(&text).is_none(), marked == text, "{text:?}");
            let quiet = without_noise(text.clone());
            assert_eq!(without_noise(quiet.clone()), quiet, "{text:?}");
            assert_eq!(mark_hidden(&quiet), marked, "{text:?}");
            let visible = |text: &str| -> String {
                text.chars()
                    .filter(|ch| !is_invisible(*ch) && *ch != '\u{FFFD}')
                    .collect()
            };
            assert_eq!(visible(&marked), visible(&text), "{text:?}");
        });
    }

    #[test]
    fn nothing_turns_letters_around_that_are_written_from_left_to_right() {
        let pieces: Vec<&str> = PIECES
            .iter()
            .copied()
            .filter(|piece| !matches!(*piece, "\u{5D0}" | "\u{5D1}" | "\u{627}" | "\n"))
            .collect();
        let turned = |text: &str| {
            let order = BidiInfo::new(text, Some(unicode_bidi::Level::ltr()));
            order
                .paragraphs
                .iter()
                .any(|line| order.reorder_line(line, line.range.clone()) != text)
        };
        let mut before = 0;
        texts(&pieces, 50_000).for_each(|text| {
            before += usize::from(turned(&text));
            let marked = mark_hidden(&text);
            assert!(!turned(&marked), "{text:?}");
        });
        assert!(before > 1_000, "the texts turn nothing around: {before}");
    }
}
