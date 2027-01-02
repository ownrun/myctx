//! Replace pieces of a text that an assistant has copied from it.
use std::iter;
use std::ops::Range;

use myctx_types::{RecordText, RecordTextError};
use unicode_normalization::char::canonical_combining_class;
use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfc_quick};
use zeroize::Zeroizing;

use crate::{ErrorCode, ServiceError};

/// The most in one call, because each one searches the whole text while the record is locked.
const MAX_TEXT_REPLACEMENTS: usize = 50;

/// More places than this are refused as not unique, because a long piece that overlaps itself could take minutes.
const MAX_PLACES: usize = 100;

/// `old` must occur exactly once in the current text.
#[derive(Debug)]
pub struct TextReplacement {
    old: RecordText,
    new: RecordText,
}

impl TextReplacement {
    /// From the `old_text` and `new_text` of each edit in a call. This refuses what is wrong in any text, before
    /// somebody has to allow the change.
    pub fn from_edits(edits: Vec<(String, String)>) -> Result<Vec<Self>, ServiceError> {
        if !(1..=MAX_TEXT_REPLACEMENTS).contains(&edits.len()) {
            return Err(refused(format!(
                "Send 1 to {MAX_TEXT_REPLACEMENTS} `edits`, not {}.",
                edits.len()
            )));
        }
        edits
            .into_iter()
            .zip(1..)
            .map(|((old, new), number)| {
                if old.is_empty() {
                    return Err(refused(format!("The `old_text` of edit {number} is empty.")));
                }
                // It belongs to the letter before, so without that one nobody could find it.
                if old.starts_with(is_left_out) {
                    return Err(refused(format!(
                        "The `old_text` of edit {number} starts with a soft hyphen or a zero-width space. Leave it out, or start with the letter before it."
                    )));
                }
                let text = |text: String, field: &str| {
                    RecordText::try_new(text.into()).map_err(|_nul| {
                        refused(format!(
                            "The `{field}` of edit {number} must not contain NUL bytes."
                        ))
                    })
                };
                Ok(Self {
                    old: text(old, "old_text")?,
                    new: text(new, "new_text")?,
                })
            })
            .collect()
    }
}

/// It never quotes a text.
fn refused(why: String) -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, format!("Nothing was saved. {why}"))
}

/// Characters that some models never get.
fn is_left_out(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{200b}')
}

/// Whether a character belongs to the letter before it, such as an accent or a part of a Korean letter.
fn continues_letter(c: char) -> bool {
    is_left_out(c)
        || canonical_combining_class(c) != 0
        // Made of two accents, but without a class of their own.
        || matches!(c, '\u{f73}' | '\u{f75}' | '\u{f81}')
        || !c.is_ascii() && is_nfc_quick([c].into_iter()) == IsNormalized::Maybe
}

/// The letters of a text, each with its accents and the characters after it that are left out.
fn letters(text: &str) -> impl Iterator<Item = Range<usize>> {
    let starts = text
        .char_indices()
        .filter(|&(at, c)| at == 0 || !continues_letter(c))
        .map(|(at, _)| at);
    let ends = starts.clone().skip(1).chain([text.len()]);
    starts.zip(ends).map(|(start, end)| start..end)
}

/// A text with the characters that some models cannot copy written in one way. They get a special space as an ordinary
/// one and a letter with a separate accent as one letter, or leave out a soft hyphen. So they could never send such a
/// piece exactly. Dashes, quotes and line breaks arrive as they are, and stay different here.
struct Readable {
    text: Zeroizing<String>,
    /// The letters that are written differently: where they are in `text`, and where in the original.
    changed: Vec<(Range<usize>, Range<usize>)>,
}

impl Readable {
    fn new(original: &str) -> Self {
        // A text that grows would leave unwiped parts behind. Only one that is not in this form yet can get longer.
        let most = match is_nfc_quick(original.chars()) {
            IsNormalized::Yes => original.len(),
            _ => original.len() * 3,
        };
        let empty = Self {
            text: Zeroizing::new(String::with_capacity(most)),
            changed: Vec::new(),
        };
        letters(original).fold(empty, |mut readable, place| {
            let letter = &original[place.clone()];
            let from = readable.text.len();
            let kept = letter.chars().filter(|&c| !is_left_out(c)).nfc();
            readable.text.extend(kept.map(|c| match c {
                '\u{a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' => ' ',
                c => c,
            }));
            if readable.text[from..] != *letter {
                readable.changed.push((from..readable.text.len(), place));
            }
            readable
        })
    }

    /// Where a part of `text` is in the original. Missing if it starts or ends inside a letter that is written
    /// differently.
    fn original(&self, part: Range<usize>) -> Option<Range<usize>> {
        let place = |at: usize| {
            let before = self.changed.partition_point(|(text, _)| text.end <= at);
            if self
                .changed
                .get(before)
                .is_some_and(|(text, _)| text.start < at)
            {
                return None;
            }
            let (text, original) = self.changed[..before]
                .last()
                .map_or((0, 0), |(text, original)| (text.end, original.end));
            Some(original + at - text)
        };
        Some(place(part.start)?..place(part.end)?)
    }
}

struct Edit<'a> {
    number: usize,
    /// In the readable text.
    found: Range<usize>,
    /// In the original, and what goes there.
    place: Range<usize>,
    new: &'a str,
}

/// The errors say which edit it is.
fn find_once<'a>(
    original: &str,
    readable: &Readable,
    TextReplacement { old, new }: &'a TextReplacement,
    number: usize,
) -> Result<Edit<'a>, ServiceError> {
    let refuse = |why: &str| refused(format!("The `old_text` of edit {number} {why}"));
    let missing = || {
        refuse(
            "is not in the current text. Read the record again with `get_record`, for a file with `text_of: \"description\"`, and copy the piece exactly.",
        )
    };
    let (old, new) = (old.as_ref().expose(), new.as_ref().expose());
    let piece = Readable::new(old);
    let next_from = |from: usize| {
        let at = readable.text[from..].find(piece.text.as_str())?;
        Some(from + at)
    };
    // From the next character on, so that an overlapping match counts too.
    let first = piece.text.chars().next().map_or(0, char::len_utf8);
    let mut places = iter::successors(next_from(0), |at| next_from(at + first));
    // A place that splits a letter is none, such as an `e` in front of a separate accent.
    let whole: Vec<usize> = places
        .by_ref()
        .take(MAX_PLACES)
        .filter(|&start| {
            !(start > 0 && piece.text.starts_with(continues_letter)
                || readable.text[start + piece.text.len()..].starts_with(continues_letter))
        })
        .take(2)
        .collect();
    let start = match (whole.as_slice(), places.next()) {
        ([], None) => return Err(missing()),
        (&[start], None) => start,
        _ => {
            return Err(refuse(
                "is in the current text more than once. Send a longer piece that is there only once.",
            ));
        }
    };
    let found = start..start + piece.text.len();
    let (differs, new) = without_common_ends(old, new);
    let found_at = |at: usize| start + Readable::new(&old[..at]).text.len();
    let mut place = readable
        .original(found_at(differs.start)..found_at(differs.end))
        .ok_or_else(missing)?;
    // What the assistant did not send after its last letter stays there, such as the end of a Thai word.
    if differs.end > 0 {
        let after = |text: &str| text.trim_end_matches(is_left_out).len();
        let (sent, there) = (&old[..differs.end], &original[..place.end]);
        let (sent, there) = (&sent[after(sent)..], after(there)..place.end);
        let taken = if original[there.clone()].starts_with(sent) {
            sent.len()
        } else {
            0
        };
        place.end = there.start + taken;
        place.start = place.start.min(place.end);
    }
    Ok(Edit {
        number,
        found,
        place,
        new,
    })
}

/// What differs between `old` and `new`, as one piece of each. The letters that they have in common at the start and at
/// the end are not replaced, because the assistant could not copy all of them, and does not know that.
fn without_common_ends<'a>(old: &str, new: &'a str) -> (Range<usize>, &'a str) {
    let before: usize = letters(old)
        .zip(letters(new))
        .take_while(|(one, other)| old[one.clone()] == new[other.clone()])
        .map(|(letter, _)| letter.len())
        .sum();
    let (old_rest, new_rest) = (&old[before..], &new[before..]);
    let from_the_end = |text| letters(text).collect::<Vec<_>>().into_iter().rev();
    let after: usize = from_the_end(old_rest)
        .zip(from_the_end(new_rest))
        .take_while(|(one, other)| old_rest[one.clone()] == new_rest[other.clone()])
        .map(|(letter, _)| letter.len())
        .sum();
    (
        before..old.len() - after,
        &new_rest[..new_rest.len() - after],
    )
}

/// Make all replacements or none, and check the new text like one that somebody enters.
pub(super) fn replace_pieces(
    text: &RecordText,
    replacements: &[TextReplacement],
) -> Result<RecordText, ServiceError> {
    let changed = replaced(text.as_ref().expose(), replacements)?;
    // All of it, because a piece alone does not show if an invisible character has a use there.
    RecordText::try_entered(changed).map_err(|err| match err {
        RecordTextError::HidesText { character, .. } => hides_text(text, replacements, character),
        err @ RecordTextError::NulByte => err.into(),
    })
}

/// Say where the character comes from, because a text can be older than the check.
fn hides_text(
    text: &RecordText,
    replacements: &[TextReplacement],
    character: char,
) -> ServiceError {
    let code = format!("U+{:04X}", u32::from(character));
    let was_there = matches!(
        RecordText::try_entered(text.as_ref().expose()),
        Err(RecordTextError::HidesText { character: before, .. }) if before == character
    );
    if was_there {
        return refused(format!(
            "The current text already has the character {code}, which can hide text or turn it around. Also replace the piece with it, or send all of the `text` without it."
        ));
    }
    let added = replacements
        .iter()
        .position(|piece| piece.new.as_ref().expose().contains(character));
    refused(match added {
        Some(at) => format!(
            "The `new_text` of edit {} has the character {code}, which can hide text or turn it around. Leave it out.",
            at + 1
        ),
        None => format!(
            "After these edits, the character {code} in the current text could hide text or turn it around. Replace it too."
        ),
    })
}

/// Each piece is looked up in the text as it was, so their order does not matter.
fn replaced(text: &str, replacements: &[TextReplacement]) -> Result<String, ServiceError> {
    let readable = Readable::new(text);
    let mut edits = replacements
        .iter()
        .zip(1..)
        .map(|(piece, number)| find_once(text, &readable, piece, number))
        .collect::<Result<Vec<_>, _>>()?;
    edits.sort_unstable_by_key(|edit| edit.found.start);
    if let Some([one, other]) = edits
        .array_windows()
        .find(|[before, after]| before.found.end > after.found.start)
    {
        return Err(refused(format!(
            "Edits {} and {} overlap. Send them as one piece.",
            one.number.min(other.number),
            one.number.max(other.number)
        )));
    }
    // Enough for all, because a text that grows would leave unwiped parts behind.
    let most = text.len() + edits.iter().map(|edit| edit.new.len()).sum::<usize>();
    let (mut changed, end) = edits.into_iter().fold(
        (String::with_capacity(most), 0),
        |(mut changed, from), Edit { place, new, .. }| {
            changed.push_str(&text[from..place.start]);
            changed.push_str(new);
            (changed, place.end)
        },
    );
    changed.push_str(&text[end..]);
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn pieces(edits: &[(&str, &str)]) -> Result<Vec<TextReplacement>, ServiceError> {
        let edits = edits.iter().map(|&(old, new)| (old.into(), new.into()));
        TextReplacement::from_edits(edits.collect())
    }

    fn replace(text: &str, edits: &[(&str, &str)]) -> Result<String, ServiceError> {
        replaced(text, &pieces(edits)?)
    }

    #[rstest]
    #[case::in_the_middle("one two three", "two", "2", "one 2 three")]
    #[case::at_the_start("one two", "one", "1", "1 two")]
    #[case::at_the_end("one two", "two", "2", "one 2")]
    #[case::all_of_it("one", "one", "two", "two")]
    #[case::deleted("one two three", " two", "", "one three")]
    #[case::the_same("one two", "two", "two", "one two")]
    #[case::found_again_in_the_new("one", "one", "one one", "one one")]
    #[case::other_letters("Grüße, Οδός, 家", "ß", "ss", "Grüsse, Οδός, 家")]
    #[case::other_letters_at_the_end("Брекеты 家", "家", "庭", "Брекеты 庭")]
    #[case::a_new_row("| a |\n| b |\n", "| b |\n", "| b |\n| c |\n", "| a |\n| b |\n| c |\n")]
    #[case::windows_lines_stay("a\r\nb\r\n", "b", "c\nd", "a\r\nc\nd\r\n")]
    fn a_piece_that_is_there_once_is_replaced(
        #[case] text: &str,
        #[case] old: &str,
        #[case] new: &str,
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        assert_eq!(replace(text, &[(old, new)])?, expected);
        Ok(())
    }

    #[rstest]
    #[case::empty("one", "", "empty")]
    #[case::empty_in_an_empty_text("", "", "empty")]
    #[case::not_there("one", "two", "is not in")]
    #[case::not_trimmed("one two", " one", "is not in")]
    #[case::other_case("One", "one", "is not in")]
    #[case::other_line_break("a\r\nb", "a\nb", "is not in")]
    #[case::other_dash("a \u{2013} b", "a - b", "is not in")]
    #[case::other_quote("Mom\u{2019}s", "Mom's", "is not in")]
    #[case::twice_with_another_space("5 kg, 5\u{a0}kg", "5 kg", "more than once")]
    #[case::only_left_out("a\u{ad}b", "\u{ad}", "starts with a soft hyphen")]
    #[case::starts_left_out("\u{e01}\u{200b}\u{e02}", "\u{200b}\u{e02}", "zero-width space")]
    #[case::nul("one", "o\0", "`old_text` of edit 1 must not contain NUL")]
    #[case::a_part_of_a_letter("x\u{a0}\u{301}", " ", "is not in")]
    #[case::accent_after_composed_letter("\u{e9}\u{308}", "\u{308}", "is not in")]
    #[case::accent_after_decomposed_letter("e\u{301}\u{308}", "\u{308}", "is not in")]
    #[case::a_letter_without_its_accent(
        "\u{440}\u{443}\u{43a}\u{430}\u{301} 5",
        "\u{440}\u{443}\u{43a}\u{430}",
        "is not in"
    )]
    #[case::twice("one two one", "one", "more than once")]
    #[case::overlapping("aaa", "aa", "more than once")]
    #[case::overlapping_other_letters("家家家", "家家", "more than once")]
    fn any_other_piece_is_refused(#[case] text: &str, #[case] old: &str, #[case] why: &str) {
        let refused = replace(text, &[(old, "new")]).map_err(|err| {
            assert_eq!(err.code(), ErrorCode::InvalidInput);
            err.public_message().into_owned()
        });
        assert!(
            refused.as_ref().is_err_and(|message| message.contains(why)),
            "{refused:?}"
        );
    }

    #[rstest]
    #[case::in_any_order("one two three", &[("three", "3"), ("one", "1")], "1 two 3")]
    #[case::next_to_each_other("onetwo", &[("one", "1"), ("two", "2")], "12")]
    #[case::not_in_what_another_adds("one two", &[("one", "two"), ("two", "one")], "two one")]
    #[case::other_letters("家 Οδός 家庭", &[("Οδός", "ß"), ("庭", "é")], "家 ß 家é")]
    fn several_pieces_are_replaced_at_once(
        #[case] text: &str,
        #[case] pieces: &[(&str, &str)],
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        assert_eq!(replace(text, pieces)?, expected);
        Ok(())
    }

    #[rstest]
    #[case::one_is_missing(&[("one", "1"), ("four", "4")], "edit 2 is not in")]
    #[case::only_there_after_another(&[("one", "four"), ("four", "4")], "edit 2 is not in")]
    #[case::the_same_piece(&[("one", "1"), ("one", "1")], "Edits 1 and 2")]
    #[case::overlapping(&[("two three", "2"), ("three", "3"), ("one two", "1")], "Edits 1 and 3")]
    #[case::one_in_another(&[("three", "3"), ("two", "2"), ("one two", "1")], "Edits 2 and 3")]
    fn one_wrong_piece_refuses_all(#[case] pieces: &[(&str, &str)], #[case] why: &str) {
        let refused =
            replace("one two three", pieces).map_err(|err| err.public_message().into_owned());
        assert!(
            refused.as_ref().is_err_and(|message| message.contains(why)),
            "{refused:?}"
        );
    }

    // Left as a model sends it, although the text has something else.
    #[rstest]
    #[case::special_space(
        "over 50\u{a0}\u{20ac}, or 9\u{a0}kg",
        "over 50 \u{20ac}",
        "over 80 \u{20ac}",
        "over 80\u{a0}\u{20ac}, or 9\u{a0}kg"
    )]
    #[case::a_row_after_it(
        "| 1\u{202f}kg |\n",
        "| 1 kg |\n",
        "| 1 kg |\n| 2 kg |\n",
        "| 1\u{202f}kg |\n| 2 kg |\n"
    )]
    #[case::separate_accent("Ka\u{308}se 2", "K\u{e4}se 2", "K\u{e4}se 3", "Ka\u{308}se 3")]
    #[case::cyrillic("чаи\u{306} 2", "чай 2", "чай", "чаи\u{306}")]
    #[case::separate_accent_sent("K\u{e4}se 2", "Ka\u{308}se 2", "Brot", "Brot")]
    #[case::left_out(
        "Son\u{ad}nen\u{200b}tag 1",
        "Sonnentag 1",
        "Sonnentag 2",
        "Son\u{ad}nen\u{200b}tag 2"
    )]
    #[case::left_out_around_it("a\u{ad}bc\u{ad}d", "bc", "x", "a\u{ad}x\u{ad}d")]
    #[case::the_end_of_a_thai_word(
        "\u{e01}\u{200b}\u{e02}",
        "\u{e01}",
        "\u{e04}",
        "\u{e04}\u{200b}\u{e02}"
    )]
    #[case::a_longer_thai_word(
        "\u{e01}\u{200b}\u{e02}",
        "\u{e01}",
        "\u{e01}\u{e04}",
        "\u{e01}\u{e04}\u{200b}\u{e02}"
    )]
    #[case::only_the_first_of_two_sent(
        "\u{e01}\u{ad}\u{200b}\u{e02}",
        "\u{e01}\u{ad}",
        "\u{e04}",
        "\u{e04}\u{200b}\u{e02}"
    )]
    #[case::both_sent(
        "\u{e01}\u{ad}\u{200b}\u{e02}",
        "\u{e01}\u{ad}\u{200b}",
        "\u{e04}",
        "\u{e04}\u{e02}"
    )]
    #[case::another_one_sent(
        "\u{e01}\u{200b}\u{e02}",
        "\u{e01}\u{ad}",
        "\u{e04}",
        "\u{e04}\u{200b}\u{e02}"
    )]
    #[case::not_a_letter_with_an_accent("q\u{301} q", "q", "r", "q\u{301} r")]
    #[case::not_the_accented_one_after_it("q q\u{301}", "q", "r", "r q\u{301}")]
    #[case::before_a_thai_word(
        "\u{e01}\u{200b}\u{e02}",
        "\u{e02}",
        "\u{e04}\u{e02}",
        "\u{e01}\u{200b}\u{e04}\u{e02}"
    )]
    #[case::deleted("a\nb\u{a0}c\u{ad}d\ne", "b cd\n", "", "a\ne")]
    #[case::the_space_itself("a\u{a0}b", "a\u{a0}b", "a b", "a b")]
    #[case::the_same("a\u{a0}b", "a b", "a b", "a\u{a0}b")]
    #[case::repeated_letters("a\u{a0}bb", "a bb", "a bbb", "a\u{a0}bbb")]
    #[case::special_space_added(
        "Ka\u{308}se 1",
        "K\u{e4}se 1",
        "K\u{e4}se\u{a0}1",
        "Ka\u{308}se\u{a0}1"
    )]
    #[case::soft_hyphen_added("a\u{a0}b", "a b", "a x\u{ad}yb", "a\u{a0}x\u{ad}yb")]
    #[case::soft_hyphen_taken_away("a\u{ad}b", "a\u{ad}b", "ab", "ab")]
    #[case::korean(
        "\u{1100}\u{1161}\u{11a8} 1",
        "\u{ac01} 1",
        "\u{ac01} 2",
        "\u{1100}\u{1161}\u{11a8} 2"
    )]
    #[case::bengali(
        "\u{995}\u{9c7}\u{9be} 1",
        "\u{995}\u{9cb} 1",
        "\u{995}\u{9cb} 2",
        "\u{995}\u{9c7}\u{9be} 2"
    )]
    #[case::repeated_digits("12\u{a0}kg, 1", "12 kg", "202 kg", "202\u{a0}kg, 1")]
    #[case::more_repeated_digits(
        "9.65\u{a0}\u{20ac}",
        "9.65 \u{20ac}",
        "55.12 \u{20ac}",
        "55.12\u{a0}\u{20ac}"
    )]
    #[case::tibetan(
        "\u{f40}\u{f74}\u{f73} 1",
        "\u{f40}\u{f71}\u{f72}\u{f74} 1",
        "\u{f40}\u{f71}\u{f72}\u{f74} 2",
        "\u{f40}\u{f74}\u{f73} 2"
    )]
    #[case::between_two_changes("1\u{a0}kg for 2", "1 kg for 2", "3 kg for 4", "3 kg for 4")]
    #[case::one_accent_less(
        "a\u{a0}e\u{301}\u{301}",
        "a \u{e9}\u{301}",
        "a \u{e9}",
        "a\u{a0}\u{e9}"
    )]
    #[case::left_out_before_an_accent("Cafe\u{200b}\u{301}", "Caf\u{e9}", "Tea", "Tea")]
    #[case::a_row_changed_and_one_added(
        "| 1\u{a0}kg | 2 |\n| 3\u{a0}kg | 4 |\n",
        "| 1 kg | 2 |\n| 3 kg | 4 |\n",
        "| 1 kg | 5 |\n| 9 kg | 9 |\n| 3 kg | 6 |\n",
        "| 1\u{a0}kg | 5 |\n| 9 kg | 9 |\n| 3 kg | 6 |\n"
    )]
    fn a_piece_matches_as_models_can_copy_it(
        #[case] text: &str,
        #[case] old: &str,
        #[case] new: &str,
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        assert_eq!(replace(text, &[(old, new)])?, expected);
        Ok(())
    }

    #[test]
    fn a_call_has_at_most_50_edits() -> anyhow::Result<()> {
        let words: Vec<String> = (10..61).map(|n| format!("<{n}>")).collect();
        let edits: Vec<_> = words.iter().map(|word| (word.as_str(), "-")).collect();
        let text = words.concat();
        assert_eq!(
            replace(&text, &edits[..50])?,
            format!("{}<60>", "-".repeat(50))
        );
        let refused = pieces(&edits).map_err(|err| err.public_message().into_owned());
        assert!(refused.is_err_and(|message| message.contains("1 to 50 `edits`, not 51.")));
        Ok(())
    }

    #[rstest]
    #[case::in_an_edit("one two", &[("one", "1"), ("two", "a\u{202e}b")], "`new_text` of edit 2 has the character U+202E")]
    #[case::nul_in_an_edit("one two", &[("one", "1"), ("two", "a\0b")], "`new_text` of edit 2 must not contain NUL")]
    #[case::there_before("one two \u{202e}", &[("one", "1")], "current text already has the character U+202E")]
    #[case::no_longer_used("a \u{2764}\u{fe0f}", &[("\u{2764}", "b")], "After these edits, the character U+FE0F")]
    fn the_error_says_where_a_hidden_character_is(
        #[case] text: &str,
        #[case] edits: &[(&str, &str)],
        #[case] why: &str,
    ) -> anyhow::Result<()> {
        let text: RecordText = text.parse()?;
        let refused = pieces(edits)
            .and_then(|edits| replace_pieces(&text, &edits))
            .map_err(|err| {
                assert_eq!(err.code(), ErrorCode::InvalidInput);
                err.public_message().into_owned()
            });
        assert!(
            refused.as_ref().is_err_and(|message| message.contains(why)),
            "{refused:?}"
        );
        Ok(())
    }

    // An edit can take an old hidden character away, and a character with a use stays.
    #[rstest]
    #[case::taken_away("one \u{202e}two", ("\u{202e}two", "2"), "one 2")]
    #[case::joins_with_the_text("\u{2764}x", ("x", "\u{fe0f}"), "\u{2764}\u{fe0f}")]
    #[case::noise_goes("a\u{ad}b c", ("c", "d"), "ab d")]
    fn the_new_text_is_checked_as_a_whole(
        #[case] text: &str,
        #[case] edit: (&str, &str),
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        let changed = replace_pieces(&text.parse()?, &pieces(&[edit])?)?;
        assert_eq!(changed.as_ref().expose(), expected);
        Ok(())
    }

    #[rstest]
    #[case::short("q".to_owned())]
    #[case::overlapping(format!("{}q", "q\u{301}".repeat(100_000)))]
    fn too_many_places_are_refused_soon(#[case] old: String) {
        // Each place splits a letter, except the last one.
        let text = format!("{}q", "q\u{301}".repeat(200_000));
        let refused =
            replace(&text, &[(&old, "r")]).map_err(|err| err.public_message().into_owned());
        assert!(refused.is_err_and(|message| message.contains("more than once")));
    }

    #[test]
    fn a_long_text_is_cleaned_after_an_edit() -> anyhow::Result<()> {
        const LINES: usize = 200_000;
        let text = format!(
            "{}| Tea | 2 |\n",
            "| Bro\u{ad}t | \u{a0}3 |\n".repeat(LINES)
        );
        let clean = "| Brot | \u{a0}3 |\n".repeat(LINES);
        let changed = replace_pieces(&text.parse()?, &pieces(&[("| Tea | 2 |", "| Tea | 4 |")])?)?;
        assert!(changed.as_ref().expose() == format!("{clean}| Tea | 4 |\n"));
        let hidden = replace_pieces(
            &text.parse()?,
            &pieces(&[("| Tea | 2 |", "| Tea\u{202e} |")])?,
        );
        assert!(hidden.is_err_and(|err| err.public_message().contains("`new_text` of edit 1")));
        Ok(())
    }

    #[test]
    fn edits_next_to_each_other_stay_apart() -> anyhow::Result<()> {
        let edits = [("a b", "a b!"), ("c", "C")];
        assert_eq!(replace("a\u{a0}b\u{ad}c", &edits)?, "a\u{a0}b!\u{ad}C");
        Ok(())
    }

    // Short texts from few letters repeat them, so a common start and end can be found in several ways.
    #[test]
    fn every_short_change_is_saved_as_sent() -> anyhow::Result<()> {
        const LETTERS: [&str; 3] = ["1", "2", " "];
        let texts: Vec<String> = (0..=4)
            .flat_map(|length| {
                (0..LETTERS.len().pow(length)).map(move |n| {
                    (0..length)
                        .map(|digit| LETTERS[n / LETTERS.len().pow(digit) % LETTERS.len()])
                        .collect()
                })
            })
            .collect();
        texts
            .iter()
            .filter(|old| !old.is_empty())
            .flat_map(|old| texts.iter().map(move |new| (old, new)))
            .try_for_each(|(old, new)| {
                let text = format!("[{}]", old.replace(' ', "\u{a0}"));
                let changed = replace(&text, &[(old, new)])?;
                let read = Readable::new(&changed).text;
                assert_eq!(*read, format!("[{new}]"), "{old:?} to {new:?}");
                Ok(())
            })
    }

    // Whatever a model reads in such a text and changes, it gets, and what is around it stays byte for byte.
    #[test]
    fn nothing_else_changes() {
        const LETTERS: [&str; 8] = [
            "a", " ", "\u{a0}", "\u{ad}", "e\u{301}", "\u{301}", "\u{e9}", "家",
        ];
        let texts = (0..LETTERS.len().pow(4)).map(|n| {
            (0..4)
                .map(|digit| LETTERS[n / LETTERS.len().pow(digit) % LETTERS.len()])
                .collect::<String>()
        });
        let replaced = texts
            .map(|text| {
                let readable = Readable::new(&text);
                let ends = || {
                    let characters = readable.text.char_indices();
                    characters.map(|(at, character)| at + character.len_utf8())
                };
                let pieces = [0].into_iter().chain(ends()).flat_map(|start| {
                    ends()
                        .filter(move |&end| end > start)
                        .map(move |end| start..end)
                });
                pieces
                    // A part of a letter is no place of its own, so the same piece can be found elsewhere.
                    .filter(|piece| {
                        !(piece.start > 0
                            && readable.text[piece.start..].starts_with(continues_letter)
                            || readable.text[piece.end..].starts_with(continues_letter))
                    })
                    .filter(|piece| {
                        let old = &readable.text[piece.clone()];
                        ["", "x", "a", "a \u{e9}", " 家a", "[a]"].iter().all(|new| {
                            let Ok(changed) = replace(&text, &[(old, new)]) else {
                                return false;
                            };
                            if let Some(place) = readable.original(piece.clone()) {
                                assert!(changed.starts_with(&text[..place.start]), "{text:?}");
                                assert!(changed.ends_with(&text[place.end..]), "{text:?}");
                            }
                            let (before, after) =
                                (&readable.text[..piece.start], &readable.text[piece.end..]);
                            let expected = [before, new, after].concat();
                            assert_eq!(*Readable::new(&changed).text, expected, "{text:?}");
                            true
                        })
                    })
                    .count()
            })
            .sum::<usize>();
        assert!(replaced > 10_000, "{replaced}");
    }
}
