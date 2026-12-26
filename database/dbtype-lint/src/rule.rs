//! The common form of a text rule. Both languages are read into it. `first_difference` compares two
//! rules exactly. `normal` only helps to describe a difference.

use std::collections::{BTreeMap, BTreeSet};

/// A set of characters as sorted, separate ranges. Never holds U+0000, which PostgreSQL cannot
/// store, or surrogates, which are not characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set(Vec<(u32, u32)>);

impl Set {
    const LAST: u32 = 0x10_ffff;

    pub fn new(ranges: impl IntoIterator<Item = (u32, u32)>) -> Self {
        let mut ranges: Vec<_> = ranges
            .into_iter()
            .flat_map(|(from, to)| {
                [
                    (from.max(1), to.min(0xd7ff)),
                    (from.max(0xe000), to.min(Self::LAST)),
                ]
            })
            .filter(|(from, to)| from <= to)
            .collect();
        ranges.sort_unstable();
        let merged = ranges
            .into_iter()
            .fold(Vec::new(), |mut merged, (from, to)| {
                match merged.last_mut() {
                    Some((_, end)) if from <= *end + 1 => *end = to.max(*end),
                    _ => merged.push((from, to)),
                }
                merged
            });
        Self(merged)
    }

    pub fn all() -> Self {
        Self::new([(1, Self::LAST)])
    }

    pub fn none() -> Self {
        Self(Vec::new())
    }

    pub fn of(accepts: impl Fn(char) -> bool) -> Self {
        Self::new(
            (1..=Self::LAST)
                .filter_map(char::from_u32)
                .filter(|c| accepts(*c))
                .map(|c| (u32::from(c), u32::from(c))),
        )
    }

    pub fn not(&self) -> Self {
        let starts = std::iter::once(1).chain(self.0.iter().map(|(_, to)| to + 1));
        let ends = self
            .0
            .iter()
            .map(|(from, _)| from - 1)
            .chain(std::iter::once(Self::LAST));
        Self::new(starts.zip(ends))
    }

    pub fn or(&self, other: &Self) -> Self {
        Self::new(self.0.iter().chain(&other.0).copied())
    }

    pub fn and(&self, other: &Self) -> Self {
        self.not().or(&other.not()).not()
    }

    pub fn minus(&self, other: &Self) -> Self {
        self.and(&other.not())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn has(&self, c: char) -> bool {
        self.0
            .iter()
            .any(|(from, to)| (*from..=*to).contains(&u32::from(c)))
    }

    pub fn is_ascii(&self) -> bool {
        self.0.last().is_none_or(|(_, to)| *to < 0x80)
    }

    /// One character of the set, readable if possible.
    fn sample(&self) -> Option<char> {
        let readable = ('!'..='~').find(|c| self.has(*c));
        readable.or_else(|| self.0.first().and_then(|(from, _)| char::from_u32(*from)))
    }

    /// The set in words, such as `U+00A0, U+2000 to U+200A`.
    pub fn describe(&self) -> String {
        const SHOWN: usize = 6;
        let name = |code: u32| match char::from_u32(code) {
            Some(c) if c.is_ascii_graphic() => format!("`{c}`"),
            _ => format!("U+{code:04X}"),
        };
        // U+D800 to U+DFFF are not characters, so this is one range for a reader.
        let ranges = self.0.iter().fold(Vec::new(), |mut ranges, (from, to)| {
            match ranges.last_mut() {
                Some((_, end)) if (*end, *from) == (0xd7ff, 0xe000) => *end = *to,
                _ => ranges.push((*from, *to)),
            }
            ranges
        });
        let shown: Vec<_> = ranges
            .iter()
            .take(SHOWN)
            .map(|(from, to)| {
                if from == to {
                    name(*from)
                } else {
                    format!("{} to {}", name(*from), name(*to))
                }
            })
            .collect();
        let count: u32 = self.0.iter().map(|(from, to)| to - from + 1).sum();
        let more = if ranges.len() > SHOWN { ", ..." } else { "" };
        let plural = if count == 1 { "" } else { "s" };
        format!("{}{more} ({count} character{plural})", shown.join(", "))
    }
}

/// Which texts a type accepts. All conditions must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub min: usize,
    pub max: Option<usize>,
    /// The first character.
    pub first: Set,
    /// Every character after the first.
    pub rest: Set,
    /// The last character, which can be the first one too.
    pub last: Set,
    /// The text needs a character outside each of these sets, for example one that is not a space.
    pub beyond: Vec<Set>,
    /// A closed list of texts.
    pub listed: Option<BTreeSet<String>>,
    pub except: BTreeSet<String>,
}

impl Rule {
    pub fn any() -> Self {
        Self {
            min: 0,
            max: None,
            first: Set::all(),
            rest: Set::all(),
            last: Set::all(),
            beyond: Vec::new(),
            listed: None,
            except: BTreeSet::new(),
        }
    }

    pub fn length(min: usize, max: Option<usize>) -> Self {
        Self {
            min,
            max,
            ..Self::any()
        }
    }

    pub fn first(set: Set) -> Self {
        Self {
            first: set,
            ..Self::any()
        }
    }

    pub fn rest(set: Set) -> Self {
        Self {
            rest: set,
            ..Self::any()
        }
    }

    pub fn last(set: Set) -> Self {
        Self {
            last: set,
            ..Self::any()
        }
    }

    pub fn every(set: Set) -> Self {
        Self {
            first: set.clone(),
            rest: set,
            ..Self::any()
        }
    }

    /// No character of the set at the start or the end.
    pub fn trimmed(set: &Set) -> Self {
        Self {
            first: set.not(),
            last: set.not(),
            ..Self::any()
        }
    }

    pub fn beyond(set: Set) -> Self {
        Self {
            beyond: vec![set],
            ..Self::any()
        }
    }

    pub fn listed(words: impl IntoIterator<Item = String>) -> Self {
        Self {
            listed: Some(words.into_iter().collect()),
            ..Self::any()
        }
    }

    pub fn except(words: impl IntoIterator<Item = String>) -> Self {
        Self {
            except: words.into_iter().collect(),
            ..Self::any()
        }
    }

    pub fn and(self, other: Self) -> Self {
        Self {
            min: self.min.max(other.min),
            max: self.max.into_iter().chain(other.max).min(),
            first: self.first.and(&other.first),
            rest: self.rest.and(&other.rest),
            last: self.last.and(&other.last),
            beyond: [self.beyond, other.beyond].concat(),
            listed: match (self.listed, other.listed) {
                (Some(a), Some(b)) => Some(a.intersection(&b).cloned().collect()),
                (a, b) => a.or(b),
            },
            except: self.except.into_iter().chain(other.except).collect(),
        }
    }

    pub fn accepts(&self, text: &str) -> bool {
        let count = text.chars().count();
        count >= self.min
            && self.max.is_none_or(|max| count <= max)
            && text.chars().next().is_none_or(|c| self.first.has(c))
            && text.chars().skip(1).all(|c| self.rest.has(c))
            && text.chars().next_back().is_none_or(|c| self.last.has(c))
            && self
                .beyond
                .iter()
                .all(|set| text.chars().any(|c| !set.has(c)))
            && self
                .listed
                .as_ref()
                .is_none_or(|words| words.contains(text))
            && !self.except.contains(text)
    }

    /// Drop most of what has no effect, so that a message names only what matters.
    fn normal(self) -> Normal {
        if let Some(words) = &self.listed {
            let words = words.iter().filter(|word| self.accepts(word)).cloned();
            return Normal::List(words.collect());
        }
        let shape = Self {
            except: BTreeSet::new(),
            ..self.clone()
        };
        let except = self
            .except
            .iter()
            .filter(|word| shape.accepts(word))
            .cloned()
            .collect();

        let at_most = |limit: usize| self.max.is_some_and(|max| max <= limit);
        let last = self.rest.and(&self.last);
        // A text of one character starts and ends with it. It must be outside every `beyond` set.
        let single = self
            .beyond
            .iter()
            .fold(self.first.and(&self.last), |single, set| single.minus(set));
        let rest = if at_most(2) {
            Set::none()
        } else {
            self.rest.clone()
        };
        let used = self.first.or(&rest).or(&last);
        // A longer text can stay inside a set only if it can start and end there.
        let sets: Vec<_> = self
            .beyond
            .iter()
            .filter(|set| !at_most(1) && !self.first.and(set).is_empty())
            .filter(|set| !last.and(set).is_empty())
            .map(|set| set.and(&used))
            .collect();
        let is_inside = |set: &Set, other: &Set| set != other && set.minus(other).is_empty();
        let mut beyond: Vec<_> = sets
            .iter()
            .filter(|set| !sets.iter().any(|other| is_inside(set, other)))
            .cloned()
            .collect();
        beyond.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        beyond.dedup();
        let min = self.min.max(usize::from(!self.beyond.is_empty()));
        let when = |used: bool, set: Set| if used { set } else { Set::none() };
        Normal::Shape(Shape {
            min,
            max: self.max,
            first: when(!at_most(1), self.first),
            rest: when(!at_most(1), rest),
            last: when(!at_most(1), last),
            single: when(min <= 1 && !at_most(0), single),
            beyond,
            except,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Shape {
    min: usize,
    max: Option<usize>,
    first: Set,
    rest: Set,
    last: Set,
    /// The characters that are a complete text by themselves.
    single: Set,
    beyond: Vec<Set>,
    except: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Normal {
    List(BTreeSet<String>),
    Shape(Shape),
}

/// What one rule still needs to know about the start of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Progress {
    ends_well: bool,
    /// Which of the `beyond` sets the text has left.
    left: u64,
}

impl Rule {
    fn start(&self) -> Option<Progress> {
        Some(Progress {
            ends_well: true,
            left: 0,
        })
    }

    /// Add the character at `position`. Nothing is left if no longer text can be accepted.
    fn step(&self, progress: Progress, position: usize, c: char) -> Option<Progress> {
        let allowed = if position == 0 {
            &self.first
        } else {
            &self.rest
        };
        let fits = self.max.is_none_or(|max| position < max);
        (fits && allowed.has(c)).then(|| Progress {
            ends_well: self.last.has(c),
            left: self
                .beyond
                .iter()
                .enumerate()
                .filter(|(_, set)| !set.has(c))
                .fold(progress.left, |left, (at, _)| left | (1 << at)),
        })
    }

    /// `word` is the text if it can still become one of the listed or forbidden words.
    fn ends(&self, progress: Option<Progress>, count: usize, word: Option<&String>) -> bool {
        let is_in = |words: &BTreeSet<String>| word.is_some_and(|word| words.contains(word));
        progress.is_some_and(|progress| {
            count >= self.min
                && progress.ends_well
                && progress.left.count_ones() as usize == self.beyond.len()
                && self.listed.as_ref().is_none_or(is_in)
                && !is_in(&self.except)
        })
    }

    fn words(&self) -> impl Iterator<Item = &String> {
        self.listed.iter().flatten().chain(&self.except)
    }
}

/// The shortest text that only one of the rules accepts. Nothing if the rules are equal.
///
/// Reads both rules side by side, one character at a time, and keeps each different state once.
/// Characters that no set tells apart lead to the same state, so one of them stands for all.
pub fn first_difference(a: &Rule, b: &Rule) -> Option<String> {
    let words: BTreeSet<&String> = a.words().chain(b.words()).collect();
    let letters = words
        .iter()
        .flat_map(|word| word.chars())
        .map(|c| Set::new([(u32::from(c), u32::from(c))]));
    let sets: Vec<Set> = [a, b]
        .into_iter()
        .flat_map(|rule| {
            [&rule.first, &rule.rest, &rule.last]
                .into_iter()
                .chain(&rule.beyond)
        })
        .cloned()
        .chain(letters)
        .collect();
    let alphabet: Vec<char> = sets
        .iter()
        .fold(vec![Set::all()], |classes, set| {
            classes
                .iter()
                .flat_map(|class| [class.and(set), class.minus(set)])
                .filter(|class| !class.is_empty())
                .collect()
        })
        .iter()
        .filter_map(Set::sample)
        .collect();

    // Behind the largest number in the rules only the end and the `beyond` sets can change the
    // answer, and one character more is enough for each of them.
    let largest = [a.min, b.min]
        .into_iter()
        .chain(a.max)
        .chain(b.max)
        .chain(words.iter().map(|word| word.chars().count()))
        .max()
        .unwrap_or(0);
    let longest = largest + a.beyond.len() + b.beyond.len() + 4;

    let start = ((a.start(), b.start()), Some(String::new()));
    let found =
        (0..=longest).try_fold(BTreeMap::from([(start, String::new())]), |states, count| {
            let differs = states.iter().find(|(((in_a, in_b), word), _)| {
                a.ends(*in_a, count, word.as_ref()) != b.ends(*in_b, count, word.as_ref())
            });
            if let Some((_, text)) = differs {
                return Err(text.clone());
            }
            let mut next = BTreeMap::new();
            states.iter().for_each(|(((in_a, in_b), word), text)| {
                alphabet.iter().for_each(|c| {
                    let progress = (
                        in_a.and_then(|progress| a.step(progress, count, *c)),
                        in_b.and_then(|progress| b.step(progress, count, *c)),
                    );
                    if progress == (None, None) {
                        return;
                    }
                    let word = word
                        .as_ref()
                        .map(|word| format!("{word}{c}"))
                        .filter(|start| words.iter().any(|word| word.starts_with(start)));
                    next.entry((progress, word))
                        .or_insert_with(|| format!("{text}{c}"));
                });
            });
            Ok(next)
        });
    found.err()
}

/// What differs between two rules, in words. Empty if they accept the same texts.
pub fn differences(sql: &Rule, rust: &Rule) -> Vec<String> {
    const SHOWN: usize = 40;
    let Some(example) = first_difference(sql, rust) else {
        return Vec::new();
    };
    if first_difference(sql, &Rule::any()).is_none() {
        return vec!["SQL allows every text".to_owned()];
    }
    let side = if sql.accepts(&example) { "SQL" } else { "Rust" };
    let count = example.chars().count();
    let example = if count > SHOWN {
        format!("a text of {count} characters")
    } else {
        format!("{example:?}")
    };
    let mut found = describe(&sql.clone().normal(), &rust.clone().normal());
    found.push(format!("example: only {side} accepts {example}"));
    found
}

fn describe(sql: &Normal, rust: &Normal) -> Vec<String> {
    let (sql, rust) = match (sql, rust) {
        (Normal::Shape(sql), Normal::Shape(rust)) => (sql, rust),
        (Normal::List(sql), Normal::List(rust)) => {
            return words("value", "has", sql, rust);
        }
        (Normal::List(sql), Normal::Shape(_)) => {
            return vec![format!(
                "SQL has a closed list ({}), Rust does not",
                join(sql)
            )];
        }
        (Normal::Shape(_), Normal::List(rust)) => {
            return vec![format!(
                "Rust has a closed list ({}), SQL does not",
                join(rust)
            )];
        }
    };
    let mut found = Vec::new();
    if sql.min != rust.min {
        let least = |min: usize| match min {
            0 => "allows an empty text".to_owned(),
            min => format!("needs at least {min}"),
        };
        found.push(format!(
            "shortest text: SQL {}, Rust {}",
            least(sql.min),
            least(rust.min)
        ));
    }
    if sql.max != rust.max {
        let most = |max: Option<usize>| {
            max.map_or_else(|| "has no limit".to_owned(), |max| format!("allows {max}"))
        };
        found.push(format!(
            "longest text: SQL {}, Rust {}",
            most(sql.max),
            most(rust.max)
        ));
    }
    let (more_sql, more_rust) = (sql.rest.minus(&rust.rest), rust.rest.minus(&sql.rest));
    let place = |name: &str, a: &Set, b: &Set, known: (&Set, &Set)| {
        sides(name, &a.minus(b).minus(known.0), &b.minus(a).minus(known.1))
    };
    let none = Set::none();
    let known = (&more_sql, &more_rust);
    found.extend(place("characters", &sql.rest, &rust.rest, (&none, &none)));
    found.extend(place("first character", &sql.first, &rust.first, known));
    found.extend(place("last character", &sql.last, &rust.last, known));
    if found.is_empty() {
        let known = (&none, &none);
        found.extend(place("single character", &sql.single, &rust.single, known));
    }
    found.extend(blank("SQL", sql, rust));
    found.extend(blank("Rust", rust, sql));
    found.extend(words("word", "forbids", &sql.except, &rust.except));
    found
}

/// Say it when only `side` accepts texts made of nothing but spaces, for example.
fn blank(side: &str, shape: &Shape, other: &Shape) -> Vec<String> {
    other
        .beyond
        .iter()
        .filter(|set| !shape.beyond.contains(set))
        .filter(|set| {
            let longer = !shape.first.and(set).is_empty() && !shape.last.and(set).is_empty();
            longer || !shape.single.and(set).is_empty()
        })
        .map(|set| {
            format!(
                "whole text: only {side} allows nothing but {}",
                set.describe()
            )
        })
        .collect()
}

fn sides(name: &str, only_sql: &Set, only_rust: &Set) -> Vec<String> {
    [("SQL", only_sql), ("Rust", only_rust)]
        .into_iter()
        .filter(|(_, set)| !set.is_empty())
        .map(|(side, set)| format!("{name}: only {side} allows {}", set.describe()))
        .collect()
}

fn words(name: &str, verb: &str, sql: &BTreeSet<String>, rust: &BTreeSet<String>) -> Vec<String> {
    [("SQL", sql, rust), ("Rust", rust, sql)]
        .into_iter()
        .map(|(side, a, b)| (side, a.difference(b).cloned().collect::<BTreeSet<_>>()))
        .filter(|(_, only)| !only.is_empty())
        .map(|(side, only)| format!("{name}: only {side} {verb} {}", join(&only)))
        .collect()
}

fn join(words: &BTreeSet<String>) -> String {
    let words: Vec<_> = words.iter().map(|word| format!("`{word}`")).collect();
    words.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every text of up to four characters over a small alphabet.
    fn texts() -> Vec<String> {
        let grow = |texts: &Vec<String>| {
            texts
                .iter()
                .flat_map(|text| ["a", "b", " "].map(|c| format!("{text}{c}")))
                .collect::<Vec<_>>()
        };
        let first = vec![String::new()];
        std::iter::successors(Some(first), |texts| Some(grow(texts)))
            .take(5)
            .flatten()
            .collect()
    }

    /// Compare many pairs of small rules with the answers for every text they can accept.
    #[test]
    fn rules_are_equal_exactly_when_all_answers_are() {
        let set = |chars: &'static str| Set::of(|c| chars.contains(c));
        let sets = ["ab ", "ab", "a", "a "].map(set);
        let alphabet = Rule::every(set("ab ")).and(Rule::length(0, Some(4)));
        let edges: Vec<Rule> = sets
            .iter()
            .flat_map(|first| sets.iter().map(move |last| (first, last)))
            .flat_map(|(first, last)| {
                sets.iter().map(|rest| {
                    Rule::first(first.clone())
                        .and(Rule::last(last.clone()))
                        .and(Rule::rest(rest.clone()))
                })
            })
            .collect();
        let extras = [
            Rule::any(),
            Rule::length(1, None),
            Rule::length(0, Some(3)),
            Rule::length(3, Some(3)),
            Rule::beyond(set(" ")),
            Rule::beyond(set("a")),
            Rule::beyond(set("a ")),
            Rule::beyond(set("a")).and(Rule::beyond(set(" "))),
            Rule::length(0, Some(2)),
            Rule::length(2, Some(2)).and(Rule::beyond(set(" "))),
            Rule::except(["ab".to_owned()]),
            Rule::listed(["a".to_owned(), "b ".to_owned()]),
        ];
        let texts = texts();
        let rules: Vec<(Vec<bool>, Rule)> = edges
            .iter()
            .flat_map(|edge| extras.iter().map(|extra| edge.clone().and(extra.clone())))
            .map(|rule| rule.and(alphabet.clone()))
            .map(|rule| {
                let answers = texts.iter().map(|text| rule.accepts(text)).collect();
                (answers, rule)
            })
            .collect();
        rules.iter().for_each(|(a_answers, a)| {
            // Comparing with every tenth rule keeps this test short and still mixes all kinds.
            rules
                .iter()
                .skip(a_answers.iter().filter(|yes| **yes).count() % 10)
                .step_by(10)
                .for_each(|(b_answers, b)| match first_difference(a, b) {
                    None => assert_eq!(a_answers, b_answers, "{a:?}\n{b:?}"),
                    Some(text) => {
                        assert_ne!(a.accepts(&text), b.accepts(&text), "{text:?}\n{a:?}\n{b:?}");
                    }
                });
        });
    }

    /// Without a limit, the search must still end and find late differences.
    #[test]
    fn long_and_open_ended_rules_are_compared() {
        let set = |chars: &'static str| Set::of(|c| chars.contains(c));
        let open = Rule::every(set("ab"));
        assert_eq!(first_difference(&open, &open.clone()), None);
        let limited = open.clone().and(Rule::length(0, Some(4096)));
        let text = first_difference(&open, &limited).unwrap_or_default();
        assert_eq!(text.chars().count(), 4097);
        let twice = open
            .clone()
            .and(Rule::beyond(set("a")))
            .and(Rule::beyond(set("b")));
        let once = open.and(Rule::beyond(set("a")));
        let text = first_difference(&twice, &once).unwrap_or_default();
        assert_ne!(twice.accepts(&text), once.accepts(&text));
        // A list and a pattern can be the same rule.
        let list = Rule::listed(["a".to_owned(), "b".to_owned()]);
        let pattern = Rule::every(set("ab")).and(Rule::length(1, Some(1)));
        assert_eq!(first_difference(&list, &pattern), None);
    }

    #[test]
    fn sets_are_exact() {
        let digits = Set::of(|c| c.is_ascii_digit());
        assert_eq!(digits, Set::new([(0x35, 0x39), (0x30, 0x34)]));
        assert_eq!(digits.not().not(), digits);
        assert_eq!(digits.or(&digits.not()), Set::all());
        assert!(digits.and(&digits.not()).is_empty());
        assert_eq!(digits.describe(), "`0` to `9` (10 characters)");
    }
}
