//! Findings with the source lines they are about.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A range in one line of a file. Lines and columns start at 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub path: Arc<Path>,
    pub line: usize,
    pub column: usize,
    pub width: usize,
}

/// A part of the source that the linter does not understand. It never guesses.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{what}")]
pub struct Unreadable {
    pub what: String,
    pub place: Place,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// The rules accept different values.
    Differ,
    /// An SQL type has no Rust type of the same name.
    Missing,
    /// A text column does not say what it holds with a type.
    Unnamed,
    /// The linter cannot read a rule, so the pair is not checked.
    NotChecked,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: Kind,
    pub title: String,
    pub places: Vec<(Place, String)>,
    pub notes: Vec<String>,
}

/// Print findings like a compiler does, with the lines of the files.
pub struct Printer {
    sources: BTreeMap<PathBuf, String>,
    color: bool,
}

impl Printer {
    pub fn new(sources: BTreeMap<PathBuf, String>, color: bool) -> Self {
        Self { sources, color }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    pub fn print(&self, finding: &Finding) -> String {
        let label = match finding.kind {
            Kind::Differ => self.paint("1;31", "differ"),
            Kind::Missing => self.paint("1;31", "missing"),
            Kind::Unnamed => self.paint("1;33", "unnamed"),
            Kind::NotChecked => self.paint("1;33", "not checked"),
        };
        let mut out = format!("{label}: {}\n", self.paint("1", &finding.title));
        finding.places.iter().for_each(|(place, label)| {
            let line = self
                .sources
                .get(&*place.path)
                .and_then(|text| text.lines().nth(place.line - 1))
                .unwrap_or_default();
            let margin = place.line.to_string().len();
            let room = line.chars().count().saturating_sub(place.column - 1).max(1);
            let marks = "^".repeat(place.width.clamp(1, room));
            let arrow = self.paint("34", "-->");
            let bar = self.paint("34", "|");
            // Writing to a string cannot fail.
            let _written = write!(
                out,
                "{:margin$}{arrow} {}:{}:{}\n{:margin$} {bar}\n{} {bar} {line}\n{:margin$} {bar} {:indent$}{} {label}\n",
                "",
                place.path.display(),
                place.line,
                place.column,
                "",
                place.line,
                "",
                "",
                self.paint("31", &marks),
                indent = place.column - 1,
            );
        });
        finding.notes.iter().for_each(|note| {
            out.push_str("  = ");
            out.push_str(note);
            out.push('\n');
        });
        out
    }
}
