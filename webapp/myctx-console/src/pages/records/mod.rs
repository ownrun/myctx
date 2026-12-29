use std::collections::HashSet;

use myctx_console_api::search::ContentDocumentSummary;

pub mod attachments;
pub(crate) mod change;
pub mod history;
pub mod list;
pub mod page;
pub mod relations;
pub(crate) mod sensitive;
pub mod trash;

/// Add the next page of a list. A change in between can bring a record that is there already.
pub(crate) fn append_new(all: &mut Vec<ContentDocumentSummary>, next: Vec<ContentDocumentSummary>) {
    let mut known: HashSet<_> = all.iter().map(|record| record.id).collect();
    all.extend(next.into_iter().filter(|record| known.insert(record.id)));
}
