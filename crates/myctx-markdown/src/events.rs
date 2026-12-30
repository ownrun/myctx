use pulldown_cmark::{OffsetIter, Options, Parser};

const OPTIONS: Options = Options::ENABLE_TABLES.union(Options::ENABLE_STRIKETHROUGH);

/// What the parser finds in a text. It is read twice, first for its bare web addresses and then for its parts, and both
/// must find the same.
pub(crate) fn events(text: &str) -> OffsetIter<'_> {
    Parser::new_ext(text, OPTIONS).into_offset_iter()
}
