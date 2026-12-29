use nutype::nutype;
use serde::{Deserialize, Serialize};

/// Longest search text that MCP and the console accept, in characters.
pub const MAX_QUERY_CHARS: usize = 500;

/// Shared file page format for local extraction and imported OCR.
pub const FILE_EXTRACTOR_VERSION: i32 = 1;
/// Unpaginated fallback, retired by the first real PDF page in PostgreSQL.
pub const IMPORTED_OCR_VERSION: i32 = 2;

/// Page of a file with extracted text. The server reads no more pages than this.
#[nutype(
    validate(greater_or_equal = 1, less_or_equal = 100),
    derive(
        Debug,
        Clone,
        Copy,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        TryFrom,
        Serialize,
        Deserialize,
    )
)]
pub struct PageNumber(i32);

/// A piece of the preview of a search hit. The matches are the highlighted ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetSegment {
    pub text: String,
    pub highlight: bool,
}
