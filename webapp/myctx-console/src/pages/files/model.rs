use myctx_console_api::search::{ArchivedFilter, RecordsQuery};
use myctx_types::{RecordKind, RecordPrefix, SpaceName};

use crate::routes::{ConsoleRoute, FileKindFilter, FileShow};
use crate::ui::format_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UploadTargetMode {
    Alone,
    Attach,
}

/// What the list of files shows, as in the address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilesFilter {
    pub kind: FileKindFilter,
    pub space: Option<SpaceName>,
    pub prefix: Option<RecordPrefix>,
    pub show: FileShow,
    pub query: Option<String>,
}

impl FilesFilter {
    pub fn from_route(route: ConsoleRoute) -> Self {
        match route {
            ConsoleRoute::Files {
                kind,
                space,
                prefix,
                show,
                query,
            } => Self {
                kind,
                space,
                prefix,
                show,
                query,
            },
            _ => Self::default(),
        }
    }

    pub fn into_route(self) -> ConsoleRoute {
        ConsoleRoute::Files {
            kind: self.kind,
            space: self.space,
            prefix: self.prefix,
            show: self.show,
            query: self.query,
        }
    }

    pub fn into_request(self, cursor: Option<String>) -> RecordsQuery {
        RecordsQuery {
            query: self.query,
            kind: Some(RecordKind::File),
            file_type: self.kind.0,
            space: self.space,
            prefix: self.prefix,
            attached: (self.show == FileShow::Unattached).then_some(false),
            sensitive: (self.show == FileShow::Sensitive).then_some(true),
            archived: (self.show == FileShow::Archived).then_some(ArchivedFilter::Only),
            cursor,
            ..RecordsQuery::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Validate a staged file's byte length against `max_blob_bytes` (0 means unspecified limit).
/// Returns an error message when invalid, or `None` when acceptable.
pub(super) fn validate_staged_file_size(size_bytes: u64, max_blob_bytes: u64) -> Option<String> {
    if size_bytes == 0 || (max_blob_bytes > 0 && size_bytes > max_blob_bytes) {
        if max_blob_bytes > 0 {
            Some(format!(
                "Choose a non-empty file up to {}.",
                format_bytes(max_blob_bytes)
            ))
        } else {
            Some("Choose a non-empty file within the upload limit.".to_string())
        }
    } else {
        None
    }
}
