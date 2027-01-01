//! How the queries of [`crate::endpoints`] are written. The server reads them with `Deserialize`.

use crate::access::{ActionsQuery, AgentApprovalsQuery, AgentRecordsQuery, CirclesListQuery};
use crate::records::{DocumentDetailQuery, RestoreFromTrashRequest};
use crate::search::{OverviewQuery, RecordsQuery};
use crate::transfers::{FileDownloadQuery, UploadFileQuery};

/// `None` stays out of the address.
type Values = Vec<(&'static str, Option<String>)>;

/// Each query names all of its fields here, so a new field that is not sent does not compile.
pub trait QueryValues {
    fn values(&self) -> Values;
}

/// Most queries mean the same by an empty text and by a missing one, so it stays out.
fn text(value: Option<impl ToString>) -> Option<String> {
    value
        .map(|value| value.to_string())
        .filter(|text| !text.is_empty())
}

fn flag(value: Option<bool>) -> Option<String> {
    value.map(|value| if value { "1" } else { "0" }.to_string())
}

impl QueryValues for () {
    fn values(&self) -> Values {
        Vec::new()
    }
}

impl QueryValues for OverviewQuery {
    fn values(&self) -> Values {
        let Self {
            space,
            prefix,
            tags,
        } = self;
        vec![
            ("space", text(space.as_ref())),
            ("prefix", text(prefix.as_ref())),
            ("tags", text(tags.as_ref())),
        ]
    }
}

impl QueryValues for RecordsQuery {
    fn values(&self) -> Values {
        let Self {
            query,
            kind,
            space,
            prefix,
            tags,
            archived,
            expiring_within_days,
            file_type,
            document_id,
            attached,
            sensitive,
            origin,
            connected_account_prefix,
            sort,
            shared_with,
            limit,
            cursor,
        } = self;
        vec![
            ("query", text(query.as_ref())),
            ("kind", text(*kind)),
            ("space", text(space.as_ref())),
            ("prefix", text(prefix.as_ref())),
            ("tags", text(tags.as_ref())),
            ("archived", text(*archived)),
            ("expiring_within_days", text(*expiring_within_days)),
            ("file_type", text(*file_type)),
            ("document_id", text(*document_id)),
            ("attached", flag(*attached)),
            ("sensitive", flag(*sensitive)),
            ("origin", text(*origin)),
            (
                "connected_account_prefix",
                text(connected_account_prefix.as_ref()),
            ),
            ("sort", text(*sort)),
            ("shared_with", text(shared_with.as_ref())),
            ("limit", text(*limit)),
            ("cursor", text(cursor.as_ref())),
        ]
    }
}

impl QueryValues for DocumentDetailQuery {
    fn values(&self) -> Values {
        let Self {
            version,
            text_of,
            text_offset,
            max_text_chars,
        } = self;
        vec![
            ("version", text(*version)),
            ("text_of", text(*text_of)),
            ("text_offset", text(*text_offset)),
            ("max_text_chars", text(*max_text_chars)),
        ]
    }
}

impl QueryValues for FileDownloadQuery {
    fn values(&self) -> Values {
        let Self { version, inline } = self;
        vec![("inline", flag(*inline)), ("version", text(*version))]
    }
}

impl QueryValues for UploadFileQuery {
    fn values(&self) -> Values {
        let Self {
            space,
            prefix,
            attach_to,
            sensitive,
            replace_file_id,
            expected_revision,
        } = self;
        vec![
            ("space", text(space.as_ref())),
            // An empty prefix is sent too. Without one, the server takes that of the document.
            ("prefix", prefix.as_ref().map(ToString::to_string)),
            ("attach_to", text(*attach_to)),
            ("sensitive", sensitive.then(|| "true".to_string())),
            ("replace_file_id", text(*replace_file_id)),
            ("expected_revision", text(*expected_revision)),
        ]
    }
}

impl QueryValues for RestoreFromTrashRequest {
    fn values(&self) -> Values {
        let Self { version_id } = self;
        vec![("version_id", text(version_id.as_ref()))]
    }
}

impl QueryValues for CirclesListQuery {
    fn values(&self) -> Values {
        let Self { include_archived } = self;
        vec![("include_archived", flag(*include_archived))]
    }
}

impl QueryValues for AgentRecordsQuery {
    fn values(&self) -> Values {
        let Self { q, offset, edit } = self;
        vec![
            ("q", Some(q.clone())),
            ("offset", Some(offset.to_string())),
            ("edit", Some(edit.to_string())),
        ]
    }
}

impl QueryValues for ActionsQuery {
    fn values(&self) -> Values {
        let Self {
            assistant,
            access_only,
            cursor,
        } = self;
        vec![
            ("assistant", text(assistant.as_ref())),
            ("access_only", flag(*access_only)),
            ("cursor", text(*cursor)),
        ]
    }
}

impl QueryValues for AgentApprovalsQuery {
    fn values(&self) -> Values {
        let Self { limit } = self;
        vec![("limit", text(*limit))]
    }
}
