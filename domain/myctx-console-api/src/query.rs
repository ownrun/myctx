//! How the queries of [`crate::endpoints`] are written. The server reads them with `Deserialize`.

use crate::access::{AgentApprovalsQuery, AgentRecordsQuery, CirclesListQuery, UnsharedFilesQuery};
use crate::records::{DocumentDetailQuery, VersionDetailQuery};
use crate::search::{DocumentsQuery, FilesQuery, OverviewQuery, PrefixesQuery, SharedRecordsQuery};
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

impl QueryValues for DocumentsQuery {
    fn values(&self) -> Values {
        let Self {
            q,
            kind,
            space,
            prefix,
            tag,
            tags,
            origin,
            source_prefix,
            expiring_days,
            include_archived,
            sort,
            limit,
            offset,
        } = self;
        vec![
            ("q", text(q.as_ref())),
            ("kind", text(*kind)),
            ("space", text(space.as_ref())),
            ("prefix", text(prefix.as_ref())),
            ("tag", text(tag.as_ref())),
            ("tags", text(tags.as_ref())),
            ("origin", text(*origin)),
            ("source_prefix", text(source_prefix.as_ref())),
            ("sort", text(*sort)),
            ("expiring_days", text(*expiring_days)),
            ("include_archived", flag(*include_archived)),
            ("limit", text(*limit)),
            ("offset", text(*offset)),
        ]
    }
}

impl QueryValues for DocumentDetailQuery {
    fn values(&self) -> Values {
        let Self {
            body_offset,
            max_body_chars,
            include_archived,
        } = self;
        vec![
            ("body_offset", text(*body_offset)),
            ("max_body_chars", text(*max_body_chars)),
            ("include_archived", flag(*include_archived)),
        ]
    }
}

impl QueryValues for VersionDetailQuery {
    fn values(&self) -> Values {
        let Self {
            body_offset,
            max_body_chars,
        } = self;
        vec![
            ("body_offset", text(*body_offset)),
            ("max_body_chars", text(*max_body_chars)),
        ]
    }
}

impl QueryValues for FilesQuery {
    fn values(&self) -> Values {
        let Self {
            q,
            kind,
            space,
            prefix,
            attached,
            document,
            sensitive,
            archived,
            before,
            limit,
        } = self;
        vec![
            ("q", text(q.as_ref())),
            ("kind", text(*kind)),
            ("space", text(space.as_ref())),
            ("prefix", text(prefix.as_ref())),
            ("before", text(before.as_ref())),
            ("attached", flag(*attached)),
            ("sensitive", flag(*sensitive)),
            ("archived", flag(*archived)),
            ("document", text(*document)),
            ("limit", text(*limit)),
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

impl QueryValues for SharedRecordsQuery {
    fn values(&self) -> Values {
        let Self {
            with,
            limit,
            offset,
        } = self;
        vec![
            ("with", text(with.as_ref())),
            ("limit", text(*limit)),
            ("offset", text(*offset)),
        ]
    }
}

impl QueryValues for PrefixesQuery {
    fn values(&self) -> Values {
        let Self { space } = self;
        vec![("space", text(space.as_ref()))]
    }
}

impl QueryValues for UnsharedFilesQuery {
    fn values(&self) -> Values {
        let Self { member, circle } = self;
        vec![
            ("member", text(member.as_ref())),
            ("circle", text(circle.as_ref())),
        ]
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

impl QueryValues for AgentApprovalsQuery {
    fn values(&self) -> Values {
        let Self { limit } = self;
        vec![("limit", text(*limit))]
    }
}
