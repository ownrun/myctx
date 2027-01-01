use myctx_console_api::records::{
    AttachedToView, ContentDocumentVersionsResponse, ContentFileView, ContentVersionSummary,
    OverdueTrashView, TrashEntryView, TrashResponse, VersionContentsView,
};
use myctx_database::access::readers::VersionReaders;
use myctx_database::records::documents::history;
use myctx_database::records::files::{AttachedTo, FileRow};
use myctx_database::records::trash;
use myctx_types::FileStorageKind;

use crate::transfers::preview::classify_preview_kind;

pub fn history_view(
    row: history::DocumentHistory,
    mut readers: VersionReaders,
) -> ContentDocumentVersionsResponse {
    ContentDocumentVersionsResponse {
        record_id: row.document_id,
        current_version: row.current_version,
        revision: row.revision,
        hidden_earlier_versions: row.hidden_earlier_versions,
        who_can_open: readers.who_can_open,
        versions: row
            .versions
            .into_iter()
            .map(|row| {
                let new_readers = readers.new_readers.remove(&row.version);
                version_summary(row, new_readers)
            })
            .collect(),
    }
}

fn version_contents(row: history::VersionContents) -> VersionContentsView {
    let mime_type = row.mime_type.unwrap_or_default();
    let downloadable = row.checksum.is_some();
    VersionContentsView {
        size_bytes: row.size_bytes.and_then(|size| u64::try_from(size).ok()),
        external_uri: row.external_uri,
        downloadable,
        preview_kind: classify_preview_kind(downloadable, &mime_type),
        mime_type,
    }
}

fn version_summary(
    row: history::VersionSummary,
    new_readers: Option<String>,
) -> ContentVersionSummary {
    ContentVersionSummary {
        version_id: row.version_id,
        version: row.version,
        changed_at: row.changed_at,
        changed_by: row.changed_by,
        actor_app: row.actor_app,
        change_reason: row.change_reason,
        changed_fields: row.changed_fields,
        title: row.title,
        tags: row.tags,
        starts_on: row.starts_on,
        ends_on: row.ends_on,
        body_chars: row.body_chars,
        contents: row.contents.map(version_contents),
        new_readers,
    }
}

pub fn trash_view(
    (entries, overdue): (Vec<trash::TrashEntry>, trash::OverdueTrash),
) -> TrashResponse {
    TrashResponse {
        entries: entries
            .into_iter()
            .map(|entry| TrashEntryView {
                id: entry.record_id,
                version_id: entry.version_id,
                version: entry.version,
                kind: entry.kind,
                title: entry.title,
                space: entry.space,
                prefix: entry.prefix,
                deleted_at: entry.deleted_at,
                deleted_by: entry.deleted_by,
                purge_at: entry.purge_at,
                other_owners: entry.other_owners,
            })
            .collect(),
        overdue: OverdueTrashView {
            records: overdue.records,
            versions: overdue.versions,
            since: overdue.since,
        },
    }
}

/// `None` for a file that the reader can only find.
pub(crate) fn file_view(f: FileRow) -> Option<ContentFileView> {
    let contents = f.contents?;
    let downloadable = contents.storage() == FileStorageKind::Blob;
    Some(ContentFileView {
        id: f.id,
        version_id: contents.version_id,
        version: contents.version,
        revision: f.revision,
        sensitive: f.sensitive,
        my_access: f.my_access,
        filename: f.filename,
        size_bytes: contents.size_bytes(),
        downloadable,
        preview_kind: classify_preview_kind(downloadable, &contents.mime_type),
        description: contents
            .description
            .map(|text| text.as_ref().expose().to_owned())
            .unwrap_or_default(),
        mime_type: contents.mime_type,
        external_uri: contents.external_uri,
        created_at: contents.created_at,
        archived_at: f.archived_at,
    })
}

pub(crate) fn attached_to_view(document: AttachedTo) -> AttachedToView {
    AttachedToView {
        id: document.id,
        title: document.title,
        archived_at: document.archived_at,
        my_access: document.my_access,
    }
}
