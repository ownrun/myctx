//! Files: records whose contents are in the file store.

pub mod contents;
pub mod place;
pub mod text;

use jiff::Timestamp;
use myctx_access::approvals::{ApprovedRecord, log_opened};
use myctx_access::rights::check_assistant;
use myctx_access::sharing::RecordName;
use myctx_access::{access_role, is_sensitive};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::keys::sealed;
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{
    AclRole, FileStorageKind, RecordOrVersionUuid, RecordPrefix, RecordUuid, Sha256Hex, SpaceName,
    VersionUuid,
};
use serde::Deserialize;
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::Records;
use crate::approved::open_approved_in_tx;
use crate::documents::archive::check_edit;

/// A document that a file is on.
#[derive(Debug, Clone, Deserialize)]
pub struct AttachedTo {
    pub id: RecordUuid,
    pub title: String,
    pub archived_at: Option<Timestamp>,
    pub my_access: AclRole,
}

/// A file as it was in one of its versions. One from the time when a version did not keep tags and dates has those of now.
#[derive(Debug, Clone)]
pub struct FileRow {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub filename: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub sensitive: bool,
    pub revision: i32,
    pub my_access: AclRole,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    /// The documents it is attached to, as far as the caller can see them.
    pub attached_to: Vec<AttachedTo>,
    /// Missing if the caller can only find the file.
    pub contents: Option<FileContents>,
}

#[derive(Debug, Clone)]
pub struct FileContents {
    pub version_id: VersionUuid,
    pub version: i32,
    pub is_current: bool,
    pub description: String,
    pub mime_type: String,
    /// A link to another system, such as `paperless:doc/142`.
    pub external_uri: Option<String>,
    size_bytes: Option<i64>,
    /// Missing for a link without stored contents.
    pub checksum: Option<Sha256Hex>,
    pub created_by: String,
    pub created_at: Timestamp,
}

impl FileContents {
    pub fn storage(&self) -> FileStorageKind {
        match self.checksum {
            Some(_) => FileStorageKind::Blob,
            None => FileStorageKind::External,
        }
    }

    pub fn size_bytes(&self) -> Option<u64> {
        self.size_bytes.and_then(|size| u64::try_from(size).ok())
    }
}

impl From<ApprovedRecord> for FileContents {
    fn from(approved: ApprovedRecord) -> Self {
        Self {
            version_id: approved.version_id,
            version: approved.version,
            is_current: approved.replaced_at.is_none(),
            description: approved.body,
            mime_type: approved.mime_type.unwrap_or_default(),
            external_uri: approved.external_uri,
            size_bytes: approved.size_bytes,
            checksum: approved.checksum,
            created_by: approved.changed_by,
            created_at: approved.changed_at,
        }
    }
}

/// The columns of `FileRow` from the record `r` and its version `v`, for a query whose rows go to [`map_file`].
#[macro_export]
macro_rules! file_columns {
    () => {
        "r.id, r.space, r.prefix, coalesce(v.title, r.title) AS filename,
         coalesce(v.tags, r.tags) AS tags,
         CASE WHEN v.tags IS NULL THEN r.starts_on ELSE v.starts_on END AS starts_on,
         CASE WHEN v.tags IS NULL THEN r.ends_on ELSE v.ends_on END AS ends_on, r.sensitive, r.revision, r.updated_at, r.archived_at,
         context.my_record_access(r.id) AS my_access,
         ARRAY(SELECT jsonb_build_object('id', d.id, 'title', d.title, 'archived_at', d.archived_at,
                 'my_access', (ARRAY['read', 'write', 'owner'])[context.my_record_access(d.id)])
               FROM context.record_links l JOIN context.records d ON d.id = l.from_id
               WHERE l.to_id = r.id AND l.relation = 'attachment'
               ORDER BY lower(d.title), d.id) AS attached_to,
         v.id AS version_id, v.version, v.replaced_at IS NULL AS is_current,
         v.body AS description,
         v.mime_type, v.external_uri, v.size_bytes, v.checksum,
         context.person_name(v.created_by) AS created_by, v.created_at"
    };
}

/// A file in a list of files or of a document. A sensitive one has no description there, because nobody writes down who
/// saw it.
pub fn map_file(row: &PgRow) -> Result<FileRow, ServiceError> {
    let version_id: Option<VersionUuid> = row.opt_entity_uuid("version_id")?;
    Ok(FileRow {
        id: row.entity_uuid("id")?,
        space: row.validated("space")?,
        prefix: row.validated("prefix")?,
        filename: row.get("filename"),
        tags: row.get("tags"),
        starts_on: row.opt_timestamp("starts_on"),
        ends_on: row.opt_timestamp("ends_on"),
        sensitive: row.get("sensitive"),
        revision: row.get("revision"),
        my_access: access_role(row.get("my_access")),
        updated_at: row.timestamp("updated_at"),
        archived_at: row.opt_timestamp("archived_at"),
        attached_to: row
            .get::<Vec<Json<AttachedTo>>, _>("attached_to")
            .into_iter()
            .map(|Json(document)| document)
            .collect(),
        contents: version_id
            .map(|version_id| {
                Ok::<_, ServiceError>(FileContents {
                    version_id,
                    version: row.get("version"),
                    is_current: row.get("is_current"),
                    description: row.get("description"),
                    mime_type: row.get("mime_type"),
                    external_uri: row.get("external_uri"),
                    size_bytes: row.get("size_bytes"),
                    checksum: row.opt_validated("checksum")?,
                    created_by: row.get("created_by"),
                    created_at: row.timestamp("created_at"),
                })
            })
            .transpose()?,
    })
}

/// Load a file, also an archived one, by its own ID or by the ID of one of its versions. A version that is not there
/// is `None`, like a file.
pub async fn load_file(
    Records { pools }: &Records,
    caller: &Caller,
    id: RecordOrVersionUuid,
    version: Option<i32>,
) -> Result<Option<FileRow>, ServiceError> {
    load_file_in_tx(
        &mut pools.begin_read_tx(caller).await?,
        id,
        version,
        pools.keys(),
    )
    .await
}

/// Load a file with its contents for a person in the console. If they will be `shown` and the file is sensitive, write
/// down who opened it.
pub async fn open_file_contents(
    Records { pools }: &Records,
    caller: &Caller,
    id: RecordOrVersionUuid,
    version: Option<i32>,
    shown: impl FnOnce(&FileContents) -> bool,
) -> Result<Option<(FileRow, FileContents)>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let Some(mut file) = load_file_in_tx(&mut tx, id, version, pools.keys()).await? else {
        return Ok(None);
    };
    let Some(contents) = file.contents.take() else {
        return Ok(None);
    };
    if file.sensitive && shown(&contents) {
        log_opened(&mut tx, contents.version_id).await?;
    }
    tx.commit().await.map_err(from_sqlx)?;
    Ok(Some((file, contents)))
}

/// Read a file with an approval that is in force, and log it. `None` without one.
pub async fn open_approved_file(
    Records { pools }: &Records,
    caller: &Caller,
    id: RecordOrVersionUuid,
    version: Option<i32>,
) -> Result<Option<FileRow>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    // An assistant that can only find a file does not see which file an earlier version is of.
    let Some(approved) = open_approved_in_tx(&mut tx, id, version, pools.keys()).await? else {
        return Ok(None);
    };
    // For a document this ends in an error, so that the log does not say that somebody read it.
    let file = load_file_in_tx(&mut tx, approved.record_id.into(), None, pools.keys())
        .await?
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "File or version not found."))?;
    tx.commit().await.map_err(from_sqlx)?;
    // An old version of a file does not know its tags and dates.
    let (tags, starts_on, ends_on) = match approved.tags.clone() {
        Some(tags) => (tags, approved.starts_on, approved.ends_on),
        None => (file.tags, file.starts_on, file.ends_on),
    };
    Ok(Some(FileRow {
        filename: approved.title.clone(),
        tags,
        starts_on,
        ends_on,
        contents: Some(approved.into()),
        ..file
    }))
}

pub async fn load_file_in_tx(
    tx: &mut UserTx,
    id: RecordOrVersionUuid,
    version: Option<i32>,
    keys: &Keys,
) -> Result<Option<FileRow>, ServiceError> {
    let row = sqlx::query(concat!(
        "SELECT ",
        file_columns!(),
        ", v.sealed
          FROM context.records r
          LEFT JOIN context.record_versions v ON v.record_id = r.id AND v.purge_at IS NULL AND CASE
            WHEN $2::integer IS NOT NULL THEN v.version = $2
            WHEN r.id = $1 THEN v.replaced_at IS NULL
            ELSE v.id = $1 END
          WHERE r.id IN ($1, (SELECT record_id FROM context.record_versions WHERE id = $1 AND purge_at IS NULL)) AND r.kind = 'file'"
    ))
    .bind(id.as_uuid())
    .bind(version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let mut file = map_file(&row)?;
    if let (Some(contents), Some(sealed)) = (&mut file.contents, sealed(&row)?) {
        contents.description = keys.open_text(file.id, &sealed)?;
    }
    if version.is_some() && file.contents.is_none() && may_read(tx, file.id).await? {
        return Ok(None);
    }
    Ok(Some(file))
}

async fn may_read(tx: &mut UserTx, id: RecordUuid) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.may_read($1)")
        .bind(id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// Load the files attached to a document, those attached last first and archived ones at the end, and whether there are
/// more.
pub async fn load_document_files(
    tx: &mut UserTx,
    document_id: RecordUuid,
) -> Result<(Vec<FileRow>, bool), ServiceError> {
    const MAX_DETAIL_FILES: usize = 50;
    let mut files = sqlx::query(concat!(
        "SELECT ",
        file_columns!(),
        " FROM context.record_links a JOIN context.records r ON r.id = a.to_id
          LEFT JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
          WHERE a.from_id = $1 AND a.relation = 'attachment'
          ORDER BY r.archived_at IS NOT NULL, a.created_at DESC, a.to_id DESC LIMIT $2"
    ))
    .bind(document_id.as_uuid())
    .bind(MAX_DETAIL_FILES as i64 + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .iter()
    .map(map_file)
    .collect::<Result<Vec<_>, _>>()?;
    let has_more = files.len() > MAX_DETAIL_FILES;
    files.truncate(MAX_DETAIL_FILES);
    Ok((files, has_more))
}

/// A file on a document.
#[derive(Debug, Clone)]
pub struct AttachedRecord {
    pub record: RecordName,
    pub revision: i32,
    pub archived_at: Option<Timestamp>,
    /// The titles of the other documents it is attached to, as far as the caller can see them.
    pub also_on: Vec<String>,
    /// The other people and the circles that it is shared with.
    pub shared_with: Vec<String>,
}

/// The files on a document that the caller owns. The console offers to change them too.
pub async fn own_attached(
    Records { pools }: &Records,
    caller: &Caller,
    document: RecordUuid,
) -> Result<Vec<AttachedRecord>, ServiceError> {
    own_attached_in_tx(&mut pools.begin_read_tx(caller).await?, &[document]).await
}

/// The files on any of the documents that the caller owns.
pub(crate) async fn own_attached_in_tx(
    tx: &mut UserTx,
    documents: &[RecordUuid],
) -> Result<Vec<AttachedRecord>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.title, r.sensitive, r.revision, r.archived_at,
                ARRAY(SELECT d.title::text FROM context.record_links o JOIN context.records d ON d.id = o.from_id
                      WHERE o.to_id = r.id AND o.relation = 'attachment' AND d.id <> ALL($1)
                      ORDER BY lower(d.title), d.id) AS also_on,
                ARRAY(SELECT u.username::text FROM context.record_members m
                      JOIN context.user_directory u ON u.id = m.user_id
                      WHERE m.record_id = r.id AND m.user_id <> context.acting_user_id() ORDER BY 1)
                || ARRAY(SELECT c.circle::text FROM context.record_circles c
                         WHERE c.record_id = r.id ORDER BY 1) AS shared_with
         FROM context.records r
         WHERE context.my_record_access(r.id) = 3 AND r.id IN (
           SELECT l.to_id FROM context.record_links l
           WHERE l.from_id = ANY($1) AND l.relation = 'attachment')
         ORDER BY lower(r.title), r.id",
    )
    .bind(to_raw_uuids(documents))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        Ok(AttachedRecord {
            record: RecordName {
                id: row.entity_uuid("id")?,
                title: row.get("title"),
                sensitive: row.get("sensitive"),
            },
            revision: row.get("revision"),
            archived_at: row.opt_timestamp("archived_at"),
            also_on: row.get("also_on"),
            shared_with: row.get("shared_with"),
        })
    })
    .collect()
}

/// Go back to an earlier version by adding a new one like it: title, text, tags, dates and the contents of a file.
/// Returns the new revision, or the same one if nothing changed.
pub async fn restore_version(
    Records { pools }: &Records,
    caller: &Caller,
    id: RecordUuid,
    expected_revision: i32,
    version: i32,
) -> Result<i32, ServiceError> {
    let mut tx = pools.begin_file_write_tx(caller).await?;
    let revision = restore_version_in_tx(&mut tx, id, expected_revision, version).await?;
    tx.commit().await.map_err(from_sqlx)?;
    if revision != expected_revision {
        pools.wake_file_indexing();
    }
    Ok(revision)
}

pub async fn restore_version_in_tx(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: i32,
    version: i32,
) -> Result<i32, ServiceError> {
    // Not even an approval to edit allows this.
    if is_sensitive(tx, id).await? {
        check_assistant(tx, id, false).await?;
    }
    check_edit(tx, id, expected_revision).await?;
    let version_id: VersionUuid =
        sqlx::query("SELECT version_id FROM context.earlier_version($1, $2)")
            .bind(id.as_uuid())
            .bind(version)
            .fetch_optional(&mut **tx)
            .await
            .map_err(from_sqlx)?
            .ok_or_else(|| {
                ServiceError::tool(ErrorCode::NotFound, "There is no such earlier version.")
            })?
            .entity_uuid("version_id")?;
    sqlx::query_scalar("SELECT context.restore_version($1, $2, $3)")
        .bind(id.as_uuid())
        .bind(expected_revision)
        .bind(version_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}
