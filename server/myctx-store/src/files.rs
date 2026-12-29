//! Files: records whose contents are in the file store.
use std::collections::HashMap;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::keys::sealed;
use myctx_core::tx::UserTx;
use myctx_core::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{
    AclRole, FILE_EXTRACTOR_VERSION, FileKind, FileStorageKind, PageNumber, RecordOrVersionUuid,
    RecordPrefix, RecordUuid, Sha256Hex, SpaceName, UploadFilename, VersionUuid,
};
use serde::Deserialize;
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::approvals::{ApprovedRecord, log_opened, open_approved_in_tx};
use crate::documents::archive::check_edit;
use crate::documents::shown_page;
use crate::sharing::check_assistant;
use crate::{access_role, check_access_each, check_access_once, is_sensitive};

/// A document or file by name, where the rest does not matter.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RecordName {
    pub id: RecordUuid,
    pub title: String,
    pub sensitive: bool,
}

/// A file with one of its versions.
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
    pub attached_to: Vec<RecordName>,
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

/// The columns of `FileRow` from the record `r` and its version `v`.
macro_rules! file_columns {
    () => {
        "r.id, r.space, r.prefix, coalesce(CASE WHEN v.replaced_at IS NOT NULL THEN v.title END, r.title) AS filename,
         r.tags, r.starts_on, r.ends_on, r.sensitive, r.revision, r.updated_at, r.archived_at,
         context.my_record_access(r.id) AS my_access,
         ARRAY(SELECT jsonb_build_object('id', d.id, 'title', d.title, 'sensitive', d.sensitive)
               FROM context.record_links l JOIN context.records d ON d.id = l.from_id
               WHERE l.to_id = r.id AND l.relation = 'attachment' AND d.archived_at IS NULL
               ORDER BY lower(d.title), d.id) AS attached_to,
         v.id AS version_id, v.version, v.replaced_at IS NULL AS is_current,
         CASE WHEN v.replaced_at IS NULL
           THEN (SELECT t.body FROM context.record_texts t WHERE t.record_id = r.id) ELSE v.body END AS description,
         v.mime_type, v.external_uri, v.size_bytes, v.checksum,
         context.person_name(v.created_by) AS created_by, v.created_at"
    };
}

/// A file in a list of files or of a document. A sensitive one has no description there, because nobody writes down who
/// saw it.
fn map_file(row: &PgRow) -> Result<FileRow, ServiceError> {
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
            .get::<Vec<Json<RecordName>>, _>("attached_to")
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
    pools: &DbPools,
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
    pools: &DbPools,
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
    pools: &DbPools,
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
    Ok(Some(FileRow {
        filename: approved.title.clone(),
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
        ", CASE WHEN v.replaced_at IS NULL
             THEN (SELECT t.sealed FROM context.record_texts t WHERE t.record_id = r.id) ELSE v.sealed END AS sealed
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

/// Load the files attached to a document, those attached last first, and whether there are more. Archived ones only if
/// the document is archived too, because then they went with it.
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
          WHERE a.from_id = $1 AND a.relation = 'attachment' AND (r.archived_at IS NULL
            OR EXISTS (SELECT FROM context.records d WHERE d.id = $1 AND d.archived_at IS NOT NULL))
          ORDER BY a.created_at DESC, a.to_id DESC LIMIT $2"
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

pub struct FileMatch {
    pub file: FileRow,
    pub page: Option<PageNumber>,
    pub excerpt: Option<String>,
}

pub struct FilePage {
    pub files: Vec<FileMatch>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileSearchError {
    #[error("`limit` must be between 1 and 50.")]
    PageSize,
    #[error("Invalid file type filter.")]
    FileType,
    #[error("File search is too long.")]
    QueryTooLong,
    #[error("Invalid file cursor.")]
    Cursor,
}

#[derive(Default)]
pub struct FileFilter {
    pub kind: Option<FileKind>,
    pub space: Option<String>,
    pub prefix: Option<RecordPrefix>,
    /// Only files on a document, or only files on none.
    pub attached: Option<bool>,
    /// Only files on this document.
    pub document: Option<RecordUuid>,
    pub sensitive: Option<bool>,
    /// Only archived files, or only the others.
    pub archived: bool,
}

pub struct FileSearch {
    query: Option<String>,
    filter: FileFilter,
    before: Option<(Timestamp, RecordUuid)>,
    limit: i64,
}

impl FileSearch {
    pub fn new(
        query: Option<String>,
        filter: FileFilter,
        cursor: Option<String>,
        limit: i64,
    ) -> Result<Self, FileSearchError> {
        if !(1..=50).contains(&limit) {
            return Err(FileSearchError::PageSize);
        }
        if query
            .as_ref()
            .is_some_and(|q| q.chars().count() > myctx_types::MAX_QUERY_CHARS)
        {
            return Err(FileSearchError::QueryTooLong);
        }
        let before = cursor
            .map(|s| {
                s.split_once(',')
                    .and_then(|(ts, id)| {
                        Some((
                            ts.parse::<Timestamp>().ok()?,
                            id.parse::<RecordUuid>().ok()?,
                        ))
                    })
                    .ok_or(FileSearchError::Cursor)
            })
            .transpose()?;
        Ok(Self {
            query,
            filter,
            before,
            limit,
        })
    }

    pub fn parse_kind(raw: Option<String>) -> Result<Option<FileKind>, FileSearchError> {
        raw.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| FileKind::parse_case_insensitive(s).ok_or(FileSearchError::FileType))
            .transpose()
    }
}

/// List files, those changed last first, or those that match a search.
pub async fn browse_files(
    pools: &DbPools,
    caller: &Caller,
    search: FileSearch,
) -> Result<FilePage, ServiceError> {
    browse_files_in_tx(&mut pools.begin_read_tx(caller).await?, search).await
}

pub async fn browse_files_in_tx(
    tx: &mut UserTx,
    search: FileSearch,
) -> Result<FilePage, ServiceError> {
    check_access_once(tx).await?;
    let (updated_at, id) = search.before.unzip();
    let query = search
        .query
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty());
    let mut rows = sqlx::query(concat!(
        "WITH hits AS MATERIALIZED (
            -- All of them, because the filters and the page come after.
            SELECT h.* FROM context.search_records(
              q => $1, p_space => $3, p_prefix => $4, p_kind => 'file', p_archived => $11, p_limit => NULL, p_sort => 'updated',
              p_extractor => $9) h
            WHERE $1::text IS NOT NULL
         )
         SELECT h.page, h.extractor, ",
        file_columns!(),
        " FROM context.records r
          LEFT JOIN hits h ON h.record_id = r.id
          LEFT JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
          WHERE r.kind = 'file' AND (r.archived_at IS NOT NULL) = $11 AND r.deleted_at IS NULL AND ($1::text IS NULL OR h.record_id IS NOT NULL)
            AND ($2::text IS NULL OR v.id IS NOT NULL AND $2 = CASE
                 WHEN lower(v.mime_type) = 'application/pdf' THEN 'pdf'
                 WHEN lower(v.mime_type) LIKE 'image/%' THEN 'image'
                 WHEN lower(v.mime_type) LIKE 'text/%' THEN 'text'
                 ELSE 'other' END)
            AND ($3::text IS NULL OR r.space = $3 OR EXISTS (
                 SELECT FROM context.record_circles c WHERE c.record_id = r.id AND c.circle = $3))
            AND ($4::text IS NULL OR lower(r.prefix) = lower($4) OR starts_with(lower(r.prefix), lower($4) || '/'))
            AND ($5::boolean IS NULL OR $5 = EXISTS (
                 SELECT FROM context.record_links a WHERE a.to_id = r.id AND a.relation = 'attachment'))
            AND ($10::uuid IS NULL OR EXISTS (
                 SELECT FROM context.record_links a WHERE a.from_id = $10 AND a.to_id = r.id AND a.relation = 'attachment'))
            AND ($12::boolean IS NULL OR r.sensitive = $12)
            AND ($6::timestamptz IS NULL OR (r.updated_at, r.id) < ($6, $7::uuid))
          ORDER BY r.updated_at DESC, r.id DESC LIMIT $8"
    ))
    .bind(query)
    .bind(search.filter.kind.map(FileKind::as_str))
    .bind(search.filter.space)
    .bind(search.filter.prefix.as_ref().map(RecordPrefix::as_str))
    .bind(search.filter.attached)
    .bind(updated_at.map(ToSqlx::to_sqlx))
    .bind(id.map(RecordUuid::into_uuid))
    .bind(search.limit + 1)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(search.filter.document.map(RecordUuid::into_uuid))
    .bind(search.filter.archived)
    .bind(search.filter.sensitive)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let more = rows.len() > search.limit as usize;
    rows.truncate(search.limit as usize);
    // Each excerpt reads one record, so checking the access to all of them would only cost time.
    // A list never shows a sensitive text.
    let matches: Vec<(uuid::Uuid, i32, i32)> = rows
        .iter()
        .filter(|row| !row.get::<bool, _>("sensitive"))
        .filter_map(|row| {
            Some((
                row.get("id"),
                row.get::<Option<_>, _>("extractor")?,
                row.get::<Option<_>, _>("page")?,
            ))
        })
        .collect();
    let mut excerpts: HashMap<uuid::Uuid, Option<String>> = if matches.is_empty() {
        HashMap::new()
    } else {
        check_access_each(tx).await?;
        sqlx::query_as(
            "SELECT (m->>0)::uuid, context.page_match((m->>0)::uuid, (m->>1)::integer, (m->>2)::integer, $2)
             FROM jsonb_array_elements($1) m",
        )
        .bind(Json(matches))
        .bind(query)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .collect()
    };
    let files = rows
        .iter()
        .map(|row| {
            Ok(FileMatch {
                file: map_file(row)?,
                page: shown_page(row.get("page"), row.get("extractor"))?,
                excerpt: excerpts.remove(&row.get::<uuid::Uuid, _>("id")).flatten(),
            })
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    let next_cursor = files
        .last()
        .filter(|_| more)
        .map(|hit| format!("{},{}", hit.file.updated_at, hit.file.id));
    Ok(FilePage { files, next_cursor })
}

/// People and circles that can see a document but not a file on it. Empty for a caller who may not share the file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CannotSee {
    pub members: Vec<myctx_types::Username>,
    pub circles: Vec<myctx_types::CircleName>,
}

/// Call it in the transaction that attaches the file, so that a saved file never ends in an error.
pub async fn cannot_see(
    tx: &mut UserTx,
    document: RecordUuid,
    file: RecordUuid,
) -> Result<CannotSee, ServiceError> {
    load_cannot_see(tx, document, Some(file), None).await
}

/// The same for an ordinary file that a link will add to this space, because the link itself cannot tell.
pub async fn cannot_see_new(
    tx: &mut UserTx,
    document: RecordUuid,
    space: &str,
) -> Result<CannotSee, ServiceError> {
    load_cannot_see(tx, document, None, Some(space)).await
}

async fn load_cannot_see(
    tx: &mut UserTx,
    document: RecordUuid,
    file: Option<RecordUuid>,
    space: Option<&str>,
) -> Result<CannotSee, ServiceError> {
    let row = sqlx::query(
        "WITH asks AS MATERIALIZED (
           SELECT CASE WHEN $2::uuid IS NULL THEN context.has_scope('sharing:write') AND context.my_level('file') >= 3
             ELSE context.may_share($2) END AS allowed
         ), shown AS MATERIALIZED (
           SELECT f.circle::text FROM context.record_circles f WHERE f.record_id = $2 UNION SELECT $3::text
         )
         SELECT ARRAY(
           SELECT u.username::text FROM context.record_members d JOIN context.user_directory u ON u.id = d.user_id
           WHERE d.record_id = $1 AND (SELECT allowed FROM asks) AND d.user_id <> context.acting_user_id()
             AND NOT EXISTS (SELECT FROM context.record_members f WHERE f.record_id = $2 AND f.user_id = d.user_id)
             AND NOT EXISTS (SELECT FROM shown f
                             JOIN context.circles c ON c.name = f.circle AND c.archived_at IS NULL
                             JOIN context.circle_members m ON m.circle = c.name
                             WHERE m.user_id = d.user_id)
           ORDER BY u.username) AS members,
         ARRAY(
           SELECT d.circle::text FROM context.record_circles d WHERE d.record_id = $1 AND (SELECT allowed FROM asks)
             AND NOT EXISTS (SELECT FROM shown f WHERE f.circle = d.circle)
             -- A circle that the caller is not in is not among their circles, but still counts.
             AND NOT EXISTS (SELECT FROM context.circles c WHERE c.name = d.circle AND c.archived_at IS NOT NULL)
           ORDER BY d.circle) AS circles",
    )
    .bind(document.as_uuid())
    .bind(file.map(RecordUuid::into_uuid))
    .bind(space)
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(CannotSee {
        members: row.validated_vec("members")?,
        circles: row.validated_vec("circles")?,
    })
}

/// Make an earlier version the current one, as a new version. A file keeps its name and description, but the ending
/// of the name follows the contents. Returns the new revision, or the same one if nothing changed.
pub async fn restore_version(
    pools: &DbPools,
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

pub(crate) async fn restore_version_in_tx(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: i32,
    version: i32,
) -> Result<i32, ServiceError> {
    // Not even an approval to edit allows this.
    if is_sensitive(tx, id).await? {
        check_assistant(tx, id, false).await?;
    }
    let record = check_edit(tx, id, expected_revision).await?;
    let earlier = sqlx::query(
        "SELECT version_id, mime_type FROM context.record_history
         WHERE record_id = $1 AND version = $2 AND replaced_at IS NOT NULL",
    )
    .bind(id.as_uuid())
    .bind(version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "There is no such earlier version."))?;
    let version_id: VersionUuid = earlier.entity_uuid("version_id")?;
    let name = earlier
        .get::<Option<&str>, _>("mime_type")
        .map(|mime| UploadFilename::for_contents(record.get("title"), mime))
        .transpose()?;
    sqlx::query_scalar("SELECT context.restore_version($1, $2, $3, $4)")
        .bind(id.as_uuid())
        .bind(expected_revision)
        .bind(version_id.as_uuid())
        .bind(name.as_ref().map(UploadFilename::as_str))
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}
