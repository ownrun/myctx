//! Add stored contents as a new file or as a new version of one, and find them again.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_sealing::Keys;
use myctx_types::{
    BlobPutResult, RecordPrefix, RecordText, RecordUuid, Sha256Hex, SpaceName, UploadFilename,
    VersionUuid,
};
use sqlx::Row;

use crate::access::approved_files::{FileLocation, find_approved_contents, read_approved_range};
use crate::access::sharing::{CannotSee, cannot_see};
use crate::db::DbPools;
use crate::records::files::place::{UploadPlace, current_file, file_to_replace, require_document};
use crate::records::texts::{stored_text, text};
use crate::tx::UserTx;
use crate::{Caller, RowTimestamp, RowValidated, ServiceError, from_sqlx};

/// A file after an upload.
#[derive(Debug, Clone)]
pub struct UploadedFileResult {
    pub file_id: RecordUuid,
    pub version_id: VersionUuid,
    /// Missing if an assistant replaced a file that it may not read.
    pub version: Option<i32>,
    pub revision: i32,
    /// The document that the upload attached it to.
    pub document_id: Option<RecordUuid>,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub sensitive: bool,
    pub filename: String,
    pub description: RecordText,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: Sha256Hex,
    pub created_by: String,
    pub created_at: Timestamp,
    /// Who sees the document but not the file.
    pub cannot_see: CannotSee,
}

/// Contents that are stored but not yet a file.
pub struct NewContents {
    pub place: UploadPlace,
    /// The title of a new file that has no other.
    pub filename: String,
    /// Empty for a new version, which keeps the description of the file.
    pub description: RecordText,
    pub mime_type: String,
}

/// Note where the bytes are that a store has just written. Do this before anything that locks or saves a record, or two
/// transactions can wait for each other. With several blobs, go in the order of their checksums.
pub(crate) async fn add_blob(tx: &mut UserTx, blob: &BlobPutResult) -> Result<(), ServiceError> {
    let size = i64::try_from(blob.size_bytes)
        .map_err(|_out_of_range| ServiceError::TooLarge("File is too large.".into()))?;
    sqlx::query("SELECT context.add_blob($1, $2, $3)")
        .bind(blob.sha256_hex.as_str())
        .bind(size)
        .bind(blob.blob_ref.to_uri())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Add contents as a new file or as a new version of one, if the caller may. `version` is the ID that the version
/// gets. The same transaction must have called [`add_blob`] before, because it locks the contents before any record.
pub(crate) async fn add_contents(
    tx: &mut UserTx,
    new: NewContents,
    version: VersionUuid,
    checksum: Sha256Hex,
    size_bytes: u64,
    keys: &Keys,
) -> Result<UploadedFileResult, ServiceError> {
    let NewContents {
        place,
        filename,
        description,
        mime_type,
    } = new;
    place.check_description(&description)?;
    let (version, saved_title) = match &place {
        UploadPlace::New {
            space,
            prefix,
            sensitive,
            attach_to,
            details,
        } => {
            if let Some(document) = attach_to {
                require_document(tx, *document, *sensitive).await?;
            }
            let title = place.file_name(&filename, &mime_type)?;
            // The encrypted text belongs to its record, so choose the ID here.
            let id = RecordUuid::now_v7();
            let body = stored_text(keys, id, *sensitive, description)?;
            sqlx::query(
                "SELECT context.add_record('file', coalesce($1, context.acting_user()), $2, $3, p_prefix => $4,
                   p_sensitive => $5, p_mime => $6, p_checksum => $7, p_version => $8, p_attach_to => $9,
                   p_id => $10, p_sealed => $11, p_tags => $12, p_starts => $13, p_ends => $14, p_aliases => $15)",
            )
            .bind(space.as_ref().map(SpaceName::as_str))
            .bind(&title)
            .bind(body.readable())
            .bind(prefix.as_str())
            .bind(sensitive)
            .bind(&mime_type)
            .bind(checksum.as_str())
            .bind(version.as_uuid())
            .bind(attach_to.map(RecordUuid::into_uuid))
            .bind(id.as_uuid())
            .bind(body.sealed_bytes())
            .bind(&details.tags)
            .bind(details.starts_on.map(ToSqlx::to_sqlx))
            .bind(details.ends_on.map(ToSqlx::to_sqlx))
            .bind(&details.search_aliases)
            .execute(&mut **tx)
            .await
            .map_err(from_sqlx)?;
            (version, title)
        }
        UploadPlace::Replace { version: replaced } => {
            let current = file_to_replace(tx, *replaced).await?;
            let name: String =
                sqlx::query_scalar("SELECT title FROM context.records WHERE id = $1")
                    .bind(current.id.as_uuid())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
            let name = UploadFilename::for_contents(&name, &mime_type)?;
            let revision: i32 = sqlx::query_scalar(
                "SELECT context.replace_file($1, $2, $3, $4, p_title => $5, p_version => $6)",
            )
            .bind(current.id.as_uuid())
            .bind(current.revision)
            .bind(&mime_type)
            .bind(checksum.as_str())
            .bind(name.as_str())
            .bind(version.as_uuid())
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
            // The file had the same contents and type before, so there is no new version.
            let version = if revision == current.revision {
                current.version
            } else {
                version
            };
            (version, name.into_inner())
        }
    };
    let upload = PublishedUpload {
        place: &place,
        filename: saved_title,
        mime_type,
        size_bytes,
        checksum,
        at: Timestamp::now(),
    };
    uploaded_file(tx, version, upload, keys).await
}

/// What the server knows about an upload without reading the file.
pub(crate) struct PublishedUpload<'a> {
    pub place: &'a UploadPlace,
    /// For a caller that cannot see the version.
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: Sha256Hex,
    pub at: Timestamp,
}

/// The file of an upload that has published this version. The title, description, time and person are those of the
/// version, because whoever has only an upload link must not read what somebody wrote later. If the caller cannot see the
/// version, such as an assistant that adds or replaces a sensitive file, they are those of the upload.
pub(crate) async fn uploaded_file(
    tx: &mut UserTx,
    version: VersionUuid,
    upload: PublishedUpload<'_>,
    keys: &Keys,
) -> Result<UploadedFileResult, ServiceError> {
    let PublishedUpload {
        place,
        filename,
        mime_type,
        size_bytes,
        checksum,
        at,
    } = upload;
    let file = current_file(tx, version.into_uuid()).await?;
    let row = sqlx::query(
        "SELECT r.space, r.prefix, r.sensitive, r.revision, v.version, coalesce(v.title, $3) AS title, v.body, v.sealed,
                coalesce(v.created_at, $4) AS saved_at,
                context.person_name(CASE WHEN v.id IS NULL THEN context.acting_user_id() ELSE v.created_by END) AS saved_by
         FROM context.records r LEFT JOIN context.record_versions v ON v.id = $2
         WHERE r.id = $1",
    )
    .bind(file.id.as_uuid())
    .bind(version.as_uuid())
    .bind(filename)
    .bind(at.to_sqlx())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let document_id = place.attach_to();
    let cannot_see = match document_id {
        Some(document) => cannot_see(tx, document, file.id).await?,
        None => CannotSee::default(),
    };
    Ok(UploadedFileResult {
        file_id: file.id,
        version_id: version,
        version: row.get("version"),
        revision: row.get("revision"),
        document_id,
        space: row.validated("space")?,
        prefix: row.validated("prefix")?,
        sensitive: row.get("sensitive"),
        filename: row.get("title"),
        description: text(keys, file.id, &row)?.unwrap_or_default(),
        mime_type,
        size_bytes,
        checksum,
        created_by: row.get("saved_by"),
        created_at: row.timestamp("saved_at"),
        cannot_see,
    })
}

/// Find where the contents of a version are, for a caller that can read it, an assistant also with an approval, which is
/// checked and logged each time. `None` means that the file is not visible or only links to another system.
pub async fn find_contents(
    pools: &DbPools,
    caller: &Caller,
    version: VersionUuid,
) -> Result<Option<FileLocation>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let found: Option<FileLocation> = sqlx::query_as(
        "SELECT b.sha256, b.size_bytes, b.uri, v.mime_type,
                CASE WHEN v.replaced_at IS NULL THEN r.title ELSE v.title END AS filename, false AS approved
         FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
         JOIN context.blobs b ON b.sha256 = v.checksum
         WHERE v.id = $1",
    )
    .bind(version.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    if found.is_some() || caller.scopes().agent_id().is_none() {
        return Ok(found);
    }
    // The read is logged.
    let mut tx = pools.begin_write_tx(caller).await?;
    let found = find_approved_contents(&mut tx, version).await?;
    tx.commit().await?;
    Ok(found)
}

/// Read `length` bytes after the first `skip`, and the size of all, of contents that the database holds. `approved` is
/// that of their [`FileLocation`]. `None` if they are not there any more.
pub async fn read_old_contents(
    pools: &DbPools,
    caller: &Caller,
    version: VersionUuid,
    approved: bool,
    skip: i32,
    length: i32,
) -> Result<Option<(i64, Vec<u8>)>, ServiceError> {
    if approved {
        // The read is logged.
        let mut tx = pools.begin_old_contents_write_tx(caller).await?;
        let found = read_approved_range(&mut tx, version, skip, length).await?;
        tx.commit().await?;
        return Ok(found);
    }
    let mut tx = pools.begin_old_contents_read_tx(caller).await?;
    let found = sqlx::query_as(
        "SELECT octet_length(b.data)::bigint, substring(b.data FROM $2 + 1 FOR $3)
         FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum
         WHERE f.id = $1 AND b.data IS NOT NULL",
    )
    .bind(version.as_uuid())
    .bind(skip)
    .bind(length)
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(found)
}
