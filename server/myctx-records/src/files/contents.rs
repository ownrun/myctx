//! Add stored contents as a new file or as a new version of one.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::ServiceError;
use myctx_database::access::sharing::{CannotSee, cannot_see};
use myctx_database::tx::UserTx;
use myctx_database::{RowTimestamp, RowValidated, from_sqlx};
use myctx_sealing::Keys;
use myctx_types::{
    RecordPrefix, RecordText, RecordUuid, Sha256Hex, SpaceName, UploadFilename, VersionUuid,
};
use sqlx::Row;

use crate::files::place::{UploadPlace, current_file, file_to_replace, require_document};
use crate::texts::{stored_text, text};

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
    /// Not used for a new version, which keeps the description of the file.
    pub description: RecordText,
    pub mime_type: String,
}

/// Add contents as a new file or as a new version of one, if the caller may. `version` is the ID that the version
/// gets. The same transaction must have recorded the contents before, because it locks them before any record.
pub async fn add_contents(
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
pub struct PublishedUpload<'a> {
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
pub async fn uploaded_file(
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
