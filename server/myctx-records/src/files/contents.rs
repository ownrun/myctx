//! Add stored contents as a new file or as a new version of one.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_access::sharing::{CannotSee, cannot_see};
use myctx_caller::ServiceError;
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{
    RecordPrefix, RecordUuid, SealedValue, Sha256Hex, SpaceName, UploadFilename, VersionUuid,
};
use sqlx::Row;

use crate::files::place::{UploadPlace, current_file, file_to_replace, require_document};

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
    pub description: String,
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
    pub description: String,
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
    match &place {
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
            let title = match &details.title {
                Some(title) => {
                    UploadFilename::for_contents(title.as_str(), &mime_type)?.into_inner()
                }
                None => filename,
            };
            // The encrypted text belongs to its record, so choose the ID here.
            let id = RecordUuid::now_v7();
            let (body, sealed) = keys.stored_text(id, *sensitive, &description)?;
            sqlx::query(
                "SELECT context.add_record('file', coalesce($1, context.acting_user()), $2, $3, p_prefix => $4,
                   p_sensitive => $5, p_mime => $6, p_checksum => $7, p_version => $8, p_attach_to => $9,
                   p_id => $10, p_sealed => $11, p_tags => $12, p_starts => $13, p_ends => $14, p_aliases => $15)",
            )
            .bind(space.as_ref().map(SpaceName::as_str))
            .bind(title)
            .bind(body)
            .bind(prefix.as_str())
            .bind(sensitive)
            .bind(&mime_type)
            .bind(checksum.as_str())
            .bind(version.as_uuid())
            .bind(attach_to.map(RecordUuid::into_uuid))
            .bind(id.as_uuid())
            .bind(sealed.as_ref().map(SealedValue::as_bytes))
            .bind(&details.tags)
            .bind(details.starts_on.map(ToSqlx::to_sqlx))
            .bind(details.ends_on.map(ToSqlx::to_sqlx))
            .bind(&details.search_aliases)
            .execute(&mut **tx)
            .await
            .map_err(from_sqlx)?;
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
            sqlx::query(
                "SELECT context.replace_file($1, $2, $3, $4, p_title => $5, p_version => $6)",
            )
            .bind(current.id.as_uuid())
            .bind(current.revision)
            .bind(&mime_type)
            .bind(checksum.as_str())
            .bind(name.as_str())
            .bind(version.as_uuid())
            .execute(&mut **tx)
            .await
            .map_err(from_sqlx)?;
        }
    }
    uploaded_file(tx, version, &place, mime_type, size_bytes, checksum, keys).await
}

/// The file of an upload that has published this version. If the file had the same contents and type before, there is no
/// new version, and its current one has them. The title and description are those of the version, because whoever has only
/// an upload link must not read what somebody wrote later. An assistant with an approval, or one that adds a
/// sensitive file, may not read all of it.
pub async fn uploaded_file(
    tx: &mut UserTx,
    version: VersionUuid,
    place: &UploadPlace,
    mime_type: String,
    size_bytes: u64,
    checksum: Sha256Hex,
    keys: &Keys,
) -> Result<UploadedFileResult, ServiceError> {
    let (file, version) = match (current_file(tx, version.into_uuid()).await, place) {
        (Err(ServiceError::NotFound(_)), UploadPlace::Replace { version: replaced }) => {
            let file = current_file(tx, replaced.into_uuid()).await?;
            let version = file.version;
            (file, version)
        }
        (file, _) => (file?, version),
    };
    let row = sqlx::query(
        "SELECT r.space, r.prefix, r.sensitive, r.revision, v.version, coalesce(v.title, r.title) AS title, v.body, v.sealed,
                coalesce(v.created_at, r.updated_at) AS saved_at,
                context.person_name(coalesce(v.created_by, r.updated_by)) AS saved_by
         FROM context.records r LEFT JOIN context.record_versions v ON v.id = $2
         WHERE r.id = $1",
    )
    .bind(file.id.as_uuid())
    .bind(version.as_uuid())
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
        description: keys.text(file.id, &row)?.unwrap_or_default(),
        mime_type,
        size_bytes,
        checksum,
        created_by: row.get("saved_by"),
        created_at: row.timestamp("saved_at"),
        cannot_see,
    })
}
