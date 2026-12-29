//! Documents that come from another system, each under the key that it has there, with their files.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_access::approvals::read_approved;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowValidated, from_sqlx};
use myctx_types::{
    ExternalKey, IMPORTED_OCR_VERSION, LinkRelation, RecordPrefix, RecordUuid, SealedValue,
    Sha256Hex, ShortDescription, SpaceName, VersionUuid,
};
use sqlx::Row;
use sqlx::types::Uuid;

/// A document that has the key already.
pub struct SavedImport {
    pub id: RecordUuid,
    pub revision: i32,
    pub space: SpaceName,
    pub title: String,
    pub archived: bool,
    /// The person may change it.
    pub may_write: bool,
    /// The caller may change it now. An assistant may need an approval first.
    pub may_edit: bool,
    /// The start of the text, if it was asked for and the caller may read it.
    pub text: Option<String>,
}

/// Find the document with this key, also if it is archived or was moved to another space. This is safe, because only
/// the owner of a source can use its keys (`context.trg_records_source_key_guard`). `text_with` also opens the text.
pub async fn find_import(
    tx: &mut UserTx,
    external_key: &ExternalKey,
    text_with: Option<&Keys>,
) -> Result<Option<SavedImport>, ServiceError> {
    let row = sqlx::query(
        "SELECT
           r.id,
           r.revision,
           r.space,
           r.title,
           r.archived_at IS NOT NULL AS archived,
           context.my_record_access(r.id) >= 2 AS may_write,
           context.may_edit(r.id) AS may_edit,
           CASE WHEN $2 THEN left(t.body, 4096) END AS body,
           CASE WHEN $2 THEN t.sealed END AS sealed
         FROM context.records r LEFT JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.external_key = $1
         ORDER BY r.archived_at NULLS FIRST, r.updated_at DESC
         LIMIT 1",
    )
    .bind(external_key.as_str())
    .bind(text_with.is_some())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: RecordUuid = row.entity_uuid("id")?;
    let mut text = None;
    if let Some(keys) = text_with {
        text = keys.text(id, &row)?;
        if text.is_none() {
            text = read_approved(tx, id.into(), None)
                .await?
                .map(|record| record.open(|id, sealed| keys.open_text(id, sealed)))
                .transpose()?
                .map(|record| record.body);
        }
    }
    Ok(Some(SavedImport {
        id,
        revision: row.get("revision"),
        space: row.validated("space")?,
        title: row.get("title"),
        archived: row.get("archived"),
        may_write: row.get("may_write"),
        may_edit: row.get("may_edit"),
        text,
    }))
}

/// Refuse now what [`add_import`] would refuse later.
pub async fn check_may_import(tx: &mut UserTx, space: &SpaceName) -> Result<(), ServiceError> {
    sqlx::query("SELECT context.check_may_add('document', $1, false)")
        .bind(space.as_str())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Whether the caller may add the files of an imported document to the space where it is.
pub async fn may_add_files(tx: &mut UserTx, space: &SpaceName) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.may_add('file', $1, true)")
        .bind(space.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

pub struct NewImport<'a> {
    pub space: &'a SpaceName,
    pub prefix: &'a RecordPrefix,
    pub title: &'a str,
    pub body: &'a str,
    pub tags: &'a [String],
    pub starts_on: Option<Timestamp>,
    pub external_key: &'a ExternalKey,
}

/// Add a document that is not sensitive. `None` if another import was faster.
pub async fn add_import(
    tx: &mut UserTx,
    new: &NewImport<'_>,
) -> Result<Option<RecordUuid>, ServiceError> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT context.add_record('document', $1, $2, $3, $4, p_starts => $5, p_key => $6, p_prefix => $7)",
    )
    .bind(new.space.as_str())
    .bind(new.title)
    .bind(new.body)
    .bind(new.tags)
    .bind(new.starts_on.map(ToSqlx::to_sqlx))
    .bind(new.external_key.as_str())
    .bind(new.prefix.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    id.map(record_id).transpose()
}

fn record_id(id: Uuid) -> Result<RecordUuid, ServiceError> {
    RecordUuid::try_from(id).map_err(|err| ServiceError::Internal(err.into()))
}

/// A new state of an imported document. Its space, prefix and last day stay as they are.
pub struct ImportUpdate<'a> {
    pub id: RecordUuid,
    pub revision: i32,
    pub title: &'a str,
    pub body: &'a str,
    pub tags: &'a [String],
    pub starts_on: Option<Timestamp>,
}

/// Where the updated document is. Its files have to be sensitive too, if it is.
pub struct UpdatedImport {
    pub space: SpaceName,
    pub sensitive: bool,
}

/// Save a new state of an imported document. `None` if it was archived in the meantime.
pub async fn update_import(
    tx: &mut UserTx,
    new: &ImportUpdate<'_>,
    keys: &Keys,
) -> Result<Option<UpdatedImport>, ServiceError> {
    // If this changes before the save, the revision does not fit any more.
    let sensitive: Option<bool> = sqlx::query_scalar(
        "SELECT sensitive FROM context.records WHERE id = $1 AND archived_at IS NULL",
    )
    .bind(new.id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let Some(sensitive) = sensitive else {
        return Ok(None);
    };
    let (body, sealed) = keys.stored_text(new.id, sensitive, new.body)?;
    sqlx::query(
        "SELECT r.space, context.save_record(r.id, $6, $5, r.ends_on, $2, $3, $4, p_sealed => $7)
         FROM context.records r WHERE r.id = $1 AND r.archived_at IS NULL",
    )
    .bind(new.id.as_uuid())
    .bind(new.title)
    .bind(body)
    .bind(new.tags)
    .bind(new.starts_on.map(ToSqlx::to_sqlx))
    .bind(new.revision)
    .bind(sealed.as_ref().map(SealedValue::as_bytes))
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .map(|row| {
        Ok(UpdatedImport {
            space: row.validated("space")?,
            sensitive,
        })
    })
    .transpose()
}

pub struct ImportedFile<'a> {
    pub filename: &'a str,
    pub mime_type: &'a str,
    pub description: &'a str,
    /// Missing for a file that stays in the other system. The transaction must have recorded the contents before the
    /// document, as an upload does. Otherwise the two can wait for each other, because a saved document holds the
    /// counters of the quota.
    pub checksum: Option<&'a Sha256Hex>,
    /// Where the other system has it.
    pub external_uri: Option<&'a str>,
    /// What the other system read in the file. It belongs to the contents, so a file without them has none. Neither has
    /// a sensitive file, because PostgreSQL never gets its text.
    pub text: &'a str,
}

/// Attach a file to a document that this transaction has added or saved, so nobody else can change it until the end.
/// `None` if the document has a file with these contents.
pub async fn attach_import(
    tx: &mut UserTx,
    document: RecordUuid,
    sensitive: bool,
    file: &ImportedFile<'_>,
    keys: &Keys,
) -> Result<Option<RecordUuid>, ServiceError> {
    let id = RecordUuid::now_v7();
    let version = VersionUuid::now_v7();
    let checksum = file.checksum.map(Sha256Hex::as_str);
    let (description, sealed) = keys.stored_text(id, sensitive, file.description)?;
    let added = sqlx::query(
        "SELECT context.add_record('file', d.space, $2, $5, p_prefix => d.prefix, p_sensitive => $8, p_mime => $3,
                  p_checksum => $4, p_uri => $9, p_version => $10, p_attach_to => d.id, p_id => $6, p_sealed => $7)
         FROM context.records d WHERE d.id = $1 AND ($4::text IS NULL OR NOT context.has_contents(d.id, $4))",
    )
    .bind(document.as_uuid())
    .bind(file.filename)
    .bind(file.mime_type)
    .bind(checksum)
    .bind(description)
    .bind(id.as_uuid())
    .bind(sealed.as_ref().map(SealedValue::as_bytes))
    .bind(sensitive)
    .bind(file.external_uri)
    .bind(version.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if added.is_none() {
        return Ok(None);
    }
    if checksum.is_some() && !sensitive && !file.text.is_empty() {
        sqlx::query(
            "INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
             VALUES ($1,$2,$3,1,$4)",
        )
        .bind(version.as_uuid())
        .bind(id.as_uuid())
        .bind(IMPORTED_OCR_VERSION)
        .bind(file.text)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    }
    Ok(Some(id))
}

/// A link that the caller asked for together with an import.
#[derive(Debug, Clone)]
pub struct ImportLink {
    pub to_id: RecordUuid,
    pub relation: LinkRelation,
    pub note: ShortDescription,
}

impl ImportLink {
    pub fn from_parts(
        to_id: Option<RecordUuid>,
        relation: Option<LinkRelation>,
        note: Option<ShortDescription>,
    ) -> Result<Option<Self>, ServiceError> {
        let note = note.filter(|n| !n.as_str().is_empty());
        let Some(to_id) = to_id else {
            if relation.is_some() || note.is_some() {
                return Err(ServiceError::BadRequest(
                    "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                        .to_string(),
                ));
            }
            return Ok(None);
        };
        let relation = match relation {
            Some(relation) => relation,
            None => LinkRelation::try_new("related_to")?,
        };
        Ok(Some(Self {
            to_id,
            relation,
            note: note.unwrap_or_default(),
        }))
    }

    pub fn parse(
        to_id: Option<RecordUuid>,
        relation: Option<&str>,
        note: Option<&str>,
    ) -> Result<Option<Self>, ServiceError> {
        if to_id.is_none() {
            if relation.is_some() || note.is_some() {
                return Err(ServiceError::BadRequest(
                    "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                        .to_string(),
                ));
            }
            return Ok(None);
        }
        let relation = relation
            .filter(|r| !r.trim().is_empty())
            .map(LinkRelation::try_new)
            .transpose()?;
        let note = note.map(ShortDescription::try_new).transpose()?;
        Self::from_parts(to_id, relation, note)
    }

    /// Refuse now what [`Self::save`] would refuse later. `from` is missing for a document that is still to come.
    pub async fn check(
        &self,
        tx: &mut UserTx,
        from: Option<RecordUuid>,
    ) -> Result<(), ServiceError> {
        self.check_ends(from)?;
        let target: Option<i32> = sqlx::query_scalar("SELECT 1 FROM context.records WHERE id = $1")
            .bind(self.to_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(from_sqlx)?;
        target.map(|_exists| ()).ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::NotFound,
                "Link target document not found or not accessible.",
            )
        })
    }

    fn check_ends(&self, from: Option<RecordUuid>) -> Result<(), ServiceError> {
        if from == Some(self.to_id) {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Cannot link a document to itself.",
            ));
        }
        Ok(())
    }

    /// Whether this changed anything.
    pub async fn save(&self, tx: &mut UserTx, from: RecordUuid) -> Result<bool, ServiceError> {
        self.check_ends(Some(from))?;
        sqlx::query_scalar(
            "INSERT INTO context.record_links (from_id, to_id, relation, note)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note
             RETURNING old.note IS DISTINCT FROM new.note",
        )
        .bind(from.as_uuid())
        .bind(self.to_id.as_uuid())
        .bind(self.relation.as_str())
        .bind(self.note.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn import_links_validate_the_target_relation_and_note_together() -> anyhow::Result<()> {
        assert!(ImportLink::parse(None, None, None)?.is_none());
        let target = Some(RecordUuid::now_v7());
        let link = ImportLink::parse(target, Some("Evidence_For"), Some("  note "))?
            .context("missing link")?;
        assert_eq!(link.relation.as_str(), "evidence_for");
        assert_eq!(link.note.as_str(), "note");
        assert!(ImportLink::parse(target, Some("bad-dash"), None).is_err());
        assert!(ImportLink::parse(target, Some("1invalid"), None).is_err());
        assert!(ImportLink::parse(target, None, Some("bad\nnote")).is_err());
        assert!(ImportLink::parse(None, None, Some("orphan")).is_err());
        let defaults =
            ImportLink::parse(target, Some(" "), None)?.context("missing default link")?;
        assert_eq!(defaults.relation.as_str(), "related_to");
        assert_eq!(defaults.note.as_str(), "");
        Ok(())
    }
}
