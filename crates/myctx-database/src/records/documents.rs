//! Open a document, also an earlier version of it. What changes a record is in the modules below.
pub mod archive;
pub mod edits;
pub mod history;
pub mod links;
pub mod save;

use std::ops::Range;

use jiff::Timestamp;
use myctx_sealing::Keys;
use myctx_types::{
    AclRole, ExpectedRevision, RecordKind, RecordPrefix, RecordText, RecordUuid, SpaceName,
    VersionUuid,
};
use serde::Serialize;
use sqlx::Row;

use self::links::{DocumentLinkDetailRow, load_document_links_by_dir};
use self::save::{RecordPatch, patch_record_in_tx};
use crate::access::approvals::{ApprovedRecord, log_opened, read_approved};
use crate::access::{
    DocumentCircleRow, DocumentMemberRow, MemberOrder, access_role, load_document_acl_rows,
};
use crate::records::files::{FileRow, load_document_files, load_file_in_tx};
use crate::records::imports::{SavedMail, saved_mail};
use crate::records::texts::{StoredText, text_part};
use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError};
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

/// Lookup key for fetching a document.
#[derive(Debug, Clone)]
pub enum DocumentLookup {
    ById(RecordUuid),
    ByExternalKey { space: String, external_key: String },
}

/// Which record, and how much of it.
#[derive(Debug, Clone)]
pub struct GetDocumentParams {
    pub lookup: DocumentLookup,
    pub body_offset: i32,
    pub max_body_chars: i32,
    pub requested_version: Option<i32>,
    pub member_order: MemberOrder,
    pub include_links: bool,
}

/// What a version shows in a record.
#[derive(Debug)]
struct VersionToShow {
    text: TextPage,
    title: String,
    /// Missing in an old version of a file, which does not know its tags and dates.
    tags: Option<Vec<String>>,
    starts_on: Option<Timestamp>,
    ends_on: Option<Timestamp>,
}

/// One page of a text of a version.
#[derive(Debug, Clone)]
pub struct TextPage {
    pub version_id: VersionUuid,
    pub version: i32,
    /// Missing for an earlier version that was approved. The approval shows only this one.
    pub latest_version: Option<i32>,
    pub body: RecordText,
    pub body_total_chars: i32,
    /// Only of the current version. An approved read does not return them.
    pub search_aliases: Option<Vec<String>>,
    /// Only for a version that was asked for by its number.
    pub change: Option<VersionOrigin>,
}

impl TextPage {
    /// Show this page of `text`.
    pub fn show(&mut self, text: &RecordText, page: Range<usize>) {
        (self.body, self.body_total_chars) = text.page(page);
    }

    /// Where the next page starts, after this one that starts at `offset`.
    pub fn next_offset(&self, offset: i32) -> Option<i32> {
        let end = offset.saturating_add(self.body.as_ref().expose().chars().count() as i32);
        (end < self.body_total_chars).then_some(end)
    }
}

/// Who made a version, and why.
/// MCP tools return it as it is. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct VersionOrigin {
    pub changed_at: Timestamp,
    pub changed_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    /// Missing for an approved version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_fields: Option<Vec<String>>,
}

/// A document or file with all that belongs to it. Its text comes next to it, in [`FoundRecord`] or [`OpenedRecord`].
#[derive(Debug, Clone)]
pub struct DocumentDetailRecord {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub title: String,
    /// Holds the text until it moves into `FoundRecord::Open` or `OpenedRecord`.
    text: Option<TextPage>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub revision: i32,
    pub sensitive: bool,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub my_access: AclRole,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    pub outgoing_links: Vec<DocumentLinkDetailRow>,
    pub incoming_links: Vec<DocumentLinkDetailRow>,
    pub files: Vec<FileRow>,
    pub files_has_more: bool,
    /// The contents of a file, and what it is attached to.
    pub file: Option<FileRow>,
}

impl DocumentDetailRecord {
    fn into_found_record(mut self) -> FoundRecord {
        if let Some(text) = self.text.take() {
            return FoundRecord::Open { record: self, text };
        }
        // The assistant may have gained read access between the queries for the text and the file.
        if let Some(file) = &mut self.file {
            file.contents = None;
        }
        FoundRecord::NeedsApproval(self)
    }

    /// Show a version that the person approved, in place of a withheld text.
    fn show_approved(&mut self, approved: ApprovedRecord, page: Range<usize>, by_number: bool) {
        let is_current = approved.replaced_at.is_none();
        if let Some(file) = &mut self.file {
            file.contents = Some(approved.clone().into());
        }
        let mut text = TextPage {
            version_id: approved.version_id,
            version: approved.version,
            latest_version: is_current.then_some(approved.version),
            body: RecordText::default(),
            body_total_chars: 0,
            search_aliases: None,
            change: by_number.then_some(VersionOrigin {
                changed_at: approved.changed_at,
                changed_by: approved.changed_by,
                actor_app: approved.actor_app,
                change_reason: approved.change_reason,
                changed_fields: None,
            }),
        };
        text.show(&approved.body, page);
        self.show(VersionToShow {
            text,
            title: approved.title,
            tags: approved.tags,
            starts_on: approved.starts_on,
            ends_on: approved.ends_on,
        });
    }

    fn show(&mut self, version: VersionToShow) {
        self.title = version.title;
        if let Some(tags) = version.tags {
            self.tags = tags;
            self.starts_on = version.starts_on;
            self.ends_on = version.ends_on;
            self.days_left = version.ends_on.map(|end| {
                (end.as_second() - Timestamp::now().as_second()).div_euclid(86_400) as i32
            });
        }
        if let Some(change) = &version.text.change {
            self.updated_by.clone_from(&change.changed_by);
            self.updated_at = change.changed_at;
        }
        self.text = Some(version.text);
    }
}

/// Load one version of a document or file.
async fn load_document_version(
    tx: &mut UserTx,
    document_id: RecordUuid,
    version: i32,
    latest_version: Option<i32>,
    body_offset: i32,
    max_body_chars: i32,
    keys: &Keys,
) -> Result<Option<VersionToShow>, ServiceError> {
    let row = sqlx::query(
        "SELECT
           version_id, version, changed_at, changed_by, actor_app, change_reason,
           COALESCE(changed_fields, '{}') AS changed_fields,
           title,
           substring(body FROM ($3::integer + 1) FOR $4::integer) AS body,
           char_length(body)::integer AS body_total_chars, sealed,
           tags, starts_on, ends_on
         FROM context.record_history
         WHERE record_id = $1::uuid AND version = $2::integer",
    )
    .bind(document_id.as_uuid())
    .bind(version)
    .bind(body_offset)
    .bind(max_body_chars)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    row.map(|r| {
        let (body, body_total_chars) =
            text_part(keys, document_id, &r, body_offset, max_body_chars)?;
        Ok(VersionToShow {
            text: TextPage {
                version_id: r.entity_uuid("version_id")?,
                version: r.get("version"),
                latest_version,
                body,
                body_total_chars,
                search_aliases: None,
                change: Some(VersionOrigin {
                    changed_at: r.timestamp("changed_at"),
                    changed_by: r.get("changed_by"),
                    actor_app: r.get("actor_app"),
                    change_reason: r.get("change_reason"),
                    changed_fields: Some(r.get("changed_fields")),
                }),
            },
            title: r.get("title"),
            tags: r.get("tags"),
            starts_on: r.opt_timestamp("starts_on"),
            ends_on: r.opt_timestamp("ends_on"),
        })
    })
    .transpose()
}

/// A record that an assistant found.
#[derive(Debug)]
pub enum FoundRecord {
    Open {
        record: DocumentDetailRecord,
        text: TextPage,
    },
    /// The text is missing, and so are the contents of a file, until the person approves it.
    NeedsApproval(DocumentDetailRecord),
    /// Only for a call that needs a file.
    IsDocument,
}

/// Open a record for an assistant. If it may not read the text, this uses an approval that is in force, and logs the
/// read. With `needs_file`, a document does not open.
pub async fn open_for_assistant(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    params: GetDocumentParams,
    needs_file: bool,
) -> Result<FoundRecord, ServiceError> {
    let version = params.requested_version;
    let start = params.body_offset.max(0) as usize;
    let page = start..start + params.max_body_chars.max(0) as usize;
    let keys_to_read = keys.clone();
    let mut record = pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move { get_document_detail_in_tx(tx, params, &keys_to_read).await })
        })
        .await?;
    // First, because a wrong call must not count as a read.
    if needs_file && record.kind == RecordKind::Document {
        return Ok(FoundRecord::IsDocument);
    }
    if record.text.is_none() {
        let caller = caller.with_reason("Read an approved record");
        let mut tx = pools.begin_write_tx(&caller).await?;
        let approved = read_approved(&mut tx, record.id, version)
            .await?
            .map(|approved| {
                approved.open(|id, sealed| {
                    StoredText::sealed(sealed)?.open(|sealed| keys.open_text(id, sealed))
                })
            })
            .transpose()?;
        tx.commit().await?;
        if let Some(approved) = approved {
            record.show_approved(approved, page, version.is_some());
        }
    }
    Ok(record.into_found_record())
}

async fn get_document_detail_in_tx(
    tx: &mut UserTx,
    params: GetDocumentParams,
    keys: &Keys,
) -> Result<DocumentDetailRecord, ServiceError> {
    macro_rules! document_select {
        ($offset_param:literal, $len_param:literal, $where:literal) => {
            concat!(
                "SELECT
                   r.id, r.kind, r.space, r.prefix, r.title,
                   substring(t.body FROM ($",
                $offset_param,
                "::integer + 1) FOR $",
                $len_param,
                "::integer) AS body,
                   char_length(t.body)::integer AS body_total_chars, t.sealed, t.search_aliases,
                   r.tags, context.record_key(r.id, r.space, r.external_key) AS external_key,
                   r.starts_on, r.ends_on,
                   CASE WHEN r.ends_on IS NOT NULL
                     THEN FLOOR(EXTRACT(EPOCH FROM (r.ends_on - now())) / 86400)::integer
                     ELSE NULL
                   END AS days_left,
                   v.id AS version_id, v.version, r.revision, r.sensitive, r.archived_at,
                   context.person_name(r.created_by) AS created_by,
                   context.person_name(r.updated_by) AS updated_by, r.created_at, r.updated_at,
                   context.my_record_access(r.id) AS my_access_level
                 FROM context.records r
                 LEFT JOIN context.record_texts t ON t.record_id = r.id
                 LEFT JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
                 WHERE ",
                $where
            )
        };
    }

    let row = match params.lookup {
        DocumentLookup::ById(id) => sqlx::query(document_select!("2", "3", "r.id = $1::uuid"))
            .bind(id.as_uuid())
            .bind(params.body_offset)
            .bind(params.max_body_chars)
            .fetch_optional(&mut **tx)
            .await
            .map_err(from_sqlx)?,
        DocumentLookup::ByExternalKey {
            space,
            external_key,
        } => sqlx::query(document_select!(
            "3",
            "4",
            "r.id = (SELECT f.record_id FROM context.find_record_by_key($1, $2) f)"
        ))
        .bind(space)
        .bind(external_key)
        .bind(params.body_offset)
        .bind(params.max_body_chars)
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?,
    }
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Document or file not found."))?;

    let document_id: RecordUuid = row.entity_uuid("id")?;
    let text = row
        .opt_entity_uuid("version_id")?
        .map(|version_id| {
            let (body, body_total_chars) = text_part(
                keys,
                document_id,
                &row,
                params.body_offset,
                params.max_body_chars,
            )?;
            Ok::<_, ServiceError>(TextPage {
                version_id,
                version: row.get("version"),
                latest_version: row.get("version"),
                body,
                body_total_chars,
                search_aliases: row.get("search_aliases"),
                change: None,
            })
        })
        .transpose()?;
    let my_access = access_role(row.get("my_access_level"));

    let (members, circles) = load_document_acl_rows(tx, document_id, params.member_order).await?;
    let (outgoing_links, incoming_links) = if params.include_links {
        load_document_links_by_dir(tx, document_id, false).await?
    } else {
        (Vec::new(), Vec::new())
    };

    let kind: RecordKind = row.validated("kind")?;
    // Another version may come between the two queries.
    let version = params
        .requested_version
        .or(text.as_ref().map(|text| text.version));
    let ((files, files_has_more), file) = match kind {
        RecordKind::Document => (load_document_files(tx, document_id).await?, None),
        RecordKind::File => (
            (Vec::new(), false),
            load_file_in_tx(tx, document_id.into(), version, keys).await?,
        ),
    };
    // If it was deleted between the two queries, its description must not pass for its contents.
    let gone = file.as_ref().is_none_or(|file| file.contents.is_none());
    if kind == RecordKind::File && text.is_some() && gone {
        return Err(ServiceError::tool(
            ErrorCode::NotFound,
            "Version not found.",
        ));
    }

    let mut rec = DocumentDetailRecord {
        id: document_id,
        kind,
        space: row.validated("space")?,
        prefix: row.validated("prefix")?,
        title: row.get("title"),
        text,
        tags: row.get("tags"),
        external_key: row.get("external_key"),
        starts_on: row.opt_timestamp("starts_on"),
        ends_on: row.opt_timestamp("ends_on"),
        days_left: row.get("days_left"),
        revision: row.get("revision"),
        sensitive: row.get("sensitive"),
        created_by: row.get("created_by"),
        updated_by: row.get("updated_by"),
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
        archived_at: row.opt_timestamp("archived_at"),
        my_access,
        members,
        circles,
        outgoing_links,
        incoming_links,
        files,
        files_has_more,
        file,
    };

    if let (Some(version), Some(current)) = (params.requested_version, &rec.text) {
        let found = load_document_version(
            tx,
            document_id,
            version,
            current.latest_version,
            params.body_offset,
            params.max_body_chars,
            keys,
        )
        .await?;
        rec.show(
            found.ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Version not found."))?,
        );
    }

    Ok(rec)
}

/// A record that a person opened in the console.
#[derive(Debug)]
pub struct OpenedRecord {
    pub record: DocumentDetailRecord,
    pub text: TextPage,
    pub mail: Option<SavedMail>,
}

/// Load a record with its text for a person in the console. If it is sensitive, write down who opened it.
pub async fn open_document(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    params: GetDocumentParams,
) -> Result<OpenedRecord, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let opened = open_document_in_tx(&mut tx, params, keys).await?;
    tx.commit().await?;
    Ok(opened)
}

/// Change a document or file at the revision that the person has seen, and open it.
pub async fn patch_document(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    id: RecordUuid,
    expected_revision: ExpectedRevision,
    patch: RecordPatch,
    params: GetDocumentParams,
) -> Result<OpenedRecord, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    patch_record_in_tx(&mut tx, id, expected_revision, patch, keys).await?;
    // Return the exact version saved. A later writer may commit as soon as we release the row.
    let opened = open_document_in_tx(&mut tx, params, keys).await?;
    tx.commit().await?;
    Ok(opened)
}

async fn open_document_in_tx(
    tx: &mut UserTx,
    params: GetDocumentParams,
    keys: &Keys,
) -> Result<OpenedRecord, ServiceError> {
    let mut record = get_document_detail_in_tx(tx, params, keys).await?;
    let text = record
        .text
        .take()
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Document not found."))?;
    if record.sensitive {
        log_opened(tx, text.version_id).await?;
    }
    let mail = match record.kind {
        RecordKind::Document => saved_mail(tx, record.id, keys).await?,
        RecordKind::File => None,
    };
    Ok(OpenedRecord { record, text, mail })
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, Result};
    use myctx_test_database::add_file;

    use super::*;
    use crate::workload::with_store;

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn withheld_text_also_withholds_file_contents() -> Result<()> {
        with_store(async |env| {
            let id = add_file(
                &env.ephemeral_admin_pool,
                env.alice_id.as_uuid(),
                "scan.pdf",
                &[],
            )
            .await?;
            let params = GetDocumentParams {
                lookup: DocumentLookup::ById(id.try_into()?),
                body_offset: 0,
                max_body_chars: 100,
                requested_version: None,
                member_order: MemberOrder::UsernameAsc,
                include_links: false,
            };
            let mut tx = env.begin_vault_tx().await?;
            let mut record = get_document_detail_in_tx(&mut tx, params, &Keys::default()).await?;
            assert!(record.file.as_ref().context("file")?.contents.is_some());
            // The first query could only find the file. The second could already read it.
            record.text = None;
            let FoundRecord::NeedsApproval(record) = record.into_found_record() else {
                anyhow::bail!("a file without its text needs approval");
            };
            assert!(record.file.context("file")?.contents.is_none());
            Ok(())
        })
        .await
    }
}
