pub mod archive;
pub mod history;
pub mod links;
pub mod save;

use std::ops::Range;

use jiff::Timestamp;
use myctx_access::approvals::{ApprovedRecord, log_opened};
use myctx_access::{
    DocumentCircleRow, DocumentMemberRow, MemberOrder, access_role, load_document_acl_rows,
};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{AclRole, RecordKind, RecordPrefix, RecordUuid, SpaceName, VersionUuid};
use serde::Serialize;
use sqlx::Row;

use self::history::VersionContents;
use self::links::{DocumentLinkDetailRow, load_document_links_by_dir};
use self::save::{RecordPatch, patch_record_in_tx};
use crate::Records;
use crate::files::{FileRow, load_document_files, load_file_in_tx};
use crate::imports::{SavedMail, saved_mail};

/// Lookup key for fetching a document.
#[derive(Debug, Clone)]
pub enum DocumentLookup {
    ById {
        id: RecordUuid,
        include_archived: bool,
    },
    ByExternalKey {
        space: String,
        external_key: String,
    },
}

/// Parameters for `get_document_detail`.
#[derive(Debug, Clone)]
pub struct GetDocumentParams {
    pub lookup: DocumentLookup,
    pub body_offset: i32,
    pub max_body_chars: i32,
    pub requested_version: Option<i32>,
    pub member_order: MemberOrder,
    pub include_links: bool,
}

/// An earlier version, or the current one, of a document or file.
#[derive(Debug, Clone)]
pub struct DocumentVersionDetailRow {
    pub version_id: VersionUuid,
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub title: String,
    pub body: String,
    pub body_total_chars: i32,
    /// Missing in an old version of a file, which does not know its tags and dates.
    pub tags: Option<Vec<String>>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    /// Only for a version of a file.
    pub contents: Option<VersionContents>,
}

/// One page of the text of a version.
#[derive(Debug, Clone)]
pub struct RecordText {
    pub version_id: VersionUuid,
    pub version: i32,
    /// Missing for an earlier version that was approved. The approval shows only this one.
    pub latest_version: Option<i32>,
    pub body: String,
    pub body_total_chars: i32,
    /// Only of the current version. An approved read does not return them.
    pub search_aliases: Option<Vec<String>>,
    /// Only for a version that was asked for by its number.
    pub change: Option<RecordChange>,
}

/// Who made a version, and why.
/// MCP tools return it as it is. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct RecordChange {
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

/// Complete document detail record returned by `get_document_detail`.
#[derive(Debug, Clone)]
pub struct DocumentDetailRecord {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub title: String,
    /// Missing if an assistant can only find the record.
    pub text: Option<RecordText>,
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
    /// Show a version that the person approved, in place of a withheld text.
    pub fn show_approved(&mut self, approved: ApprovedRecord, page: Range<usize>, by_number: bool) {
        let is_current = approved.replaced_at.is_none();
        if let Some(file) = &mut self.file {
            file.contents = Some(approved.clone().into());
        }
        self.title = approved.title;
        // An old version of a file does not know its tags and dates.
        if let Some(tags) = approved.tags {
            self.tags = tags;
            self.starts_on = approved.starts_on;
            self.ends_on = approved.ends_on;
            self.days_left = approved.ends_on.map(|end| {
                (end.as_second() - Timestamp::now().as_second()).div_euclid(86_400) as i32
            });
        }
        if by_number {
            self.updated_by.clone_from(&approved.changed_by);
            self.updated_at = approved.changed_at;
        }
        self.text = Some(RecordText {
            version_id: approved.version_id,
            version: approved.version,
            latest_version: is_current.then_some(approved.version),
            body_total_chars: approved.body.chars().count() as i32,
            body: approved
                .body
                .chars()
                .skip(page.start)
                .take(page.len())
                .collect(),
            search_aliases: None,
            change: by_number.then_some(RecordChange {
                changed_at: approved.changed_at,
                changed_by: approved.changed_by,
                actor_app: approved.actor_app,
                change_reason: approved.change_reason,
                changed_fields: None,
            }),
        });
    }
}

/// Load one version of a document or file for a person in the console. If it is sensitive, write down who opened it.
pub async fn open_document_version(
    Records { pools }: &Records,
    caller: &Caller,
    document_id: RecordUuid,
    version: i32,
    body_offset: i32,
    max_body_chars: i32,
) -> Result<Option<DocumentVersionDetailRow>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let found = load_document_version_detail(
        &mut tx,
        document_id,
        version,
        body_offset,
        max_body_chars,
        pools.keys(),
    )
    .await?;
    if let Some(found) = &found {
        log_opened(&mut tx, found.version_id).await?;
    }
    tx.commit().await.map_err(from_sqlx)?;
    Ok(found)
}

/// Load one version of a document or file.
async fn load_document_version_detail(
    tx: &mut UserTx,
    document_id: RecordUuid,
    version: i32,
    body_offset: i32,
    max_body_chars: i32,
    keys: &Keys,
) -> Result<Option<DocumentVersionDetailRow>, ServiceError> {
    let row = sqlx::query(
        "SELECT
           version_id, kind, version, changed_at, changed_by, actor_app, change_reason,
           COALESCE(changed_fields, '{}') AS changed_fields,
           title,
           substring(body FROM ($3::integer + 1) FOR $4::integer) AS body,
           char_length(body)::integer AS body_total_chars, sealed,
           tags, mime_type, external_uri, size_bytes, checksum,
           starts_on, ends_on,
           CASE WHEN ends_on IS NOT NULL
             THEN FLOOR(EXTRACT(EPOCH FROM (ends_on - now())) / 86400)::integer
             ELSE NULL
           END AS days_left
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
            keys.text_part(document_id, &r, body_offset, max_body_chars)?;
        Ok(DocumentVersionDetailRow {
            version_id: r.entity_uuid("version_id")?,
            contents: VersionContents::from_row(&r)?,
            version: r.get("version"),
            changed_at: r.timestamp("changed_at"),
            changed_by: r.get("changed_by"),
            actor_app: r.get("actor_app"),
            change_reason: r.get("change_reason"),
            changed_fields: r.get("changed_fields"),
            title: r.get("title"),
            body,
            body_total_chars,
            tags: r.get("tags"),
            starts_on: r.opt_timestamp("starts_on"),
            ends_on: r.opt_timestamp("ends_on"),
            days_left: r.get("days_left"),
        })
    })
    .transpose()
}

/// Load a full document record (current or historical version) with ACLs, optional links and attached files.
pub async fn get_document_detail(
    Records { pools }: &Records,
    caller: &Caller,
    params: GetDocumentParams,
) -> Result<DocumentDetailRecord, ServiceError> {
    let keys = pools.keys().clone();
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move { get_document_detail_in_tx(tx, params, &keys).await })
        })
        .await
}

/// Load the document while a caller still holds its write lock.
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
        DocumentLookup::ById {
            id,
            include_archived,
        } => sqlx::query(document_select!(
            "2",
            "3",
            "r.id = $1::uuid AND ($4::boolean OR r.archived_at IS NULL)"
        ))
        .bind(id.as_uuid())
        .bind(params.body_offset)
        .bind(params.max_body_chars)
        .bind(include_archived)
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
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Document not found."))?;

    let document_id: RecordUuid = row.entity_uuid("id")?;
    let text = row
        .opt_entity_uuid("version_id")?
        .map(|version_id| {
            let (body, body_total_chars) =
                keys.text_part(document_id, &row, params.body_offset, params.max_body_chars)?;
            Ok::<_, ServiceError>(RecordText {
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
    let ((files, files_has_more), file) = match kind {
        RecordKind::Document => (load_document_files(tx, document_id).await?, None),
        RecordKind::File => (
            (Vec::new(), false),
            load_file_in_tx(tx, document_id.into(), params.requested_version, keys).await?,
        ),
    };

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

    if let (Some(req_ver), Some(text)) = (params.requested_version, &mut rec.text) {
        let ver = load_document_version_detail(
            tx,
            document_id,
            req_ver,
            params.body_offset,
            params.max_body_chars,
            keys,
        )
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Requested document version not found.")
        })?;
        *text = RecordText {
            version_id: ver.version_id,
            version: ver.version,
            latest_version: text.latest_version,
            body: ver.body,
            body_total_chars: ver.body_total_chars,
            search_aliases: None,
            change: Some(RecordChange {
                changed_at: ver.changed_at,
                changed_by: ver.changed_by.clone(),
                actor_app: ver.actor_app,
                change_reason: ver.change_reason,
                changed_fields: Some(ver.changed_fields),
            }),
        };
        rec.title = ver.title;
        // An old version of a file does not know its tags and dates.
        if let Some(tags) = ver.tags {
            rec.tags = tags;
            rec.starts_on = ver.starts_on;
            rec.ends_on = ver.ends_on;
            rec.days_left = ver.days_left;
        }
        rec.updated_by = ver.changed_by;
        rec.updated_at = ver.changed_at;
    }

    Ok(rec)
}

/// A record that a person opened in the console.
#[derive(Debug)]
pub struct OpenedRecord {
    pub record: DocumentDetailRecord,
    pub text: RecordText,
    pub mail: Option<SavedMail>,
}

/// Load a record with its text for a person in the console. If it is sensitive, write down who opened it.
pub async fn open_document(
    Records { pools }: &Records,
    caller: &Caller,
    params: GetDocumentParams,
) -> Result<OpenedRecord, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let opened = open_document_in_tx(&mut tx, params, pools.keys()).await?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(opened)
}

/// Change a document or file at the revision that the person has seen, and open it.
pub async fn patch_document(
    Records { pools }: &Records,
    caller: &Caller,
    id: RecordUuid,
    expected_revision: i32,
    patch: RecordPatch,
    params: GetDocumentParams,
) -> Result<OpenedRecord, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    patch_record_in_tx(&mut tx, id, expected_revision, patch, pools.keys()).await?;
    // Return the exact version saved. A later writer may commit as soon as we release the row.
    let opened = open_document_in_tx(&mut tx, params, pools.keys()).await?;
    tx.commit().await.map_err(from_sqlx)?;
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

pub fn compute_body_pagination(
    body_offset: i32,
    body_total_chars: i32,
    returned_chars: usize,
) -> (i64, i64, bool, Option<i64>) {
    let total = i64::from(body_total_chars.max(0));
    let offset = i64::from(body_offset.max(0));
    let next_pos = offset.saturating_add(i64::try_from(returned_chars).unwrap_or(i64::MAX));
    let truncated = next_pos < total;
    (total, offset, truncated, truncated.then_some(next_pos))
}
