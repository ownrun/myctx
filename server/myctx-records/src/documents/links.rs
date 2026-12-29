//! Links between documents.
use jiff::Timestamp;
use myctx_access::sharing::{CannotSee, cannot_see};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_core::tx::UserTx;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{AuthScope, LinkRelation, RecordKind, RecordLevel, RecordUuid, SpaceName};
use sqlx::Row;

use crate::Records;

/// Typed directional link row joined with its target/source document metadata.
#[derive(Debug, Clone)]
pub struct DocumentLinkDetailRow {
    pub document_id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: Option<String>,
    pub kind: RecordKind,
    pub revision: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
}

/// Outcome of `upsert_document_link`.
#[derive(Debug, Clone)]
pub struct DocumentLinkMutationResult {
    pub from_id: RecordUuid,
    pub to_id: RecordUuid,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
    pub changed: bool,
    /// Who sees the document but not the file, after attaching one.
    pub cannot_see: CannotSee,
}

/// Load outgoing and incoming explicit links from `context.record_links` (two-sided RLS applies). The files of a
/// document are listed on their own, or thousands of them would push out the other links.
pub async fn load_document_links_by_dir(
    tx: &mut UserTx,
    document_id: RecordUuid,
    order_by_created_desc: bool,
) -> Result<(Vec<DocumentLinkDetailRow>, Vec<DocumentLinkDetailRow>), ServiceError> {
    const MAX_LINKS_PER_DIRECTION: i64 = 50;
    macro_rules! link_sql {
        ($join_col:literal, $where:literal, $order:literal) => {
            concat!(
                "SELECT l.relation, l.note, context.person_name(l.created_by) AS created_by, l.created_at,
                        i.id AS document_id, i.space, i.title,
                        context.record_key(i.id, i.space, i.external_key) AS external_key,
                        i.kind, i.revision, i.updated_at, i.archived_at
                 FROM context.record_links l
                 JOIN context.records i ON i.id = l.",
                $join_col,
                " WHERE ",
                $where,
                " ORDER BY ",
                $order,
                " LIMIT $2"
            )
        };
    }

    let (out_sql, in_sql) = if order_by_created_desc {
        (
            link_sql!(
                "to_id",
                "l.from_id = $1 AND l.relation <> 'attachment'",
                "l.relation ASC, l.created_at DESC, i.id ASC"
            ),
            link_sql!(
                "from_id",
                "l.to_id = $1",
                "l.relation ASC, l.created_at DESC, i.id ASC"
            ),
        )
    } else {
        (
            link_sql!(
                "to_id",
                "l.from_id = $1 AND l.relation <> 'attachment'",
                "l.relation, i.title, l.to_id"
            ),
            link_sql!("from_id", "l.to_id = $1", "l.relation, i.title, l.from_id"),
        )
    };

    let map_row = |r: sqlx::postgres::PgRow| -> Result<DocumentLinkDetailRow, ServiceError> {
        Ok(DocumentLinkDetailRow {
            document_id: r.entity_uuid("document_id")?,
            space: r.validated("space")?,
            title: r.get("title"),
            external_key: r.get("external_key"),
            kind: r.validated("kind")?,
            revision: r.get("revision"),
            updated_at: r.timestamp("updated_at"),
            archived_at: r.opt_timestamp("archived_at"),
            relation: r.validated("relation")?,
            note: r.get("note"),
            created_by: r.get("created_by"),
            created_at: r.timestamp("created_at"),
        })
    };

    let outgoing = sqlx::query(out_sql)
        .bind(document_id.as_uuid())
        .bind(MAX_LINKS_PER_DIRECTION)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(map_row)
        .collect::<Result<Vec<_>, ServiceError>>()?;

    let incoming = sqlx::query(in_sql)
        .bind(document_id.as_uuid())
        .bind(MAX_LINKS_PER_DIRECTION)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(map_row)
        .collect::<Result<Vec<_>, ServiceError>>()?;

    Ok((outgoing, incoming))
}

/// Lock a document row `FOR SHARE` (after write access is confirmed) to serialize against concurrent
/// archive or space move. Fails closed with `DocumentArchived` if archived or `WriteAccessDenied` if vanished.
async fn lock_active_document_for_share(
    tx: &mut UserTx,
    document_id: RecordUuid,
    archived_msg: &'static str,
) -> Result<(), ServiceError> {
    let locked_active: Option<bool> = sqlx::query_scalar(
        "SELECT archived_at IS NULL FROM context.records WHERE id = $1::uuid FOR SHARE",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    match locked_active {
        Some(true) => Ok(()),
        Some(false) => Err(ServiceError::tool(
            ErrorCode::DocumentArchived,
            archived_msg,
        )),
        None => Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "Write access to this document is no longer available.",
        )),
    }
}

async fn require_document_visible(
    tx: &mut UserTx,
    id: RecordUuid,
    err_msg: &'static str,
) -> Result<(), ServiceError> {
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM context.records WHERE id = $1::uuid")
            .bind(id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    if exists.is_none() {
        return Err(ServiceError::tool(ErrorCode::NotFound, err_msg));
    }
    Ok(())
}

/// Say why an assistant may not change the links of a document that its person can write.
async fn check_link_rights(
    tx: &mut UserTx,
    from_id: RecordUuid,
    relation: &str,
) -> Result<(), ServiceError> {
    let row = sqlx::query(
        "SELECT kind, archived_at IS NOT NULL AS is_archived, context.may_edit(id) AS may_edit,
                context.has_scope('vault:write') AS may_write_files
         FROM context.records WHERE id = $1",
    )
    .bind(from_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let files =
        relation == "attachment" || row.validated::<RecordKind>("kind")? == RecordKind::File;
    if files && !row.get::<bool, _>("may_write_files") {
        return Err(ServiceError::insufficient_scope(&[AuthScope::VaultWrite]));
    }
    if !row.get::<bool, _>("may_edit") {
        // An approval does not work for it, so do not send the assistant to ask.
        if row.get("is_archived") {
            return Err(ServiceError::tool(
                ErrorCode::DocumentArchived,
                "It is archived, so its links cannot be changed with an approval.",
            ));
        }
        return Err(ServiceError::approval_required(
            &[from_id],
            RecordLevel::Edit,
        ));
    }
    Ok(())
}

/// Create or update an explicit typed directional link in `context.record_links`.
pub async fn upsert_document_link(
    Records { pools }: &Records,
    caller: &Caller,
    from_id: RecordUuid,
    to_id: RecordUuid,
    relation: String,
    note: String,
    reject_archived_source: bool,
) -> Result<DocumentLinkMutationResult, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let from_row = sqlx::query(
                    "SELECT archived_at IS NOT NULL AS is_archived,
                            context.my_record_access(id) AS my_access
                     FROM context.records WHERE id = $1::uuid",
                )
                .bind(from_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(from_sqlx)?
                .ok_or_else(|| {
                    ServiceError::tool(ErrorCode::NotFound, "Source document `from_id` not found.")
                })?;

                if from_row.get::<i16, _>("my_access") < 2 {
                    return Err(ServiceError::tool(
                        ErrorCode::WriteAccessDenied,
                        "You need write or owner access on `from_id` to manage its outgoing links.",
                    ));
                }

                check_link_rights(tx, from_id, &relation).await?;

                if reject_archived_source {
                    if from_row.get::<bool, _>("is_archived") {
                        return Err(ServiceError::tool(
                            ErrorCode::DocumentArchived,
                            "Cannot add links on an archived document.",
                        ));
                    }
                    lock_active_document_for_share(
                        tx,
                        from_id,
                        "Cannot add links on an archived document.",
                    )
                    .await?;
                }

                require_document_visible(tx, to_id, "Target document `to_id` not found.").await?;

                // PostgreSQL 18 `RETURNING old/new` atomically reports whether the link was inserted or modified.
                let row = sqlx::query(
                    "INSERT INTO context.record_links (from_id, to_id, relation, note)
                     VALUES ($1::uuid, $2::uuid, $3, $4)
                     ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note
                     RETURNING from_id, to_id, relation, note,
                               context.person_name(created_by) AS created_by, created_at,
                               (old.note IS DISTINCT FROM new.note) AS changed",
                )
                .bind(from_id.as_uuid())
                .bind(to_id.as_uuid())
                .bind(&relation)
                .bind(&note)
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)?;
                let cannot_see = if relation == "attachment" {
                    cannot_see(tx, from_id, to_id).await?
                } else {
                    CannotSee::default()
                };

                Ok(DocumentLinkMutationResult {
                    from_id: row.entity_uuid("from_id")?,
                    to_id: row.entity_uuid("to_id")?,
                    relation: row.validated("relation")?,
                    note: row.get("note"),
                    created_by: row.get("created_by"),
                    created_at: row.timestamp("created_at"),
                    changed: row.get("changed"),
                    cannot_see,
                })
            })
        })
        .await
}

async fn is_sensitive_attachment(
    tx: &mut UserTx,
    document: RecordUuid,
    file: RecordUuid,
) -> Result<bool, ServiceError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.record_links l JOIN context.records f ON f.id = l.to_id
         WHERE l.from_id = $1 AND l.to_id = $2 AND l.relation = 'attachment' AND f.sensitive)",
    )
    .bind(document.as_uuid())
    .bind(file.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Remove an explicit typed directional link from `context.record_links`.
pub async fn delete_document_link(
    Records { pools }: &Records,
    caller: &Caller,
    from_id: RecordUuid,
    to_id: RecordUuid,
    relation: String,
    check_to_id_first: bool,
    check_to_id_after: bool,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                if check_to_id_first {
                    require_document_visible(tx, to_id, "Document not found.").await?;
                }

                let from_access: Option<i16> = sqlx::query_scalar(
                    "SELECT context.my_record_access(id) FROM context.records WHERE id = $1::uuid",
                )
                .bind(from_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(from_sqlx)?;

                match from_access {
                    None => {
                        return Err(ServiceError::tool(
                            ErrorCode::NotFound,
                            "Source document `from_id` not found.",
                        ));
                    }
                    Some(acc) if acc < 2 => {
                        return Err(ServiceError::tool(
                            ErrorCode::WriteAccessDenied,
                            "You need write or owner access on the source document to remove this link.",
                        ));
                    }
                    Some(_) => {}
                }
                if let Err(err) = check_link_rights(tx, from_id, &relation).await {
                    // An approval to edit does not cover this, so do not send the assistant to ask for one.
                    if err.code() == ErrorCode::ApprovalRequired
                        && relation == "attachment"
                        && is_sensitive_attachment(tx, from_id, to_id).await?
                    {
                        return Err(ServiceError::person_required());
                    }
                    return Err(err);
                }

                if check_to_id_after {
                    require_document_visible(tx, to_id, "Target document `to_id` not found.").await?;
                }

                let res = sqlx::query(
                    "DELETE FROM context.record_links
                     WHERE from_id = $1::uuid AND to_id = $2::uuid AND relation = $3",
                )
                .bind(from_id.as_uuid())
                .bind(to_id.as_uuid())
                .bind(&relation)
                .execute(&mut **tx)
                .await
                .map_err(from_sqlx)?;

                if res.rows_affected() == 0 {
                    return Err(ServiceError::tool(ErrorCode::NotFound, "Link not found."));
                }
                Ok(())
            })
        })
        .await
}
