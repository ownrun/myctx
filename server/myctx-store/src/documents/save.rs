//! Create, upsert and update documents under the caller's RLS policies, with their keys,
//! search aliases and first ACLs.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use myctx_types::{
    CircleAccess, CircleName, DocumentBody, DocumentTitle, ExternalKey, RecordLevel, RecordPrefix,
    RecordTitle, RecordUuid, SpaceName, UserId, Username,
};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use super::archive::check_edit;
use crate::{MemberOrder, VersionedMutationError, load_document_acl_rows};

/// Fields a save may leave out. An omitted field keeps its stored value.
#[derive(Debug, Default)]
pub struct DocumentFields {
    pub body: Option<DocumentBody>,
    pub tags: Option<Vec<String>>,
    pub prefix: Option<RecordPrefix>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub external_key: Option<ExternalKey>,
    pub aliases: Option<Vec<String>>,
}

#[derive(Debug)]
pub struct UpdateDocumentParams {
    pub document_id: RecordUuid,
    pub expected_revision: i32,
    pub title: Option<DocumentTitle>,
    pub fields: DocumentFields,
    pub clear_starts_on: bool,
    pub clear_ends_on: bool,
    pub clear_external_key: bool,
}

#[derive(Debug)]
pub struct UpsertDocumentParams {
    pub space: SpaceName,
    pub title: DocumentTitle,
    pub fields: DocumentFields,
    /// Applied only when the save creates the document.
    pub co_owners: Vec<Username>,
    /// Applied only when the save creates the document.
    pub circles: Vec<(CircleName, CircleAccess)>,
}

#[derive(Debug)]
pub struct SavedDocument {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    /// `None` if an assistant could change it with an approval, but not read it.
    pub version: Option<i32>,
    pub revision: i32,
    pub sensitive: bool,
    pub created: bool,
    pub changed: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

/// What the caller keeps after a save. `tags_before` is empty for a new document.
struct SavedRow {
    document: SavedDocument,
    tags_before: Vec<String>,
}

/// Wake the indexers after the commit.
fn finish_save(pools: &DbPools, saved: SavedRow) -> SavedDocument {
    let excluded = |tags: &[String]| tags.iter().any(|tag| tag == "no-embed");
    if saved.document.changed && !excluded(&saved.document.tags) {
        if excluded(&saved.tags_before) {
            pools.wake_file_indexing();
        } else {
            pools.wake_embeddings();
        }
    }
    saved.document
}

async fn load_saved(
    tx: &mut Transaction<'_, Postgres>,
    id: RecordUuid,
    created: bool,
    changed: bool,
) -> Result<SavedDocument, AppError> {
    let row = sqlx::query(
        "SELECT r.space, r.prefix, r.title, r.tags,
                context.record_key(r.id, r.space, r.external_key) AS external_key,
                r.starts_on, r.ends_on, v.version, r.revision, r.sensitive, r.created_at, r.updated_at,
                context.person_name(r.updated_by) AS updated_by
         FROM context.records r
         LEFT JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
         WHERE r.id = $1",
    )
    .bind(id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(SavedDocument {
        id,
        space: row.validated("space")?,
        prefix: row.validated("prefix")?,
        title: row.get("title"),
        tags: row.get("tags"),
        external_key: row.get("external_key"),
        starts_on: row.opt_timestamp("starts_on"),
        ends_on: row.opt_timestamp("ends_on"),
        version: row.get("version"),
        revision: row.get("revision"),
        sensitive: row.get("sensitive"),
        created,
        changed,
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
        updated_by: row.get("updated_by"),
    })
}

/// Change what `fields` holds, of a document at a revision that `check_edit` accepted. Returns the new revision.
async fn save_fields(
    tx: &mut Transaction<'_, Postgres>,
    id: RecordUuid,
    revision: i32,
    title: Option<&str>,
    fields: &DocumentFields,
    dates: (Option<Timestamp>, Option<Timestamp>),
) -> Result<i32, AppError> {
    sqlx::query_scalar("SELECT context.save_record($1, $2, $3, $4, $5, $6, $7, $8, $9)")
        .bind(id.as_uuid())
        .bind(revision)
        .bind(dates.0.map(ToSqlx::to_sqlx))
        .bind(dates.1.map(ToSqlx::to_sqlx))
        .bind(title)
        .bind(fields.body.as_ref().map(DocumentBody::as_str))
        .bind(&fields.tags)
        .bind(fields.prefix.as_ref().map(RecordPrefix::as_str))
        .bind(&fields.aliases)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

async fn set_document_key(
    tx: &mut sqlx::PgConnection,
    id: RecordUuid,
    key: Option<&str>,
) -> Result<bool, AppError> {
    sqlx::query_scalar("SELECT context.set_record_key($1, $2)")
        .bind(id.as_uuid())
        .bind(key)
        .fetch_one(tx)
        .await
        .map_err(AppError::from_sqlx)
}

/// Update an active document at the revision that the caller has seen.
pub async fn update_document(
    pools: &DbPools,
    ctx: &TxContext,
    params: UpdateDocumentParams,
) -> Result<SavedDocument, VersionedMutationError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let UpdateDocumentParams {
                    document_id: id,
                    expected_revision,
                    title,
                    fields,
                    ..
                } = params;
                let before = check_edit(tx, id, expected_revision).await?;
                let keep = |clear: bool, new: Option<Timestamp>, column: &str| {
                    (!clear)
                        .then(|| new.or_else(|| before.opt_timestamp(column)))
                        .flatten()
                };
                let dates = (
                    keep(params.clear_starts_on, fields.starts_on, "starts_on"),
                    keep(params.clear_ends_on, fields.ends_on, "ends_on"),
                );
                let revision =
                    save_fields(tx, id, expected_revision, title.as_ref().map(|title| title.as_str()), &fields, dates).await?;
                let mut changed = revision != expected_revision;

                let (import_key, own_key) = split_key(fields.external_key.as_ref());
                if params.clear_external_key || import_key.is_some() {
                    changed |= sqlx::query(
                        "UPDATE context.records SET external_key = $2
                         WHERE id = $1 AND external_key IS DISTINCT FROM $2",
                    )
                    .bind(id.as_uuid())
                    .bind(import_key)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .rows_affected()
                        > 0;
                }
                if params.clear_external_key || own_key.is_some() {
                    changed |= set_document_key(tx, id, own_key).await?;
                }
                Ok(SavedRow {
                    document: load_saved(tx, id, false, changed).await?,
                    tags_before: before.get("tags"),
                })
            })
        })
        .await
        .map_err(VersionedMutationError::from_tx_error)?;

    Ok(finish_save(pools, out))
}

/// The key of an import belongs to the document, any other to the caller.
fn split_key(key: Option<&ExternalKey>) -> (Option<&str>, Option<&str>) {
    match key {
        Some(key) if key.is_import() => (Some(key.as_str()), None),
        key => (None, key.map(ExternalKey::as_str)),
    }
}

async fn apply_create_only_acls(
    tx: &mut sqlx::PgConnection,
    document_id: RecordUuid,
    create_co_owners: &[Username],
    create_circles: &[(CircleName, CircleAccess)],
) -> Result<(), AppError> {
    for co_owner in create_co_owners {
        let co_owner_id: Option<UserId> =
            sqlx::query("SELECT context.resolve_user_id($1) AS user_id")
                .bind(co_owner.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(AppError::from_sqlx)?
                .opt_entity_uuid("user_id")?;
        let Some(co_owner_id) = co_owner_id else {
            return Err(AppError::tool(
                ErrorCode::InvalidInput,
                format!("Co-owner `{co_owner}` does not exist or is disabled."),
            ));
        };
        sqlx::query(
            "INSERT INTO context.record_members (record_id, user_id, role)
             VALUES ($1::uuid, $2, 'owner')
             ON CONFLICT (record_id, user_id) DO NOTHING",
        )
        .bind(document_id.as_uuid())
        .bind(co_owner_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;
    }

    for (circle_name, access) in create_circles {
        sqlx::query(
            "INSERT INTO context.record_circles (record_id, circle, access)
             VALUES ($1::uuid, $2, $3)
             ON CONFLICT (record_id, circle) DO UPDATE
               SET access = EXCLUDED.access
               WHERE context.record_circles.access IS DISTINCT FROM EXCLUDED.access",
        )
        .bind(document_id.as_uuid())
        .bind(circle_name.as_str())
        .bind(access.as_str())
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;
    }
    Ok(())
}

/// The document that the key names in this space, if there is one to update.
async fn document_to_update(
    tx: &mut Transaction<'_, Postgres>,
    space: &SpaceName,
    key: &ExternalKey,
) -> Result<Option<RecordUuid>, AppError> {
    // Two first saves under one key must not create two documents, also from two members of a circle.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
           hashtextextended(concat_ws('/', $1, $2), 7105))",
    )
    .bind(space.as_str())
    .bind(key.as_str())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let found = sqlx::query(
        "SELECT f.record_id, f.usable, d.title, d.revision, context.my_record_access(d.id) AS my_access
         FROM context.find_record_by_key($1, $2) f
         JOIN context.records d ON d.id = f.record_id
         -- The caller's own key on a document they can no longer edit goes to a new document.
         WHERE f.usable OR NOT EXISTS (
           SELECT FROM context.record_keys k
           WHERE k.record_id = f.record_id AND k.space = $1 AND k.key = $2 AND k.current)",
    )
    .bind(space.as_str())
    .bind(key.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let Some(found) = found else {
        return Ok(None);
    };
    let id: RecordUuid = found.entity_uuid("record_id")?;
    if found.get("usable") {
        return Ok(Some(id));
    }
    if found.get::<i16, _>("my_access") >= 2 {
        return Err(AppError::approval_required(&[id], RecordLevel::Edit));
    }
    let title: String = found.get("title");
    let revision: i32 = found.get("revision");
    let (members, circles) = load_document_acl_rows(tx, id, MemberOrder::UsernameAsc).await?;
    let members: Vec<String> = members.into_iter().map(|m| m.member.into_inner()).collect();
    let circles: Vec<String> = circles.into_iter().map(|c| c.circle.into_inner()).collect();
    Err(AppError::tool_with_details(
        ErrorCode::ExternalKeyConflict,
        format!(
            "Nothing was saved. In `{space}`, this external_key already names document {id}, which others can read. If you can edit it and want to write there, update it by `id` and pass `external_key` to use the key yourself. Otherwise choose another key."
        ),
        json!({
            "document_id": id,
            "title": title,
            "revision": revision,
            "readable_by": { "members": members, "circles": circles },
        }),
    ))
}

/// Create a document, or update the active one that `external_key` already names in the space.
pub async fn upsert_document(
    pools: &DbPools,
    ctx: &TxContext,
    params: UpsertDocumentParams,
) -> Result<SavedDocument, AppError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let UpsertDocumentParams {
                    space,
                    title,
                    fields,
                    co_owners,
                    circles,
                } = params;
                let (import_key, own_key) = split_key(fields.external_key.as_ref());
                if let Some(key) = fields.external_key.as_ref()
                    && let Some(id) = document_to_update(tx, &space, key).await?
                {
                    let before = sqlx::query(
                        "SELECT revision, tags, starts_on, ends_on FROM context.records
                         WHERE id = $1 AND space = $2 AND archived_at IS NULL",
                    )
                    .bind(id.as_uuid())
                    .bind(space.as_str())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    // A document that has just left the space must not receive this save.
                    .ok_or_else(key_moved)?;
                    let revision: i32 = before.get("revision");
                    let dates = (
                        fields.starts_on.or_else(|| before.opt_timestamp("starts_on")),
                        fields.ends_on.or_else(|| before.opt_timestamp("ends_on")),
                    );
                    let saved =
                        save_fields(tx, id, revision, Some(&title), &fields, dates).await?;
                    return Ok(SavedRow {
                        document: load_saved(tx, id, false, saved != revision).await?,
                        tags_before: before.get("tags"),
                    });
                }

                let id: Option<Uuid> = sqlx::query_scalar(
                    "SELECT context.add_record(
                       p_kind => 'document', p_space => $1, p_title => $2, p_body => $3, p_tags => $4,
                       p_prefix => $5, p_starts => $6, p_ends => $7, p_key => $8, p_aliases => $9)",
                )
                .bind(space.as_str())
                .bind(title.as_str())
                .bind(fields.body.as_ref().map_or("", DocumentBody::as_str))
                .bind(fields.tags.as_deref().unwrap_or_default())
                .bind(fields.prefix.as_ref().map_or("", RecordPrefix::as_str))
                .bind(fields.starts_on.map(ToSqlx::to_sqlx))
                .bind(fields.ends_on.map(ToSqlx::to_sqlx))
                .bind(import_key)
                .bind(fields.aliases.as_deref().unwrap_or_default())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let id = RecordUuid::from_non_nil(id.ok_or_else(key_moved)?)?;
                if let Some(key) = own_key {
                    set_document_key(tx, id, Some(key)).await?;
                }
                apply_create_only_acls(tx, id, &co_owners, &circles).await?;
                Ok(SavedRow {
                    document: load_saved(tx, id, true, true).await?,
                    tags_before: Vec::new(),
                })
            })
        })
        .await?;

    Ok(finish_save(pools, out))
}

fn key_moved() -> AppError {
    AppError::tool(
        ErrorCode::ExternalKeyConflict,
        "The document under this external_key was moved, archived or added during the save. Retry.",
    )
}

/// What a person changes of a document or file. A date that is `Some(None)` is removed, a missing one stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordPatch {
    pub title: Option<RecordTitle>,
    /// The text of a document or the description of a file.
    pub body: Option<DocumentBody>,
    pub tags: Option<Vec<String>>,
    pub prefix: Option<RecordPrefix>,
    pub starts_on: Option<Option<Timestamp>>,
    pub ends_on: Option<Option<Timestamp>>,
}

/// Change a document or file at the revision that the caller has seen.
pub async fn patch_record_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: RecordUuid,
    expected_revision: i32,
    patch: RecordPatch,
) -> Result<(), AppError> {
    let before = check_edit(tx, id, expected_revision).await?;
    let dates = (
        patch
            .starts_on
            .unwrap_or_else(|| before.opt_timestamp("starts_on")),
        patch
            .ends_on
            .unwrap_or_else(|| before.opt_timestamp("ends_on")),
    );
    let fields = DocumentFields {
        body: patch.body,
        tags: patch.tags,
        prefix: patch.prefix,
        ..Default::default()
    };
    let title = patch.title.as_ref().map(|title| title.as_str());
    save_fields(tx, id, expected_revision, title, &fields, dates).await?;
    Ok(())
}
