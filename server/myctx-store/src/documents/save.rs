//! Create, upsert and update documents under the caller's RLS policies, with their keys,
//! search aliases and first ACLs.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use myctx_types::{
    CircleAccess, CircleName, DocumentBody, DocumentTitle, DocumentUuid, ExternalKey, SpaceName,
    UserId, Username,
};
use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row, Transaction};

use super::archive::refused_edit;
use crate::{MemberOrder, VersionedMutationError, load_document_acl_rows};

/// Fields a save may leave out. An omitted field keeps its stored value.
#[derive(Debug)]
pub struct DocumentFields {
    pub body: Option<DocumentBody>,
    pub tags: Option<Vec<String>>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub external_key: Option<ExternalKey>,
    pub aliases: Option<Vec<String>>,
}

#[derive(Debug)]
pub struct UpdateDocumentParams {
    pub document_id: DocumentUuid,
    pub expected_version: i32,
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
    pub id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub version: i32,
    pub created: bool,
    pub changed: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

// Match the embedding invalidation triggers using the rows actually written,
// including the conflict branch of an import-key upsert.
macro_rules! returning_saved_document {
    ($statement:literal) => {
        concat!(
            $statement,
            " RETURNING id, space, title, tags,
                        context.document_key(id, space, external_key) AS external_key,
                        starts_on, ends_on,
                        version, created_at, updated_at,
                        context.person_name(updated_by) AS updated_by,
                        old.id IS NULL AS created,
                        old.version IS DISTINCT FROM new.version AS modified,
                        (old.title, old.body) IS DISTINCT FROM (new.title, new.body) AS text_changed,
                        ('no-embed' = ANY(old.tags)) IS TRUE AS was_excluded"
        )
    };
}

struct SavedRow {
    row: PgRow,
    external_key: Option<String>,
    /// Search aliases and the caller's key change without a new document version.
    changed: bool,
}

/// Wake the indexers after the commit and read the saved row.
fn finish_save(pools: &DbPools, saved: SavedRow) -> Result<SavedDocument, AppError> {
    let row = saved.row;
    let tags: Vec<String> = row.get("tags");
    if !tags.iter().any(|tag| tag == "no-embed") {
        if row.get("was_excluded") {
            pools.wake_file_indexing();
        } else if row.get("text_changed") {
            pools.wake_embeddings();
        }
    }
    Ok(SavedDocument {
        id: row.entity_uuid("id")?,
        space: row.validated("space")?,
        title: row.get("title"),
        tags,
        external_key: saved.external_key,
        starts_on: row.opt_timestamp("starts_on"),
        ends_on: row.opt_timestamp("ends_on"),
        version: row.get("version"),
        created: row.get("created"),
        changed: row.get::<bool, _>("modified") || saved.changed,
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
        updated_by: row.get("updated_by"),
    })
}

// The preceding save holds the row lock. Apply freshly supplied aliases after the
// content trigger has invalidated stale ones, in the same user transaction.
async fn save_search_aliases(
    tx: &mut sqlx::PgConnection,
    id: DocumentUuid,
    aliases: Option<&[String]>,
) -> Result<bool, AppError> {
    let Some(aliases) = aliases else {
        return Ok(false);
    };
    let result = sqlx::query(
        "UPDATE context.documents SET search_aliases = $2
         WHERE id = $1 AND search_aliases IS DISTINCT FROM $2",
    )
    .bind(id.as_uuid())
    .bind(aliases)
    .execute(tx)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(result.rows_affected() > 0)
}

async fn set_document_key(
    tx: &mut sqlx::PgConnection,
    id: DocumentUuid,
    key: Option<&str>,
) -> Result<bool, AppError> {
    sqlx::query_scalar("SELECT context.set_document_key($1, $2)")
        .bind(id.as_uuid())
        .bind(key)
        .fetch_one(tx)
        .await
        .map_err(AppError::from_sqlx)
}

/// Update an active document at the caller's expected version.
pub async fn update_document(
    pools: &DbPools,
    ctx: &TxContext,
    params: UpdateDocumentParams,
) -> Result<SavedDocument, VersionedMutationError> {
    let UpdateDocumentParams {
        document_id: id,
        expected_version,
        title,
        fields,
        clear_starts_on,
        clear_ends_on,
        clear_external_key,
    } = params;
    let DocumentFields {
        body,
        tags,
        starts_on,
        ends_on,
        external_key,
        aliases,
    } = fields;

    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let updated = sqlx::query(returning_saved_document!(
                    "UPDATE context.documents
                     SET
                       title        = COALESCE($3::text, title),
                       body         = COALESCE($4::text, body),
                       tags         = COALESCE($5::text[], tags),
                       starts_on    = CASE WHEN $9::boolean  THEN NULL ELSE COALESCE($6::timestamptz, starts_on) END,
                       ends_on      = CASE WHEN $10::boolean THEN NULL ELSE COALESCE($7::timestamptz, ends_on) END,
                       external_key = CASE WHEN $11::boolean THEN NULL ELSE COALESCE($8::text, external_key) END
                     WHERE id = $1::uuid
                       AND version = $2::integer
                       AND archived_at IS NULL"
                ))
                .bind(id.as_uuid())
                .bind(expected_version)
                .bind(title.as_ref().map(DocumentTitle::as_str))
                .bind(body.as_ref().map(DocumentBody::as_str))
                .bind(tags.as_deref())
                .bind(starts_on.map(ToSqlx::to_sqlx))
                .bind(ends_on.map(ToSqlx::to_sqlx))
                .bind(external_key.as_ref().filter(|key| key.is_import()).map(ExternalKey::as_str))
                .bind(clear_starts_on)
                .bind(clear_ends_on)
                .bind(clear_external_key)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(row) = updated else {
                    let conflict = refused_edit(tx, id, expected_version).await?;
                    return Err(conflict.into_app_error(None));
                };
                let mut changed = save_search_aliases(tx, id, aliases.as_deref()).await?;
                let own_key = external_key.as_ref().filter(|key| !key.is_import());
                if clear_external_key || own_key.is_some() {
                    changed |= set_document_key(tx, id, own_key.map(ExternalKey::as_str)).await?;
                }
                let external_key = if clear_external_key {
                    None
                } else {
                    external_key.map(ExternalKey::into_inner).or_else(|| row.get("external_key"))
                };
                Ok(SavedRow { row, external_key, changed })
            })
        })
        .await
        .map_err(VersionedMutationError::from_tx_error)?;

    finish_save(pools, out).map_err(VersionedMutationError::Other)
}

async fn apply_create_only_acls(
    tx: &mut sqlx::PgConnection,
    document_id: DocumentUuid,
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
            "INSERT INTO context.document_members (document_id, user_id, role)
             VALUES ($1::uuid, $2, 'owner')
             ON CONFLICT (document_id, user_id) DO NOTHING",
        )
        .bind(document_id.as_uuid())
        .bind(co_owner_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;
    }

    for (circle_name, access) in create_circles {
        sqlx::query(
            "INSERT INTO context.document_circles (document_id, circle, access)
             VALUES ($1::uuid, $2, $3)
             ON CONFLICT (document_id, circle) DO UPDATE
               SET access = EXCLUDED.access
               WHERE context.document_circles.access IS DISTINCT FROM EXCLUDED.access",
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

/// The document that the caller's own key names in this space, if there is one to update.
async fn document_to_update(
    tx: &mut Transaction<'_, Postgres>,
    space: &SpaceName,
    key: &ExternalKey,
) -> Result<Option<DocumentUuid>, AppError> {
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
        "SELECT f.document_id, f.usable, d.title, d.version
         FROM context.find_document_by_key($1, $2) f
         JOIN context.documents d ON d.id = f.document_id
         -- The caller's own key on a document they can no longer edit goes to a new document.
         WHERE f.usable OR NOT EXISTS (
           SELECT FROM context.document_keys k
           WHERE k.document_id = f.document_id AND k.space = $1 AND k.key = $2 AND k.current)",
    )
    .bind(space.as_str())
    .bind(key.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let Some(found) = found else {
        return Ok(None);
    };
    let id: DocumentUuid = found.entity_uuid("document_id")?;
    if found.get("usable") {
        return Ok(Some(id));
    }
    let title: String = found.get("title");
    let version: i32 = found.get("version");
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
            "version": version,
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
    let UpsertDocumentParams {
        space,
        title,
        fields,
        co_owners,
        circles,
    } = params;
    let DocumentFields {
        body,
        tags,
        starts_on,
        ends_on,
        external_key,
        aliases,
    } = fields;

    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let own_key = external_key.as_ref().filter(|key| !key.is_import());
                if let Some(key) = own_key
                    && let Some(id) = document_to_update(tx, &space, key).await?
                {
                    // A document that has just left the space must not receive this save.
                    let row = sqlx::query(returning_saved_document!(
                        "UPDATE context.documents
                         SET
                           title     = $3,
                           body      = COALESCE($4, body),
                           tags      = COALESCE($5, tags),
                           starts_on = COALESCE($6, starts_on),
                           ends_on   = COALESCE($7, ends_on)
                         WHERE id = $1 AND space = $2 AND archived_at IS NULL"
                    ))
                    .bind(id.as_uuid())
                    .bind(space.as_str())
                    .bind(title.as_str())
                    .bind(body.as_ref().map(DocumentBody::as_str))
                    .bind(&tags)
                    .bind(starts_on.map(ToSqlx::to_sqlx))
                    .bind(ends_on.map(ToSqlx::to_sqlx))
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "The document under this external_key was moved or archived during the save. Retry.",
                        )
                    })?;
                    let changed = save_search_aliases(tx, id, aliases.as_deref()).await?;
                    let external_key = external_key.map(ExternalKey::into_inner);
                    return Ok(SavedRow { row, external_key, changed });
                }

                // NULL external keys never conflict with the partial unique index.
                // An upsert keeps the fields the caller left out.
                let row = sqlx::query(returning_saved_document!(
                    "INSERT INTO context.documents (space, title, body, tags, starts_on, ends_on, external_key)
                     VALUES ($1, $2, COALESCE($3, ''), COALESCE($4, '{}'::text[]), $5, $6, $7)
                     ON CONFLICT (space, external_key)
                       WHERE external_key IS NOT NULL AND archived_at IS NULL
                     DO UPDATE SET
                       title     = EXCLUDED.title,
                       body      = COALESCE($3, documents.body),
                       tags      = COALESCE($4, documents.tags),
                       starts_on = COALESCE($5, documents.starts_on),
                       ends_on   = COALESCE($6, documents.ends_on)"
                ))
                .bind(space.as_str())
                .bind(title.as_str())
                .bind(body.as_ref().map(DocumentBody::as_str))
                .bind(&tags)
                .bind(starts_on.map(ToSqlx::to_sqlx))
                .bind(ends_on.map(ToSqlx::to_sqlx))
                .bind(external_key.as_ref().filter(|key| key.is_import()).map(ExternalKey::as_str))
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let document_id: DocumentUuid = row.entity_uuid("id")?;
                let changed = save_search_aliases(tx, document_id, aliases.as_deref()).await?;
                if let Some(key) = own_key {
                    set_document_key(tx, document_id, Some(key.as_str())).await?;
                }
                if row.get("created") {
                    apply_create_only_acls(tx, document_id, &co_owners, &circles).await?;
                }
                let external_key = external_key.map(ExternalKey::into_inner);
                Ok(SavedRow { row, external_key, changed })
            })
        })
        .await?;

    finish_save(pools, out)
}

/// Apply a partial edit, preserving omitted fields and checking the caller's version.
pub async fn patch_document_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    expected_version: i32,
    title: Option<&str>,
    body: Option<&str>,
    tags: Option<&[String]>,
) -> Result<(), AppError> {
    let updated = sqlx::query(
        "UPDATE context.documents
         SET
           title = COALESCE($3::text, title),
           body  = COALESCE($4::text, body),
           tags  = COALESCE($5::text[], tags)
         WHERE id = $1::uuid
           AND version = $2::integer
           AND archived_at IS NULL",
    )
    .bind(document_id.as_uuid())
    .bind(expected_version)
    .bind(title)
    .bind(body)
    .bind(tags)
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    if updated.rows_affected() == 1 {
        return Ok(());
    }
    let conflict = refused_edit(tx, document_id, expected_version).await?;
    Err(conflict.into_app_error(Some("Reload and try again.")))
}
