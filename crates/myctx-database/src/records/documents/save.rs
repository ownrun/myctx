//! Create, upsert and update documents under the caller's RLS policies, with their keys and
//! search aliases.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_hidden_text::{first_hidden, without_noise};
use myctx_sealing::Keys;
use myctx_types::{
    AuthScope, DocumentTitle, ExpectedRevision, ExternalKey, RecordKind, RecordLevel, RecordPrefix,
    RecordText, RecordTitle, RecordUuid, SpaceName,
};
use serde_json::json;
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::access::{MemberOrder, load_document_acl_rows};
use crate::records::documents::edits::{TextReplacement, replace_pieces};
use crate::records::texts::{StoredText, stored_text, text};
use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError, VersionConflictDetails};
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

/// Fields a save under a key may leave out. An omitted field keeps its stored value.
#[derive(Debug, Default)]
pub struct DocumentFields {
    pub body: Option<RecordText>,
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
    pub expected_revision: ExpectedRevision,
    pub patch: RecordPatch,
    /// Change parts of the text, in place of a whole one in `patch`.
    pub replacements: Vec<TextReplacement>,
}

#[derive(Debug)]
pub struct UpsertDocumentParams {
    pub space: SpaceName,
    pub title: DocumentTitle,
    /// Encrypts the text of a new document. One that is already there must be sensitive.
    pub sensitive: bool,
    pub fields: DocumentFields,
}

#[derive(Debug)]
pub struct SavedDocument {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    /// `None` for an assistant with an approval, because only the function for approved reads shows versions.
    pub version: Option<i32>,
    pub revision: i32,
    pub sensitive: bool,
    pub created: bool,
    pub changed: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

async fn load_saved(
    tx: &mut UserTx,
    id: RecordUuid,
    created: bool,
    changed: bool,
) -> Result<SavedDocument, ServiceError> {
    let row = sqlx::query(
        "SELECT r.kind, r.space, r.prefix, r.title, r.tags,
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
    .map_err(from_sqlx)?;
    Ok(SavedDocument {
        id,
        kind: row.validated("kind")?,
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

/// Check that the caller may edit an active record at the revision they have seen, and return what it holds now.
/// The change itself checks again under its lock.
pub(super) async fn check_edit(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: ExpectedRevision,
) -> Result<PgRow, ServiceError> {
    let row = lock_record(tx, id).await?;
    if row.get::<i16, _>("my_access") < 2 {
        return Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "You only have read access and cannot edit it.",
        ));
    }
    if !row.get::<bool, _>("may_write") {
        return Err(ServiceError::insufficient_scope(
            match row.validated("kind")? {
                RecordKind::Document => &[AuthScope::ContextRead, AuthScope::ContextWrite],
                RecordKind::File => &[AuthScope::VaultRead, AuthScope::VaultWrite],
            },
        ));
    }
    // An approval does not work for it, so do not send the assistant to ask.
    if row.opt_timestamp("archived_at").is_some() {
        return Err(ServiceError::tool(
            ErrorCode::RecordArchived,
            "It is archived and cannot be edited directly.",
        ));
    }
    if !row.get::<bool, _>("may_edit") {
        return Err(ServiceError::approval_required(&[id], RecordLevel::Edit));
    }
    if row.get::<i32, _>("revision") != expected_revision.into_inner() {
        return Err(version_conflict_err(expected_revision, &row));
    }
    Ok(row)
}

/// Wait for others who change the record, so that the answer still holds for the next statement. An assistant that needs
/// an approval gets no lock here, only in the function that saves.
async fn lock_record(tx: &mut UserTx, id: RecordUuid) -> Result<PgRow, ServiceError> {
    sqlx::query("SELECT FROM context.records WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    fetch_document_diag(tx, id).await
}

async fn fetch_document_diag(
    tx: &mut UserTx,
    document_id: RecordUuid,
) -> Result<PgRow, ServiceError> {
    sqlx::query(
        "SELECT id, kind, starts_on, ends_on, sensitive, revision, archived_at, updated_at,
                context.has_scope(CASE kind WHEN 'file' THEN 'vault:write' ELSE 'context:write' END) AS may_write,
                context.may_edit(id) AS may_edit,
                context.person_name(updated_by) AS updated_by,
                context.my_record_access(id) AS my_access
         FROM context.records WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Not found."))
}

fn version_conflict_err(expected_revision: ExpectedRevision, row: &PgRow) -> ServiceError {
    VersionConflictDetails {
        expected_revision: expected_revision.into_inner(),
        current_revision: row.get("revision"),
        updated_by: row.get("updated_by"),
        updated_at: row.timestamp("updated_at"),
    }
    .into_app_error(None)
}

/// Change what the patch holds, of a record that `lock_record` returned. Returns whether anything is new.
async fn save_fields(
    tx: &mut UserTx,
    before: &PgRow,
    patch: &RecordPatch,
    keys: &Keys,
) -> Result<bool, ServiceError> {
    let id: RecordUuid = before.entity_uuid("id")?;
    let revision: i32 = before.get("revision");
    let title = patch.title.as_ref().map(|title| title.as_str());
    if let Some(title) = title
        && before.validated::<RecordKind>("kind")? == RecordKind::Document
    {
        DocumentTitle::try_new(title)?;
    }
    let aliases = patch.search_aliases.as_deref();
    let new_aliases = match aliases {
        None => false,
        Some([]) if before.get("sensitive") => false,
        Some(_) if before.get("sensitive") => {
            return Err(aliases_refused());
        }
        // They do not count as a change of the record, so ask before the save.
        Some(aliases) => sqlx::query_scalar(
            "SELECT search_aliases <> $2 FROM context.record_texts WHERE record_id = $1",
        )
        .bind(id.as_uuid())
        .bind(aliases)
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .unwrap_or(false),
    };
    let date = |new: Option<Option<Timestamp>>, column: &str| {
        new.unwrap_or_else(|| before.opt_timestamp(column))
            .map(ToSqlx::to_sqlx)
    };
    // The record is locked, so it stays sensitive or ordinary until the save.
    let body = patch
        .body
        .clone()
        .map(|body| stored_text(keys, id, before.get("sensitive"), body))
        .transpose()?;
    let saved: i32 =
        sqlx::query_scalar("SELECT context.save_record($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)")
            .bind(id.as_uuid())
            .bind(revision)
            .bind(date(patch.starts_on, "starts_on"))
            .bind(date(patch.ends_on, "ends_on"))
            .bind(title)
            .bind(body.as_ref().map(StoredText::readable))
            .bind(&patch.tags)
            .bind(patch.prefix.as_ref().map(RecordPrefix::as_str))
            .bind(aliases)
            .bind(body.as_ref().and_then(StoredText::sealed_bytes))
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    let mut changed = saved != revision || new_aliases;
    if let Some(key) = &patch.external_key {
        let (import_key, own_key) = split_key(key.as_ref());
        if changes_import_key(tx, id, key.as_ref()).await? {
            sqlx::query("SELECT context.set_import_key($1, $2)")
                .bind(id.as_uuid())
                .bind(import_key)
                .execute(&mut **tx)
                .await
                .map_err(from_sqlx)?;
            changed = true;
        }
        if key.is_none() || own_key.is_some() {
            changed |= set_document_key(tx, id, own_key).await?;
        }
    }
    Ok(changed)
}

async fn set_document_key(
    tx: &mut UserTx,
    id: RecordUuid,
    key: Option<&str>,
) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.set_record_key($1, $2)")
        .bind(id.as_uuid())
        .bind(key)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// The current text of a record that `check_edit` returned, and whether an approval opened it. That is logged as a
/// read, and there is a savepoint `text_read` after it.
async fn text_to_change(
    tx: &mut UserTx,
    before: &PgRow,
    keys: &Keys,
) -> Result<(RecordText, bool), ServiceError> {
    let id: RecordUuid = before.entity_uuid("id")?;
    // With an approval `lock_record` could not lock it, and the approval must be locked after the record.
    sqlx::query("SELECT context.lock_to_edit($1, $2)")
        .bind(id.as_uuid())
        .bind(before.get::<i32, _>("revision"))
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    let readable =
        sqlx::query("SELECT body, sealed FROM context.record_texts WHERE record_id = $1")
            .bind(id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    if let Some(row) = readable {
        return Ok((text(keys, id, &row)?.unwrap_or_default(), false));
    }
    // Only the description of a file, never its contents. The approval read stays in the log
    // even if the match fails or another field of the save is refused.
    let approved = sqlx::query("SELECT body, sealed FROM context.read_approved($1)")
        .bind(id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .ok_or_else(|| ServiceError::approval_required(&[id], RecordLevel::Edit))?;
    let text = text(keys, id, &approved)?.unwrap_or_default();
    sqlx::query("SAVEPOINT text_read")
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok((text, true))
}

/// Update an active document or file at the revision that the caller has seen.
pub async fn update_document(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    params: UpdateDocumentParams,
) -> Result<SavedDocument, ServiceError> {
    let keys = keys.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let UpdateDocumentParams {
                    document_id: id,
                    expected_revision,
                    mut patch,
                    replacements,
                } = params;
                let before = check_patch(tx, id, expected_revision, &patch).await?;
                if replacements.is_empty() {
                    return change_record(tx, &before, &patch, &keys).await.map(Ok);
                }
                let (text, approved) = text_to_change(tx, &before, &keys).await?;
                let changed = async {
                    patch.body = Some(replace_pieces(&text, &replacements)?);
                    change_record(tx, &before, &patch, &keys).await
                }
                .await;
                match changed {
                    // Each refusal says something about the text, so the entry in the log about the read must stay.
                    Err(refused) if approved => {
                        sqlx::query("ROLLBACK TO SAVEPOINT text_read")
                            .execute(&mut **tx)
                            .await
                            .map_err(from_sqlx)?;
                        Ok(Err(refused))
                    }
                    changed => changed.map(Ok),
                }
            })
        })
        .await
        .flatten()
}

/// Change a record that `check_edit` returned, and its key.
async fn change_record(
    tx: &mut UserTx,
    before: &PgRow,
    patch: &RecordPatch,
    keys: &Keys,
) -> Result<SavedDocument, ServiceError> {
    let id: RecordUuid = before.entity_uuid("id")?;
    let changed = save_fields(tx, before, patch, keys).await?;
    load_saved(tx, id, false, changed).await
}

/// Whether this sets another import key, or removes the one that the document has.
async fn changes_import_key(
    tx: &mut UserTx,
    id: RecordUuid,
    key: Option<&ExternalKey>,
) -> Result<bool, ServiceError> {
    let (import_key, _) = split_key(key);
    if key.is_some() && import_key.is_none() {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.records
         WHERE id = $1 AND kind = 'document' AND external_key IS DISTINCT FROM $2)",
    )
    .bind(id.as_uuid())
    .bind(import_key)
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// The key of an import belongs to the document, any other to the caller.
fn split_key(key: Option<&ExternalKey>) -> (Option<&str>, Option<&str>) {
    match key {
        Some(key) if key.is_import() => (Some(key.as_str()), None),
        key => (None, key.map(ExternalKey::as_str)),
    }
}

/// For a space and a key. A sign-in has the same number in `02_users.sql`, but its names always contain `chr(31)`, which
/// is in no space and no key.
const DOCUMENT_KEY_LOCK: i64 = 7105;

/// The document that the key names in this space, if there is one to update.
async fn document_to_update(
    tx: &mut UserTx,
    space: &SpaceName,
    key: &ExternalKey,
) -> Result<Option<RecordUuid>, ServiceError> {
    // Two first saves under one key must not create two documents, also from two members of a circle.
    tx.lock(
        &format!("{}/{}", space.as_str(), key.as_str()),
        DOCUMENT_KEY_LOCK,
    )
    .await?;
    let found = sqlx::query(
        "SELECT f.record_id, f.usable, d.title, d.revision, d.space, d.archived_at IS NOT NULL AS archived,
                context.my_record_access(d.id) >= 2 AS can_write,
                d.external_key IS NOT DISTINCT FROM $2 AS import_key, k.record_id IS NOT NULL AS own_key,
                d.archived_at IS NULL AND CASE WHEN k.record_id IS NULL THEN d.space = $1 ELSE k.current END AS in_use
         FROM context.find_record_by_key($1, $2) f JOIN context.records d ON d.id = f.record_id
         LEFT JOIN context.record_keys k ON k.record_id = d.id AND k.space = $1 AND k.key = $2",
    )
    .bind(space.as_str())
    .bind(key.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let Some(found) = found else {
        return Ok(None);
    };
    let id: RecordUuid = found.entity_uuid("record_id")?;
    if found.get("usable") {
        return Ok(Some(id));
    }
    let own_key: bool = found.get("own_key");
    let in_use: bool = found.get("in_use");
    if in_use && found.get("can_write") && (own_key || found.get("import_key")) {
        return Err(ServiceError::approval_required(&[id], RecordLevel::Edit));
    }
    // The caller's own key on a document they can no longer edit goes to a new document.
    if in_use && own_key {
        return Ok(None);
    }
    let title: String = found.get("title");
    let revision: i32 = found.get("revision");
    let (members, circles) = load_document_acl_rows(tx, id, MemberOrder::UsernameAsc).await?;
    let members: Vec<String> = members.into_iter().map(|m| m.member.into_inner()).collect();
    let circles: Vec<String> = circles.into_iter().map(|c| c.circle.into_inner()).collect();
    let message = if in_use {
        format!(
            "Nothing was saved. In `{space}`, this external_key already names document {id}, which others can read. If you can edit it and want to write there, update it by `id` and pass `external_key` to use the key yourself. Otherwise choose another key."
        )
    } else {
        format!(
            "Nothing was saved. In `{space}`, this external_key still belongs to document {id}, which is archived or has left the space. If you want to write there, restore it if it is archived, update it by `id` and pass `external_key` to use the key again. Otherwise choose another key."
        )
    };
    Err(ServiceError::tool_with_details(
        ErrorCode::ExternalKeyConflict,
        message,
        json!({
            "document_id": id,
            "title": title,
            "revision": revision,
            "space": found.get::<String, _>("space"),
            "archived": found.get::<bool, _>("archived"),
            "readable_by": { "members": members, "circles": circles },
        }),
    ))
}

/// Create a document, or update the active one that `external_key` already names in the space.
pub async fn upsert_document(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    params: UpsertDocumentParams,
) -> Result<SavedDocument, ServiceError> {
    let keys = keys.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let UpsertDocumentParams {
                    space,
                    title,
                    sensitive,
                    fields,
                } = params;
                let (import_key, own_key) = split_key(fields.external_key.as_ref());
                if let Some(key) = fields.external_key.as_ref()
                    && let Some(id) = document_to_update(tx, &space, key).await?
                {
                    let before = lock_record(tx, id).await?;
                    // A document that has just lost the key, left the space or was archived must not receive this save.
                    if document_to_update(tx, &space, key).await? != Some(id) {
                        return Err(key_moved());
                    }
                    if sensitive && !before.get::<bool, _>("sensitive") {
                        return Err(ServiceError::tool_with_details(
                            ErrorCode::InvalidInput,
                            "Nothing was saved. This external_key names a document that is not sensitive. Mark it as sensitive first.",
                            json!({ "document_id": id, "revision": before.get::<i32, _>("revision") }),
                        ));
                    }
                    let patch = RecordPatch {
                        title: Some(RecordTitle::try_new(title.as_str())?),
                        body: fields.body,
                        tags: fields.tags,
                        prefix: fields.prefix,
                        starts_on: fields.starts_on.map(Some),
                        ends_on: fields.ends_on.map(Some),
                        search_aliases: fields.aliases,
                        external_key: None,
                    };
                    return change_record(tx, &before, &patch, &keys).await;
                }

                if sensitive && fields.aliases.as_ref().is_some_and(|aliases| !aliases.is_empty()) {
                    return Err(aliases_refused());
                }
                let id = RecordUuid::now_v7();
                let body = fields.body.unwrap_or_default();
                let body = stored_text(&keys, id, sensitive, body)?;
                let id: Option<Uuid> = sqlx::query_scalar(
                    "SELECT context.add_record(
                       p_kind => 'document', p_space => $1, p_title => $2, p_body => $3, p_tags => $4,
                       p_prefix => $5, p_starts => $6, p_ends => $7, p_key => $8, p_aliases => $9,
                       p_sensitive => $10, p_sealed => $11, p_id => $12)",
                )
                .bind(space.as_str())
                .bind(title.as_str())
                .bind(body.readable())
                .bind(fields.tags.as_deref().unwrap_or_default())
                .bind(fields.prefix.as_ref().map_or("", RecordPrefix::as_str))
                .bind(fields.starts_on.map(ToSqlx::to_sqlx))
                .bind(fields.ends_on.map(ToSqlx::to_sqlx))
                .bind(import_key)
                .bind(fields.aliases.as_deref().unwrap_or_default())
                .bind(sensitive)
                .bind(body.sealed_bytes())
                .bind(id.as_uuid())
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)?;
                let id = RecordUuid::from_non_nil(id.ok_or_else(key_moved)?)?;
                if let Some(key) = own_key {
                    set_document_key(tx, id, Some(key)).await?;
                }
                load_saved(tx, id, true, true).await
            })
        })
        .await
}

/// Aliases are phrases, independent of the catalog tag syntax.
pub fn normalize_search_aliases(terms: &[String]) -> Result<Vec<String>, ServiceError> {
    if terms.len() > 32 {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide at most 32 search aliases.",
        ));
    }
    let mut result = terms.iter().map(|term| {
        let term = without_noise(term.to_lowercase()).trim().to_owned();
        if !term.chars().any(char::is_alphanumeric)
            || term.chars().any(char::is_control)
            || first_hidden(&term).is_some()
            || term.chars().count() > 63
            || term
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w.chars().count() > 40)
        {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Use short search aliases with letters or digits and without hidden characters (max 63 characters, 40 per word).",
            ));
        }
        Ok(term)
    }).collect::<Result<Vec<_>, _>>()?;
    result.sort();
    result.dedup();
    Ok(result)
}

pub(crate) fn aliases_refused() -> ServiceError {
    ServiceError::tool(
        ErrorCode::InvalidInput,
        "Nothing was saved. A sensitive record cannot have `search_aliases`, because assistants can find it by them.",
    )
}

fn key_moved() -> ServiceError {
    ServiceError::tool(
        ErrorCode::ExternalKeyConflict,
        "The document under this external_key was moved, archived or added during the save. Retry.",
    )
}

/// What a person changes of a document or file. A date that is `Some(None)` is removed, a missing one stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordPatch {
    pub title: Option<RecordTitle>,
    /// The text of a document or the description of a file.
    pub body: Option<RecordText>,
    pub tags: Option<Vec<String>>,
    pub prefix: Option<RecordPrefix>,
    pub starts_on: Option<Option<Timestamp>>,
    pub ends_on: Option<Option<Timestamp>>,
    /// A change of them makes no version and no new revision.
    pub search_aliases: Option<Vec<String>>,
    /// `Some(None)` takes the key away.
    pub external_key: Option<Option<ExternalKey>>,
}

/// Check the key before reading any text for a replacement.
async fn check_patch(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: ExpectedRevision,
    patch: &RecordPatch,
) -> Result<PgRow, ServiceError> {
    let before = check_edit(tx, id, expected_revision).await?;
    if patch.external_key.is_some() && before.validated::<RecordKind>("kind")? == RecordKind::File {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Nothing was saved. A file has no `external_key`.",
        ));
    }
    Ok(before)
}

/// Change a document or file at the revision that the caller has seen.
pub(super) async fn patch_record_in_tx(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: ExpectedRevision,
    patch: RecordPatch,
    keys: &Keys,
) -> Result<(), ServiceError> {
    let before = check_patch(tx, id, expected_revision, &patch).await?;
    save_fields(tx, &before, &patch, keys).await?;
    Ok(())
}
