//! Which records are there, who may open them, and how are they found?
//!
//! Never knows: Stored bytes and other systems.

pub mod agents;
pub mod approvals;
pub mod circles;
pub mod documents;
pub mod embeddings;
pub mod files;
pub mod orientation;
pub mod requests;
pub mod sharing;
pub mod trash;

use jiff::Timestamp;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::tx::UserTx;
use myctx_core::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, keys, to_raw_uuids};
use myctx_types::{
    AclRole, AuthScope, CircleAccess, CircleName, RecordLevel, RecordUuid, SpaceName, UserId,
    Username,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

use crate::sharing::{AttachedRecord, own_attached_in_tx};

/// Ordering strategy for member lists (`circle_members` and `document_members`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberOrder {
    /// `owner`, `write`, `read`, then username ascending (Console UI).
    RoleThenUsername,
    /// Username ascending (MCP tools).
    UsernameAsc,
    /// Role alphabetical then username ascending (Console document relations).
    RoleAlphaThenUsername,
}

pub fn access_role(level: i16) -> AclRole {
    AclRole::from_level(level).unwrap_or(AclRole::Read)
}

/// Caller identity from `context.whoami()`.
#[derive(Debug, Clone)]
pub struct WhoamiRow {
    pub user_id: Option<UserId>,
    pub username: Username,
    pub allowed_spaces: Vec<SpaceName>,
}

/// Active circle membership summary from `context.my_circles()`.
#[derive(Debug, Clone)]
pub struct MyCircleRow {
    pub circle: CircleName,
    pub role: AclRole,
    pub auto_co_own: bool,
    pub description: String,
    pub member_count: i64,
    pub document_count: i64,
    pub file_count: i64,
}

/// Direct user membership row on a document (`context.record_members`).
/// MCP tools return it as it is. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct DocumentMemberRow {
    pub member: Username,
    pub role: AclRole,
    pub added_at: Timestamp,
}

/// Linked circle row on a document (`context.record_circles`).
/// MCP tools return it as it is. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct DocumentCircleRow {
    pub circle: CircleName,
    pub access: CircleAccess,
    pub added_at: Timestamp,
}

/// Structured optimistic-lock conflict details returned by versioned document mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionConflictDetails {
    pub expected_revision: i32,
    pub current_revision: i32,
    pub updated_by: String,
    pub updated_at: Timestamp,
}

impl VersionConflictDetails {
    pub fn to_json(&self) -> Value {
        json!({
            "expected_revision": self.expected_revision,
            "current_revision": self.current_revision,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
        })
    }

    pub fn into_app_error(&self, recovery_guidance: Option<&str>) -> ServiceError {
        let message = match recovery_guidance {
            Some(hint) if !hint.is_empty() => format!(
                "It was changed in the meantime (expected revision {}, current revision {}). {hint}",
                self.expected_revision, self.current_revision
            ),
            _ => format!(
                "It was changed in the meantime (expected revision {}, current revision {}).",
                self.expected_revision, self.current_revision
            ),
        };
        ServiceError::tool_with_details(ErrorCode::VersionConflict, message, self.to_json())
    }

    pub fn from_app_error(err: &ServiceError) -> Option<Self> {
        match err {
            ServiceError::Tool {
                code: ErrorCode::VersionConflict,
                details: Some(details),
                ..
            } => serde_json::from_value(details.clone()).ok(),
            _ => None,
        }
    }
}

/// Error returned by optimistic-locked domain mutations so each adapter (MCP vs Console)
/// formats recovery guidance appropriate for its surface while preserving structured details.
#[derive(Debug, thiserror::Error)]
pub enum VersionedMutationError {
    #[error("it was changed in the meantime")]
    VersionConflict(VersionConflictDetails),
    #[error("{0}")]
    Other(#[source] ServiceError),
}

impl VersionedMutationError {
    pub fn from_tx_error(err: ServiceError) -> Self {
        match VersionConflictDetails::from_app_error(&err) {
            Some(details) => Self::VersionConflict(details),
            None => Self::Other(err),
        }
    }

    pub fn into_app_error(self, conflict_guidance: &str) -> ServiceError {
        match self {
            Self::VersionConflict(details) => details.into_app_error(Some(conflict_guidance)),
            Self::Other(err) => err,
        }
    }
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

/// Check whether the current transaction's effective scope set includes `scope`.
pub async fn has_scope(tx: &mut UserTx, scope: AuthScope) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.has_scope($1)")
        .bind(scope.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// Check the access to all records once for the rest of the transaction, instead of for each row. The answers are
/// the same. For lists and counts, not for one record.
pub async fn check_access_once(tx: &mut UserTx) -> Result<(), ServiceError> {
    sqlx::query("SELECT set_config('myctx.keyword_search','on',true)")
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// The opposite, for a few single records after a list.
pub(crate) async fn check_access_each(tx: &mut UserTx) -> Result<(), ServiceError> {
    sqlx::query("SELECT set_config('myctx.keyword_search','off',true)")
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Whether sharing the record needs a confirmation.
pub async fn is_sensitive(tx: &mut UserTx, record_id: RecordUuid) -> Result<bool, ServiceError> {
    sqlx::query_scalar(
        "SELECT coalesce((SELECT sensitive FROM context.records WHERE id = $1), false)",
    )
    .bind(record_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Make a document or file sensitive or ordinary, as one of its owners, and attached files with it. An assistant can
/// only make it sensitive. Returns the new revision.
pub async fn set_sensitive(
    pools: &DbPools,
    caller: &Caller,
    record_id: RecordUuid,
    expected_revision: i32,
    sensitive: bool,
    also: &[(RecordUuid, i32)],
) -> Result<i32, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let keys = pools.keys();
    let revision =
        set_sensitive_in_tx(&mut tx, record_id, expected_revision, sensitive, also, keys).await?;
    tx.commit().await.map_err(from_sqlx)?;
    if !sensitive {
        pools.wake_file_indexing();
    }
    Ok(revision)
}

/// [`set_sensitive`] that also returns the attached files that the caller owns.
pub async fn set_sensitive_and_list_files(
    pools: &DbPools,
    caller: &Caller,
    record_id: RecordUuid,
    expected_revision: i32,
    sensitive: bool,
    also: &[(RecordUuid, i32)],
) -> Result<(i32, Vec<AttachedRecord>), ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let keys = pools.keys();
    let revision =
        set_sensitive_in_tx(&mut tx, record_id, expected_revision, sensitive, also, keys).await?;
    let attached = own_attached_in_tx(&mut tx, record_id).await?;
    tx.commit().await.map_err(from_sqlx)?;
    if !sensitive {
        pools.wake_file_indexing();
    }
    Ok((revision, attached))
}

/// [`set_sensitive`] in the transaction of the caller.
pub async fn set_sensitive_in_tx(
    tx: &mut UserTx,
    record_id: RecordUuid,
    expected_revision: i32,
    sensitive: bool,
    also: &[(RecordUuid, i32)],
    keys: &Keys,
) -> Result<i32, ServiceError> {
    let records = records_to_mark(tx, record_id, expected_revision, also).await?;
    let document = Some((record_id, expected_revision));
    change_sensitive(tx, document, records, sensitive, keys).await?;
    sqlx::query_scalar("SELECT revision FROM context.records WHERE id = $1")
        .bind(record_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// The record and its attached files, if the caller may mark them.
pub(crate) async fn records_to_mark(
    tx: &mut UserTx,
    record_id: RecordUuid,
    expected_revision: i32,
    also: &[(RecordUuid, i32)],
) -> Result<Vec<(RecordUuid, i32)>, ServiceError> {
    circles::require_owner(tx, record_id, "Only an owner can do this.", None).await?;
    // This also checks that they are attached.
    sharing::with_attached(tx, record_id, expected_revision, also).await
}

/// Make many documents and files sensitive as they are now, all or none. Returns those that changed, and those that were
/// sensitive already.
pub async fn mark_many_sensitive(
    pools: &DbPools,
    caller: &Caller,
    ids: Vec<RecordUuid>,
) -> Result<(Vec<RecordUuid>, Vec<RecordUuid>), ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    for id in &ids {
        circles::require_owner(&mut tx, *id, "Only an owner can do this.", None).await?;
    }
    let records = sqlx::query("SELECT id, revision FROM context.records WHERE id = ANY($1)")
        .bind(to_raw_uuids(&ids))
        .fetch_all(&mut *tx)
        .await
        .map_err(from_sqlx)?
        .iter()
        .map(|row| Ok((row.entity_uuid("id")?, row.get("revision"))))
        .collect::<Result<Vec<_>, ServiceError>>()?;
    let changed = change_sensitive(&mut tx, None, records, true, pools.keys()).await?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(ids.into_iter().partition(|id| changed.contains(id)))
}

/// Returns the records that changed. `document` is the one that the others are attached to, if they are.
async fn change_sensitive(
    tx: &mut UserTx,
    document: Option<(RecordUuid, i32)>,
    records: Vec<(RecordUuid, i32)>,
    sensitive: bool,
    keys: &Keys,
) -> Result<Vec<RecordUuid>, ServiceError> {
    let (ids, _): (Vec<_>, Vec<_>) = records.iter().copied().unzip();
    // The others are like this already, and an assistant may not change what is sensitive.
    let changing =
        sqlx::query("SELECT id FROM context.records WHERE id = ANY($1) AND sensitive <> $2")
            .bind(to_raw_uuids(&ids))
            .bind(sensitive)
            .fetch_all(&mut **tx)
            .await
            .map_err(from_sqlx)?
            .iter()
            .map(|row| row.entity_uuid("id"))
            .collect::<Result<Vec<RecordUuid>, _>>()?;
    let (ids, revisions): (Vec<_>, Vec<_>) = records
        .into_iter()
        .filter(|(id, _)| changing.contains(id))
        .unzip();
    for id in &ids {
        sharing::check_assistant(tx, *id, false).await?;
    }
    if let Some((id, expected)) = document
        && !ids.is_empty()
        && !ids.contains(&id)
    {
        check_revision(tx, id, expected).await?;
    }
    if let (Some(id), Some(revision)) = (ids.first(), revisions.first()) {
        convert_texts(tx, (*id, *revision), sensitive, (&ids, &revisions), keys).await?;
    }
    Ok(changing)
}

/// For a document that stays as it is while its files change. The caller must know it as it is now. A retry finds
/// everything done and needs no check.
pub(crate) async fn check_revision(
    tx: &mut UserTx,
    record_id: RecordUuid,
    expected_revision: i32,
) -> Result<(), ServiceError> {
    let row = sqlx::query(
        "SELECT revision, updated_at, context.person_name(updated_by) AS updated_by
         FROM context.records WHERE id = $1",
    )
    .bind(record_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let current_revision = row.get("revision");
    if current_revision == expected_revision {
        return Ok(());
    }
    Err(VersionConflictDetails {
        expected_revision,
        current_revision,
        updated_by: row.get("updated_by"),
        updated_at: row.timestamp("updated_at"),
    }
    .into_app_error(None))
}

/// Change the records together with their texts.
async fn convert_texts(
    tx: &mut UserTx,
    (first, first_revision): (RecordUuid, i32),
    sensitive: bool,
    (ids, revisions): (&[RecordUuid], &[i32]),
    keys: &Keys,
) -> Result<(), ServiceError> {
    if sensitive {
        keys.require()?;
    }
    // PostgreSQL has no key, so the server converts the current texts and those of all versions. This locks them.
    let texts =
        sqlx::query("SELECT record_id, body, sealed FROM context.texts_to_convert($1, $2, $3)")
            .bind(to_raw_uuids(ids))
            .bind(revisions)
            .bind(sensitive)
            .fetch_all(&mut **tx)
            .await
            .map_err(from_sqlx)?
            .iter()
            .map(|row| {
                let id: RecordUuid = row.entity_uuid("record_id")?;
                let body = keys.text(id, row)?.unwrap_or_default();
                let sealed = match keys::sealed(row)? {
                    Some(sealed) => sealed,
                    None => keys.seal_text(id, &body)?,
                };
                Ok((id, body, sealed))
            })
            .collect::<Result<Vec<_>, ServiceError>>()?;
    let records: Vec<_> = texts.iter().map(|(id, ..)| id.into_uuid()).collect();
    let bodies: Vec<_> = texts.iter().map(|(_, body, _)| body.as_str()).collect();
    let sealed: Vec<_> = texts.iter().map(|(.., sealed)| sealed.as_bytes()).collect();
    sqlx::query("SELECT context.set_sensitive($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(first.as_uuid())
        .bind(first_revision)
        .bind(sensitive)
        .bind(to_raw_uuids(ids))
        .bind(revisions)
        .bind(records)
        .bind(bodies)
        .bind(sealed)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Lock a document row `FOR SHARE` (after write access is confirmed) to serialize against concurrent
/// archive or space move. Fails closed with `DocumentArchived` if archived or `WriteAccessDenied` if vanished.
pub async fn lock_active_document_for_share(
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

/// Resolve an enabled user's UUID by username via `context.resolve_user_id($1)`.
pub async fn resolve_enabled_user_id(
    tx: &mut UserTx,
    member: &Username,
    not_found_msg: &'static str,
) -> Result<UserId, ServiceError> {
    let row = sqlx::query("SELECT context.resolve_user_id($1) AS user_id")
        .bind(member.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    row.opt_entity_uuid("user_id")?
        .ok_or_else(|| ServiceError::tool(ErrorCode::InvalidInput, not_found_msg))
}

/// Load `context.whoami()` inside an active RLS user transaction.
/// Fails closed with `UserDisabled` when `username` is `NULL` (e.g. account disabled concurrently under `READ COMMITTED`).
pub async fn load_whoami(tx: &mut UserTx) -> Result<WhoamiRow, ServiceError> {
    let row = sqlx::query("SELECT user_id, username, allowed_spaces FROM context.whoami()")
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    let Some(username) = row.opt_validated::<Username>("username")? else {
        return Err(ServiceError::tool(
            ErrorCode::UserDisabled,
            "User account is disabled.",
        ));
    };
    Ok(WhoamiRow {
        user_id: row.opt_entity_uuid("user_id")?,
        username,
        allowed_spaces: row.validated_vec("allowed_spaces")?,
    })
}

/// What the caller may do with ordinary documents and files without asking. `None` hides them.
pub async fn load_my_levels(
    tx: &mut UserTx,
) -> Result<(Option<RecordLevel>, Option<RecordLevel>), ServiceError> {
    let (documents, files): (i16, i16) =
        sqlx::query_as("SELECT context.my_level('document'), context.my_level('file')")
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    let level = |rank: i16| {
        usize::try_from(rank - 1)
            .ok()
            .and_then(|index| RecordLevel::VARIANTS.get(index).copied())
    };
    Ok((level(documents), level(files)))
}

/// Whether the person lets this assistant use only a selection of records and circles.
pub async fn only_selected(pools: &DbPools, caller: &Caller) -> Result<bool, ServiceError> {
    only_selected_in_tx(&mut pools.begin_read_tx(caller).await?).await
}

pub(crate) async fn only_selected_in_tx(tx: &mut UserTx) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT NOT context.agent_allows_circle(NULL::text)")
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// Load active circle memberships from `context.my_circles()`.
pub async fn load_my_circles(tx: &mut UserTx) -> Result<Vec<MyCircleRow>, ServiceError> {
    check_access_once(tx).await?;
    let rows = sqlx::query(
        "SELECT circle, role, auto_co_own, description, member_count, document_count, file_count
         FROM context.my_circles()",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    rows.into_iter()
        .map(|r| {
            Ok(MyCircleRow {
                circle: r.validated("circle")?,
                role: r.validated("role")?,
                auto_co_own: r.get("auto_co_own"),
                description: r.get("description"),
                member_count: r.get("member_count"),
                document_count: r.get("document_count"),
                file_count: r.get("file_count"),
            })
        })
        .collect()
}

/// Load direct member and circle ACL rows for a document.
pub async fn load_document_acl_rows(
    tx: &mut UserTx,
    document_id: RecordUuid,
    order: MemberOrder,
) -> Result<(Vec<DocumentMemberRow>, Vec<DocumentCircleRow>), ServiceError> {
    let mut members: Vec<DocumentMemberRow> = sqlx::query(
        "SELECT u.username AS member, im.role, im.added_at
         FROM context.record_members im
         JOIN context.user_directory u ON u.id = im.user_id
         WHERE im.record_id = $1::uuid
         ORDER BY u.username ASC",
    )
    .bind(document_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|r| {
        Ok(DocumentMemberRow {
            member: r.validated("member")?,
            role: r.validated("role")?,
            added_at: r.timestamp("added_at"),
        })
    })
    .collect::<Result<Vec<_>, ServiceError>>()?;

    match order {
        MemberOrder::RoleThenUsername => {
            members.sort_by(|a, b| b.role.cmp(&a.role).then_with(|| a.member.cmp(&b.member)))
        }
        MemberOrder::RoleAlphaThenUsername => {
            members.sort_by(|a, b| {
                a.role
                    .as_str()
                    .cmp(b.role.as_str())
                    .then_with(|| a.member.cmp(&b.member))
            });
        }
        MemberOrder::UsernameAsc => {}
    }

    // Do NOT inner-join `context.circles` so linked circles the viewer is not a member of remain visible.
    let circles = sqlx::query(
        "SELECT circle, access, added_at
         FROM context.record_circles
         WHERE record_id = $1::uuid
         ORDER BY circle ASC",
    )
    .bind(document_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|r| {
        Ok(DocumentCircleRow {
            circle: r.validated("circle")?,
            access: r.validated("access")?,
            added_at: r.timestamp("added_at"),
        })
    })
    .collect::<Result<Vec<_>, ServiceError>>()?;

    Ok((members, circles))
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn access_level_mapping_matches_sql_semantics() {
        assert_eq!(AclRole::from_level(3), Some(AclRole::Owner));
        assert_eq!(AclRole::from_level(2), Some(AclRole::Write));
        assert_eq!(AclRole::from_level(1), Some(AclRole::Read));
        assert_eq!(AclRole::from_level(0), None);
        assert_eq!(AclRole::from_level(-1), None);

        assert_eq!(access_role(3), AclRole::Owner);
        assert_eq!(access_role(2), AclRole::Write);
        assert_eq!(access_role(1), AclRole::Read);
        assert_eq!(access_role(0), AclRole::Read);
    }

    #[test]
    fn version_conflict_details_roundtrip_and_adapter_messages() -> anyhow::Result<()> {
        let updated_at = "2026-12-15T00:00:00Z".parse::<Timestamp>()?;
        let details = VersionConflictDetails {
            expected_revision: 2,
            current_revision: 5,
            updated_by: "alice".to_string(),
            updated_at,
        };

        let neutral = details.into_app_error(None);
        assert_eq!(
            VersionConflictDetails::from_app_error(&neutral),
            Some(details.clone())
        );

        let wrapped = VersionedMutationError::from_tx_error(neutral);
        let console_err = wrapped.into_app_error("Reload and try again.");
        assert_eq!(console_err.code(), ErrorCode::VersionConflict);
        assert_eq!(
            console_err.public_message(),
            "It was changed in the meantime (expected revision 2, current revision 5). Reload and try again."
        );
        assert!(!console_err.public_message().contains("get_record"));
        assert_eq!(
            console_err
                .details()
                .context("missing version conflict details")?["current_revision"],
            5
        );

        let mcp_err = VersionedMutationError::VersionConflict(details)
            .into_app_error("Call `get_record(include_archived=true)` to reload before retrying.");
        assert!(
            mcp_err
                .public_message()
                .contains("get_record(include_archived=true)")
        );
        Ok(())
    }
}
