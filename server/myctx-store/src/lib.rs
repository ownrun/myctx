pub mod agents;
pub mod approvals;
pub mod circles;
pub mod documents;
pub mod embeddings;
pub mod files;
pub mod secrets;

use jiff::Timestamp;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowValidated};
use myctx_types::{
    AclRole, AuthScope, CircleAccess, CircleName, DocumentUuid, SpaceName, UserId, Username,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};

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
}

/// Direct user membership row on a document (`context.document_members`).
/// MCP tools return it as it is. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct DocumentMemberRow {
    pub member: Username,
    pub role: AclRole,
    pub from_version: i32,
}

/// Linked circle row on a document (`context.document_circles`).
/// MCP tools return it as it is. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct DocumentCircleRow {
    pub circle: CircleName,
    pub access: CircleAccess,
    pub from_version: i32,
}

/// Vault table privileges checked AFTER confirming schema USAGE.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultSecretPrivileges {
    pub can_select_secrets: bool,
    pub can_write_secrets: bool,
}

/// Structured optimistic-lock conflict details returned by versioned document mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionConflictDetails {
    pub expected_version: i32,
    pub current_version: i32,
    pub updated_by: String,
    pub updated_at: Timestamp,
}

impl VersionConflictDetails {
    pub fn to_json(&self) -> Value {
        json!({
            "expected_version": self.expected_version,
            "current_version": self.current_version,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
        })
    }

    pub fn into_app_error(&self, recovery_guidance: Option<&str>) -> AppError {
        let message = match recovery_guidance {
            Some(hint) if !hint.is_empty() => format!(
                "Document was modified concurrently (expected v{}, current v{}). {hint}",
                self.expected_version, self.current_version
            ),
            _ => format!(
                "Document was modified concurrently (expected v{}, current v{}).",
                self.expected_version, self.current_version
            ),
        };
        AppError::tool_with_details(ErrorCode::VersionConflict, message, self.to_json())
    }

    pub fn from_app_error(err: &AppError) -> Option<Self> {
        match err {
            AppError::Tool {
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
    #[error("Document version conflict")]
    VersionConflict(VersionConflictDetails),
    #[error("{0}")]
    Other(#[source] AppError),
}

impl VersionedMutationError {
    pub fn from_tx_error(err: AppError) -> Self {
        match VersionConflictDetails::from_app_error(&err) {
            Some(details) => Self::VersionConflict(details),
            None => Self::Other(err),
        }
    }

    pub fn into_app_error(self, conflict_guidance: &str) -> AppError {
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
pub async fn has_scope(
    tx: &mut Transaction<'_, Postgres>,
    scope: AuthScope,
) -> Result<bool, AppError> {
    sqlx::query_scalar("SELECT context.has_scope($1)")
        .bind(scope.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

pub async fn can_read_vault(tx: &mut Transaction<'_, Postgres>) -> Result<bool, AppError> {
    has_scope(tx, AuthScope::VaultRead).await
}

/// Tell a caller without `vault:read` why, instead of finding no file.
pub async fn require_vault_read(
    tx: &mut Transaction<'_, Postgres>,
    err_msg: &'static str,
) -> Result<(), AppError> {
    if !can_read_vault(tx).await? {
        return Err(AppError::tool(ErrorCode::VaultAccessDenied, err_msg));
    }
    Ok(())
}

/// Check the table privileges on secret fields AND Console access.
pub async fn vault_secret_privileges(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<VaultSecretPrivileges, AppError> {
    let row = sqlx::query(
        "SELECT
           (
             pg_catalog.has_table_privilege(current_user, 'vault.field_versions', 'SELECT')
             AND context.has_scope('console:full')
           ) AS can_select_secrets,
           (
             pg_catalog.has_table_privilege(current_user, 'vault.field_versions', 'SELECT')
             AND pg_catalog.has_table_privilege(current_user, 'vault.field_versions', 'INSERT')
             AND context.has_scope('console:full')
           ) AS can_write_secrets",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(VaultSecretPrivileges {
        can_select_secrets: row.get("can_select_secrets"),
        can_write_secrets: row.get("can_write_secrets"),
    })
}

/// Existence-only check for an attached vault secret via `context.document_has_secret(uuid)`.
/// Works for any caller with read access to the document even without `vault:read` scope,
/// and never touches a value.
pub async fn check_document_has_secret(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<Option<bool>, AppError> {
    let exists: bool = sqlx::query_scalar("SELECT context.document_has_secret($1::uuid)")
        .bind(document_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(Some(exists))
}

/// Fail-closed existence check for sharing/move confirmation gates via `context.document_has_secret(uuid)`.
pub async fn check_document_has_secret_strict(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<Option<bool>, AppError> {
    check_document_has_secret(tx, document_id).await
}

/// Lock a document row `FOR SHARE` (after write access is confirmed) to serialize against concurrent
/// archive or space move. Fails closed with `DocumentArchived` if archived or `WriteAccessDenied` if vanished.
pub async fn lock_active_document_for_share(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    archived_msg: &'static str,
) -> Result<(), AppError> {
    let locked_active: Option<bool> = sqlx::query_scalar(
        "SELECT archived_at IS NULL FROM context.documents WHERE id = $1::uuid FOR SHARE",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    match locked_active {
        Some(true) => Ok(()),
        Some(false) => Err(AppError::tool(ErrorCode::DocumentArchived, archived_msg)),
        None => Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            "Write access to this document is no longer available.",
        )),
    }
}

/// Resolve an enabled user's UUID by username via `context.resolve_user_id($1)`.
pub async fn resolve_enabled_user_id(
    tx: &mut Transaction<'_, Postgres>,
    member: &Username,
    not_found_msg: &'static str,
) -> Result<UserId, AppError> {
    let row = sqlx::query("SELECT context.resolve_user_id($1) AS user_id")
        .bind(member.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    row.opt_entity_uuid("user_id")?
        .ok_or_else(|| AppError::tool(ErrorCode::InvalidInput, not_found_msg))
}

/// Load `context.whoami()` inside an active RLS user transaction.
/// Fails closed with `UserDisabled` when `username` is `NULL` (e.g. account disabled concurrently under `READ COMMITTED`).
pub async fn load_whoami(tx: &mut Transaction<'_, Postgres>) -> Result<WhoamiRow, AppError> {
    let row = sqlx::query("SELECT user_id, username, allowed_spaces FROM context.whoami()")
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    let Some(username) = row.opt_validated::<Username>("username")? else {
        return Err(AppError::tool(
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

/// Load active circle memberships from `context.my_circles()`.
pub async fn load_my_circles(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<MyCircleRow>, AppError> {
    let rows = sqlx::query(
        "SELECT circle, role, auto_co_own, description, member_count, document_count
         FROM context.my_circles()",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    rows.into_iter()
        .map(|r| {
            Ok(MyCircleRow {
                circle: r.validated("circle")?,
                role: r.validated("role")?,
                auto_co_own: r.get("auto_co_own"),
                description: r.get("description"),
                member_count: r.get("member_count"),
                document_count: r.get("document_count"),
            })
        })
        .collect()
}

/// Load direct member and circle ACL rows for a document.
pub async fn load_document_acl_rows(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    order: MemberOrder,
) -> Result<(Vec<DocumentMemberRow>, Vec<DocumentCircleRow>), AppError> {
    let mut members: Vec<DocumentMemberRow> = sqlx::query(
        "SELECT u.username AS member, im.role, im.from_version
         FROM context.document_members im
         JOIN context.user_directory u ON u.id = im.user_id
         WHERE im.document_id = $1::uuid
         ORDER BY u.username ASC",
    )
    .bind(document_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| {
        Ok(DocumentMemberRow {
            member: r.validated("member")?,
            role: r.validated("role")?,
            from_version: r.get("from_version"),
        })
    })
    .collect::<Result<Vec<_>, AppError>>()?;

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
        "SELECT circle, access, from_version
         FROM context.document_circles
         WHERE document_id = $1::uuid
         ORDER BY circle ASC",
    )
    .bind(document_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| {
        Ok(DocumentCircleRow {
            circle: r.validated("circle")?,
            access: r.validated("access")?,
            from_version: r.get("from_version"),
        })
    })
    .collect::<Result<Vec<_>, AppError>>()?;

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
            expected_version: 2,
            current_version: 5,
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
        let console_payload = console_err.mcp_error_payload();
        assert_eq!(console_payload.error.code, ErrorCode::VersionConflict);
        assert_eq!(
            console_payload.error.message,
            "Document was modified concurrently (expected v2, current v5). Reload and try again."
        );
        assert!(!console_payload.error.message.contains("get_document"));
        assert_eq!(
            console_payload
                .error
                .details
                .as_ref()
                .context("missing version conflict details")?["current_version"],
            5
        );

        let mcp_err = VersionedMutationError::VersionConflict(details).into_app_error(
            "Call `get_document(include_archived=true)` to reload before retrying.",
        );
        assert!(
            mcp_err
                .mcp_error_payload()
                .error
                .message
                .contains("get_document(include_archived=true)")
        );
        Ok(())
    }
}
