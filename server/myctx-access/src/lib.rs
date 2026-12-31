//! Which people and assistants get access, and who decided it?
//!
//! Never knows: What a record says.
//!
//! A circle is a group of people who share records. PostgreSQL decides who may open and change what. This crate changes
//! who gets access, and says why something was refused. Whoever changes records asks [`rights`] first.
//!
//! It also keeps what assistants ask the person for, and the answers. `myctx-records` makes the change.

pub mod actions;
pub mod agents;
pub mod approvals;
pub mod approved_files;
pub mod circles;
pub mod readers;
pub mod requests;
pub mod rights;
pub mod sharing;
pub mod users;

use jiff::Timestamp;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_transactions::db::DbPools;
use myctx_transactions::tx::UserTx;
use myctx_transactions::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{
    AclRole, CircleAccess, CircleName, RecordLevel, RecordUuid, SpaceName, UserId, Username,
};
use serde::Serialize;
use sqlx::Row;

/// Who gets access, and who decided it.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Access {
    pools: DbPools,
}

impl Access {
    pub fn new(pools: DbPools) -> Self {
        Self { pools }
    }
}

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
pub async fn check_access_each(tx: &mut UserTx) -> Result<(), ServiceError> {
    sqlx::query("SELECT set_config('myctx.keyword_search','off',true)")
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Resolve an enabled user's UUID by username via `context.resolve_user_id($1)`.
pub(crate) async fn resolve_enabled_user_id(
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

/// What the person lets this assistant do with ordinary records without asking. Its scopes can allow less.
pub async fn load_my_level(tx: &mut UserTx) -> Result<RecordLevel, ServiceError> {
    sqlx::query("SELECT ('{find,read,edit}'::text[])[context.agent_level()] AS level")
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .validated("level")
}

/// [`load_my_level`] on its own.
pub async fn my_level(
    Access { pools }: &Access,
    caller: &Caller,
) -> Result<RecordLevel, ServiceError> {
    load_my_level(&mut pools.begin_read_tx(caller).await?).await
}

/// Whether the person lets this assistant use only a selection of records and circles.
pub async fn only_selected(
    Access { pools }: &Access,
    caller: &Caller,
) -> Result<bool, ServiceError> {
    only_selected_in_tx(&mut pools.begin_read_tx(caller).await?).await
}

pub async fn only_selected_in_tx(tx: &mut UserTx) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT NOT context.agent_allows_circle(NULL::text)")
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// Whether the person turned on "Use connected accounts" and "Use passwords" for this assistant.
pub async fn switches_in_tx(tx: &mut UserTx) -> Result<(bool, bool), ServiceError> {
    sqlx::query_as("SELECT context.may_use_connected_accounts(), context.may_use_passwords()")
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// What the person turns on for each assistant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    /// Mailboxes and Paperless servers.
    ConnectedAccounts,
    /// Password managers.
    Passwords,
}

/// Why an assistant cannot use the connected accounts of the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoConnectedAccounts {
    /// The person did not turn on the switch. It can ask for that.
    Off,
    /// The person lets it use only a selection of records and circles.
    Selected,
    /// Its app cannot be told apart from others.
    Unidentified,
}

/// `None` if the caller may use the connected accounts of this switch.
pub async fn no_connected_accounts(
    Access { pools }: &Access,
    caller: &Caller,
    switch: Switch,
) -> Result<Option<NoConnectedAccounts>, ServiceError> {
    let (on, selected, unidentified): (bool, bool, bool) = sqlx::query_as(
        "SELECT CASE WHEN $1 THEN context.may_use_passwords() ELSE context.may_use_connected_accounts() END,
           NOT context.agent_allows_circle(NULL::text),
           coalesce(nullif(current_setting('myctx.secret_client', true), '')::jsonb ->> 'client_id' = 'external-as', false)",
    )
    .bind(switch == Switch::Passwords)
    .fetch_one(&mut *pools.begin_read_tx(caller).await?)
    .await
    .map_err(from_sqlx)?;
    Ok(match (on, unidentified, selected) {
        (true, ..) => None,
        (_, true, _) => Some(NoConnectedAccounts::Unidentified),
        (_, _, true) => Some(NoConnectedAccounts::Selected),
        _ => Some(NoConnectedAccounts::Off),
    })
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
}
