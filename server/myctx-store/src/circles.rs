use std::collections::HashMap;

use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use myctx_types::{AclRole, CircleAccess, CircleName, RecordUuid, SpaceName, UserId, Username};
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};

use crate::sharing::{FileToShare, check_assistant, files_by_share, with_attached};
use crate::{
    DocumentCircleRow, DocumentMemberRow, MemberOrder, VersionConflictDetails,
    VersionedMutationError, check_access_each, check_access_once, check_revision, is_sensitive,
    load_document_acl_rows, resolve_enabled_user_id,
};

#[derive(Debug, Clone)]
pub struct CircleMemberRow {
    pub member: Username,
    pub role: AclRole,
    pub joined_at: Timestamp,
}

/// Active documents and files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecordCounts {
    pub documents: i64,
    pub files: i64,
}

impl RecordCounts {
    fn from_row(row: &sqlx::postgres::PgRow) -> Self {
        Self {
            documents: row.get("documents"),
            files: row.get("files"),
        }
    }
}

/// Projection options for `load_circle_detail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircleDetailOptions {
    pub member_order: MemberOrder,
    /// When false (MCP mutations), skip counting linked active documents while holding mutation locks.
    pub include_counts: bool,
}

impl CircleDetailOptions {
    pub const fn new(member_order: MemberOrder, include_counts: bool) -> Self {
        Self {
            member_order,
            include_counts,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CircleDetail {
    pub name: CircleName,
    pub description: String,
    pub auto_co_own: bool,
    pub my_role: Option<AclRole>,
    pub member_count: i64,
    pub counts: Option<RecordCounts>,
    pub members: Vec<CircleMemberRow>,
    pub created_at: Timestamp,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug, Clone)]
pub struct RemoveCircleMemberResult {
    pub circle: CircleDetail,
    pub detached: RecordCounts,
}

#[derive(Debug, Clone)]
pub struct LeaveCircleResult {
    pub name: CircleName,
    pub description: String,
    pub auto_co_own: bool,
    pub archived_at: Option<Timestamp>,
    pub detached: RecordCounts,
}

#[derive(Debug, Clone)]
pub struct DocumentAclResult {
    pub document_id: RecordUuid,
    /// Missing once the caller lost the record.
    pub revision: Option<i32>,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    pub sensitive: bool,
    /// Attached files that the caller could share, and the new person or circle cannot see.
    pub files_not_shared: Vec<FileToShare>,
    /// Attached files that the caller could share, and the removed person or circle can still see.
    pub files_still_shared: Vec<FileToShare>,
}

#[derive(Debug, Clone)]
pub struct InviteCircleMemberParams {
    pub circle: CircleName,
    pub member: Username,
    pub role: AclRole,
    pub confirm_share_sensitive: bool,
    pub archived_circle_code: ErrorCode,
}

#[derive(Debug, Clone)]
pub struct AddDocumentMemberParams {
    pub document_id: RecordUuid,
    pub member: Username,
    pub role: AclRole,
    pub confirm_share_sensitive: bool,
    pub member_order: MemberOrder,
}

#[derive(Debug, Clone)]
pub struct LinkDocumentCircleParams {
    pub document_id: RecordUuid,
    pub circle: CircleName,
    pub access: CircleAccess,
    pub confirm_share_sensitive: bool,
    pub archived_circle_code: ErrorCode,
    pub member_order: MemberOrder,
}

#[derive(Debug, Clone)]
pub struct MoveDocumentSpaceParams {
    pub document_id: RecordUuid,
    /// Attached files that move with the document, and their revisions.
    pub also: Vec<(RecordUuid, i32)>,
    pub target_space: SpaceName,
    pub expected_revision: Option<i32>,
    pub confirm_share_sensitive: bool,
    /// When set (Console), moving to this personal space bypasses the confirmation for sensitive records.
    pub skip_confirm_space: Option<SpaceName>,
    /// When true (Console), reload full document ACL after move.
    pub include_acl: bool,
    pub member_order: MemberOrder,
}

#[derive(Debug, Clone)]
pub struct MoveDocumentSpaceResult {
    pub document_id: RecordUuid,
    pub title: String,
    pub from_space: SpaceName,
    pub to_space: SpaceName,
    pub revision: i32,
    pub changed: bool,
    pub sensitive: bool,
    pub updated_at: Timestamp,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    /// Attached files that the caller could share, and the new circle cannot see.
    pub files_not_shared: Vec<FileToShare>,
}

#[derive(Clone, Copy)]
enum MemberScope<'a> {
    Circle(&'a CircleName),
    Document(RecordUuid),
}

impl MemberScope<'_> {
    fn not_found_msg(self) -> &'static str {
        match self {
            Self::Circle(_) => "Member not found in circle.",
            Self::Document(_) => "Member does not have direct access to this document.",
        }
    }
}

/// Somebody that a record can be shared with. Two people can have the same display name.
#[derive(Debug, Clone)]
pub struct KnownUser {
    pub username: Username,
    pub display_name: String,
}

/// Enabled accounts by username.
#[expect(
    clippy::disallowed_methods,
    reason = "usernames come from mcp.users_ro"
)]
pub async fn list_known_users(pools: &DbPools) -> Result<Vec<KnownUser>, AppError> {
    let mut users = sqlx::query("SELECT username, display_name FROM mcp.users_ro WHERE enabled")
        .fetch_all(pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(|row| {
            Ok(KnownUser {
                username: row.validated("username")?,
                display_name: row.get("display_name"),
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    users.sort_by(|a, b| a.username.as_str().cmp(b.username.as_str()));
    Ok(users)
}

/// Load circle members grouped by circle name inside an active RLS transaction.
pub async fn load_members_by_circle(
    tx: &mut Transaction<'_, Postgres>,
    circle_names: Option<&[CircleName]>,
    caller_user_id: Option<UserId>,
    order: MemberOrder,
) -> Result<
    (
        HashMap<CircleName, Vec<CircleMemberRow>>,
        HashMap<CircleName, AclRole>,
    ),
    AppError,
> {
    let raw_names: Option<Vec<&str>> =
        circle_names.map(|names| names.iter().map(CircleName::as_str).collect());
    let rows = sqlx::query(
        "SELECT cm.circle, cm.user_id, u.username AS member, cm.role, cm.joined_at
         FROM context.circle_members cm
         JOIN context.user_directory u ON u.id = cm.user_id
         WHERE ($1::text[] IS NULL OR cm.circle = ANY($1::text[]))
         ORDER BY cm.circle ASC, u.username ASC",
    )
    .bind(raw_names.as_deref())
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let mut members_by_circle: HashMap<CircleName, Vec<CircleMemberRow>> = HashMap::new();
    let mut my_roles: HashMap<CircleName, AclRole> = HashMap::new();
    rows.into_iter()
        .try_for_each(|mr| -> Result<(), AppError> {
            let circle_name: CircleName = mr.validated("circle")?;
            let role: AclRole = mr.validated("role")?;
            let row_user_id: UserId = mr.entity_uuid("user_id")?;
            if caller_user_id.is_some_and(|cid| row_user_id == cid) {
                my_roles.insert(circle_name.clone(), role);
            }
            members_by_circle
                .entry(circle_name)
                .or_default()
                .push(CircleMemberRow {
                    member: mr.validated("member")?,
                    role,
                    joined_at: mr.timestamp("joined_at"),
                });
            Ok(())
        })?;

    match order {
        MemberOrder::RoleThenUsername => {
            members_by_circle.values_mut().for_each(|list| {
                list.sort_by(|a, b| b.role.cmp(&a.role).then_with(|| a.member.cmp(&b.member)));
            });
        }
        MemberOrder::RoleAlphaThenUsername => {
            members_by_circle.values_mut().for_each(|list| {
                list.sort_by(|a, b| {
                    a.role
                        .as_str()
                        .cmp(b.role.as_str())
                        .then_with(|| a.member.cmp(&b.member))
                });
            });
        }
        MemberOrder::UsernameAsc => {}
    }

    Ok((members_by_circle, my_roles))
}

/// Load a single circle's detail inside an active RLS transaction.
pub async fn load_circle_detail(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    caller_user_id: UserId,
    options: CircleDetailOptions,
) -> Result<CircleDetail, AppError> {
    let row = sqlx::query(
        "SELECT name, description, auto_co_own, created_at, archived_at
         FROM context.circles WHERE name = $1",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Circle not found."))?;

    let names = [circle.clone()];
    let (mut by_circle, mut my_roles) =
        load_members_by_circle(tx, Some(&names), Some(caller_user_id), options.member_order)
            .await?;
    let members = by_circle.remove(circle).unwrap_or_default();

    let counts = if options.include_counts {
        check_access_once(tx).await?;
        let row = sqlx::query(
            "SELECT count(*) FILTER (WHERE i.kind = 'document') AS documents,
                    count(*) FILTER (WHERE i.kind = 'file') AS files
             FROM context.record_circles ic
             JOIN context.records i ON i.id = ic.record_id
             WHERE ic.circle = $1 AND i.archived_at IS NULL",
        )
        .bind(circle.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
        Some(RecordCounts::from_row(&row))
    } else {
        None
    };

    Ok(CircleDetail {
        name: row.validated("name")?,
        description: row.get("description"),
        auto_co_own: row.get("auto_co_own"),
        my_role: my_roles.remove(circle),
        member_count: members.len() as i64,
        counts,
        members,
        created_at: row.timestamp("created_at"),
        archived_at: row.opt_timestamp("archived_at"),
    })
}

async fn count_detached_for_departure(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    departing_user_id: UserId,
) -> Result<RecordCounts, AppError> {
    check_access_once(tx).await?;
    let row = sqlx::query(
        "SELECT count(*) FILTER (WHERE i.kind = 'document') AS documents,
                count(*) FILTER (WHERE i.kind = 'file') AS files
         FROM context.record_circles ic JOIN context.records i ON i.id = ic.record_id
         WHERE ic.circle = $1
           AND NOT EXISTS (
             SELECT 1 FROM context.record_members im
             JOIN context.circle_members cm ON cm.circle = $1 AND cm.user_id = im.user_id
             WHERE im.record_id = ic.record_id AND im.role = 'owner' AND im.user_id <> $2
           )",
    )
    .bind(circle.as_str())
    .bind(departing_user_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    check_access_each(tx).await?;
    Ok(RecordCounts::from_row(&row))
}

async fn require_circle_owner(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    owner_err_msg: &'static str,
) -> Result<Option<Timestamp>, AppError> {
    let row = sqlx::query(
        "SELECT archived_at, context.my_circle_access_any(name) AS my_access, context.may_open_circles() AS may_open
         FROM context.circles WHERE name = $1",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Circle not found."))?;
    if row.get::<i16, _>("my_access") < 3 {
        return Err(AppError::tool(
            ErrorCode::OwnerAccessRequired,
            owner_err_msg,
        ));
    }
    if !row.get::<bool, _>("may_open") {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            "You can change circles only if the person lets you change their documents and files. They can allow it in the console.",
        ));
    }
    Ok(row.opt_timestamp("archived_at"))
}

/// Plain SELECT owner pre-check + canonical `FOR UPDATE` lock on parent circle. Tells whether it is archived.
async fn lock_circle_as_owner(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    owner_err_msg: &'static str,
) -> Result<bool, AppError> {
    require_circle_owner(tx, circle, owner_err_msg).await?;
    sqlx::query_scalar(
        "SELECT archived_at IS NOT NULL FROM context.circles WHERE name = $1 FOR UPDATE",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Circle not found."))
}

async fn lock_active_circle_as_owner(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    owner_err_msg: &'static str,
    archived_err_code: ErrorCode,
    archived_err_msg: &'static str,
) -> Result<(), AppError> {
    if lock_circle_as_owner(tx, circle, owner_err_msg).await? {
        return Err(AppError::tool(archived_err_code, archived_err_msg));
    }
    Ok(())
}

async fn load_scoped_member(
    tx: &mut Transaction<'_, Postgres>,
    scope: MemberScope<'_>,
    member: &Username,
) -> Result<(UserId, AclRole), AppError> {
    let row = match scope {
        MemberScope::Circle(circle) => sqlx::query(
            "SELECT cm.user_id, cm.role FROM context.circle_members cm
             JOIN context.user_directory u ON u.id = cm.user_id
             WHERE cm.circle = $1 AND u.username = $2",
        )
        .bind(circle.as_str())
        .bind(member.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?,
        MemberScope::Document(document_id) => sqlx::query(
            "SELECT im.user_id, im.role FROM context.record_members im
             JOIN context.user_directory u ON u.id = im.user_id
             WHERE im.record_id = $1::uuid AND u.username = $2",
        )
        .bind(document_id.as_uuid())
        .bind(member.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?,
    }
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, scope.not_found_msg()))?;
    Ok((row.entity_uuid("user_id")?, row.validated("role")?))
}

async fn scoped_member_recheck_err(
    tx: &mut Transaction<'_, Postgres>,
    scope: MemberScope<'_>,
    target_user_id: UserId,
    allow_self_owner: Option<UserId>,
    co_owner_msg: &'static str,
    owner_msg: &'static str,
) -> AppError {
    let recheck: Result<Option<String>, _> = match scope {
        MemberScope::Circle(circle) => sqlx::query_scalar(
            "SELECT role FROM context.circle_members WHERE circle = $1 AND user_id = $2",
        )
        .bind(circle.as_str())
        .bind(target_user_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx),
        MemberScope::Document(document_id) => sqlx::query_scalar(
            "SELECT role FROM context.record_members WHERE record_id = $1::uuid AND user_id = $2",
        )
        .bind(document_id.as_uuid())
        .bind(target_user_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx),
    };

    match recheck {
        Err(e) => e,
        Ok(None) => AppError::tool(ErrorCode::NotFound, scope.not_found_msg()),
        Ok(Some(r))
            if r.parse::<AclRole>().ok() == Some(AclRole::Owner)
                && allow_self_owner != Some(target_user_id) =>
        {
            AppError::tool(ErrorCode::CannotModifyCoOwner, co_owner_msg)
        }
        Ok(Some(_)) => AppError::tool(ErrorCode::OwnerAccessRequired, owner_msg),
    }
}

async fn mutate_scoped_member_role(
    tx: &mut Transaction<'_, Postgres>,
    scope: MemberScope<'_>,
    caller_user_id: UserId,
    member: &Username,
    new_role: AclRole,
    co_owner_msg: &'static str,
    owner_msg: &'static str,
) -> Result<(), AppError> {
    let (target_user_id, current_role) = load_scoped_member(tx, scope, member).await?;
    if current_role.is_owner() && target_user_id != caller_user_id && !new_role.is_owner() {
        return Err(AppError::tool(ErrorCode::CannotModifyCoOwner, co_owner_msg));
    }
    if current_role != new_role {
        let upd = match scope {
            MemberScope::Circle(circle) => sqlx::query(
                "UPDATE context.circle_members SET role = $3 WHERE circle = $1 AND user_id = $2",
            )
            .bind(circle.as_str())
            .bind(target_user_id.as_uuid())
            .bind(new_role.as_str())
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?,
            MemberScope::Document(document_id) => sqlx::query(
                "UPDATE context.record_members SET role = $3 WHERE record_id = $1::uuid AND user_id = $2",
            )
            .bind(document_id.as_uuid())
            .bind(target_user_id.as_uuid())
            .bind(new_role.as_str())
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?,
        };
        if upd.rows_affected() == 0 {
            return Err(scoped_member_recheck_err(
                tx,
                scope,
                target_user_id,
                Some(caller_user_id),
                co_owner_msg,
                owner_msg,
            )
            .await);
        }
    }
    Ok(())
}

/// List circles visible to the caller, with member rosters and active document counts.
pub async fn list_circles(
    pools: &DbPools,
    ctx: &TxContext,
    include_archived: bool,
    only_owner_archived: bool,
    order: MemberOrder,
) -> Result<Vec<CircleDetail>, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let circle_sql = if only_owner_archived {
                    "SELECT c.name, c.description, c.auto_co_own, c.created_at, c.archived_at
                     FROM context.circles c
                     WHERE c.archived_at IS NULL
                        OR ($1::boolean AND context.my_circle_access_any(c.name) = 3)
                     ORDER BY (c.archived_at IS NOT NULL) ASC, c.name ASC"
                } else {
                    "SELECT c.name, c.description, c.auto_co_own, c.created_at, c.archived_at
                     FROM context.circles c
                     JOIN context.circle_members cm
                       ON cm.circle = c.name AND cm.user_id = context.acting_user_id()
                     WHERE ($1::boolean OR c.archived_at IS NULL)
                     ORDER BY (c.archived_at IS NOT NULL) ASC, c.name ASC"
                };

                let circle_rows = sqlx::query(circle_sql)
                    .bind(include_archived)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                if circle_rows.is_empty() {
                    return Ok(Vec::new());
                }

                let names: Vec<CircleName> = circle_rows
                    .iter()
                    .map(|r| r.validated("name"))
                    .collect::<Result<Vec<_>, AppError>>()?;
                let (mut members_by_circle, mut my_roles) =
                    load_members_by_circle(tx, Some(&names), Some(caller_user_id), order).await?;
                let raw_names: Vec<&str> = names.iter().map(CircleName::as_str).collect();
                check_access_once(tx).await?;
                let counts: HashMap<CircleName, RecordCounts> = sqlx::query(
                    "SELECT ic.circle, count(*) FILTER (WHERE i.kind = 'document') AS documents,
                            count(*) FILTER (WHERE i.kind = 'file') AS files
                     FROM context.record_circles ic
                     JOIN context.records i ON i.id = ic.record_id
                     WHERE ic.circle = ANY($1::text[]) AND i.archived_at IS NULL
                     GROUP BY ic.circle",
                )
                .bind(&raw_names)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|cr| Ok((cr.validated("circle")?, RecordCounts::from_row(&cr))))
                .collect::<Result<HashMap<_, _>, AppError>>()?;

                Ok(circle_rows
                    .into_iter()
                    .zip(names)
                    .filter_map(|(r, circle_name)| {
                        // Omit circles whose caller membership vanished under READ COMMITTED
                        // between the circle query and roster query (never emit an empty role).
                        let my_role = my_roles.remove(&circle_name)?;
                        let members = members_by_circle.remove(&circle_name).unwrap_or_default();
                        let counts = counts.get(&circle_name).copied().unwrap_or_default();
                        Some(CircleDetail {
                            my_role: Some(my_role),
                            member_count: members.len() as i64,
                            counts: Some(counts),
                            name: circle_name,
                            description: r.get("description"),
                            auto_co_own: r.get("auto_co_own"),
                            members,
                            created_at: r.timestamp("created_at"),
                            archived_at: r.opt_timestamp("archived_at"),
                        })
                    })
                    .collect())
            })
        })
        .await
}

pub async fn create_circle(
    pools: &DbPools,
    ctx: &TxContext,
    name: CircleName,
    description: String,
    auto_co_own: bool,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let (selected_only, may_write): (bool, bool) = sqlx::query_as(
                    "SELECT NOT context.agent_allows_circle(NULL::text), context.my_level('document') >= 3",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if selected_only {
                    return Err(AppError::tool(
                        ErrorCode::WriteAccessDenied,
                        "The person lets this assistant use only some circles, so it cannot create one. They can change this in the console, on the page of the assistant.",
                    ));
                }
                if !may_write {
                    return Err(AppError::tool(
                        ErrorCode::WriteAccessDenied,
                        "You can create circles only if the person lets you change their documents. They can allow it in the console.",
                    ));
                }
                sqlx::query(
                    "INSERT INTO context.circles (name, description, auto_co_own) VALUES ($1, $2, $3)",
                )
                .bind(name.as_str())
                .bind(&description)
                .bind(auto_co_own)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub async fn update_circle(
    pools: &DbPools,
    ctx: &TxContext,
    name: CircleName,
    description: Option<String>,
    auto_co_own: Option<bool>,
    archived_err_code: ErrorCode,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let archived_at = require_circle_owner(
                    tx,
                    &name,
                    "Only a circle owner can update circle settings.",
                )
                .await?;
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        archived_err_code,
                        "Circle is archived; restore it before updating settings.",
                    ));
                }

                let upd = sqlx::query(
                    "UPDATE context.circles
                     SET description = COALESCE($2::text, description),
                         auto_co_own = COALESCE($3::boolean, auto_co_own)
                     WHERE name = $1 AND archived_at IS NULL",
                )
                .bind(name.as_str())
                .bind(description.as_deref())
                .bind(auto_co_own)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if upd.rows_affected() == 0 {
                    require_circle_owner(
                        tx,
                        &name,
                        "Only a circle owner can update circle settings.",
                    )
                    .await?;
                    return Err(AppError::tool(
                        archived_err_code,
                        "Circle is archived; restore it before updating settings.",
                    ));
                }

                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub(crate) async fn archive_circle(
    tx: &mut Transaction<'_, Postgres>,
    name: &CircleName,
    archive: bool,
    confirm_share_sensitive: bool,
) -> Result<(), AppError> {
    let archived = lock_circle_as_owner(
        tx,
        name,
        if archive {
            "Only a circle owner can archive a circle."
        } else {
            "Only a circle owner can restore a circle."
        },
    )
    .await?;
    if !archive && archived && !confirm_share_sensitive && circle_has_sensitive(tx, name).await? {
        return Err(sensitive_confirm_err(
            format!(
                "Circle `{name}` holds a sensitive document or file. Restoring it lets its members read it again. Confirm with the user and retry with `confirm_share_sensitive: true`."
            ),
            json!({ "action": "restore", "circle": name, "sensitive": true }),
        ));
    }

    let sql = if archive {
        "UPDATE context.circles SET archived_at = COALESCE(archived_at, now()) WHERE name = $1"
    } else {
        "UPDATE context.circles SET archived_at = NULL WHERE name = $1"
    };
    let upd = sqlx::query(sql)
        .bind(name.as_str())
        .execute(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    if upd.rows_affected() == 0 {
        return Err(AppError::tool(
            ErrorCode::OwnerAccessRequired,
            "Only a circle owner can modify this circle.",
        ));
    }
    Ok(())
}

pub async fn set_circle_archived(
    pools: &DbPools,
    ctx: &TxContext,
    name: CircleName,
    archive: bool,
    confirm_share_sensitive: bool,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                archive_circle(tx, &name, archive, confirm_share_sensitive).await?;

                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub(crate) async fn add_to_circle(
    tx: &mut Transaction<'_, Postgres>,
    params: &InviteCircleMemberParams,
) -> Result<(), AppError> {
    let InviteCircleMemberParams {
        circle,
        member,
        role,
        confirm_share_sensitive,
        archived_circle_code,
    } = params;
    lock_active_circle_as_owner(
        tx,
        circle,
        "Only a circle owner can invite members.",
        *archived_circle_code,
        "Cannot invite members to an archived circle; restore it first.",
    )
    .await?;

    let target_user_id =
        resolve_enabled_user_id(tx, member, "Target member does not exist or is disabled.").await?;

    if !*confirm_share_sensitive && circle_has_sensitive(tx, circle).await? {
        return Err(sensitive_confirm_err(
            format!(
                "Circle `{circle}` holds a sensitive document or file. Inviting `{member}` lets them read it. Confirm with the user and retry with `confirm_share_sensitive: true`."
            ),
            json!({
                "action": "invite",
                "circle": circle,
                "member": member,
                "role": role,
                "sensitive": true,
            }),
        ));
    }

    sqlx::query("INSERT INTO context.circle_members (circle, user_id, role) VALUES ($1, $2, $3)")
        .bind(circle.as_str())
        .bind(target_user_id.as_uuid())
        .bind(role.as_str())
        .execute(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(())
}

pub async fn invite_circle_member(
    pools: &DbPools,
    ctx: &TxContext,
    params: InviteCircleMemberParams,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                add_to_circle(tx, &params).await?;

                load_circle_detail(tx, &params.circle, caller_user_id, detail_options).await
            })
        })
        .await
}

pub(crate) async fn change_circle_role(
    tx: &mut Transaction<'_, Postgres>,
    caller_user_id: UserId,
    circle: &CircleName,
    member: &Username,
    new_role: AclRole,
    archived_err_code: ErrorCode,
) -> Result<(), AppError> {
    lock_active_circle_as_owner(
        tx,
        circle,
        "Only a circle owner can change member roles.",
        archived_err_code,
        "Cannot change roles in an archived circle; restore it first.",
    )
    .await?;
    mutate_scoped_member_role(
        tx,
        MemberScope::Circle(circle),
        caller_user_id,
        member,
        new_role,
        "Cannot demote another circle owner; owners can only self-demote.",
        "Only an owner of an active circle can change member roles.",
    )
    .await?;
    Ok(())
}

pub async fn set_circle_member_role(
    pools: &DbPools,
    ctx: &TxContext,
    circle: CircleName,
    member: Username,
    new_role: AclRole,
    archived_err_code: ErrorCode,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                change_circle_role(
                    tx,
                    caller_user_id,
                    &circle,
                    &member,
                    new_role,
                    archived_err_code,
                )
                .await?;
                load_circle_detail(tx, &circle, caller_user_id, detail_options).await
            })
        })
        .await
}

pub async fn remove_circle_member(
    pools: &DbPools,
    ctx: &TxContext,
    circle: CircleName,
    member: Username,
    archived_err_code: ErrorCode,
    detail_options: CircleDetailOptions,
) -> Result<RemoveCircleMemberResult, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                lock_active_circle_as_owner(
                    tx,
                    &circle,
                    "Only a circle owner can remove members.",
                    archived_err_code,
                    "Cannot remove members from an archived circle; restore it first.",
                )
                .await?;

                let scope = MemberScope::Circle(&circle);
                let (target_user_id, current_role) = load_scoped_member(tx, scope, &member).await?;
                if current_role.is_owner() {
                    return Err(AppError::tool(
                        ErrorCode::CannotModifyCoOwner,
                        "Cannot remove another circle owner; owners can only leave voluntarily.",
                    ));
                }

                let detached = count_detached_for_departure(tx, &circle, target_user_id).await?;
                let del = sqlx::query(
                    "DELETE FROM context.circle_members WHERE circle = $1 AND user_id = $2",
                )
                .bind(circle.as_str())
                .bind(target_user_id.as_uuid())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if del.rows_affected() == 0 {
                    return Err(scoped_member_recheck_err(
                        tx,
                        scope,
                        target_user_id,
                        None,
                        "Cannot remove another circle owner; owners can only leave voluntarily.",
                        "Only an owner of an active circle can remove members.",
                    )
                    .await);
                }

                let detail =
                    load_circle_detail(tx, &circle, caller_user_id, detail_options).await?;
                Ok(RemoveCircleMemberResult {
                    circle: detail,
                    detached,
                })
            })
        })
        .await
}

pub async fn leave_circle(
    pools: &DbPools,
    ctx: &TxContext,
    circle: CircleName,
) -> Result<LeaveCircleResult, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let circle_row = sqlx::query(
                    "SELECT description, auto_co_own, archived_at FROM context.circles WHERE name = $1",
                )
                .bind(circle.as_str())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Circle not found."))?;

                // The trigger of the delete locks the circle. The lock here would need the right to change it.
                let detached = count_detached_for_departure(tx, &circle, caller_user_id).await?;
                let del = sqlx::query(
                    "DELETE FROM context.circle_members
                     WHERE circle = $1 AND user_id = context.acting_user_id()",
                )
                .bind(circle.as_str())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if del.rows_affected() == 0 {
                    return Err(AppError::tool(
                        ErrorCode::NotFound,
                        "You are not a member of this circle.",
                    ));
                }

                Ok(LeaveCircleResult {
                    name: circle,
                    description: circle_row.get("description"),
                    auto_co_own: circle_row.get("auto_co_own"),
                    archived_at: circle_row.opt_timestamp("archived_at"),
                    detached,
                })
            })
        })
        .await
}

// ============================================================================
// Document Access (document_members & document_circles)
// ============================================================================

pub(crate) async fn fetch_document_access_meta(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
) -> Result<(Option<Timestamp>, i16), AppError> {
    let row = sqlx::query(
        "SELECT archived_at,
                context.my_record_access(id) AS my_access
         FROM context.records WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))?;
    Ok((row.opt_timestamp("archived_at"), row.get("my_access")))
}

pub(crate) async fn require_document_owner(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    owner_msg: &'static str,
    archived_msg: Option<&'static str>,
) -> Result<(), AppError> {
    require_owner(tx, document_id, owner_msg, archived_msg).await?;
    check_assistant(tx, document_id, true).await
}

pub(crate) async fn require_owner(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    owner_msg: &'static str,
    archived_msg: Option<&'static str>,
) -> Result<(), AppError> {
    let (archived_at, my_access) = fetch_document_access_meta(tx, document_id).await?;
    if my_access < 3 {
        return Err(AppError::tool(ErrorCode::OwnerAccessRequired, owner_msg));
    }
    if let Some(msg) = archived_msg
        && archived_at.is_some()
    {
        return Err(AppError::tool(ErrorCode::DocumentArchived, msg));
    }
    Ok(())
}

async fn finish_document_acl(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    order: MemberOrder,
    sensitive: bool,
) -> Result<DocumentAclResult, AppError> {
    let row = sqlx::query(
        "SELECT context.my_record_access_name($1::uuid) AS my_access,
                (SELECT revision FROM context.records WHERE id = $1) AS revision",
    )
    .bind(document_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let my_access: Option<AclRole> = row.opt_validated("my_access")?;
    if my_access.is_none() {
        return Ok(DocumentAclResult {
            document_id,
            revision: None,
            my_access: None,
            members: Vec::new(),
            circles: Vec::new(),
            sensitive,
            files_not_shared: Vec::new(),
            files_still_shared: Vec::new(),
        });
    }
    let (members, circles) = load_document_acl_rows(tx, document_id, order).await?;
    Ok(DocumentAclResult {
        document_id,
        revision: row.get("revision"),
        my_access,
        members,
        circles,
        sensitive,
        files_not_shared: Vec::new(),
        files_still_shared: Vec::new(),
    })
}

pub(crate) async fn document_circle_exists(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    circle: &CircleName,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM context.record_circles WHERE record_id = $1::uuid AND circle = $2)",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

async fn circle_has_sensitive(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
) -> Result<bool, AppError> {
    sqlx::query_scalar("SELECT context.circle_has_sensitive($1)")
        .bind(circle.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

fn sensitive_confirm_err(msg: String, details: Value) -> AppError {
    AppError::tool_with_details(ErrorCode::SensitiveShareConfirmationRequired, msg, details)
}

pub(crate) async fn document_member_exists(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    member: &Username,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.record_members m JOIN context.user_directory u ON u.id = m.user_id
                        WHERE m.record_id = $1 AND u.username = $2)",
    )
    .bind(document_id.as_uuid())
    .bind(member.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

/// Returns whether the record is sensitive.
pub(crate) async fn add_member(
    tx: &mut Transaction<'_, Postgres>,
    params: &AddDocumentMemberParams,
) -> Result<bool, AppError> {
    require_document_owner(
        tx,
        params.document_id,
        "Only a document owner can share a document with another user.",
        Some("Archived documents cannot be shared; restore the document first."),
    )
    .await?;
    let sensitive = is_sensitive(tx, params.document_id).await?;
    let target_user_id = resolve_enabled_user_id(
        tx,
        &params.member,
        "Target member does not exist or is disabled.",
    )
    .await?;

    if sensitive && !params.confirm_share_sensitive {
        return Err(sensitive_confirm_err(
            format!(
                "It is sensitive. Granting `{}` `{}` access lets them read it. Confirm with the user and retry with `confirm_share_sensitive: true`.",
                params.member, params.role
            ),
            json!({
                "document_id": params.document_id,
                "member": params.member,
                "role": params.role,
                "sensitive": true,
            }),
        ));
    }

    sqlx::query(
        "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1::uuid, $2, $3)",
    )
    .bind(params.document_id.as_uuid())
    .bind(target_user_id.as_uuid())
    .bind(params.role.as_str())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(sensitive)
}

pub async fn add_document_member(
    pools: &DbPools,
    ctx: &TxContext,
    params: AddDocumentMemberParams,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let id = params.document_id;
                let sensitive = add_member(tx, &params).await?;
                let files_not_shared =
                    files_by_share(tx, id, Some(&params.member), None, false).await?;
                let acl = finish_document_acl(tx, id, params.member_order, sensitive).await?;
                Ok(DocumentAclResult {
                    files_not_shared,
                    ..acl
                })
            })
        })
        .await
}

pub(crate) async fn change_member_role(
    tx: &mut Transaction<'_, Postgres>,
    caller_user_id: UserId,
    document_id: RecordUuid,
    member: &Username,
    new_role: AclRole,
) -> Result<(), AppError> {
    require_document_owner(
        tx,
        document_id,
        "Only a document owner can change document member roles.",
        None,
    )
    .await?;
    mutate_scoped_member_role(
        tx,
        MemberScope::Document(document_id),
        caller_user_id,
        member,
        new_role,
        "Cannot demote another document owner; owners can only self-demote.",
        "Only a document owner can change document member roles.",
    )
    .await?;
    Ok(())
}

pub async fn set_document_member_role(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: RecordUuid,
    member: Username,
    new_role: AclRole,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                change_member_role(tx, caller_user_id, document_id, &member, new_role).await?;
                let sensitive = is_sensitive(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, sensitive).await
            })
        })
        .await
}

/// Returns whether the record is sensitive.
pub(crate) async fn remove_member(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    member: &Username,
) -> Result<bool, AppError> {
    require_document_owner(
        tx,
        document_id,
        "Only a document owner can remove document members.",
        None,
    )
    .await?;
    let sensitive = is_sensitive(tx, document_id).await?;

    let scope = MemberScope::Document(document_id);
    let (target_user_id, current_role) = load_scoped_member(tx, scope, member).await?;
    if current_role.is_owner() {
        return Err(AppError::tool(
            ErrorCode::CannotModifyCoOwner,
            "Cannot remove another document owner; owners can only leave voluntarily.",
        ));
    }

    let del = sqlx::query(
        "DELETE FROM context.record_members WHERE record_id = $1::uuid AND user_id = $2",
    )
    .bind(document_id.as_uuid())
    .bind(target_user_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if del.rows_affected() == 0 {
        return Err(scoped_member_recheck_err(
            tx,
            scope,
            target_user_id,
            None,
            "Cannot remove another document owner; owners can only leave voluntarily.",
            "Only a document owner can remove document members.",
        )
        .await);
    }

    Ok(sensitive)
}

pub async fn remove_document_member(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: RecordUuid,
    member: Username,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let sensitive = remove_member(tx, document_id, &member).await?;
                let files_still_shared =
                    files_by_share(tx, document_id, Some(&member), None, true).await?;
                let acl = finish_document_acl(tx, document_id, order, sensitive).await?;
                Ok(DocumentAclResult {
                    files_still_shared,
                    ..acl
                })
            })
        })
        .await
}

/// Returns whether the record is sensitive.
pub(crate) async fn leave(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
) -> Result<bool, AppError> {
    fetch_document_access_meta(tx, document_id).await?;
    check_assistant(tx, document_id, true).await?;
    let sensitive = is_sensitive(tx, document_id).await?;

    let del = sqlx::query(
        "DELETE FROM context.record_members
                     WHERE record_id = $1::uuid AND user_id = context.acting_user_id()",
    )
    .bind(document_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if del.rows_affected() == 0 {
        return Err(AppError::tool(
            ErrorCode::NotFound,
            "You do not have a direct membership row on this document.",
        ));
    }

    Ok(sensitive)
}

pub async fn leave_document(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: RecordUuid,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let sensitive = leave(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, sensitive).await
            })
        })
        .await
}

/// Returns whether the record is sensitive.
pub(crate) async fn link_circle(
    tx: &mut Transaction<'_, Postgres>,
    params: &LinkDocumentCircleParams,
) -> Result<bool, AppError> {
    require_document_owner(
        tx,
        params.document_id,
        "Only a document owner can link a document to a circle.",
        Some("Archived documents cannot be linked to circles; restore the document first."),
    )
    .await?;

    let circle_row = sqlx::query(
        "SELECT archived_at, context.my_circle_access(name) AS circle_access
         FROM context.circles WHERE name = $1",
    )
    .bind(params.circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| {
        AppError::tool(
            ErrorCode::SpaceAccessDenied,
            format!(
                "Circle `{}` was not found or you are not a member of it.",
                params.circle
            ),
        )
    })?;

    if circle_row.opt_timestamp("archived_at").is_some() {
        return Err(AppError::tool(
            params.archived_circle_code,
            format!(
                "Cannot link document to archived circle `{}`.",
                params.circle
            ),
        ));
    }
    if circle_row.get::<i16, _>("circle_access") < 2 {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            format!(
                "You need write or owner access in circle `{}` to link documents to it.",
                params.circle
            ),
        ));
    }

    let sensitive = is_sensitive(tx, params.document_id).await?;
    if sensitive && !params.confirm_share_sensitive {
        return Err(sensitive_confirm_err(
            format!(
                "It is sensitive. Linking it to circle `{}` (`{}`) lets the members of `{}` read it. Confirm with the user and retry with `confirm_share_sensitive: true`.",
                params.circle, params.access, params.circle
            ),
            json!({
                "document_id": params.document_id,
                "circle": params.circle,
                "access": params.access,
                "sensitive": true,
            }),
        ));
    }

    sqlx::query(
        "INSERT INTO context.record_circles (record_id, circle, access) VALUES ($1::uuid, $2, $3)",
    )
    .bind(params.document_id.as_uuid())
    .bind(params.circle.as_str())
    .bind(params.access.as_str())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(sensitive)
}

pub async fn link_document_circle(
    pools: &DbPools,
    ctx: &TxContext,
    params: LinkDocumentCircleParams,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let id = params.document_id;
                let sensitive = link_circle(tx, &params).await?;
                let files_not_shared =
                    files_by_share(tx, id, None, Some(&params.circle), false).await?;
                let acl = finish_document_acl(tx, id, params.member_order, sensitive).await?;
                Ok(DocumentAclResult {
                    files_not_shared,
                    ..acl
                })
            })
        })
        .await
}

pub(crate) async fn change_circle_access(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    circle: &CircleName,
    access: CircleAccess,
) -> Result<(), AppError> {
    require_document_owner(
        tx,
        document_id,
        "Only a document owner can update a circle link's access level.",
        None,
    )
    .await?;

    let upd = sqlx::query(
        "UPDATE context.record_circles SET access = $3 WHERE record_id = $1::uuid AND circle = $2",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .bind(access.as_str())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    if upd.rows_affected() == 0 {
        return if document_circle_exists(tx, document_id, circle).await? {
            Err(AppError::tool(
                ErrorCode::OwnerAccessRequired,
                "Only a document owner can update a circle link's access level.",
            ))
        } else {
            Err(AppError::tool(
                ErrorCode::NotFound,
                format!("Document is not linked to circle `{circle}`."),
            ))
        };
    }

    Ok(())
}

pub async fn set_document_circle_access(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: RecordUuid,
    circle: CircleName,
    access: CircleAccess,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                change_circle_access(tx, document_id, &circle, access).await?;
                let sensitive = is_sensitive(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, sensitive).await
            })
        })
        .await
}

/// Returns whether the record is sensitive.
pub(crate) async fn unlink_circle(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    circle: &CircleName,
) -> Result<bool, AppError> {
    let (_, my_access) = fetch_document_access_meta(tx, document_id).await?;
    let sensitive = is_sensitive(tx, document_id).await?;

    if !document_circle_exists(tx, document_id, circle).await? {
        return Err(AppError::tool(
            ErrorCode::NotFound,
            format!("Document is not linked to circle `{circle}`."),
        ));
    }

    let circle_access: i16 = sqlx::query_scalar("SELECT context.my_circle_access($1)")
        .bind(circle.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    let owner_err = || {
        AppError::tool(
            ErrorCode::OwnerAccessRequired,
            format!(
                "Only a document owner or an owner of circle `{circle}` can unlink this document from `{circle}`."
            ),
        )
    };
    if my_access < 3 && circle_access < 3 {
        return Err(owner_err());
    }
    check_assistant(tx, document_id, true).await?;

    let del = sqlx::query(
        "DELETE FROM context.record_circles WHERE record_id = $1::uuid AND circle = $2",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if del.rows_affected() == 0 {
        return if document_circle_exists(tx, document_id, circle).await? {
            Err(owner_err())
        } else {
            Err(AppError::tool(
                ErrorCode::NotFound,
                format!("Document is not linked to circle `{circle}`."),
            ))
        };
    }

    Ok(sensitive)
}

pub async fn unlink_document_circle(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: RecordUuid,
    circle: CircleName,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let sensitive = unlink_circle(tx, document_id, &circle).await?;
                let files_still_shared =
                    files_by_share(tx, document_id, None, Some(&circle), true).await?;
                let acl = finish_document_acl(tx, document_id, order, sensitive).await?;
                Ok(DocumentAclResult {
                    files_still_shared,
                    ..acl
                })
            })
        })
        .await
}

// ============================================================================
// Move Document Space
// ============================================================================

async fn move_record(
    tx: &mut Transaction<'_, Postgres>,
    params: &MoveDocumentSpaceParams,
    document_id: RecordUuid,
    expected_revision: Option<i32>,
) -> Result<MoveDocumentSpaceResult, AppError> {
    // Plain SELECT first so read-only / non-owner members get 403 instead of 404,
    // and no-op moves (`target_space == current_space`) skip acquiring any locks.
    let preflight = sqlx::query(
        "SELECT space, title, revision, archived_at, updated_at,
                context.person_name(updated_by) AS updated_by,
                context.my_record_access(id) AS my_access
         FROM context.records WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))?;

    if preflight.get::<i16, _>("my_access") < 3 {
        return Err(AppError::tool(
            ErrorCode::OwnerAccessRequired,
            "Only a document owner can move a document to another space.",
        ));
    }
    if preflight.opt_timestamp("archived_at").is_some() {
        return Err(AppError::tool(
            ErrorCode::DocumentArchived,
            "Archived documents cannot be moved; restore the document first.",
        ));
    }
    let mut from_space: SpaceName = preflight.validated("space")?;
    let mut title: String = preflight.get("title");
    let mut current_revision: i32 = preflight.get("revision");
    let mut current_updated_at: Timestamp = preflight.timestamp("updated_at");
    let mut updated_by: String = preflight.get("updated_by");

    let mut is_move = from_space != params.target_space;
    if is_move {
        check_assistant(tx, document_id, true).await?;
        if let Some(expected) = expected_revision
            && current_revision != expected
        {
            return Err(VersionConflictDetails {
                expected_revision: expected,
                current_revision,
                updated_by,
                updated_at: current_updated_at,
            }
            .into_app_error(None));
        }

        // Canonical lock order: lock target circle FOR SHARE before locking document FOR UPDATE.
        let _ = sqlx::query("SELECT 1 FROM context.circles WHERE name = $1 FOR SHARE")
            .bind(params.target_space.as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;

        let row = sqlx::query(
            "SELECT space, title, revision, archived_at, updated_at,
                    context.person_name(updated_by) AS updated_by
             FROM context.records WHERE id = $1::uuid FOR UPDATE",
        )
        .bind(document_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))?;

        if row.opt_timestamp("archived_at").is_some() {
            return Err(AppError::tool(
                ErrorCode::DocumentArchived,
                "Archived documents cannot be moved; restore the document first.",
            ));
        }

        from_space = row.validated("space")?;
        title = row.get("title");
        current_revision = row.get("revision");
        current_updated_at = row.timestamp("updated_at");
        updated_by = row.get("updated_by");

        if let Some(expected) = expected_revision
            && current_revision != expected
        {
            return Err(VersionConflictDetails {
                expected_revision: expected,
                current_revision,
                updated_by,
                updated_at: current_updated_at,
            }
            .into_app_error(None));
        }

        is_move = from_space != params.target_space;
    }

    let sensitive = is_sensitive(tx, document_id).await?;

    let (to_space, title, revision, updated_at) = if is_move {
        let skip_confirm = params
            .skip_confirm_space
            .as_ref()
            .is_some_and(|sp| sp == &params.target_space);
        if sensitive && !skip_confirm && !params.confirm_share_sensitive {
            // Plain SELECT (not FOR SHARE) so write-only circle members still see active circles via rls_circles_select.
            let target_is_active_circle: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM context.circles WHERE name = $1 AND archived_at IS NULL)",
                )
                .bind(params.target_space.as_str())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
            let msg = if target_is_active_circle {
                format!(
                    "It is sensitive. Moving it from `{from_space}` to circle `{}` lets the members of `{}` read it. Confirm with the user and retry with `confirm_share_sensitive: true`.",
                    params.target_space, params.target_space
                )
            } else {
                format!(
                    "It is sensitive. Moving it from `{from_space}` to `{}` changes who can read it. Confirm with the user and retry with `confirm_share_sensitive: true`.",
                    params.target_space
                )
            };
            return Err(sensitive_confirm_err(
                msg,
                json!({
                    "id": document_id,
                    "document_id": document_id,
                    "from_space": from_space,
                    "to_space": params.target_space,
                    "space": params.target_space,
                    "sensitive": true,
                }),
            ));
        }

        let moved = sqlx::query(
            "UPDATE context.records SET space = $2
                 WHERE id = $1::uuid
                   AND ($3::integer IS NULL OR revision = $3::integer)
                   AND archived_at IS NULL
                 RETURNING space, title, revision, updated_at",
        )
        .bind(document_id.as_uuid())
        .bind(params.target_space.as_str())
        .bind(expected_revision)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

        (
            moved.validated("space")?,
            moved.get("title"),
            moved.get("revision"),
            moved.timestamp("updated_at"),
        )
    } else {
        (
            from_space.clone(),
            title,
            current_revision,
            current_updated_at,
        )
    };

    Ok(MoveDocumentSpaceResult {
        document_id,
        title,
        from_space,
        to_space,
        revision,
        changed: is_move,
        sensitive,
        updated_at,
        my_access: None,
        members: Vec::new(),
        circles: Vec::new(),
        files_not_shared: Vec::new(),
    })
}

pub(crate) async fn move_records(
    tx: &mut Transaction<'_, Postgres>,
    params: &MoveDocumentSpaceParams,
) -> Result<MoveDocumentSpaceResult, AppError> {
    let id = params.document_id;
    let records = with_attached(tx, id, params.expected_revision, &params.also).await?;
    // The first move locks the circle before the records.
    let (mut moved, mut changed) = (None, false);
    for (record, revision) in records {
        let result = move_record(tx, params, record, revision).await?;
        changed |= result.changed;
        if record == id {
            moved = Some(result);
        }
    }
    let mut moved =
        moved.ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))?;

    if changed
        && !moved.changed
        && let Some(expected) = params.expected_revision
    {
        check_revision(tx, id, expected).await?;
    }
    moved.changed = changed;
    if changed
        && let Ok(circle) = CircleName::try_new(moved.to_space.as_str())
        && document_circle_exists(tx, id, &circle).await?
    {
        moved.files_not_shared = files_by_share(tx, id, None, Some(&circle), false).await?;
    }
    if params.include_acl {
        let acl = finish_document_acl(tx, id, params.member_order, moved.sensitive).await?;
        moved.my_access = acl.my_access;
        moved.members = acl.members;
        moved.circles = acl.circles;
    }
    Ok(moved)
}

/// Move a document or file, and the attached files that the caller names, to another space.
pub async fn move_document_space(
    pools: &DbPools,
    ctx: &TxContext,
    params: MoveDocumentSpaceParams,
) -> Result<MoveDocumentSpaceResult, VersionedMutationError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move { move_records(tx, &params).await })
        })
        .await
        .map_err(VersionedMutationError::from_tx_error)?;
    if out.changed {
        pools.wake_file_indexing();
    }
    Ok(out)
}
