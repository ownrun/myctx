use std::collections::HashMap;

use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, collect_validated};
use myctx_types::{AclRole, CircleAccess, CircleName, DocumentUuid, SpaceName, UserId, Username};
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};

use crate::{
    DocumentCircleRow, DocumentMemberRow, MemberOrder, VersionConflictDetails,
    VersionedMutationError, check_document_has_secret, check_document_has_secret_strict,
    load_document_acl_rows, resolve_enabled_user_id,
};

#[derive(Debug, Clone)]
pub struct CircleMemberRow {
    pub member: Username,
    pub role: AclRole,
    pub joined_at: Timestamp,
}

/// Projection options for `load_circle_detail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircleDetailOptions {
    pub member_order: MemberOrder,
    /// When false (MCP mutations), skip counting linked active documents while holding mutation locks.
    pub include_document_count: bool,
}

impl CircleDetailOptions {
    pub const fn new(member_order: MemberOrder, include_document_count: bool) -> Self {
        Self {
            member_order,
            include_document_count,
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
    pub document_count: Option<i64>,
    pub members: Vec<CircleMemberRow>,
    pub created_at: Timestamp,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug, Clone)]
pub struct RemoveCircleMemberResult {
    pub circle: CircleDetail,
    pub detached_document_count: i64,
}

#[derive(Debug, Clone)]
pub struct LeaveCircleResult {
    pub name: CircleName,
    pub description: String,
    pub auto_co_own: bool,
    pub archived_at: Option<Timestamp>,
    pub detached_document_count: i64,
}

#[derive(Debug, Clone)]
pub struct DocumentAclResult {
    pub document_id: DocumentUuid,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    /// `Some(bool)` when caller had vault privilege during the tx, `None` otherwise.
    pub has_attached_secret: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct InviteCircleMemberParams {
    pub circle: CircleName,
    pub member: Username,
    pub role: AclRole,
    pub confirm_share_secret: bool,
    pub archived_circle_code: ErrorCode,
}

#[derive(Debug, Clone)]
pub struct AddDocumentMemberParams {
    pub document_id: DocumentUuid,
    pub member: Username,
    pub role: AclRole,
    pub confirm_share_secret: bool,
    pub confirm_action: Option<&'static str>,
    pub member_order: MemberOrder,
}

#[derive(Debug, Clone)]
pub struct LinkDocumentCircleParams {
    pub document_id: DocumentUuid,
    pub circle: CircleName,
    pub access: CircleAccess,
    pub confirm_share_secret: bool,
    pub confirm_action: Option<&'static str>,
    pub archived_circle_code: ErrorCode,
    pub member_order: MemberOrder,
}

#[derive(Debug, Clone)]
pub struct MoveDocumentSpaceParams {
    pub document_id: DocumentUuid,
    pub target_space: SpaceName,
    pub expected_version: Option<i32>,
    pub confirm_share_secret: bool,
    /// When set (Console), moving to this personal space bypasses secret-share confirmation.
    pub skip_secret_confirm_space: Option<SpaceName>,
    /// When true (Console), reload full document ACL after move.
    pub include_acl: bool,
    /// When true (MCP), compute `attached_file_count` and `audit_redaction` on an actual move.
    pub include_move_summary: bool,
    pub member_order: MemberOrder,
}

#[derive(Debug, Clone)]
pub struct MoveDocumentSpaceResult {
    pub document_id: DocumentUuid,
    pub title: String,
    pub from_space: SpaceName,
    pub to_space: SpaceName,
    pub version: i32,
    pub changed: bool,
    pub audit_redaction: Option<&'static str>,
    pub attached_file_count: Option<i32>,
    pub has_attached_secret: Option<bool>,
    pub updated_at: Timestamp,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
}

#[derive(Clone, Copy)]
enum MemberScope<'a> {
    Circle(&'a CircleName),
    Document(DocumentUuid),
}

impl MemberScope<'_> {
    fn not_found_msg(self) -> &'static str {
        match self {
            Self::Circle(_) => "Member not found in circle.",
            Self::Document(_) => "Member does not have direct access to this document.",
        }
    }
}

/// Sorted, deduplicated list of enabled usernames from `mcp.users_ro` (deterministic Rust ordering).
#[expect(
    clippy::disallowed_methods,
    reason = "usernames come from mcp.users_ro"
)]
pub async fn list_known_users(pools: &DbPools) -> Result<Vec<Username>, AppError> {
    let mut users: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT username FROM mcp.users_ro WHERE enabled = TRUE ORDER BY username ASC",
    )
    .fetch_all(pools.main_pool())
    .await
    .map_err(AppError::from_sqlx)?;
    users.sort();
    users.dedup();
    collect_validated(users)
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

    let document_count = if options.include_document_count {
        Some(
            sqlx::query_scalar(
                "SELECT COUNT(*)::bigint
                 FROM context.document_circles ic
                 JOIN context.documents i ON i.id = ic.document_id
                 WHERE ic.circle = $1 AND i.archived_at IS NULL",
            )
            .bind(circle.as_str())
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?,
        )
    } else {
        None
    };

    Ok(CircleDetail {
        name: row.validated("name")?,
        description: row.get("description"),
        auto_co_own: row.get("auto_co_own"),
        my_role: my_roles.remove(circle),
        member_count: members.len() as i64,
        document_count,
        members,
        created_at: row.timestamp("created_at"),
        archived_at: row.opt_timestamp("archived_at"),
    })
}

async fn count_detached_documents_for_departure(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    departing_user_id: UserId,
) -> Result<i64, AppError> {
    sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM context.document_circles ic
         WHERE ic.circle = $1
           AND NOT EXISTS (
             SELECT 1 FROM context.document_members im
             JOIN context.circle_members cm ON cm.circle = $1 AND cm.user_id = im.user_id
             WHERE im.document_id = ic.document_id AND im.role = 'owner' AND im.user_id <> $2
           )",
    )
    .bind(circle.as_str())
    .bind(departing_user_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

async fn require_circle_owner(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    owner_err_msg: &'static str,
) -> Result<Option<Timestamp>, AppError> {
    let row = sqlx::query(
        "SELECT archived_at, context.my_circle_access_any(name) AS my_access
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
    Ok(row.opt_timestamp("archived_at"))
}

/// Plain SELECT owner pre-check + canonical `FOR UPDATE` lock on parent circle.
async fn lock_active_circle_as_owner(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
    owner_err_msg: &'static str,
    archived_err_code: ErrorCode,
    archived_err_msg: &'static str,
) -> Result<(), AppError> {
    require_circle_owner(tx, circle, owner_err_msg).await?;
    let archived_at: Option<jiff_sqlx::Timestamp> =
        sqlx::query_scalar("SELECT archived_at FROM context.circles WHERE name = $1 FOR UPDATE")
            .bind(circle.as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Circle not found."))?;
    if archived_at.is_some() {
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
            "SELECT im.user_id, im.role FROM context.document_members im
             JOIN context.user_directory u ON u.id = im.user_id
             WHERE im.document_id = $1::uuid AND u.username = $2",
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
            "SELECT role FROM context.document_members WHERE document_id = $1::uuid AND user_id = $2",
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
                "UPDATE context.document_members SET role = $3 WHERE document_id = $1::uuid AND user_id = $2",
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
                let counts: HashMap<CircleName, i64> = sqlx::query(
                    "SELECT ic.circle, COUNT(*)::bigint AS cnt
                     FROM context.document_circles ic
                     JOIN context.documents i ON i.id = ic.document_id
                     WHERE ic.circle = ANY($1::text[]) AND i.archived_at IS NULL
                     GROUP BY ic.circle",
                )
                .bind(&raw_names)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|cr| Ok((cr.validated("circle")?, cr.get("cnt"))))
                .collect::<Result<HashMap<_, _>, AppError>>()?;

                Ok(circle_rows
                    .into_iter()
                    .zip(names)
                    .filter_map(|(r, circle_name)| {
                        // Omit circles whose caller membership vanished under READ COMMITTED
                        // between the circle query and roster query (never emit an empty role).
                        let my_role = my_roles.remove(&circle_name)?;
                        let members = members_by_circle.remove(&circle_name).unwrap_or_default();
                        let document_count = counts.get(&circle_name).copied().unwrap_or(0);
                        Some(CircleDetail {
                            my_role: Some(my_role),
                            member_count: members.len() as i64,
                            document_count: Some(document_count),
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

pub async fn set_circle_archived(
    pools: &DbPools,
    ctx: &TxContext,
    name: CircleName,
    archive: bool,
    confirm_share_secret: bool,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let archived_at = require_circle_owner(
                    tx,
                    &name,
                    if archive {
                        "Only a circle owner can archive a circle."
                    } else {
                        "Only a circle owner can restore a circle."
                    },
                )
                .await?;
                if !archive
                    && archived_at.is_some()
                    && !confirm_share_secret
                    && circle_has_secret(tx, &name).await?
                {
                    return Err(secret_confirm_err(
                        format!(
                            "Circle `{name}` holds a document with a secret. Restoring it lets its members open that secret again. Confirm with the user and retry with `confirm_share_secret: true`."
                        ),
                        json!({ "circle": name, "has_secret": true }),
                        Some("restore"),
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

                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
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
                let InviteCircleMemberParams {
                    circle,
                    member,
                    role,
                    confirm_share_secret,
                    archived_circle_code,
                } = params;
                lock_active_circle_as_owner(
                    tx,
                    &circle,
                    "Only a circle owner can invite members.",
                    archived_circle_code,
                    "Cannot invite members to an archived circle; restore it first.",
                )
                .await?;

                let target_user_id = resolve_enabled_user_id(
                    tx,
                    &member,
                    "Target member does not exist or is disabled.",
                )
                .await?;

                if !confirm_share_secret && circle_has_secret(tx, &circle).await? {
                    return Err(secret_confirm_err(
                        format!(
                            "Circle `{circle}` holds a document with a secret. Inviting `{member}` lets them open it. Confirm with the user and retry with `confirm_share_secret: true`."
                        ),
                        json!({
                            "circle": circle,
                            "member": member,
                            "role": role,
                            "has_secret": true,
                        }),
                        Some("invite"),
                    ));
                }

                sqlx::query(
                    "INSERT INTO context.circle_members (circle, user_id, role) VALUES ($1, $2, $3)",
                )
                .bind(circle.as_str())
                .bind(target_user_id.as_uuid())
                .bind(role.as_str())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                load_circle_detail(tx, &circle, caller_user_id, detail_options).await
            })
        })
        .await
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
                lock_active_circle_as_owner(
                    tx,
                    &circle,
                    "Only a circle owner can change member roles.",
                    archived_err_code,
                    "Cannot change roles in an archived circle; restore it first.",
                )
                .await?;
                mutate_scoped_member_role(
                    tx,
                    MemberScope::Circle(&circle),
                    caller_user_id,
                    &member,
                    new_role,
                    "Cannot demote another circle owner; owners can only self-demote.",
                    "Only an owner of an active circle can change member roles.",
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

                let detached_document_count =
                    count_detached_documents_for_departure(tx, &circle, target_user_id).await?;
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
                    detached_document_count,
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
                    "SELECT description, auto_co_own, archived_at,
                            context.my_circle_access_any(name) AS my_access
                     FROM context.circles WHERE name = $1",
                )
                .bind(circle.as_str())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Circle not found."))?;

                if circle_row.get::<i16, _>("my_access") >= 3 {
                    let _ =
                        sqlx::query("SELECT name FROM context.circles WHERE name = $1 FOR UPDATE")
                            .bind(circle.as_str())
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                            .ok_or_else(|| {
                                AppError::tool(ErrorCode::NotFound, "Circle not found.")
                            })?;
                }

                let detached_document_count =
                    count_detached_documents_for_departure(tx, &circle, caller_user_id).await?;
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
                    detached_document_count,
                })
            })
        })
        .await
}

// ============================================================================
// Document Access (document_members & document_circles)
// ============================================================================

async fn fetch_document_access_meta(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<(Option<Timestamp>, i16, bool), AppError> {
    let row = sqlx::query(
        "SELECT archived_at,
                context.my_document_access(id) AS my_access,
                context.has_scope('vault:read') AS can_access_vault
         FROM context.documents WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))?;
    Ok((
        row.opt_timestamp("archived_at"),
        row.get("my_access"),
        row.get("can_access_vault"),
    ))
}

async fn require_document_owner(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    owner_msg: &'static str,
    archived_msg: Option<&'static str>,
) -> Result<(), AppError> {
    let (archived_at, my_access, _) = fetch_document_access_meta(tx, document_id).await?;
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
    document_id: DocumentUuid,
    order: MemberOrder,
    has_attached_secret: Option<bool>,
) -> Result<DocumentAclResult, AppError> {
    let row = sqlx::query("SELECT context.my_document_access_name($1::uuid) AS my_access")
        .bind(document_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    let my_access: Option<AclRole> = row.opt_validated("my_access")?;
    if my_access.is_none() {
        return Ok(DocumentAclResult {
            document_id,
            my_access: None,
            members: Vec::new(),
            circles: Vec::new(),
            has_attached_secret,
        });
    }
    let (members, circles) = load_document_acl_rows(tx, document_id, order).await?;
    Ok(DocumentAclResult {
        document_id,
        my_access,
        members,
        circles,
        has_attached_secret,
    })
}

async fn document_circle_exists(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    circle: &CircleName,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM context.document_circles WHERE document_id = $1::uuid AND circle = $2)",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

async fn circle_has_secret(
    tx: &mut Transaction<'_, Postgres>,
    circle: &CircleName,
) -> Result<bool, AppError> {
    sqlx::query_scalar("SELECT context.circle_has_secret($1)")
        .bind(circle.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

fn secret_confirm_err(msg: String, mut details: Value, action: Option<&'static str>) -> AppError {
    if let Some(act) = action
        && let Some(obj) = details.as_object_mut()
    {
        obj.insert("action".to_string(), json!(act));
    }
    AppError::tool_with_details(ErrorCode::SecretShareConfirmationRequired, msg, details)
}

pub async fn add_document_member(
    pools: &DbPools,
    ctx: &TxContext,
    params: AddDocumentMemberParams,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_document_owner(
                    tx,
                    params.document_id,
                    "Only a document owner can share a document with another user.",
                    Some("Archived documents cannot be shared; restore the document first."),
                )
                .await?;
                let has_secret =
                    check_document_has_secret_strict(tx, params.document_id).await?;
                let target_user_id = resolve_enabled_user_id(
                    tx,
                    &params.member,
                    "Target member does not exist or is disabled.",
                )
                .await?;

                if has_secret == Some(true) && !params.confirm_share_secret {
                    return Err(secret_confirm_err(
                        format!(
                            "This document has an attached vault secret. Granting `{}` `{}` access will expose its secret (subject to their vault privilege). Confirm with the user and retry with `confirm_share_secret: true`.",
                            params.member, params.role
                        ),
                        json!({
                            "document_id": params.document_id,
                            "member": params.member,
                            "role": params.role,
                            "has_secret": true,
                        }),
                        params.confirm_action,
                    ));
                }

                sqlx::query(
                    "INSERT INTO context.document_members (document_id, user_id, role) VALUES ($1::uuid, $2, $3)",
                )
                .bind(params.document_id.as_uuid())
                .bind(target_user_id.as_uuid())
                .bind(params.role.as_str())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                finish_document_acl(tx, params.document_id, params.member_order, has_secret).await
            })
        })
        .await
}

pub async fn set_document_member_role(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    member: Username,
    new_role: AclRole,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    let caller_user_id = ctx.user_id;
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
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
                    &member,
                    new_role,
                    "Cannot demote another document owner; owners can only self-demote.",
                    "Only a document owner can change document member roles.",
                )
                .await?;
                let has_secret = check_document_has_secret(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, has_secret).await
            })
        })
        .await
}

pub async fn remove_document_member(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    member: Username,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_document_owner(
                    tx,
                    document_id,
                    "Only a document owner can remove document members.",
                    None,
                )
                .await?;
                let has_secret = check_document_has_secret(tx, document_id).await?;

                let scope = MemberScope::Document(document_id);
                let (target_user_id, current_role) = load_scoped_member(tx, scope, &member).await?;
                if current_role.is_owner() {
                    return Err(AppError::tool(
                        ErrorCode::CannotModifyCoOwner,
                        "Cannot remove another document owner; owners can only leave voluntarily.",
                    ));
                }

                let del = sqlx::query(
                    "DELETE FROM context.document_members WHERE document_id = $1::uuid AND user_id = $2",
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

                finish_document_acl(tx, document_id, order, has_secret).await
            })
        })
        .await
}

pub async fn leave_document(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let (_, _, _) = fetch_document_access_meta(tx, document_id).await?;
                let has_secret = check_document_has_secret(tx, document_id).await?;

                let del = sqlx::query(
                    "DELETE FROM context.document_members
                     WHERE document_id = $1::uuid AND user_id = context.acting_user_id()",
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

                finish_document_acl(tx, document_id, order, has_secret).await
            })
        })
        .await
}

pub async fn link_document_circle(
    pools: &DbPools,
    ctx: &TxContext,
    params: LinkDocumentCircleParams,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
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
                        format!("Cannot link document to archived circle `{}`.", params.circle),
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

                let has_secret =
                    check_document_has_secret_strict(tx, params.document_id).await?;
                if has_secret == Some(true) && !params.confirm_share_secret {
                    return Err(secret_confirm_err(
                        format!(
                            "This document has an attached vault secret. Linking it to circle `{}` (`{}`) will expose its secret to vault-enabled members of `{}`. Confirm with the user and retry with `confirm_share_secret: true`.",
                            params.circle, params.access, params.circle
                        ),
                        json!({
                            "document_id": params.document_id,
                            "circle": params.circle,
                            "access": params.access,
                            "has_secret": true,
                        }),
                        params.confirm_action,
                    ));
                }

                sqlx::query(
                    "INSERT INTO context.document_circles (document_id, circle, access) VALUES ($1::uuid, $2, $3)",
                )
                .bind(params.document_id.as_uuid())
                .bind(params.circle.as_str())
                .bind(params.access.as_str())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                finish_document_acl(tx, params.document_id, params.member_order, has_secret).await
            })
        })
        .await
}

pub async fn set_document_circle_access(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    circle: CircleName,
    access: CircleAccess,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_document_owner(
                    tx,
                    document_id,
                    "Only a document owner can update a circle link's access level.",
                    None,
                )
                .await?;

                let upd = sqlx::query(
                    "UPDATE context.document_circles SET access = $3 WHERE document_id = $1::uuid AND circle = $2",
                )
                .bind(document_id.as_uuid())
                .bind(circle.as_str())
                .bind(access.as_str())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if upd.rows_affected() == 0 {
                    return if document_circle_exists(tx, document_id, &circle).await? {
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

                let has_secret = check_document_has_secret(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, has_secret).await
            })
        })
        .await
}

pub async fn unlink_document_circle(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    circle: CircleName,
    order: MemberOrder,
) -> Result<DocumentAclResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let (_, my_access, _) = fetch_document_access_meta(tx, document_id).await?;
                let has_secret = check_document_has_secret(tx, document_id).await?;

                if !document_circle_exists(tx, document_id, &circle).await? {
                    return Err(AppError::tool(
                        ErrorCode::NotFound,
                        format!("Document is not linked to circle `{circle}`."),
                    ));
                }

                let circle_access: i16 =
                    sqlx::query_scalar("SELECT context.my_circle_access($1)")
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

                let del = sqlx::query(
                    "DELETE FROM context.document_circles WHERE document_id = $1::uuid AND circle = $2",
                )
                .bind(document_id.as_uuid())
                .bind(circle.as_str())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if del.rows_affected() == 0 {
                    return if document_circle_exists(tx, document_id, &circle).await? {
                        Err(owner_err())
                    } else {
                        Err(AppError::tool(
                            ErrorCode::NotFound,
                            format!("Document is not linked to circle `{circle}`."),
                        ))
                    };
                }

                finish_document_acl(tx, document_id, order, has_secret).await
            })
        })
        .await
}

// ============================================================================
// Move Document Space
// ============================================================================

pub async fn move_document_space(
    pools: &DbPools,
    ctx: &TxContext,
    params: MoveDocumentSpaceParams,
) -> Result<MoveDocumentSpaceResult, VersionedMutationError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT first so read-only / non-owner members get 403 instead of 404,
                // and no-op moves (`target_space == current_space`) skip acquiring any locks.
                let preflight = sqlx::query(
                    "SELECT space, title, version, archived_at, updated_at,
                            context.person_name(updated_by) AS updated_by,
                            context.my_document_access(id) AS my_access,
                            context.has_scope('vault:read') AS can_access_vault
                     FROM context.documents WHERE id = $1::uuid",
                )
                .bind(params.document_id.as_uuid())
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
                if preflight
                    .opt_timestamp("archived_at")
                    .is_some()
                {
                    return Err(AppError::tool(
                        ErrorCode::DocumentArchived,
                        "Archived documents cannot be moved; restore the document first.",
                    ));
                }

                let can_access_vault: bool = preflight.get("can_access_vault");
                let mut from_space: SpaceName = preflight.validated("space")?;
                let mut title: String = preflight.get("title");
                let mut current_version: i32 = preflight.get("version");
                let mut current_updated_at: Timestamp = preflight.timestamp("updated_at");
                let mut updated_by: String = preflight.get("updated_by");

                if let Some(expected) = params.expected_version
                    && current_version != expected
                {
                    return Err(VersionConflictDetails {
                        expected_version: expected,
                        current_version,
                        updated_by,
                        updated_at: current_updated_at,
                    }
                    .into_app_error(None));
                }

                let mut is_move = from_space != params.target_space;
                if is_move {
                    // Canonical lock order: lock target circle FOR SHARE before locking document FOR UPDATE.
                    let _ = sqlx::query("SELECT 1 FROM context.circles WHERE name = $1 FOR SHARE")
                        .bind(params.target_space.as_str())
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                    let row = sqlx::query(
                        "SELECT space, title, version, archived_at, updated_at,
                                context.person_name(updated_by) AS updated_by
                         FROM context.documents WHERE id = $1::uuid FOR UPDATE",
                    )
                    .bind(params.document_id.as_uuid())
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
                    current_version = row.get("version");
                    current_updated_at = row.timestamp("updated_at");
                    updated_by = row.get("updated_by");

                    if let Some(expected) = params.expected_version
                        && current_version != expected
                    {
                        return Err(VersionConflictDetails {
                            expected_version: expected,
                            current_version,
                            updated_by,
                            updated_at: current_updated_at,
                        }
                        .into_app_error(None));
                    }

                    is_move = from_space != params.target_space;
                }

                let has_secret = if is_move {
                    check_document_has_secret_strict(tx, params.document_id).await?
                } else if params.include_acl {
                    check_document_has_secret(tx, params.document_id).await?
                } else {
                    None
                };

                let (to_space, title, version, updated_at, audit_redaction, attached_file_count) =
                    if is_move {
                        let skip_confirm = params
                            .skip_secret_confirm_space
                            .as_ref()
                            .is_some_and(|sp| sp == &params.target_space);
                        if has_secret == Some(true) && !skip_confirm && !params.confirm_share_secret
                        {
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
                                    "This document has an attached vault secret. Moving it from `{from_space}` to circle `{}` will expose its secret to vault-enabled members of `{}`. Confirm with the user and retry with `confirm_share_secret: true`.",
                                    params.target_space, params.target_space
                                )
                            } else {
                                format!(
                                    "This document has an attached vault secret. Moving it from `{from_space}` to `{}` will change visibility of its secret. Confirm with the user and retry with `confirm_share_secret: true`.",
                                    params.target_space
                                )
                            };
                            return Err(secret_confirm_err(
                                msg,
                                json!({
                                    "id": params.document_id,
                                    "document_id": params.document_id,
                                    "from_space": from_space,
                                    "to_space": params.target_space,
                                    "space": params.target_space,
                                    "has_secret": true,
                                }),
                                None,
                            ));
                        }

                        let file_cnt = if params.include_move_summary && can_access_vault {
                            Some(
                                sqlx::query_scalar::<_, i32>(
                                    "SELECT COUNT(*)::integer FROM vault.entries
                                     WHERE document_id = $1::uuid AND kind = 'file' AND archived_at IS NULL",
                                )
                                .bind(params.document_id.as_uuid())
                                .fetch_one(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?,
                            )
                        } else {
                            None
                        };

                        let moved = sqlx::query(
                            "UPDATE context.documents SET space = $2
                             WHERE id = $1::uuid
                               AND ($3::integer IS NULL OR version = $3::integer)
                               AND archived_at IS NULL
                             RETURNING space, title, version, updated_at",
                        )
                        .bind(params.document_id.as_uuid())
                        .bind(params.target_space.as_str())
                        .bind(params.expected_version)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let to_space: SpaceName = moved.validated("space")?;
                        let redaction = if params.include_move_summary {
                            let to_is_circle: bool = sqlx::query_scalar(
                                "SELECT EXISTS (SELECT 1 FROM context.circles WHERE name = $1)",
                            )
                            .bind(to_space.as_str())
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                            Some(if to_is_circle {
                                "old_data_redacted"
                            } else {
                                "new_data_redacted"
                            })
                        } else {
                            None
                        };

                        (
                            to_space,
                            moved.get("title"),
                            moved.get("version"),
                            moved.timestamp("updated_at"),
                            redaction,
                            file_cnt,
                        )
                    } else {
                        (
                            from_space.clone(),
                            title,
                            current_version,
                            current_updated_at,
                            params.include_move_summary.then_some("none"),
                            None,
                        )
                    };

                let (my_access, members, circles) = if params.include_acl {
                    let acl =
                        finish_document_acl(tx, params.document_id, params.member_order, has_secret)
                            .await?;
                    (acl.my_access, acl.members, acl.circles)
                } else {
                    (None, Vec::new(), Vec::new())
                };

                Ok(MoveDocumentSpaceResult {
                    document_id: params.document_id,
                    title,
                    from_space,
                    to_space,
                    version,
                    changed: is_move,
                    audit_redaction,
                    attached_file_count,
                    has_attached_secret: has_secret,
                    updated_at,
                    my_access,
                    members,
                    circles,
                })
            })
        })
        .await
        .map_err(VersionedMutationError::from_tx_error)?;
    if out.changed {
        pools.wake_file_indexing();
    }
    Ok(out)
}
