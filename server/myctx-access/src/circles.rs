use std::collections::{BTreeMap, HashMap};

use jiff::Timestamp;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{
    AclRole, CircleAccess, CircleName, RecordKind, RecordUuid, ShareWith, SpaceName, UserId,
    Username,
};
use serde_json::{Value, json};
use sqlx::Row;

use crate::Access;
use crate::rights::{
    ChangedRecords, Failed, OwnedRecord, RecordChange, RecordsToChange, check_assistant,
    check_assistant_each, check_seen, lock_found, needs_level_edit,
};
use crate::sharing::{
    AccessChange, FileToShare, change_one, files_by_share, lock_access, lock_approvals,
};
use crate::{
    DocumentCircleRow, DocumentMemberRow, MemberOrder, check_access_each, check_access_once,
    is_sensitive, load_document_acl_rows, resolve_enabled_user_id,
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
    /// Without it an existing link keeps its level, and a new one lets the circle edit.
    pub access: Option<CircleAccess>,
    pub confirm_share_sensitive: bool,
    pub member_order: MemberOrder,
}

#[derive(Debug, Clone)]
pub struct MoveRecordsParams {
    pub records: RecordsToChange,
    pub target_space: SpaceName,
    pub confirm_share_sensitive: bool,
    /// When set (Console), moving to this personal space bypasses the confirmation for sensitive records.
    pub skip_confirm_space: Option<SpaceName>,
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
pub async fn list_known_users(Access { pools }: &Access) -> Result<Vec<KnownUser>, ServiceError> {
    let mut users = sqlx::query("SELECT username, display_name FROM mcp.users_ro WHERE enabled")
        .fetch_all(pools.main_pool())
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(|row| {
            Ok(KnownUser {
                username: row.validated("username")?,
                display_name: row.get("display_name"),
            })
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    users.sort_by(|a, b| a.username.as_str().cmp(b.username.as_str()));
    Ok(users)
}

/// Load circle members grouped by circle name inside an active RLS transaction.
pub async fn load_members_by_circle(
    tx: &mut UserTx,
    circle_names: Option<&[CircleName]>,
    caller_user_id: Option<UserId>,
    order: MemberOrder,
) -> Result<
    (
        HashMap<CircleName, Vec<CircleMemberRow>>,
        HashMap<CircleName, AclRole>,
    ),
    ServiceError,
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
    .map_err(from_sqlx)?;

    let mut members_by_circle: HashMap<CircleName, Vec<CircleMemberRow>> = HashMap::new();
    let mut my_roles: HashMap<CircleName, AclRole> = HashMap::new();
    rows.into_iter()
        .try_for_each(|mr| -> Result<(), ServiceError> {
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
    tx: &mut UserTx,
    circle: &CircleName,
    caller_user_id: UserId,
    options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let row = sqlx::query(
        "SELECT name, description, auto_co_own, created_at, archived_at
         FROM context.circles WHERE name = $1",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Circle not found."))?;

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
        .map_err(from_sqlx)?;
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

/// The records that leave a circle with a member, because no other member owns them, the sensitive ones first. Without
/// `member`, with the caller. This locks the circle, so that the list is still true when the member leaves.
pub async fn records_that_leave(
    tx: &mut UserTx,
    circle: &CircleName,
    member: Option<&Username>,
) -> Result<Vec<(RecordUuid, RecordKind)>, ServiceError> {
    sqlx::query("SELECT context.lock_circle_to_leave($1)")
        .bind(circle.as_str())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    check_access_once(tx).await?;
    // Not context.resolve_user_id, because a disabled account can still be a member.
    let records = sqlx::query(
        "SELECT i.id, i.kind
         FROM context.record_circles ic JOIN context.records i ON i.id = ic.record_id
         WHERE ic.circle = $1
           AND NOT EXISTS (
             SELECT 1 FROM context.record_members im
             JOIN context.circle_members cm ON cm.circle = $1 AND cm.user_id = im.user_id
             WHERE im.record_id = ic.record_id AND im.role = 'owner'
               AND im.user_id <> CASE WHEN $2::text IS NULL THEN context.acting_user_id()
                 ELSE (SELECT u.id FROM context.user_directory u WHERE u.username = $2) END
           )
         ORDER BY i.sensitive DESC, lower(i.title), i.id",
    )
    .bind(circle.as_str())
    .bind(member.map(Username::as_str))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| Ok((row.entity_uuid("id")?, row.validated("kind")?)))
    .collect::<Result<_, ServiceError>>()?;
    check_access_each(tx).await?;
    Ok(records)
}

fn counts(records: &[(RecordUuid, RecordKind)]) -> RecordCounts {
    let of = |wanted| records.iter().filter(|(_, kind)| *kind == wanted).count() as i64;
    RecordCounts {
        documents: of(RecordKind::Document),
        files: of(RecordKind::File),
    }
}

async fn require_circle_owner(
    tx: &mut UserTx,
    circle: &CircleName,
    owner_err_msg: &'static str,
) -> Result<Option<Timestamp>, ServiceError> {
    let row = sqlx::query(
        "SELECT archived_at, context.my_circle_access_any(name) AS my_access, context.may_open_circles() AS may_open
         FROM context.circles WHERE name = $1",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Circle not found."))?;
    if row.get::<i16, _>("my_access") < 3 {
        return Err(ServiceError::tool(
            ErrorCode::OwnerAccessRequired,
            owner_err_msg,
        ));
    }
    if !row.get::<bool, _>("may_open") {
        return Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "You can change circles only if the person lets you change their documents and files. They can allow it in the console.",
        ));
    }
    Ok(row.opt_timestamp("archived_at"))
}

/// Plain SELECT owner pre-check + canonical `FOR UPDATE` lock on parent circle. Tells whether it is archived.
async fn lock_circle_as_owner(
    tx: &mut UserTx,
    circle: &CircleName,
    owner_err_msg: &'static str,
) -> Result<bool, ServiceError> {
    require_circle_owner(tx, circle, owner_err_msg).await?;
    sqlx::query_scalar(
        "SELECT archived_at IS NOT NULL FROM context.circles WHERE name = $1 FOR UPDATE",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Circle not found."))
}

async fn lock_active_circle_as_owner(
    tx: &mut UserTx,
    circle: &CircleName,
    owner_err_msg: &'static str,
    archived_err_code: ErrorCode,
    archived_err_msg: &'static str,
) -> Result<(), ServiceError> {
    if lock_circle_as_owner(tx, circle, owner_err_msg).await? {
        return Err(ServiceError::tool(archived_err_code, archived_err_msg));
    }
    Ok(())
}

async fn load_scoped_member(
    tx: &mut UserTx,
    scope: MemberScope<'_>,
    member: &Username,
) -> Result<(UserId, AclRole), ServiceError> {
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
        .map_err(from_sqlx)?,
        MemberScope::Document(document_id) => sqlx::query(
            "SELECT im.user_id, im.role FROM context.record_members im
             JOIN context.user_directory u ON u.id = im.user_id
             WHERE im.record_id = $1::uuid AND u.username = $2",
        )
        .bind(document_id.as_uuid())
        .bind(member.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?,
    }
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, scope.not_found_msg()))?;
    Ok((row.entity_uuid("user_id")?, row.validated("role")?))
}

async fn scoped_member_recheck_err(
    tx: &mut UserTx,
    scope: MemberScope<'_>,
    target_user_id: UserId,
    allow_self_owner: Option<UserId>,
    co_owner_msg: &'static str,
    owner_msg: &'static str,
) -> ServiceError {
    let recheck: Result<Option<String>, _> = match scope {
        MemberScope::Circle(circle) => sqlx::query_scalar(
            "SELECT role FROM context.circle_members WHERE circle = $1 AND user_id = $2",
        )
        .bind(circle.as_str())
        .bind(target_user_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx),
        MemberScope::Document(document_id) => sqlx::query_scalar(
            "SELECT role FROM context.record_members WHERE record_id = $1::uuid AND user_id = $2",
        )
        .bind(document_id.as_uuid())
        .bind(target_user_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx),
    };

    match recheck {
        Err(e) => e,
        Ok(None) => ServiceError::tool(ErrorCode::NotFound, scope.not_found_msg()),
        Ok(Some(r))
            if r.parse::<AclRole>().ok() == Some(AclRole::Owner)
                && allow_self_owner != Some(target_user_id) =>
        {
            ServiceError::tool(ErrorCode::CannotModifyCoOwner, co_owner_msg)
        }
        Ok(Some(_)) => ServiceError::tool(ErrorCode::OwnerAccessRequired, owner_msg),
    }
}

async fn mutate_scoped_member_role(
    tx: &mut UserTx,
    scope: MemberScope<'_>,
    caller_user_id: UserId,
    member: &Username,
    new_role: AclRole,
    co_owner_msg: &'static str,
    owner_msg: &'static str,
) -> Result<bool, ServiceError> {
    let (target_user_id, current_role) = load_scoped_member(tx, scope, member).await?;
    if current_role.is_owner() && target_user_id != caller_user_id && !new_role.is_owner() {
        return Err(ServiceError::tool(
            ErrorCode::CannotModifyCoOwner,
            co_owner_msg,
        ));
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
            .map_err(from_sqlx)?,
            MemberScope::Document(document_id) => sqlx::query(
                "UPDATE context.record_members SET role = $3 WHERE record_id = $1::uuid AND user_id = $2",
            )
            .bind(document_id.as_uuid())
            .bind(target_user_id.as_uuid())
            .bind(new_role.as_str())
            .execute(&mut **tx)
            .await
            .map_err(from_sqlx)?,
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
    Ok(current_role != new_role)
}

/// List circles visible to the caller, with member rosters and active document counts.
pub async fn list_circles(
    Access { pools }: &Access,
    caller: &Caller,
    include_archived: bool,
    only_owner_archived: bool,
    order: MemberOrder,
) -> Result<Vec<CircleDetail>, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_read_tx(caller, move |tx| {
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
                    .map_err(from_sqlx)?;
                if circle_rows.is_empty() {
                    return Ok(Vec::new());
                }

                let names: Vec<CircleName> = circle_rows
                    .iter()
                    .map(|r| r.validated("name"))
                    .collect::<Result<Vec<_>, ServiceError>>()?;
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
                .map_err(from_sqlx)?
                .into_iter()
                .map(|cr| Ok((cr.validated("circle")?, RecordCounts::from_row(&cr))))
                .collect::<Result<HashMap<_, _>, ServiceError>>()?;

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
    Access { pools }: &Access,
    caller: &Caller,
    name: CircleName,
    description: String,
    auto_co_own: bool,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let (selected_only, may_write): (bool, bool) = sqlx::query_as(
                    "SELECT NOT context.agent_allows_circle(NULL::text), context.my_level('document') >= 3",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)?;
                if selected_only {
                    return Err(ServiceError::tool(
                        ErrorCode::WriteAccessDenied,
                        "The person lets this assistant use only some circles, so it cannot create one. They can change this in the console, on the page of the assistant.",
                    ));
                }
                if !may_write {
                    return Err(ServiceError::tool(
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
                .map_err(from_sqlx)?;
                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub async fn update_circle(
    Access { pools }: &Access,
    caller: &Caller,
    name: CircleName,
    description: Option<String>,
    auto_co_own: Option<bool>,
    archived_err_code: ErrorCode,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                change_circle(tx, &name, description, auto_co_own, archived_err_code).await?;
                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub async fn change_circle(
    tx: &mut UserTx,
    name: &CircleName,
    description: Option<String>,
    auto_co_own: Option<bool>,
    archived_err_code: ErrorCode,
) -> Result<(), ServiceError> {
    let archived_at =
        require_circle_owner(tx, name, "Only a circle owner can update circle settings.").await?;
    if archived_at.is_some() {
        return Err(ServiceError::tool(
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
    .bind(description)
    .bind(auto_co_own)
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    if upd.rows_affected() == 0 {
        require_circle_owner(tx, name, "Only a circle owner can update circle settings.").await?;
        return Err(ServiceError::tool(
            archived_err_code,
            "Circle is archived; restore it before updating settings.",
        ));
    }
    Ok(())
}

pub async fn archive_circle(
    tx: &mut UserTx,
    name: &CircleName,
    archive: bool,
    confirm_share_sensitive: bool,
) -> Result<(), ServiceError> {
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
        .map_err(from_sqlx)?;
    if upd.rows_affected() == 0 {
        return Err(ServiceError::tool(
            ErrorCode::OwnerAccessRequired,
            "Only a circle owner can modify this circle.",
        ));
    }
    Ok(())
}

pub async fn set_circle_archived(
    Access { pools }: &Access,
    caller: &Caller,
    name: CircleName,
    archive: bool,
    confirm_share_sensitive: bool,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                archive_circle(tx, &name, archive, confirm_share_sensitive).await?;

                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub async fn add_to_circle(
    tx: &mut UserTx,
    params: &InviteCircleMemberParams,
) -> Result<(), ServiceError> {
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
        .map_err(from_sqlx)?;
    Ok(())
}

pub async fn invite_circle_member(
    Access { pools }: &Access,
    caller: &Caller,
    params: InviteCircleMemberParams,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                add_to_circle(tx, &params).await?;

                load_circle_detail(tx, &params.circle, caller_user_id, detail_options).await
            })
        })
        .await
}

pub async fn change_circle_role(
    tx: &mut UserTx,
    caller_user_id: UserId,
    circle: &CircleName,
    member: &Username,
    new_role: AclRole,
    archived_err_code: ErrorCode,
) -> Result<(), ServiceError> {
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
    Access { pools }: &Access,
    caller: &Caller,
    circle: CircleName,
    member: Username,
    new_role: AclRole,
    archived_err_code: ErrorCode,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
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
    Access { pools }: &Access,
    caller: &Caller,
    circle: CircleName,
    member: Username,
    archived_err_code: ErrorCode,
    detail_options: CircleDetailOptions,
) -> Result<RemoveCircleMemberResult, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let detached = remove_from_circle(tx, &circle, &member, archived_err_code).await?;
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

pub async fn remove_from_circle(
    tx: &mut UserTx,
    circle: &CircleName,
    member: &Username,
    archived_err_code: ErrorCode,
) -> Result<RecordCounts, ServiceError> {
    lock_active_circle_as_owner(
        tx,
        circle,
        "Only a circle owner can remove members.",
        archived_err_code,
        "Cannot remove members from an archived circle; restore it first.",
    )
    .await?;

    let scope = MemberScope::Circle(circle);
    let (target_user_id, current_role) = load_scoped_member(tx, scope, member).await?;
    if current_role.is_owner() {
        return Err(ServiceError::tool(
            ErrorCode::CannotModifyCoOwner,
            "Cannot remove another circle owner; owners can only leave voluntarily.",
        ));
    }

    let detached = counts(&records_that_leave(tx, circle, Some(member)).await?);
    let del = sqlx::query("DELETE FROM context.circle_members WHERE circle = $1 AND user_id = $2")
        .bind(circle.as_str())
        .bind(target_user_id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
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
    Ok(detached)
}

pub async fn leave_circle(
    Access { pools }: &Access,
    caller: &Caller,
    circle: CircleName,
) -> Result<LeaveCircleResult, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { leave_circle_in_tx(tx, circle).await })
        })
        .await
}

pub async fn leave_circle_in_tx(
    tx: &mut UserTx,
    circle: CircleName,
) -> Result<LeaveCircleResult, ServiceError> {
    let circle_row = sqlx::query(
        "SELECT description, auto_co_own, archived_at FROM context.circles WHERE name = $1",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Circle not found."))?;

    let may_change: bool = sqlx::query_scalar("SELECT context.agent_level() >= 3")
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if !may_change {
        return Err(needs_level_edit());
    }

    let detached = counts(&records_that_leave(tx, &circle, None).await?);
    let del = sqlx::query(
        "DELETE FROM context.circle_members
         WHERE circle = $1 AND user_id = context.acting_user_id()",
    )
    .bind(circle.as_str())
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if del.rows_affected() == 0 {
        return Err(ServiceError::tool(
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
}

// ============================================================================
// Document Access (document_members & document_circles)
// ============================================================================

pub(crate) async fn fetch_document_access_meta(
    tx: &mut UserTx,
    document_id: RecordUuid,
) -> Result<(Option<Timestamp>, i16), ServiceError> {
    let row = sqlx::query(
        "SELECT archived_at,
                context.my_record_access(id) AS my_access
         FROM context.records WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Document not found."))?;
    Ok((row.opt_timestamp("archived_at"), row.get("my_access")))
}

pub async fn require_document_owner(
    tx: &mut UserTx,
    document_id: RecordUuid,
    owner_msg: &'static str,
    archived_msg: Option<&'static str>,
) -> Result<(), ServiceError> {
    require_owner(tx, document_id, owner_msg, archived_msg).await?;
    check_assistant(tx, document_id, true).await
}

async fn require_owner(
    tx: &mut UserTx,
    document_id: RecordUuid,
    owner_msg: &'static str,
    archived_msg: Option<&'static str>,
) -> Result<(), ServiceError> {
    let (archived_at, my_access) = fetch_document_access_meta(tx, document_id).await?;
    if my_access < 3 {
        return Err(ServiceError::tool(
            ErrorCode::OwnerAccessRequired,
            owner_msg,
        ));
    }
    if let Some(msg) = archived_msg
        && archived_at.is_some()
    {
        return Err(ServiceError::tool(ErrorCode::DocumentArchived, msg));
    }
    Ok(())
}

async fn finish_document_acl(
    tx: &mut UserTx,
    document_id: RecordUuid,
    order: MemberOrder,
    sensitive: bool,
) -> Result<DocumentAclResult, ServiceError> {
    let row = sqlx::query(
        "SELECT context.my_record_access_name($1::uuid) AS my_access,
                (SELECT revision FROM context.records WHERE id = $1) AS revision",
    )
    .bind(document_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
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

/// What the members of a circle can do with a record that is shared with it.
pub(crate) async fn shared_with_circle(
    tx: &mut UserTx,
    record: RecordUuid,
    circle: &CircleName,
) -> Result<Option<CircleAccess>, ServiceError> {
    sqlx::query("SELECT access FROM context.record_circles WHERE record_id = $1 AND circle = $2")
        .bind(record.as_uuid())
        .bind(circle.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .map(|row| row.validated("access"))
        .transpose()
}

async fn circle_has_sensitive(tx: &mut UserTx, circle: &CircleName) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.circle_has_sensitive($1)")
        .bind(circle.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

pub(crate) fn sensitive_confirm_err(msg: String, details: Value) -> ServiceError {
    ServiceError::tool_with_details(ErrorCode::SensitiveShareConfirmationRequired, msg, details)
}

/// The role that somebody has directly, not through a circle.
pub(crate) async fn shared_with_member(
    tx: &mut UserTx,
    record: RecordUuid,
    member: &Username,
) -> Result<Option<AclRole>, ServiceError> {
    sqlx::query(
        "SELECT m.role FROM context.record_members m JOIN context.user_directory u ON u.id = m.user_id
         WHERE m.record_id = $1 AND u.username = $2",
    )
    .bind(record.as_uuid())
    .bind(member.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .map(|row| row.validated("role"))
    .transpose()
}

/// Returns whether the record is sensitive.
pub(crate) async fn add_member(
    tx: &mut UserTx,
    params: &AddDocumentMemberParams,
) -> Result<bool, ServiceError> {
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
    .map_err(from_sqlx)?;

    Ok(sensitive)
}

/// Give at least this role, like a call for several records. Returns whether the record is sensitive.
async fn share_one(
    tx: &mut UserTx,
    user: UserId,
    id: RecordUuid,
    with: ShareWith,
    confirm_share_sensitive: bool,
) -> Result<bool, ServiceError> {
    let change = AccessChange::Share(with);
    change.lock(tx, &[id]).await?;
    change_one(tx, user, id, &change, confirm_share_sensitive).await?;
    is_sensitive(tx, id).await
}

pub async fn add_document_member(
    Access { pools }: &Access,
    caller: &Caller,
    params: AddDocumentMemberParams,
) -> Result<DocumentAclResult, ServiceError> {
    let user = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let id = params.document_id;
                let with = ShareWith::Member(params.member.clone(), params.role);
                let sensitive =
                    share_one(tx, user, id, with, params.confirm_share_sensitive).await?;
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

/// Returns whether they had another role.
pub(crate) async fn change_member_role(
    tx: &mut UserTx,
    caller_user_id: UserId,
    document_id: RecordUuid,
    member: &Username,
    new_role: AclRole,
) -> Result<bool, ServiceError> {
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
    .await
}

pub async fn set_document_member_role(
    Access { pools }: &Access,
    caller: &Caller,
    document_id: RecordUuid,
    member: Username,
    new_role: AclRole,
    order: MemberOrder,
) -> Result<DocumentAclResult, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                lock_approvals(tx, &[document_id], None).await?;
                change_member_role(tx, caller_user_id, document_id, &member, new_role).await?;
                let sensitive = is_sensitive(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, sensitive).await
            })
        })
        .await
}

/// Returns whether the record is sensitive. The caller has called [`lock_approvals`].
pub(crate) async fn remove_member(
    tx: &mut UserTx,
    document_id: RecordUuid,
    member: &Username,
) -> Result<bool, ServiceError> {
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
        return Err(ServiceError::tool(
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
    .map_err(from_sqlx)?;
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
    Access { pools }: &Access,
    caller: &Caller,
    document_id: RecordUuid,
    member: Username,
    order: MemberOrder,
) -> Result<DocumentAclResult, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                lock_approvals(tx, &[document_id], None).await?;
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
pub(crate) async fn leave(tx: &mut UserTx, document_id: RecordUuid) -> Result<bool, ServiceError> {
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
    .map_err(from_sqlx)?;
    if del.rows_affected() == 0 {
        return Err(ServiceError::tool(
            ErrorCode::NotFound,
            "You do not have a direct membership row on this document.",
        ));
    }

    Ok(sensitive)
}

pub async fn leave_document(
    Access { pools }: &Access,
    caller: &Caller,
    document_id: RecordUuid,
    order: MemberOrder,
) -> Result<DocumentAclResult, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                lock_approvals(tx, &[document_id], None).await?;
                let sensitive = leave(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, sensitive).await
            })
        })
        .await
}

/// Whether the caller can share records with the circle, or give it more rights than before.
pub(crate) async fn require_circle_to_share(
    tx: &mut UserTx,
    circle: &CircleName,
) -> Result<(), ServiceError> {
    let circle_row = sqlx::query(
        "SELECT archived_at, context.my_circle_access(name) AS circle_access
         FROM context.circles WHERE name = $1",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::SpaceAccessDenied,
            format!("Circle `{circle}` was not found or you are not a member of it."),
        )
    })?;

    if circle_row.opt_timestamp("archived_at").is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Cannot link document to archived circle `{circle}`."),
        ));
    }
    if circle_row.get::<i16, _>("circle_access") < 2 {
        return Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            format!("You need write or owner access in circle `{circle}` to link documents to it."),
        ));
    }
    Ok(())
}

/// Returns whether the record is sensitive.
pub(crate) async fn link_circle(
    tx: &mut UserTx,
    document_id: RecordUuid,
    circle: &CircleName,
    access: CircleAccess,
    confirm_share_sensitive: bool,
) -> Result<bool, ServiceError> {
    require_document_owner(
        tx,
        document_id,
        "Only a document owner can link a document to a circle.",
        Some("Archived documents cannot be linked to circles; restore the document first."),
    )
    .await?;

    require_circle_to_share(tx, circle).await?;

    let sensitive = is_sensitive(tx, document_id).await?;
    if sensitive && !confirm_share_sensitive {
        return Err(sensitive_confirm_err(
            format!(
                "It is sensitive. Linking it to circle `{circle}` (`{access}`) lets the members of `{circle}` read it. Confirm with the user and retry with `confirm_share_sensitive: true`."
            ),
            json!({
                "document_id": document_id,
                "circle": circle,
                "access": access,
                "sensitive": true,
            }),
        ));
    }

    sqlx::query(
        "INSERT INTO context.record_circles (record_id, circle, access) VALUES ($1::uuid, $2, $3)",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .bind(access.as_str())
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    Ok(sensitive)
}

pub async fn link_document_circle(
    Access { pools }: &Access,
    caller: &Caller,
    params: LinkDocumentCircleParams,
) -> Result<DocumentAclResult, ServiceError> {
    let user = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let id = params.document_id;
                let access = match params.access {
                    Some(access) => access,
                    None => {
                        lock_access(tx, &[id], Some(params.circle.as_str()), None).await?;
                        let now = shared_with_circle(tx, id, &params.circle).await?;
                        now.unwrap_or(CircleAccess::Write)
                    }
                };
                let with = ShareWith::Circle(params.circle.clone(), access);
                let sensitive =
                    share_one(tx, user, id, with, params.confirm_share_sensitive).await?;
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

/// Returns whether the circle had another level.
pub(crate) async fn change_circle_access(
    tx: &mut UserTx,
    document_id: RecordUuid,
    circle: &CircleName,
    access: CircleAccess,
) -> Result<bool, ServiceError> {
    require_document_owner(
        tx,
        document_id,
        "Only a document owner can update a circle link's access level.",
        None,
    )
    .await?;

    let changed: Option<bool> = sqlx::query_scalar(
        "UPDATE context.record_circles SET access = $3 WHERE record_id = $1::uuid AND circle = $2
         RETURNING old.access IS DISTINCT FROM new.access",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .bind(access.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let Some(changed) = changed else {
        return if shared_with_circle(tx, document_id, circle).await?.is_some() {
            Err(ServiceError::tool(
                ErrorCode::OwnerAccessRequired,
                "Only a document owner can update a circle link's access level.",
            ))
        } else {
            Err(ServiceError::tool(
                ErrorCode::NotFound,
                format!("Document is not linked to circle `{circle}`."),
            ))
        };
    };

    Ok(changed)
}

pub async fn set_document_circle_access(
    Access { pools }: &Access,
    caller: &Caller,
    document_id: RecordUuid,
    circle: CircleName,
    access: CircleAccess,
    order: MemberOrder,
) -> Result<DocumentAclResult, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                lock_approvals(tx, &[document_id], None).await?;
                change_circle_access(tx, document_id, &circle, access).await?;
                let sensitive = is_sensitive(tx, document_id).await?;
                finish_document_acl(tx, document_id, order, sensitive).await
            })
        })
        .await
}

/// Whoever owns the record or the circle can take it out.
pub(crate) async fn require_owner_of_either(
    tx: &mut UserTx,
    document_id: RecordUuid,
    circle: &CircleName,
) -> Result<(), ServiceError> {
    let (_, my_access) = fetch_document_access_meta(tx, document_id).await?;
    let circle_access: i16 = sqlx::query_scalar("SELECT context.my_circle_access($1)")
        .bind(circle.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if my_access < 3 && circle_access < 3 {
        return Err(not_yours_to_unlink(circle));
    }
    check_assistant(tx, document_id, true).await
}

fn not_yours_to_unlink(circle: &CircleName) -> ServiceError {
    ServiceError::tool(
        ErrorCode::OwnerAccessRequired,
        format!(
            "Only a document owner or an owner of circle `{circle}` can unlink this document from `{circle}`."
        ),
    )
}

/// Returns whether the record is sensitive. The caller has called [`lock_approvals`].
pub(crate) async fn unlink_circle(
    tx: &mut UserTx,
    document_id: RecordUuid,
    circle: &CircleName,
) -> Result<bool, ServiceError> {
    require_owner_of_either(tx, document_id, circle).await?;
    let sensitive = is_sensitive(tx, document_id).await?;

    if shared_with_circle(tx, document_id, circle).await?.is_none() {
        return Err(ServiceError::tool(
            ErrorCode::NotFound,
            format!("Document is not linked to circle `{circle}`."),
        ));
    }

    let del = sqlx::query(
        "DELETE FROM context.record_circles WHERE record_id = $1::uuid AND circle = $2",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if del.rows_affected() == 0 {
        return if shared_with_circle(tx, document_id, circle).await?.is_some() {
            Err(not_yours_to_unlink(circle))
        } else {
            Err(ServiceError::tool(
                ErrorCode::NotFound,
                format!("Document is not linked to circle `{circle}`."),
            ))
        };
    }

    Ok(sensitive)
}

pub async fn unlink_document_circle(
    Access { pools }: &Access,
    caller: &Caller,
    document_id: RecordUuid,
    circle: CircleName,
    order: MemberOrder,
) -> Result<DocumentAclResult, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                lock_approvals(tx, &[document_id], Some(&circle)).await?;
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
// Move Records
// ============================================================================

/// Move records to another space, all or none, as an owner of each. The files that are left out are those on the
/// records that the circle cannot see.
pub async fn move_records(
    Access { pools }: &Access,
    caller: &Caller,
    params: MoveRecordsParams,
) -> Result<ChangedRecords<FileToShare>, ServiceError> {
    let out = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { move_records_in_tx(tx, &params).await })
        })
        .await?;
    if out.changed() {
        pools.wake_file_indexing();
    }
    Ok(out)
}

/// Lock the circle that records come into. It comes before them in the order of the locks.
pub async fn lock_target(tx: &mut UserTx, circle: &str) -> Result<(), ServiceError> {
    sqlx::query("SELECT context.lock_circle($1)")
        .bind(circle)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

pub async fn move_records_in_tx(
    tx: &mut UserTx,
    params: &MoveRecordsParams,
) -> Result<ChangedRecords<FileToShare>, ServiceError> {
    let target = &params.target_space;
    lock_target(tx, target.as_str()).await?;
    let (owned, mut failed) = lock_found(tx, &params.records).await?;
    // What the assistant may not do comes first, also for a record that is there already.
    let moves = |record: &OwnedRecord| record.space != *target;
    check_assistant_each(tx, &owned, true, moves, &mut failed).await?;
    owned
        .iter()
        .filter(|record| record.archived)
        .for_each(|record| {
            failed.push(
                record.id,
                ServiceError::tool(
                    ErrorCode::DocumentArchived,
                    "Archived records cannot be moved. Restore them first.",
                ),
            );
        });
    let moving: Vec<_> = owned
        .iter()
        .filter(|record| moves(record))
        .map(|record| record.id)
        .collect();
    if failed.is_empty() && !moving.is_empty() {
        check_seen(&owned)?;
    }
    // Moving ends the approvals of those who lose a record.
    lock_approvals(tx, &moving, None).await?;
    let confirmed =
        params.confirm_share_sensitive || params.skip_confirm_space.as_ref() == Some(target);
    let mut records = Vec::with_capacity(owned.len());
    for record in owned {
        let changed = moves(&record);
        let (id, mut revision) = (record.id, record.revision);
        // The others are tried too, so that the error names all that cannot move.
        if changed && !failed.has(id) {
            if record.sensitive && !confirmed && failed.is_empty() {
                return Err(confirm_move(tx, &record, target).await?);
            }
            Failed::try_one(tx).await?;
            let moved = sqlx::query_scalar(
                "UPDATE context.records SET space = $2 WHERE id = $1 RETURNING revision",
            )
            .bind(id.as_uuid())
            .bind(target.as_str())
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx);
            revision = failed.keep(tx, id, moved).await?.unwrap_or(revision);
        }
        records.push(RecordChange {
            id,
            revision,
            changed,
        });
    }
    failed.finish(params.records.len())?;
    let mut out = ChangedRecords {
        records,
        files_left_out: Vec::new(),
    };
    if let Ok(circle) = CircleName::try_new(target.as_str())
        && out.changed()
    {
        out.files_left_out = files_not_in(tx, &params.records, &circle).await?;
    }
    Ok(out)
}

/// Files on the records that the circle does not see, each once.
async fn files_not_in(
    tx: &mut UserTx,
    records: &RecordsToChange,
    circle: &CircleName,
) -> Result<Vec<FileToShare>, ServiceError> {
    let mut files = BTreeMap::new();
    for id in records.keys() {
        if shared_with_circle(tx, *id, circle).await?.is_some() {
            let left = files_by_share(tx, *id, None, Some(circle), false).await?;
            files.extend(left.into_iter().map(|found| (found.file.id, found)));
        }
    }
    Ok(files.into_values().collect())
}

async fn confirm_move(
    tx: &mut UserTx,
    record: &OwnedRecord,
    target: &SpaceName,
) -> Result<ServiceError, ServiceError> {
    let from = &record.space;
    // Plain SELECT (not FOR SHARE) so write-only circle members still see active circles via rls_circles_select.
    let target_is_active_circle: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM context.circles WHERE name = $1 AND archived_at IS NULL)",
    )
    .bind(target.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let effect = if target_is_active_circle {
        format!("to circle `{target}` lets the members of `{target}` read it")
    } else {
        format!("to `{target}` changes who can read it")
    };
    Ok(sensitive_confirm_err(
        format!(
            "It is sensitive. Moving it from `{from}` {effect}. Confirm with the user and retry with `confirm_share_sensitive: true`."
        ),
        json!({
            "id": record.id,
            "document_id": record.id,
            "from_space": from,
            "to_space": target,
            "space": target,
            "sensitive": true,
        }),
    ))
}
