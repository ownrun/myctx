//! Circles: their members, and what changes if somebody comes or goes.
use std::collections::{BTreeSet, HashMap};

use jiff::Timestamp;
use myctx_types::{AclRole, CircleName, RecordUuid, ShortDescription, UserId, Username};
use sqlx::Row;

use crate::access::assistant_action::AssistantAction;
use crate::access::rights::needs_level_edit;
use crate::access::{MemberOrder, check_access_each, check_access_once, resolve_enabled_user_id};
use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError};
use crate::{
    RowEntityUuid, RowTimestamp, RowValidated, answer_for_constraint, collect_entity_uuids,
    from_sqlx,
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
pub struct LeaveCircleResult {
    pub name: CircleName,
    pub description: String,
    pub auto_co_own: bool,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug, Clone)]
pub struct InviteCircleMemberParams {
    pub circle: CircleName,
    pub member: Username,
    pub role: AclRole,
}

#[derive(Clone, Copy)]
pub(super) enum MemberScope<'a> {
    Circle(&'a CircleName),
    Document(RecordUuid),
}

impl MemberScope<'_> {
    fn not_found_msg(self) -> &'static str {
        match self {
            Self::Circle(_) => "Member not found in circle.",
            Self::Document(_) => "It is not shared with this person directly.",
        }
    }
}

/// Somebody that a record can be shared with. Two people can have the same display name.
#[derive(Debug, Clone)]
pub struct KnownUser {
    pub username: Username,
    pub display_name: String,
}

/// Enabled accounts by username. Nobody without `context:read`.
pub async fn list_known_users(
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Vec<KnownUser>, ServiceError> {
    sqlx::query(
        "SELECT username, display_name FROM context.user_directory WHERE enabled ORDER BY username COLLATE \"C\"",
    )
    .fetch_all(&mut *pools.begin_read_tx(caller).await?)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        Ok(KnownUser {
            username: row.validated("username")?,
            display_name: row.get("display_name"),
        })
    })
    .collect()
}

/// `Dad (dad)`. Anyone can choose a display name, so the username is always there.
pub(crate) async fn person_label(
    tx: &mut UserTx,
    member: &Username,
) -> Result<String, ServiceError> {
    sqlx::query_scalar(
        "SELECT context.person_label(username, display_name) FROM context.user_directory WHERE username = $1",
    )
    .bind(member.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Member does not exist."))
}

/// Load circle members grouped by circle name inside an active RLS transaction.
pub(crate) async fn load_members_by_circle(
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
        MemberOrder::UsernameAsc => {}
    }

    Ok((members_by_circle, my_roles))
}

/// Active documents and files of each circle. A circle without any is missing.
async fn load_counts(
    tx: &mut UserTx,
    circles: &[CircleName],
) -> Result<HashMap<CircleName, RecordCounts>, ServiceError> {
    let names: Vec<&str> = circles.iter().map(CircleName::as_str).collect();
    check_access_once(tx).await?;
    sqlx::query(
        "SELECT ic.circle, count(*) FILTER (WHERE i.kind = 'document') AS documents,
                count(*) FILTER (WHERE i.kind = 'file') AS files
         FROM context.record_circles ic
         JOIN context.records i ON i.id = ic.record_id
         WHERE ic.circle = ANY($1::text[]) AND i.archived_at IS NULL
         GROUP BY ic.circle",
    )
    .bind(&names)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| Ok((row.validated("circle")?, RecordCounts::from_row(&row))))
    .collect()
}

/// Load a single circle's detail inside an active RLS transaction.
async fn load_circle_detail(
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
        let counts = load_counts(tx, &names).await?;
        Some(counts.get(circle).copied().unwrap_or_default())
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

/// Whoever leaves a circle locks it before their membership, like an owner who removes them.
async fn lock_circle_to_leave(tx: &mut UserTx, circle: &CircleName) -> Result<(), ServiceError> {
    sqlx::query("SELECT context.lock_circle_to_leave($1)")
        .bind(circle.as_str())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// The records that leave a circle with a member, because no other member owns them, the sensitive ones first. Without
/// `member`, with the caller. This locks the circle, so that the list is still true when the member leaves.
pub(crate) async fn records_that_leave(
    tx: &mut UserTx,
    circle: &CircleName,
    member: Option<&Username>,
) -> Result<Vec<RecordUuid>, ServiceError> {
    lock_circle_to_leave(tx, circle).await?;
    check_access_once(tx).await?;
    // Not context.resolve_user_id, because a disabled account can still be a member.
    let records = sqlx::query(
        "SELECT i.id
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
    .map(|row| row.entity_uuid("id"))
    .collect::<Result<_, ServiceError>>()?;
    check_access_each(tx).await?;
    Ok(records)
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
    lock_own_circle(tx, circle)
        .await?
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Circle not found."))
}

/// Lock a circle that the caller owns before its state is read. Tells whether it is archived.
pub(crate) async fn lock_own_circle(
    tx: &mut UserTx,
    circle: &CircleName,
) -> Result<Option<bool>, ServiceError> {
    sqlx::query_scalar(
        "SELECT archived_at IS NOT NULL FROM context.circles WHERE name = $1 FOR UPDATE",
    )
    .bind(circle.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)
}

async fn lock_active_circle_as_owner(
    tx: &mut UserTx,
    circle: &CircleName,
    owner_err_msg: &'static str,
    archived_err_msg: &'static str,
) -> Result<(), ServiceError> {
    if lock_circle_as_owner(tx, circle, owner_err_msg).await? {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            archived_err_msg,
        ));
    }
    Ok(())
}

pub(super) async fn load_scoped_member(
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

pub(super) async fn scoped_member_recheck_err(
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

pub(super) async fn mutate_scoped_member_role(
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
    Database { pools, .. }: &Database,
    caller: &Caller,
    include_archived: bool,
    order: MemberOrder,
) -> Result<Vec<CircleDetail>, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let circle_rows = sqlx::query(
                    "SELECT c.name, c.description, c.auto_co_own, c.created_at, c.archived_at
                     FROM context.circles c
                     JOIN context.circle_members cm
                       ON cm.circle = c.name AND cm.user_id = context.acting_user_id()
                     WHERE ($1::boolean OR c.archived_at IS NULL)
                     ORDER BY (c.archived_at IS NOT NULL) ASC, c.name ASC",
                )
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
                let counts = load_counts(tx, &names).await?;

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

/// One circle of the caller.
pub async fn get_circle(
    Database { pools, .. }: &Database,
    caller: &Caller,
    circle: &CircleName,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    load_circle_detail(&mut tx, circle, caller.user_id(), detail_options).await
}

/// The answer to an insert that breaks this primary key, because the row is there already.
pub(super) fn taken(
    primary_key: &'static str,
    text: &str,
) -> impl FnOnce(sqlx::Error) -> ServiceError {
    let answer = ServiceError::tool(ErrorCode::Conflict, text);
    answer_for_constraint(primary_key, answer)
}

pub async fn create_circle(
    Database { pools, .. }: &Database,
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
                .map_err(taken("circles_pkey", "A circle with this name already exists."))?;
                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

/// What changes of a circle, at least one of the two.
#[derive(Debug, Clone)]
pub struct CircleSettings {
    description: Option<ShortDescription>,
    joint_ownership: Option<bool>,
}

impl CircleSettings {
    pub fn new(
        description: Option<ShortDescription>,
        joint_ownership: Option<bool>,
    ) -> Result<Self, ServiceError> {
        if description.is_none() && joint_ownership.is_none() {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Provide `description` and/or `joint_ownership` to update a circle.",
            ));
        }
        Ok(Self {
            description,
            joint_ownership,
        })
    }

    /// What the person has to confirm. Joint ownership gives others the records for good, and the rest can be undone.
    pub fn to_confirm(&self, circle: &CircleName) -> Option<AssistantAction> {
        (self.joint_ownership == Some(true)).then(|| AssistantAction::JoinOwnership {
            circle: circle.clone(),
            description: self.description.clone(),
        })
    }
}

/// The console asks the person first if [`CircleSettings::to_confirm`] says so. PostgreSQL stops an assistant that does
/// not ask.
pub async fn update_circle(
    Database { pools, .. }: &Database,
    caller: &Caller,
    name: CircleName,
    settings: CircleSettings,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let description = settings.description.map(ShortDescription::into_inner);
                update_circle_in_tx(tx, &name, description, settings.joint_ownership).await?;
                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub(crate) async fn update_circle_in_tx(
    tx: &mut UserTx,
    name: &CircleName,
    description: Option<String>,
    auto_co_own: Option<bool>,
) -> Result<(), ServiceError> {
    let archived_at =
        require_circle_owner(tx, name, "Only a circle owner can update circle settings.").await?;
    if archived_at.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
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
            ErrorCode::InvalidInput,
            "Circle is archived; restore it before updating settings.",
        ));
    }
    Ok(())
}

pub(crate) async fn set_circle_archived_in_tx(
    tx: &mut UserTx,
    name: &CircleName,
    archive: bool,
) -> Result<(), ServiceError> {
    lock_circle_as_owner(
        tx,
        name,
        if archive {
            "Only a circle owner can archive a circle."
        } else {
            "Only a circle owner can restore a circle."
        },
    )
    .await?;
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
    Database { pools, .. }: &Database,
    caller: &Caller,
    name: CircleName,
    archive: bool,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                set_circle_archived_in_tx(tx, &name, archive).await?;

                load_circle_detail(tx, &name, caller_user_id, detail_options).await
            })
        })
        .await
}

pub(crate) async fn invite_circle_member_in_tx(
    tx: &mut UserTx,
    params: &InviteCircleMemberParams,
) -> Result<(), ServiceError> {
    let InviteCircleMemberParams {
        circle,
        member,
        role,
    } = params;
    lock_active_circle_as_owner(
        tx,
        circle,
        "Only a circle owner can invite members.",
        "Cannot invite members to an archived circle; restore it first.",
    )
    .await?;

    let target_user_id =
        resolve_enabled_user_id(tx, member, "Target member does not exist or is disabled.").await?;

    sqlx::query("INSERT INTO context.circle_members (circle, user_id, role) VALUES ($1, $2, $3)")
        .bind(circle.as_str())
        .bind(target_user_id.as_uuid())
        .bind(role.as_str())
        .execute(&mut **tx)
        .await
        .map_err(taken(
            "circle_members_pkey",
            "Member is already in this circle.",
        ))?;
    Ok(())
}

pub async fn invite_circle_member(
    Database { pools, .. }: &Database,
    caller: &Caller,
    params: InviteCircleMemberParams,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                invite_circle_member_in_tx(tx, &params).await?;

                load_circle_detail(tx, &params.circle, caller_user_id, detail_options).await
            })
        })
        .await
}

pub(crate) async fn set_circle_member_role_in_tx(
    tx: &mut UserTx,
    caller_user_id: UserId,
    circle: &CircleName,
    member: &Username,
    new_role: AclRole,
) -> Result<(), ServiceError> {
    lock_active_circle_as_owner(
        tx,
        circle,
        "Only a circle owner can change member roles.",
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
    Database { pools, .. }: &Database,
    caller: &Caller,
    circle: CircleName,
    member: Username,
    new_role: AclRole,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                set_circle_member_role_in_tx(tx, caller_user_id, &circle, &member, new_role)
                    .await?;
                load_circle_detail(tx, &circle, caller_user_id, detail_options).await
            })
        })
        .await
}

pub async fn remove_circle_member(
    Database { pools, .. }: &Database,
    caller: &Caller,
    circle: CircleName,
    member: Username,
    detail_options: CircleDetailOptions,
) -> Result<CircleDetail, ServiceError> {
    let caller_user_id = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                remove_circle_member_in_tx(tx, &circle, &member).await?;
                load_circle_detail(tx, &circle, caller_user_id, detail_options).await
            })
        })
        .await
}

pub(crate) async fn remove_circle_member_in_tx(
    tx: &mut UserTx,
    circle: &CircleName,
    member: &Username,
) -> Result<(), ServiceError> {
    lock_active_circle_as_owner(
        tx,
        circle,
        "Only a circle owner can remove members.",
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
    Ok(())
}

pub async fn leave_circle(
    Database { pools, .. }: &Database,
    caller: &Caller,
    circle: CircleName,
) -> Result<LeaveCircleResult, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { leave_circle_in_tx(tx, circle).await })
        })
        .await
}

pub(crate) async fn leave_circle_in_tx(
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

    lock_circle_to_leave(tx, &circle).await?;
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
    })
}

/// Whether anything sensitive is shared with a circle, for its owners. That can be something that they cannot find.
pub(crate) async fn circle_has_sensitive(
    tx: &mut UserTx,
    circle: &CircleName,
) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.circle_has_sensitive($1)")
        .bind(circle.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// The sensitive records of a circle, by title.
pub(crate) async fn sensitive_in(
    tx: &mut UserTx,
    circle: &CircleName,
) -> Result<Vec<RecordUuid>, ServiceError> {
    let ids = sqlx::query_scalar(
        "SELECT r.id FROM context.record_circles l JOIN context.records r ON r.id = l.record_id
         WHERE l.circle = $1 AND r.sensitive ORDER BY lower(r.title), r.id",
    )
    .bind(circle.as_str())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    collect_entity_uuids(ids)
}

/// The other members of a circle, or only its other owners.
pub(crate) async fn other_members(
    tx: &mut UserTx,
    circle: &CircleName,
    owners: bool,
) -> Result<Vec<String>, ServiceError> {
    sqlx::query_scalar(
        "SELECT context.person_label(u.username, u.display_name)
         FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
         WHERE m.circle = $1 AND m.user_id <> context.acting_user_id() AND (m.role = 'owner' OR NOT $2) ORDER BY 1",
    )
    .bind(circle.as_str())
    .bind(owners)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Whether a member of a circle stays an owner with this role, or stays none. PostgreSQL leaves only the rest to the person.
pub(crate) async fn ownership_stays(
    tx: &mut UserTx,
    circle: &CircleName,
    member: &Username,
    role: AclRole,
) -> Result<bool, ServiceError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
         WHERE m.circle = $1 AND u.username = $2 AND (m.role = 'owner') = $3)",
    )
    .bind(circle.as_str())
    .bind(member.as_str())
    .bind(role.is_owner())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// The records that left the circle in this transaction, when somebody left it or was removed.
pub(crate) async fn left_circle(tx: &mut UserTx) -> Result<BTreeSet<RecordUuid>, ServiceError> {
    let left: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT current_setting('myctx.left_circle')::uuid[]")
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    Ok(collect_entity_uuids(left)?.into_iter().collect())
}

/// Lock the circle that records come into. It comes before them in the order of the locks.
pub(crate) async fn lock_target(tx: &mut UserTx, circle: &str) -> Result<(), ServiceError> {
    sqlx::query("SELECT context.lock_circle($1)")
        .bind(circle)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_test_database::isolated;
    use myctx_types::EffectiveScopes;
    use sqlx::Executor as _;

    use super::*;
    use crate::db::DbPools;

    #[test]
    fn only_joint_ownership_needs_the_person() -> anyhow::Result<()> {
        let circle = CircleName::try_new("family")?;
        let ours = || ShortDescription::try_new("Ours").map(Some);
        let asks = |description, joint| {
            CircleSettings::new(description, joint).map(|settings| settings.to_confirm(&circle))
        };
        assert!(asks(None, None).is_err());
        assert_eq!(asks(ours()?, None)?, None);
        assert_eq!(asks(ours()?, Some(false))?, None);
        assert_eq!(asks(None, Some(false))?, None);
        let joint = |description| {
            Some(AssistantAction::JoinOwnership {
                circle: circle.clone(),
                description,
            })
        };
        assert_eq!(asks(None, Some(true))?, joint(None));
        assert_eq!(asks(ours()?, Some(true))?, joint(ours()?));
        Ok(())
    }

    /// The counts must not check the access to each record of the circle.
    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn one_circle_checks_its_records_together() -> anyhow::Result<()> {
        isolated(async |db| {
            let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
            let scopes = EffectiveScopes::console_full().for_background();
            #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
            let caller = Caller::new(alice, scopes, "test");
            // The administrator can count the calls.
            let time = Duration::from_secs(30);
            let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), time, time);
            let mut tx = pools.begin_write_tx(&caller).await?;
            tx.execute(
                "SELECT context.add_record('document', 'alice', 'Note ' || n) FROM generate_series(1, 300) n;
                 INSERT INTO context.circles (name) VALUES ('family');
                 INSERT INTO context.record_circles (record_id, circle, access)
                 SELECT id, 'family', 'read' FROM context.records;
                 RESET ROLE; SET LOCAL track_functions = 'all'; SET LOCAL ROLE myctx_user",
            )
            .await?;
            let checks = "SELECT coalesce(pg_stat_get_xact_function_calls(
                            'context._record_access_for_user(uuid,uuid)'::regprocedure), 0)";
            let before: i64 = sqlx::query_scalar(checks).fetch_one(&mut *tx).await?;
            let circle = CircleName::try_new("family")?;
            let options = CircleDetailOptions::new(MemberOrder::UsernameAsc, true);
            let detail = load_circle_detail(&mut tx, &circle, alice, options).await?;
            assert_eq!(detail.counts.map(|counts| counts.documents), Some(300));
            let after: i64 = sqlx::query_scalar(checks).fetch_one(&mut *tx).await?;
            let single = after - before;
            assert!(single <= 50, "{single} checks of single records");
            Ok(())
        })
        .await
    }
}
