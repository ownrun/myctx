//! Change who has access to records or where they are, several at once, all or none, and find the files that somebody
//! cannot see.
use std::collections::BTreeMap;

use jiff::Timestamp;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_types::{
    AclRole, CircleAccess, CircleName, RecordUuid, ShareWith, SpaceName, UnshareWith, UserId,
    Username,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::access::circles::{
    MemberScope, load_scoped_member, lock_target, mutate_scoped_member_role,
    scoped_member_recheck_err, taken,
};
use crate::access::resolve_enabled_user_id;
use crate::access::rights::{
    ChangedRecords, Failed, OwnedRecord, RecordsToChange, check_assistant, check_assistant_each,
    check_seen, lock_found,
};
use crate::tx::UserTx;
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};

/// Lock the records whose access this transaction changes, and their approvals. `circle` is one that loses them, because
/// its owner can take out what somebody else owns.
async fn lock_approvals(
    tx: &mut UserTx,
    ids: &[RecordUuid],
    circle: Option<&CircleName>,
) -> Result<(), ServiceError> {
    sqlx::query("SELECT context.lock_approvals($1, $2)")
        .bind(to_raw_uuids(ids))
        .bind(circle.map(CircleName::as_str))
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Take the locks of a change of access in their order: the circle that gets the records, then the records and their
/// approvals. Before that, somebody else can still change them. `out_of` is a circle that loses them.
pub async fn lock_access(
    tx: &mut UserTx,
    ids: &[RecordUuid],
    into: Option<&str>,
    out_of: Option<&CircleName>,
) -> Result<(), ServiceError> {
    if let Some(circle) = into {
        lock_target(tx, circle).await?;
    }
    lock_approvals(tx, ids, out_of).await
}

/// Whether somebody who cannot read `space` can read the document: it is in another circle, or somebody got it who is
/// not in `space`. A circle can add its owners to each document, and they are in it.
pub async fn has_readers_outside(
    tx: &mut UserTx,
    document: RecordUuid,
    space: &SpaceName,
) -> Result<bool, ServiceError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM context.record_circles ic
           WHERE ic.record_id = $1 AND ic.circle <> $2
         ) OR EXISTS (
           SELECT 1 FROM context.record_members im
           WHERE im.record_id = $1
             AND im.user_id <> context.acting_user_id()
             AND NOT EXISTS (
               SELECT 1 FROM context.circle_members cm
               WHERE cm.circle = $2 AND cm.user_id = im.user_id
             )
         )",
    )
    .bind(document.as_uuid())
    .bind(space.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// A document or file by name, where the rest does not matter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordName {
    pub id: RecordUuid,
    pub title: String,
    pub sensitive: bool,
}

/// An attached file that the caller can find.
#[derive(Debug, Clone)]
pub struct FileToShare {
    pub file: RecordName,
    pub revision: i32,
    pub archived_at: Option<Timestamp>,
    /// The person or circle has it already.
    pub shared: bool,
    /// It would be hidden from them without their own share. Not from an owner, or if a circle shows it too.
    pub can_stop: bool,
    /// Not if it belongs to somebody else, or if the assistant can neither share it nor ask for that.
    pub can_share: bool,
}

async fn files_to_share(
    tx: &mut UserTx,
    document: RecordUuid,
    member: Option<&Username>,
    circle: Option<&CircleName>,
) -> Result<Vec<FileToShare>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.title, r.sensitive, r.revision, r.archived_at, f.shared, f.can_stop, f.can_share
         FROM context.files_to_share($1, (SELECT id FROM context.user_directory WHERE username = $2), $3) f
         JOIN context.records r ON r.id = f.record_id
         ORDER BY lower(r.title), r.id",
    )
    .bind(document.as_uuid())
    .bind(member.map(Username::as_str))
    .bind(circle.map(CircleName::as_str))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        Ok(FileToShare {
            file: RecordName {
                id: row.entity_uuid("id")?,
                title: row.get("title"),
                sensitive: row.get("sensitive"),
            },
            revision: row.get("revision"),
            archived_at: row.opt_timestamp("archived_at"),
            shared: row.get("shared"),
            can_stop: row.get("can_stop"),
            can_share: row.get("can_share"),
        })
    })
    .collect()
}

/// The files that the person or circle can still see (`shared`), or cannot.
async fn files_by_share(
    tx: &mut UserTx,
    document: RecordUuid,
    member: Option<&Username>,
    circle: Option<&CircleName>,
    shared: bool,
) -> Result<Vec<FileToShare>, ServiceError> {
    let mut files = files_to_share(tx, document, member, circle).await?;
    files.retain(|found| found.shared == shared);
    Ok(files)
}

/// An attached file that a change did not name, so that it stayed as it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLeftOut {
    #[serde(flatten)]
    pub file: RecordName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    /// It is not theirs, or the other one keeps it as an owner or through a circle.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cannot_change: bool,
}

impl From<FileToShare> for FileLeftOut {
    fn from(found: FileToShare) -> Self {
        Self {
            file: found.file,
            archived_at: found.archived_at,
            cannot_change: !found.can_share || found.shared && !found.can_stop,
        }
    }
}

/// Files on several records that the same change did not name, each once.
async fn files_left_out(
    tx: &mut UserTx,
    ids: &[RecordUuid],
    member: Option<&Username>,
    circle: Option<&CircleName>,
    shared: bool,
) -> Result<Vec<FileLeftOut>, ServiceError> {
    let mut files = BTreeMap::new();
    for id in ids {
        let found = files_by_share(tx, *id, member, circle, shared).await?;
        files.extend(found.into_iter().map(|found| (found.file.id, found)));
    }
    files.retain(|id, _| !ids.contains(id));
    Ok(files.into_values().map(FileLeftOut::from).collect())
}

/// Who gets, keeps or loses access to the records of one call.
#[derive(Debug, Clone)]
pub enum AccessChange {
    /// At least this role. Who can do more already keeps that.
    Share(ShareWith),
    /// Exactly this role, for somebody who has access already.
    SetRole(ShareWith),
    Unshare(UnshareWith),
    Leave,
}

impl AccessChange {
    pub(super) async fn lock(
        &self,
        tx: &mut UserTx,
        ids: &[RecordUuid],
    ) -> Result<(), ServiceError> {
        let (into, out_of) = match self {
            Self::Share(ShareWith::Circle(circle, _)) => (Some(circle.as_str()), None),
            Self::Unshare(UnshareWith::Circle(circle)) => (None, Some(circle)),
            _ => (None, None),
        };
        lock_access(tx, ids, into, out_of).await
    }
}

/// What a call changed about who has access.
#[derive(Debug, Clone, Default)]
pub struct ChangedAccess {
    /// They were like this already.
    pub unchanged: Vec<RecordUuid>,
    /// Those of them where a higher role stays.
    pub kept: Vec<RecordUuid>,
    pub files_left_out: Vec<FileLeftOut>,
}

/// Change who has access to records, all or none.
pub async fn change_access_in_tx(
    tx: &mut UserTx,
    user: UserId,
    mut ids: Vec<RecordUuid>,
    change: &AccessChange,
) -> Result<ChangedAccess, ServiceError> {
    ids.sort_unstable();
    ids.dedup();
    change.lock(tx, &ids).await?;
    let mut out = ChangedAccess::default();
    let mut failed = Failed::default();
    for id in ids.iter().copied() {
        Failed::try_one(tx).await?;
        let done = change_one(tx, user, id, change).await;
        match failed.keep(tx, id, done).await? {
            Some(Done::Same) => out.unchanged.push(id),
            Some(Done::Kept) => {
                out.unchanged.push(id);
                out.kept.push(id);
            }
            Some(Done::Changed) | None => {}
        }
    }
    failed.finish(ids.len())?;
    out.files_left_out = match change {
        AccessChange::Share(ShareWith::Member(member, _)) => {
            files_left_out(tx, &ids, Some(member), None, false).await?
        }
        AccessChange::Share(ShareWith::Circle(circle, _)) => {
            files_left_out(tx, &ids, None, Some(circle), false).await?
        }
        AccessChange::Unshare(UnshareWith::Member(member)) => {
            files_left_out(tx, &ids, Some(member), None, true).await?
        }
        AccessChange::Unshare(UnshareWith::Circle(circle)) => {
            files_left_out(tx, &ids, None, Some(circle), true).await?
        }
        AccessChange::SetRole(_) | AccessChange::Leave => Vec::new(),
    };
    Ok(out)
}

enum Done {
    Changed,
    Same,
    /// A higher role stays.
    Kept,
}

impl Done {
    fn changed(changed: bool) -> Self {
        if changed { Self::Changed } else { Self::Same }
    }
}

/// The caller has called [`AccessChange::lock`].
async fn change_one(
    tx: &mut UserTx,
    user: UserId,
    id: RecordUuid,
    change: &AccessChange,
) -> Result<Done, ServiceError> {
    match change {
        AccessChange::Share(with) => share(tx, user, id, with).await,
        AccessChange::SetRole(ShareWith::Member(member, role)) => {
            let changed = change_member_role(tx, user, id, member, *role).await?;
            Ok(Done::changed(changed))
        }
        AccessChange::SetRole(ShareWith::Circle(circle, access)) => {
            let changed = change_circle_access(tx, id, circle, *access).await?;
            Ok(Done::changed(changed))
        }
        AccessChange::Unshare(with) => unshare(tx, id, with).await,
        AccessChange::Leave => {
            leave(tx, id).await?;
            Ok(Done::Changed)
        }
    }
}

async fn share(
    tx: &mut UserTx,
    user: UserId,
    document_id: RecordUuid,
    with: &ShareWith,
) -> Result<Done, ServiceError> {
    let (now, wanted) = match with {
        ShareWith::Member(member, role) => (
            shared_with_member(tx, document_id, member)
                .await?
                .map(AclRole::level),
            role.level(),
        ),
        ShareWith::Circle(circle, access) => (
            shared_with_circle(tx, document_id, circle)
                .await?
                .map(CircleAccess::level),
            access.level(),
        ),
    };
    // Changing something archived needs a restore first, but repeating what is so already does not.
    let archived = now.is_none_or(|now| now < wanted).then_some(ARCHIVED);
    require_document_owner(tx, document_id, ONLY_OWNERS_SHARE, archived).await?;
    match now {
        Some(now) if now > wanted => return Ok(Done::Kept),
        Some(now) if now == wanted => return Ok(Done::Same),
        _ => {}
    }
    match with {
        // Raising a role needs the same as sharing.
        ShareWith::Member(member, role) if now.is_some() => {
            resolve_enabled_user_id(tx, member, "The person does not exist or is disabled.")
                .await?;
            change_member_role(tx, user, document_id, member, *role).await?;
        }
        ShareWith::Circle(circle, access) if now.is_some() => {
            require_circle_to_share(tx, circle).await?;
            change_circle_access(tx, document_id, circle, *access).await?;
        }
        ShareWith::Member(member, role) => {
            add_member(tx, document_id, member, *role).await?;
        }
        ShareWith::Circle(circle, access) => {
            link_circle(tx, document_id, circle, *access).await?;
        }
    }
    Ok(Done::Changed)
}

const ONLY_OWNERS_SHARE: &str = "Only an owner can share it.";
const ONLY_OWNERS_STOP: &str = "Only an owner can stop sharing it.";
const ARCHIVED: &str = "It is archived. Restore it first.";

/// Take a record away from one person or circle. Nothing changes if they do not have it directly.
async fn unshare(
    tx: &mut UserTx,
    id: RecordUuid,
    with: &UnshareWith,
) -> Result<Done, ServiceError> {
    // Somebody who may not do it learns nothing about who has access, not even "not shared".
    match with {
        UnshareWith::Member(member) => {
            require_document_owner(tx, id, ONLY_OWNERS_STOP, None).await?;
            if shared_with_member(tx, id, member).await?.is_none() {
                return Ok(Done::Same);
            }
            remove_member(tx, id, member).await?;
        }
        UnshareWith::Circle(circle) => {
            require_owner_of_either(tx, id, circle).await?;
            if shared_with_circle(tx, id, circle).await?.is_none() {
                return Ok(Done::Same);
            }
            unlink_circle(tx, id, circle).await?;
        }
    }
    Ok(Done::Changed)
}

async fn fetch_document_access_meta(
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
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Not found."))?;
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
        return Err(ServiceError::tool(ErrorCode::RecordArchived, msg));
    }
    Ok(())
}

/// What the members of a circle can do with a record that is shared with it.
async fn shared_with_circle(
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

/// The role that somebody has directly, not through a circle.
async fn shared_with_member(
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

/// The caller has checked that the person owns the record.
async fn add_member(
    tx: &mut UserTx,
    document_id: RecordUuid,
    member: &Username,
    role: AclRole,
) -> Result<(), ServiceError> {
    let target_user_id =
        resolve_enabled_user_id(tx, member, "The person does not exist or is disabled.").await?;

    sqlx::query(
        "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1::uuid, $2, $3)",
    )
    .bind(document_id.as_uuid())
    .bind(target_user_id.as_uuid())
    .bind(role.as_str())
    .execute(&mut **tx)
    .await
    .map_err(taken(
        "record_members_pkey",
        "It is already shared with this person.",
    ))?;

    Ok(())
}

/// Returns whether they had another role.
async fn change_member_role(
    tx: &mut UserTx,
    caller_user_id: UserId,
    document_id: RecordUuid,
    member: &Username,
    new_role: AclRole,
) -> Result<bool, ServiceError> {
    require_document_owner(
        tx,
        document_id,
        "Only an owner can change what a person can do with it.",
        None,
    )
    .await?;
    mutate_scoped_member_role(
        tx,
        MemberScope::Document(document_id),
        caller_user_id,
        member,
        new_role,
        "Nobody can demote another owner. Owners can only demote themselves.",
        "Only an owner can change what a person can do with it.",
    )
    .await
}

/// The caller has called [`lock_approvals`], and checked that the person owns the record.
async fn remove_member(
    tx: &mut UserTx,
    document_id: RecordUuid,
    member: &Username,
) -> Result<(), ServiceError> {
    let scope = MemberScope::Document(document_id);
    let (target_user_id, current_role) = load_scoped_member(tx, scope, member).await?;
    if current_role.is_owner() {
        return Err(ServiceError::tool(
            ErrorCode::CannotModifyCoOwner,
            "Nobody can remove another owner. Owners can only leave it themselves.",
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
            "Nobody can remove another owner. Owners can only leave it themselves.",
            "Only an owner can stop sharing it.",
        )
        .await);
    }

    Ok(())
}

async fn leave(tx: &mut UserTx, document_id: RecordUuid) -> Result<(), ServiceError> {
    fetch_document_access_meta(tx, document_id).await?;
    check_assistant(tx, document_id, true).await?;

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
            "It is not shared with you directly.",
        ));
    }

    Ok(())
}

/// Whether the caller can share records with the circle, or give it more rights than before.
async fn require_circle_to_share(tx: &mut UserTx, circle: &CircleName) -> Result<(), ServiceError> {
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
            format!(
                "Circle `{circle}` is archived. Restore it before you share something with it."
            ),
        ));
    }
    if circle_row.get::<i16, _>("circle_access") < 2 {
        return Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            format!(
                "You need write or owner access in circle `{circle}` to share something with it."
            ),
        ));
    }
    Ok(())
}

/// The caller has checked that the person owns the record.
async fn link_circle(
    tx: &mut UserTx,
    document_id: RecordUuid,
    circle: &CircleName,
    access: CircleAccess,
) -> Result<(), ServiceError> {
    require_circle_to_share(tx, circle).await?;

    sqlx::query(
        "INSERT INTO context.record_circles (record_id, circle, access) VALUES ($1::uuid, $2, $3)",
    )
    .bind(document_id.as_uuid())
    .bind(circle.as_str())
    .bind(access.as_str())
    .execute(&mut **tx)
    .await
    .map_err(taken(
        "record_circles_pkey",
        "It is already shared with this circle.",
    ))?;

    Ok(())
}

/// Returns whether the circle had another level.
async fn change_circle_access(
    tx: &mut UserTx,
    document_id: RecordUuid,
    circle: &CircleName,
    access: CircleAccess,
) -> Result<bool, ServiceError> {
    require_document_owner(
        tx,
        document_id,
        "Only an owner can change what a circle can do with it.",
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
                "Only an owner can change what a circle can do with it.",
            ))
        } else {
            Err(ServiceError::tool(
                ErrorCode::NotFound,
                format!("It is not shared with circle `{circle}`."),
            ))
        };
    };

    Ok(changed)
}

/// Whoever owns the record or the circle can take it out.
async fn require_owner_of_either(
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
        format!("Only an owner of it or of circle `{circle}` can take it out of the circle."),
    )
}

/// The caller has called [`lock_approvals`] and [`require_owner_of_either`].
async fn unlink_circle(
    tx: &mut UserTx,
    document_id: RecordUuid,
    circle: &CircleName,
) -> Result<(), ServiceError> {
    if shared_with_circle(tx, document_id, circle).await?.is_none() {
        return Err(ServiceError::tool(
            ErrorCode::NotFound,
            format!("It is not shared with circle `{circle}`."),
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
                format!("It is not shared with circle `{circle}`."),
            ))
        };
    }

    Ok(())
}

/// Move records to another space, all or none, as an owner of each. The files that are left out are those on the
/// records that the circle cannot see.
pub async fn move_records_in_tx(
    tx: &mut UserTx,
    to_move: &RecordsToChange,
    target: &SpaceName,
) -> Result<ChangedRecords<FileToShare>, ServiceError> {
    lock_target(tx, target.as_str()).await?;
    let (owned, mut failed) = lock_found(tx, to_move).await?;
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
                    ErrorCode::RecordArchived,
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
    let mut records = Vec::with_capacity(owned.len());
    for record in owned {
        let mut revision = None;
        // The others are tried too, so that the error names all that cannot move.
        if moves(&record) && !failed.has(record.id) {
            Failed::try_one(tx).await?;
            let moved = sqlx::query_scalar(
                "UPDATE context.records SET space = $2 WHERE id = $1 RETURNING revision",
            )
            .bind(record.id.as_uuid())
            .bind(target.as_str())
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx);
            revision = failed.keep(tx, record.id, moved).await?;
        }
        records.push(record.after(revision));
    }
    failed.finish(to_move.len())?;
    let mut out = ChangedRecords {
        records,
        files_left_out: Vec::new(),
    };
    if let Ok(circle) = CircleName::try_new(target.as_str())
        && out.records.iter().any(|record| record.changed)
    {
        out.files_left_out = files_not_in(tx, to_move, &circle).await?;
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

/// People and circles that can see a document but not a file on it. Empty for a caller who may not share the file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CannotSee {
    pub members: Vec<Username>,
    pub circles: Vec<CircleName>,
}

/// Call it in the transaction that attaches the file, so that a saved file never ends in an error.
pub async fn cannot_see(
    tx: &mut UserTx,
    document: RecordUuid,
    file: RecordUuid,
) -> Result<CannotSee, ServiceError> {
    load_cannot_see(tx, document, Some(file), None).await
}

/// The same for an ordinary file that a link will add to this space, because the link itself cannot tell.
pub async fn cannot_see_new(
    tx: &mut UserTx,
    document: RecordUuid,
    space: &str,
) -> Result<CannotSee, ServiceError> {
    load_cannot_see(tx, document, None, Some(space)).await
}

async fn load_cannot_see(
    tx: &mut UserTx,
    document: RecordUuid,
    file: Option<RecordUuid>,
    space: Option<&str>,
) -> Result<CannotSee, ServiceError> {
    let row = sqlx::query(
        "WITH asks AS MATERIALIZED (
           SELECT CASE WHEN $2::uuid IS NULL THEN context.has_scope('sharing:write') AND context.my_level('file') >= 3
             ELSE context.may_share($2) END AS allowed
         ), shown AS MATERIALIZED (
           SELECT f.circle::text FROM context.record_circles f WHERE f.record_id = $2 UNION SELECT $3::text
         )
         SELECT ARRAY(
           SELECT u.username::text FROM context.record_members d JOIN context.user_directory u ON u.id = d.user_id
           WHERE d.record_id = $1 AND (SELECT allowed FROM asks) AND d.user_id <> context.acting_user_id()
             AND NOT EXISTS (SELECT FROM context.record_members f WHERE f.record_id = $2 AND f.user_id = d.user_id)
             AND NOT EXISTS (SELECT FROM shown f
                             JOIN context.circles c ON c.name = f.circle AND c.archived_at IS NULL
                             JOIN context.circle_members m ON m.circle = c.name
                             WHERE m.user_id = d.user_id)
           ORDER BY u.username) AS members,
         ARRAY(
           SELECT d.circle::text FROM context.record_circles d WHERE d.record_id = $1 AND (SELECT allowed FROM asks)
             AND NOT EXISTS (SELECT FROM shown f WHERE f.circle = d.circle)
             -- A circle that the caller is not in is not among their circles, but still counts.
             AND NOT EXISTS (SELECT FROM context.circles c WHERE c.name = d.circle AND c.archived_at IS NOT NULL)
           ORDER BY d.circle) AS circles",
    )
    .bind(document.as_uuid())
    .bind(file.map(RecordUuid::into_uuid))
    .bind(space)
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(CannotSee {
        members: row.validated_vec("members")?,
        circles: row.validated_vec("circles")?,
    })
}
