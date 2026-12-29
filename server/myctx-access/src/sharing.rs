//! Change who has access to records, several at once, all or none, and find the files that somebody cannot see.
use std::collections::BTreeMap;

use jiff::Timestamp;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{
    AclRole, CircleAccess, CircleName, RecordUuid, ShareWith, SpaceName, UnshareWith, UserId,
    Username,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use crate::Access;
use crate::circles::{self, AddDocumentMemberParams};
use crate::rights::Failed;
use crate::{MemberOrder, check_access_once, is_sensitive, resolve_enabled_user_id};

/// Lock the records whose access this transaction changes, and their approvals. `circle` is one that loses them, because
/// its owner can take out what somebody else owns.
pub(crate) async fn lock_approvals(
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
        circles::lock_target(tx, circle).await?;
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

pub(crate) async fn files_to_share(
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

/// Those that the caller can share, for a dialog. It checks the access once, because a document can have thousands of
/// files.
pub async fn list_files_to_share(
    Access { pools }: &Access,
    caller: &Caller,
    document: RecordUuid,
    member: Option<&Username>,
    circle: Option<&CircleName>,
) -> Result<Vec<FileToShare>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    check_access_once(tx).await?;
    let mut files = files_to_share(tx, document, member, circle).await?;
    files.retain(|found| found.can_share);
    Ok(files)
}

/// The files that the person or circle can still see (`shared`), or cannot.
pub(crate) async fn files_by_share(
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
    /// It is not theirs, or the other one keeps it as an owner or through a circle.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cannot_change: bool,
}

impl From<RecordName> for FileLeftOut {
    fn from(file: RecordName) -> Self {
        Self {
            file,
            cannot_change: false,
        }
    }
}

impl From<FileToShare> for FileLeftOut {
    fn from(found: FileToShare) -> Self {
        Self {
            file: found.file,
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
    pub(crate) async fn lock(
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
pub async fn change_access(
    Access { pools }: &Access,
    caller: &Caller,
    ids: Vec<RecordUuid>,
    change: AccessChange,
    confirm_share_sensitive: bool,
) -> Result<ChangedAccess, ServiceError> {
    let user = caller.user_id();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                change_access_in_tx(tx, user, ids, &change, confirm_share_sensitive).await
            })
        })
        .await
}

pub async fn change_access_in_tx(
    tx: &mut UserTx,
    user: UserId,
    mut ids: Vec<RecordUuid>,
    change: &AccessChange,
    confirm_share_sensitive: bool,
) -> Result<ChangedAccess, ServiceError> {
    ids.sort_unstable();
    ids.dedup();
    change.lock(tx, &ids).await?;
    let mut out = ChangedAccess::default();
    let mut failed = Failed::default();
    for id in ids.iter().copied() {
        Failed::try_one(tx).await?;
        let done = change_one(tx, user, id, change, confirm_share_sensitive).await;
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

pub(crate) enum Done {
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
pub(crate) async fn change_one(
    tx: &mut UserTx,
    user: UserId,
    id: RecordUuid,
    change: &AccessChange,
    confirm_share_sensitive: bool,
) -> Result<Done, ServiceError> {
    match change {
        AccessChange::Share(with) => share(tx, user, id, with, confirm_share_sensitive).await,
        AccessChange::SetRole(ShareWith::Member(member, role)) => {
            let changed = circles::change_member_role(tx, user, id, member, *role).await?;
            Ok(Done::changed(changed))
        }
        AccessChange::SetRole(ShareWith::Circle(circle, access)) => {
            let changed = circles::change_circle_access(tx, id, circle, *access).await?;
            Ok(Done::changed(changed))
        }
        AccessChange::Unshare(with) => unshare(tx, id, with).await,
        AccessChange::Leave => {
            circles::leave(tx, id).await?;
            Ok(Done::Changed)
        }
    }
}

async fn share(
    tx: &mut UserTx,
    user: UserId,
    document_id: RecordUuid,
    with: &ShareWith,
    confirm_share_sensitive: bool,
) -> Result<Done, ServiceError> {
    let (now, wanted) = match with {
        ShareWith::Member(member, role) => (
            circles::shared_with_member(tx, document_id, member)
                .await?
                .map(AclRole::level),
            role.level(),
        ),
        ShareWith::Circle(circle, access) => (
            circles::shared_with_circle(tx, document_id, circle)
                .await?
                .map(CircleAccess::level),
            access.level(),
        ),
    };
    if let Some(now) = now {
        let raises = now < wanted;
        // Changing something archived needs a restore first, but repeating what is so already does not.
        let archived = raises.then_some(ARCHIVED);
        circles::require_document_owner(tx, document_id, ONLY_OWNERS_SHARE, archived).await?;
        if !raises {
            return Ok(if now > wanted { Done::Kept } else { Done::Same });
        }
    }
    match with {
        // Raising a role needs the same as sharing.
        ShareWith::Member(member, role) if now.is_some() => {
            resolve_enabled_user_id(tx, member, "The person does not exist or is disabled.")
                .await?;
            circles::change_member_role(tx, user, document_id, member, *role).await?;
        }
        ShareWith::Circle(circle, access) if now.is_some() => {
            circles::require_circle_to_share(tx, circle).await?;
            circles::change_circle_access(tx, document_id, circle, *access).await?;
        }
        ShareWith::Member(member, role) => {
            let params = AddDocumentMemberParams {
                document_id,
                member: member.clone(),
                role: *role,
                confirm_share_sensitive,
                member_order: MemberOrder::RoleThenUsername,
            };
            circles::add_member(tx, &params).await?;
        }
        ShareWith::Circle(circle, access) => {
            circles::link_circle(tx, document_id, circle, *access, confirm_share_sensitive).await?;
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
            circles::require_document_owner(tx, id, ONLY_OWNERS_STOP, None).await?;
            if circles::shared_with_member(tx, id, member).await?.is_none() {
                return Ok(Done::Same);
            }
            circles::remove_member(tx, id, member).await?;
        }
        UnshareWith::Circle(circle) => {
            circles::require_owner_of_either(tx, id, circle).await?;
            if circles::shared_with_circle(tx, id, circle).await?.is_none() {
                return Ok(Done::Same);
            }
            circles::unlink_circle(tx, id, circle).await?;
        }
    }
    Ok(Done::Changed)
}

/// Share a record that this transaction created. It cannot be sensitive, because nobody confirmed that.
pub async fn share_new(
    tx: &mut UserTx,
    record_id: RecordUuid,
    co_owners: &[Username],
    circles: &[(CircleName, CircleAccess)],
) -> Result<(), ServiceError> {
    if co_owners.is_empty() && circles.is_empty() {
        return Ok(());
    }
    if is_sensitive(tx, record_id).await? {
        return Err(circles::sensitive_confirm_err(
            "It is sensitive. Save it without sharing it, then share it with a confirmation."
                .into(),
            json!({ "document_id": record_id }),
        ));
    }
    for co_owner in co_owners {
        let co_owner_id: Option<UserId> =
            sqlx::query("SELECT context.resolve_user_id($1) AS user_id")
                .bind(co_owner.as_str())
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)?
                .opt_entity_uuid("user_id")?;
        let Some(co_owner_id) = co_owner_id else {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                format!("Co-owner `{co_owner}` does not exist or is disabled."),
            ));
        };
        sqlx::query(
            "INSERT INTO context.record_members (record_id, user_id, role)
             VALUES ($1::uuid, $2, 'owner')
             ON CONFLICT (record_id, user_id) DO NOTHING",
        )
        .bind(record_id.as_uuid())
        .bind(co_owner_id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    }

    for (circle_name, access) in circles {
        sqlx::query(
            "INSERT INTO context.record_circles (record_id, circle, access)
             VALUES ($1::uuid, $2, $3)
             ON CONFLICT (record_id, circle) DO UPDATE
               SET access = EXCLUDED.access
               WHERE context.record_circles.access IS DISTINCT FROM EXCLUDED.access",
        )
        .bind(record_id.as_uuid())
        .bind(circle_name.as_str())
        .bind(access.as_str())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    }
    Ok(())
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
