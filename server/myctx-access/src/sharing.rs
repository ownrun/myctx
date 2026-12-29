//! Share records or stop it, several at once, all or none, and find the files that somebody cannot see.
use std::collections::BTreeSet;

use jiff::Timestamp;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{
    CircleAccess, CircleName, RecordUuid, ShareWith, SpaceName, UnshareWith, UserId, Username,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use crate::Access;
use crate::circles::{self, AddDocumentMemberParams, LinkDocumentCircleParams};
use crate::{MemberOrder, check_access_once, is_sensitive};

/// Lock the approvals of the records that this transaction takes away from somebody, or from this circle.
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
    /// Not if it belongs to somebody else, or if an assistant may not share it, for example a sensitive one.
    pub can_share: bool,
    /// It is theirs, so they can allow what an assistant may not do.
    pub owned: bool,
}

pub(crate) async fn files_to_share(
    tx: &mut UserTx,
    document: RecordUuid,
    member: Option<&Username>,
    circle: Option<&CircleName>,
) -> Result<Vec<FileToShare>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.title, r.sensitive, r.revision, r.archived_at, f.shared, f.can_stop, f.can_share,
           context.my_record_access(r.id) = 3 AS owned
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
            owned: row.get("owned"),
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

/// Files on several records that the same change did not name, each once.
pub async fn files_left_out(
    tx: &mut UserTx,
    ids: &[RecordUuid],
    member: Option<&Username>,
    circle: Option<&CircleName>,
    shared: bool,
) -> Result<Vec<RecordUuid>, ServiceError> {
    let mut files = BTreeSet::new();
    for id in ids {
        let found = files_by_share(tx, *id, member, circle, shared).await?;
        files.extend(found.into_iter().map(|found| found.file.id));
    }
    files.retain(|id| !ids.contains(id));
    Ok(files.into_iter().collect())
}

fn in_lock_order(mut ids: Vec<RecordUuid>) -> Vec<RecordUuid> {
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Share records with one person or circle. What they have already keeps its role, and is the answer.
pub async fn share_records(
    Access { pools }: &Access,
    caller: &Caller,
    ids: Vec<RecordUuid>,
    with: ShareWith,
    confirm_share_sensitive: bool,
) -> Result<Vec<RecordUuid>, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { share(tx, ids, &with, confirm_share_sensitive).await })
        })
        .await
}

pub async fn share(
    tx: &mut UserTx,
    ids: Vec<RecordUuid>,
    with: &ShareWith,
    confirm_share_sensitive: bool,
) -> Result<Vec<RecordUuid>, ServiceError> {
    let mut skipped = Vec::new();
    for document_id in in_lock_order(ids) {
        match with {
            ShareWith::Member(member, role) => {
                if !circles::document_member_exists(tx, document_id, member).await? {
                    let params = AddDocumentMemberParams {
                        document_id,
                        member: member.clone(),
                        role: *role,
                        confirm_share_sensitive,
                        member_order: MemberOrder::RoleThenUsername,
                    };
                    circles::add_member(tx, &params).await?;
                } else {
                    skipped.push(document_id);
                }
            }
            ShareWith::Circle(circle, access) => {
                if !circles::document_circle_exists(tx, document_id, circle).await? {
                    let params = LinkDocumentCircleParams {
                        document_id,
                        circle: circle.clone(),
                        access: *access,
                        confirm_share_sensitive,
                        archived_circle_code: ErrorCode::DocumentArchived,
                        member_order: MemberOrder::RoleThenUsername,
                    };
                    circles::link_circle(tx, &params).await?;
                } else {
                    skipped.push(document_id);
                }
            }
        }
    }
    Ok(skipped)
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

/// Take records away from one person or circle. The answer is those that they do not have directly.
pub async fn unshare_records(
    Access { pools }: &Access,
    caller: &Caller,
    ids: Vec<RecordUuid>,
    with: UnshareWith,
) -> Result<Vec<RecordUuid>, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { unshare(tx, ids, &with).await })
        })
        .await
}

pub async fn unshare(
    tx: &mut UserTx,
    ids: Vec<RecordUuid>,
    with: &UnshareWith,
) -> Result<Vec<RecordUuid>, ServiceError> {
    let mut skipped = Vec::new();
    let ids = in_lock_order(ids);
    let circle = match with {
        UnshareWith::Member(_) => None,
        UnshareWith::Circle(circle) => Some(circle),
    };
    lock_approvals(tx, &ids, circle).await?;
    for id in ids {
        // One that they cannot find is an error, not "not shared".
        circles::fetch_document_access_meta(tx, id).await?;
        match with {
            UnshareWith::Member(member) => {
                if circles::document_member_exists(tx, id, member).await? {
                    circles::remove_member(tx, id, member).await?;
                } else {
                    skipped.push(id);
                }
            }
            UnshareWith::Circle(circle) => {
                if circles::document_circle_exists(tx, id, circle).await? {
                    circles::unlink_circle(tx, id, circle).await?;
                } else {
                    skipped.push(id);
                }
            }
        }
    }
    Ok(skipped)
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
