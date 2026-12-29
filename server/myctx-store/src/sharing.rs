//! Share or change several records at once, all or none.
use std::collections::{BTreeMap, HashMap};

use jiff::Timestamp;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::tx::UserTx;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{
    AuthScope, CircleName, RecordKind, RecordUuid, ShareWith, SpaceName, UnshareWith, Username,
};
use sqlx::Row;

use crate::circles::{self, AddDocumentMemberParams, LinkDocumentCircleParams};
use crate::documents::{DocumentListRow, load_file_counts, map_document_list_row};
use crate::files::RecordName;
use crate::{MemberOrder, VersionConflictDetails, check_access_once};

/// Say why an assistant may not change a record, or who can see it, although the person may. The rules in
/// PostgreSQL refuse it as well, but they only hide the record. An approval does not count here.
pub(crate) async fn check_assistant(
    tx: &mut UserTx,
    id: RecordUuid,
    sharing: bool,
) -> Result<(), ServiceError> {
    let row = sqlx::query(
        "SELECT kind,
                CASE WHEN $2 THEN context.may_share(id) ELSE context.may_change(id) END AS allowed,
                context.has_scope(CASE kind WHEN 'file' THEN 'vault:write' ELSE 'context:write' END)
                  AND (NOT $2 OR context.has_scope('sharing:write')) AS has_scopes,
                sensitive AND context.my_level(kind) >= 3 AS only_sensitive
         FROM context.records WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(sharing)
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if row.get("allowed") {
        return Ok(());
    }
    if !row.get::<bool, _>("has_scopes") {
        let write = match row.validated("kind")? {
            RecordKind::Document => AuthScope::ContextWrite,
            RecordKind::File => AuthScope::VaultWrite,
        };
        let needed = [write, AuthScope::SharingWrite];
        return Err(ServiceError::insufficient_scope(if sharing {
            &needed
        } else {
            &needed[..1]
        }));
    }
    if row.get("only_sensitive") {
        return Err(ServiceError::person_required());
    }
    Err(ServiceError::tool(
        ErrorCode::WriteAccessDenied,
        "The person does not let you change this kind of record. They can allow it in the console.",
    ))
}

/// [`check_assistant`] for each record that a call names, before it changes any. A right that the assistant lacks comes
/// first, also for a record that stays as it is, so that nobody is asked for more than the assistant may do itself. The
/// person is only needed for those that change.
pub(crate) async fn check_assistant_all(
    tx: &mut UserTx,
    records: &[OwnedRecord],
    sharing: bool,
    changes: impl Fn(&OwnedRecord) -> bool,
) -> Result<(), ServiceError> {
    let mut to_ask = None;
    for record in records {
        match check_assistant(tx, record.id, sharing).await {
            Err(err) if err.code() == ErrorCode::PersonRequired => {
                to_ask = to_ask.or(changes(record).then_some(err));
            }
            checked => checked?,
        }
    }
    to_ask.map_or(Ok(()), Err)
}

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

/// The records that one call changes, each once and in the order of their locks, with the revision that the page
/// showed. An assistant names no revision here.
pub type RecordsToChange = BTreeMap<RecordUuid, Option<i32>>;

/// What a call did to one of its records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordChange {
    pub id: RecordUuid,
    /// The current one, for the next change.
    pub revision: i32,
    /// False if it was like this already.
    pub changed: bool,
}

/// What a call did, and the attached files `F` that it left as they were because it did not name them.
#[derive(Debug, Clone)]
pub struct ChangedRecords<F> {
    pub records: Vec<RecordChange>,
    pub files_left_out: Vec<F>,
}

impl<F> ChangedRecords<F> {
    pub fn changed(&self) -> bool {
        self.records.iter().any(|record| record.changed)
    }
}

/// A record of the caller as it is now.
#[derive(Debug)]
pub(crate) struct OwnedRecord {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub revision: i32,
    pub archived: bool,
    pub sensitive: bool,
    seen: Option<i32>,
    updated_by: String,
    updated_at: Timestamp,
}

/// Lock the records and read them, if the caller owns all of them. An assistant that may not change one gets no lock
/// for it, and [`check_assistant`] says why.
pub(crate) async fn lock_owned(
    tx: &mut UserTx,
    records: &RecordsToChange,
) -> Result<Vec<OwnedRecord>, ServiceError> {
    let ids: Vec<_> = records.keys().copied().collect();
    let locked: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM context.records WHERE id = ANY($1) ORDER BY id FOR UPDATE",
    )
    .bind(to_raw_uuids(&ids))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let owned = read_owned(tx, records).await?;
    // Somebody who became an owner after the lock would change a record without one.
    let too_late: bool = locked.len() < ids.len()
        && sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM unnest($1::uuid[]) x (id)
             WHERE id <> ALL($2) AND (context.may_change(id) OR context.may_archive(id)))",
        )
        .bind(to_raw_uuids(&ids))
        .bind(&locked)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if too_late {
        return Err(ServiceError::tool(
            ErrorCode::VersionConflict,
            "Somebody just changed who owns this. Try again.",
        ));
    }
    Ok(owned)
}

/// [`lock_owned`] without the locks.
pub(crate) async fn read_owned(
    tx: &mut UserTx,
    records: &RecordsToChange,
) -> Result<Vec<OwnedRecord>, ServiceError> {
    let ids: Vec<_> = records.keys().copied().collect();
    let rows = sqlx::query(
        "SELECT id, space, revision, archived_at IS NOT NULL AS archived, sensitive, updated_at,
                context.person_name(updated_by) AS updated_by, context.my_record_access(id) = 3 AS owned
         FROM context.records WHERE id = ANY($1) ORDER BY id",
    )
    .bind(to_raw_uuids(&ids))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let (mut found, mut not_owned) = (Vec::with_capacity(rows.len()), Vec::new());
    rows.iter().try_for_each(|row| {
        let id: RecordUuid = row.entity_uuid("id")?;
        if !row.get::<bool, _>("owned") {
            not_owned.push(id);
        }
        found.push(OwnedRecord {
            id,
            space: row.validated("space")?,
            revision: row.get("revision"),
            archived: row.get("archived"),
            sensitive: row.get("sensitive"),
            seen: records.get(&id).copied().flatten(),
            updated_by: row.get("updated_by"),
            updated_at: row.timestamp("updated_at"),
        });
        Ok::<_, ServiceError>(())
    })?;
    // The same answer for a record of somebody else and for one that does not exist.
    let missing: Vec<_> = ids
        .into_iter()
        .filter(|id| found.iter().all(|record| record.id != *id))
        .collect();
    let (code, message, failed) = if !missing.is_empty() {
        (ErrorCode::NotFound, "Not found.", missing)
    } else if !not_owned.is_empty() {
        let message = "Only an owner can do this.";
        (ErrorCode::OwnerAccessRequired, message, not_owned)
    } else {
        return Ok(found);
    };
    if records.len() == 1 {
        return Err(ServiceError::tool(code, message));
    }
    let failed: Vec<_> = failed.iter().map(ToString::to_string).collect();
    let failed = failed.join(", ");
    Err(ServiceError::tool(
        code,
        format!("{message} Nothing changed, because of {failed}."),
    ))
}

/// Refuse if a record is no longer as the page showed it. A repeated call changes nothing and needs no check.
pub(crate) fn check_seen(records: &[OwnedRecord]) -> Result<(), ServiceError> {
    let newer = records.iter().find_map(|record| {
        let seen = record.seen.filter(|seen| *seen != record.revision)?;
        Some((record, seen))
    });
    let Some((record, expected_revision)) = newer else {
        return Ok(());
    };
    Err(VersionConflictDetails {
        expected_revision,
        current_revision: record.revision,
        updated_by: record.updated_by.clone(),
        updated_at: record.updated_at,
    }
    .into_app_error(None))
}

/// An attached file that the caller can find.
#[derive(Debug, Clone)]
pub struct FileToShare {
    pub file: RecordName,
    pub revision: i32,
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
        "SELECT r.id, r.title, r.sensitive, r.revision, f.shared, f.can_stop, f.can_share,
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
            shared: row.get("shared"),
            can_stop: row.get("can_stop"),
            can_share: row.get("can_share"),
            owned: row.get("owned"),
        })
    })
    .collect()
}

/// A file on a document.
#[derive(Debug, Clone)]
pub struct AttachedRecord {
    pub record: RecordName,
    pub revision: i32,
    pub archived: bool,
    /// The titles of the other documents it is attached to, as far as the caller can see them.
    pub also_on: Vec<String>,
    /// The other people and the circles that it is shared with.
    pub shared_with: Vec<String>,
}

/// The files on a document that the caller owns. The console offers to change them too.
pub async fn own_attached(
    pools: &DbPools,
    caller: &Caller,
    document: RecordUuid,
) -> Result<Vec<AttachedRecord>, ServiceError> {
    own_attached_in_tx(&mut pools.begin_read_tx(caller).await?, &[document]).await
}

/// The files on any of the documents that the caller owns.
pub(crate) async fn own_attached_in_tx(
    tx: &mut UserTx,
    documents: &[RecordUuid],
) -> Result<Vec<AttachedRecord>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.title, r.sensitive, r.revision, r.archived_at IS NOT NULL AS archived,
                ARRAY(SELECT d.title::text FROM context.record_links o JOIN context.records d ON d.id = o.from_id
                      WHERE o.to_id = r.id AND o.relation = 'attachment' AND d.id <> ALL($1)
                      ORDER BY lower(d.title), d.id) AS also_on,
                ARRAY(SELECT u.username::text FROM context.record_members m
                      JOIN context.user_directory u ON u.id = m.user_id
                      WHERE m.record_id = r.id AND m.user_id <> context.acting_user_id() ORDER BY 1)
                || ARRAY(SELECT c.circle::text FROM context.record_circles c
                         WHERE c.record_id = r.id ORDER BY 1) AS shared_with
         FROM context.records r
         WHERE context.my_record_access(r.id) = 3 AND r.id IN (
           SELECT l.to_id FROM context.record_links l
           WHERE l.from_id = ANY($1) AND l.relation = 'attachment')
         ORDER BY lower(r.title), r.id",
    )
    .bind(to_raw_uuids(documents))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        Ok(AttachedRecord {
            record: RecordName {
                id: row.entity_uuid("id")?,
                title: row.get("title"),
                sensitive: row.get("sensitive"),
            },
            revision: row.get("revision"),
            archived: row.get("archived"),
            also_on: row.get("also_on"),
            shared_with: row.get("shared_with"),
        })
    })
    .collect()
}

/// Those that the caller can share, for a dialog. It checks the access once, because a document can have thousands of
/// files.
pub async fn list_files_to_share(
    pools: &DbPools,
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

/// The records of [`shared_with`] for one person, or `None` for the caller.
pub async fn shared_with_person(
    pools: &DbPools,
    caller: &Caller,
    person: Option<&Username>,
    limit: i64,
    offset: i64,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let Some(person) = person else {
        return shared_with_in_tx(tx, None, limit, offset).await;
    };
    // An empty list would say that they see nothing.
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.user_directory WHERE username = $1)",
    )
    .bind(person.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if !exists {
        return Err(ServiceError::tool(
            ErrorCode::NotFound,
            format!("There is no user `{person}`."),
        ));
    }
    let space = SpaceName::try_new(person.as_str())?;
    shared_with_in_tx(tx, Some(&space), limit, offset).await
}

/// The records of a person or circle that the caller can see too, also archived ones, newest first, and how many
/// files are on each. Without a name, the records that others share with the caller from spaces that are not theirs.
pub async fn shared_with(
    pools: &DbPools,
    caller: &Caller,
    with: Option<&SpaceName>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<DocumentListRow>, HashMap<RecordUuid, i64>), ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = shared_with_in_tx(&mut tx, with, limit, offset).await?;
    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    let files = load_file_counts(&mut tx, &ids).await?;
    Ok((rows, files))
}

/// Only the records, without the counts of their files.
pub async fn shared_with_in_tx(
    tx: &mut UserTx,
    with: Option<&SpaceName>,
    limit: i64,
    offset: i64,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    check_access_once(tx).await?;
    sqlx::query(
        "SELECT i.id, i.kind, i.space, i.prefix, i.title, NULL::text AS snippet, i.tags,
                context.record_key(i.id, i.space, i.external_key) AS external_key, i.starts_on, i.ends_on,
                floor(extract(epoch FROM (i.ends_on - now())) / 86400)::integer AS days_left,
                i.revision, i.sensitive, i.updated_at, context.person_name(i.updated_by) AS updated_by,
                i.archived_at, context.my_record_access(i.id) AS my_access_level, context.may_read(i.id) AS can_read
         FROM context.records i
         WHERE CASE WHEN $1::text IS NULL
           THEN NOT EXISTS (SELECT FROM context.whoami() w WHERE i.space = ANY(w.allowed_spaces))
           ELSE i.id IN (
           SELECT m.record_id FROM context.record_members m JOIN context.user_directory u ON u.id = m.user_id
           WHERE u.username = $1
           UNION
           SELECT l.record_id FROM context.record_circles l
           -- A circle that the caller is not in is not among their circles, but still counts.
           WHERE NOT EXISTS (SELECT FROM context.circles c WHERE c.name = l.circle AND c.archived_at IS NOT NULL)
             AND (l.circle = $1 OR EXISTS (
               SELECT FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
               WHERE m.circle = l.circle AND u.username = $1))) END
         ORDER BY i.updated_at DESC, i.id DESC LIMIT $2 OFFSET $3",
    )
    .bind(with.map(SpaceName::as_str))
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| map_document_list_row(row, false))
    .collect()
}

fn in_lock_order(mut ids: Vec<RecordUuid>) -> Vec<RecordUuid> {
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Share records with one person or circle. What they have already keeps its role, and is the answer.
pub async fn share_records(
    pools: &DbPools,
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

pub(crate) async fn share(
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

/// Take records away from one person or circle. The answer is those that they do not have directly.
pub async fn unshare_records(
    pools: &DbPools,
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

pub(crate) async fn unshare(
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
