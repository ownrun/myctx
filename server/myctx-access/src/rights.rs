//! May the caller change these records? Whoever changes records asks this first, and gets them locked.
use std::collections::BTreeMap;

use jiff::Timestamp;
use myctx_caller::{ErrorCode, ServiceError, VersionConflictDetails};
use myctx_db::tx::UserTx;
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{AuthScope, RecordKind, RecordUuid, SpaceName};
use sqlx::Row;

/// Say why an assistant may not change a record, or who can see it, although the person may. The rules in
/// PostgreSQL refuse it as well, but they only hide the record. An approval does not count here.
pub async fn check_assistant(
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
    Err(needs_level_edit())
}

pub(crate) fn needs_level_edit() -> ServiceError {
    ServiceError::tool(
        ErrorCode::WriteAccessDenied,
        "The person did not give you the level `edit`. They can allow it in the console.",
    )
}

/// [`check_assistant`] for each record that a call names, before it changes any. A right that the assistant lacks comes
/// first, also for a record that stays as it is, so that nobody is asked for more than the assistant may do itself. The
/// person is only needed for those that change.
pub async fn check_assistant_all(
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
pub struct OwnedRecord {
    pub id: RecordUuid,
    pub(crate) space: SpaceName,
    pub revision: i32,
    pub archived: bool,
    pub sensitive: bool,
    seen: Option<i32>,
    updated_by: String,
    updated_at: Timestamp,
}

/// Lock the records and read them, if the caller owns all of them. An assistant that may not change one gets no lock
/// for it, and [`check_assistant`] says why.
pub async fn lock_owned(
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
pub async fn read_owned(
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
pub fn check_seen(records: &[OwnedRecord]) -> Result<(), ServiceError> {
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
