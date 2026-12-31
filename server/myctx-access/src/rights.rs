//! May the caller change these records? Whoever changes records asks this first, and gets them locked.
use std::collections::BTreeMap;

use jiff::Timestamp;
use myctx_caller::{ErrorCode, ServiceError, VersionConflictDetails};
use myctx_transactions::tx::UserTx;
use myctx_transactions::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{AuthScope, RecordKind, RecordUuid, SpaceName};
use serde_json::json;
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
    let mut to_ask = Failed::default();
    check_assistant_each(tx, records, sharing, changes, &mut to_ask).await?;
    to_ask.finish(records.len())
}

/// [`check_assistant_all`] that only notes for which records the person is needed, because others can still fail.
pub(crate) async fn check_assistant_each(
    tx: &mut UserTx,
    records: &[OwnedRecord],
    sharing: bool,
    changes: impl Fn(&OwnedRecord) -> bool,
    failed: &mut Failed,
) -> Result<(), ServiceError> {
    for record in records {
        match check_assistant(tx, record.id, sharing).await {
            Err(err) if err.code() == ErrorCode::PersonRequired => {
                if changes(record) {
                    failed.push(record.id, err);
                }
            }
            checked => checked?,
        }
    }
    Ok(())
}

/// The records that one call changes, each once and in the order of their locks, with the revision that the page
/// showed. An assistant names no revision here.
pub type RecordsToChange = BTreeMap<RecordUuid, Option<i32>>;

/// What a call did to one of its records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordChange {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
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
    kind: RecordKind,
    title: String,
    pub(crate) space: SpaceName,
    pub revision: i32,
    pub archived: bool,
    pub sensitive: bool,
    seen: Option<i32>,
    updated_by: String,
    updated_at: Timestamp,
}

impl OwnedRecord {
    /// What a call did to it. A record that stays as it was keeps its revision.
    pub fn after(&self, new_revision: Option<i32>) -> RecordChange {
        RecordChange {
            id: self.id,
            kind: self.kind,
            title: self.title.clone(),
            revision: new_revision.unwrap_or(self.revision),
            changed: new_revision.is_some(),
        }
    }
}

/// Lock the records and read them, if the caller owns all of them. An assistant that may not change one gets no lock
/// for it, and [`check_assistant`] says why.
pub async fn lock_owned(
    tx: &mut UserTx,
    records: &RecordsToChange,
) -> Result<Vec<OwnedRecord>, ServiceError> {
    let (owned, failed) = lock_found(tx, records).await?;
    failed.finish(records.len())?;
    Ok(owned)
}

/// Lock the records that the caller may change or archive. Returns which ones.
pub async fn lock_records(
    tx: &mut UserTx,
    ids: &[RecordUuid],
) -> Result<Vec<uuid::Uuid>, ServiceError> {
    sqlx::query_scalar("SELECT id FROM context.records WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(to_raw_uuids(ids))
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// [`lock_owned`] for a change that can also fail in other ways, so that one error names all records.
pub(crate) async fn lock_found(
    tx: &mut UserTx,
    records: &RecordsToChange,
) -> Result<(Vec<OwnedRecord>, Failed), ServiceError> {
    let ids: Vec<_> = records.keys().copied().collect();
    let locked = lock_records(tx, &ids).await?;
    let found = read_found(tx, records).await?;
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
    Ok(found)
}

/// [`lock_owned`] without the locks.
pub async fn read_owned(
    tx: &mut UserTx,
    records: &RecordsToChange,
) -> Result<Vec<OwnedRecord>, ServiceError> {
    let (owned, failed) = read_found(tx, records).await?;
    failed.finish(records.len())?;
    Ok(owned)
}

async fn read_found(
    tx: &mut UserTx,
    records: &RecordsToChange,
) -> Result<(Vec<OwnedRecord>, Failed), ServiceError> {
    let ids: Vec<_> = records.keys().copied().collect();
    let rows = sqlx::query(
        "SELECT id, kind, title, space, revision, archived_at IS NOT NULL AS archived, sensitive, updated_at,
                context.person_name(updated_by) AS updated_by, context.my_record_access(id) = 3 AS owned
         FROM context.records WHERE id = ANY($1) ORDER BY id",
    )
    .bind(to_raw_uuids(&ids))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let (mut owned, mut not_owned) = (Vec::with_capacity(rows.len()), Vec::new());
    rows.iter().try_for_each(|row| {
        let id: RecordUuid = row.entity_uuid("id")?;
        if !row.get::<bool, _>("owned") {
            not_owned.push(id);
            return Ok(());
        }
        owned.push(OwnedRecord {
            id,
            kind: row.validated("kind")?,
            title: row.get("title"),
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
    let missing = ids
        .iter()
        .filter(|id| !not_owned.contains(id) && owned.iter().all(|record| record.id != **id))
        .map(|id| (*id, ServiceError::tool(ErrorCode::NotFound, "Not found.")));
    let others = not_owned.iter().map(|id| {
        let message = "Only an owner can do this.";
        (
            *id,
            ServiceError::tool(ErrorCode::OwnerAccessRequired, message),
        )
    });
    let failed = Failed(missing.chain(others).collect());
    Ok((owned, failed))
}

/// The records of one call that cannot change. The call goes on after the first one, so that its error names all of
/// them, and then it changes nothing.
#[derive(Debug, Default)]
pub(crate) struct Failed(Vec<(RecordUuid, ServiceError)>);

impl Failed {
    pub(crate) fn push(&mut self, id: RecordUuid, why: ServiceError) {
        self.0.push((id, why));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn has(&self, id: RecordUuid) -> bool {
        self.0.iter().any(|(failed, _)| *failed == id)
    }

    /// Before the change of one record. The caller holds the locks already, because undoing it gives back those that it
    /// took.
    pub(crate) async fn try_one(tx: &mut UserTx) -> Result<(), ServiceError> {
        run(tx, "SAVEPOINT one_record").await
    }

    /// After it. `None` if this record cannot change. What is wrong with the whole call is an error at once.
    pub(crate) async fn keep<T>(
        &mut self,
        tx: &mut UserTx,
        id: RecordUuid,
        result: Result<T, ServiceError>,
    ) -> Result<Option<T>, ServiceError> {
        let kept = match result {
            Ok(done) => Some(done),
            Err(err) if is_about_one_record(err.code()) => {
                run(tx, "ROLLBACK TO SAVEPOINT one_record").await?;
                self.push(id, err);
                None
            }
            Err(err) => return Err(err),
        };
        run(tx, "RELEASE SAVEPOINT one_record").await?;
        Ok(kept)
    }

    /// One error for all of them. What the person can allow only counts if nothing else is in the way.
    pub(crate) fn finish(self, records: usize) -> Result<(), ServiceError> {
        let (to_ask, failed): (Vec<_>, Vec<_>) = self
            .0
            .into_iter()
            .partition(|(_, err)| err.code() == ErrorCode::PersonRequired);
        let failed = if failed.is_empty() { to_ask } else { failed };
        let codes: Vec<_> = failed.iter().map(|(_, err)| err.code()).collect();
        let Some(first) = codes.first().copied() else {
            return Ok(());
        };
        if records == 1 || first == ErrorCode::PersonRequired {
            return failed
                .into_iter()
                .next()
                .map_or(Ok(()), |(_, err)| Err(err));
        }
        let mut reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
        failed.iter().for_each(|(id, err)| {
            let reason = err.public_message().trim_end_matches('.').to_owned();
            reasons.entry(reason).or_default().push(id.to_string());
        });
        let reasons: Vec<_> = reasons
            .into_iter()
            .map(|(reason, ids)| format!("{reason}: {}.", ids.join(", ")))
            .collect();
        let missing = codes.contains(&ErrorCode::NotFound);
        let ids: Vec<_> = failed.iter().map(|(id, _)| id).collect();
        Err(ServiceError::tool_with_details(
            if missing { ErrorCode::NotFound } else { first },
            format!("Nothing changed. {}", reasons.join(" ")),
            json!({ "failed": ids }),
        ))
    }
}

fn is_about_one_record(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::NotFound
            | ErrorCode::OwnerAccessRequired
            | ErrorCode::CannotModifyCoOwner
            | ErrorCode::LastOwnerProtected
            | ErrorCode::RecordArchived
            | ErrorCode::ExternalKeyConflict
            | ErrorCode::PersonRequired
    )
}

async fn run(tx: &mut UserTx, sql: &'static str) -> Result<(), ServiceError> {
    sqlx::query(sql)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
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
