//! A file leaves myctx only after checking that its exact version is still readable. Moving a
//! file in the other direction, to the trash of the connected account, needs an owner's click.
//! Neither operation holds a transaction while the other server answers.

use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_types::{
    AuditReason, CallUuid, ConnectedAccountItem, ConnectedAccountUuid, ExternalKey,
    FileChangeState, FileChangeUuid, MailChangeUuid, QuestionUuid, RecordUuid, Sha256Hex,
    VersionUuid,
};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row as _;
use uuid::Uuid;

use crate::access::requests::AskedAction;
use crate::connected_accounts::mail_changes::open;
use crate::connected_accounts::syncs::AccountRevision;
use crate::records::texts::{RowSealed as _, key_error};
use crate::{
    Caller, Database, ErrorCode, RowEntityUuid as _, RowTimestamp as _, RowValidated as _,
    ServiceError, from_sqlx,
};

/// Check the account and the notice before opening a local or remote file.
pub async fn check_file_change(
    Database { pools, .. }: &Database,
    caller: &Caller,
    account: ConnectedAccountUuid,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    sqlx::query("SELECT context.check_file_change($1)")
        .bind(account.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

fn seconds(time: Duration) -> i32 {
    i32::try_from(time.as_secs().saturating_add(1)).unwrap_or(i32::MAX)
}

/// Save the upload as unknown before contacting the other server.
pub async fn begin_file_upload(
    Database { pools, .. }: &Database,
    caller: &Caller,
    account: AccountRevision,
    record: RecordUuid,
    version: VersionUuid,
    time: Duration,
) -> Result<FileChangeUuid, ServiceError> {
    let id = FileChangeUuid::now_v7();
    let mut tx = pools.begin_write_tx(caller).await?;
    sqlx::query("SELECT context.begin_file_upload($1, $2, $3, $4, $5, $6)")
        .bind(account.id.as_uuid())
        .bind(account.updated_at.to_sqlx())
        .bind(record.as_uuid())
        .bind(version.as_uuid())
        .bind(id.as_uuid())
        .bind(seconds(time))
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(id)
}

/// A missing answer stays unknown. An answer already saved cannot change.
pub async fn end_file_changes(
    Database { pools, .. }: &Database,
    caller: &Caller,
    results: &[(FileChangeUuid, FileChangeState)],
) -> Result<(), ServiceError> {
    if results.is_empty() {
        return Ok(());
    }
    let (ids, states): (Vec<_>, Vec<_>) = results
        .iter()
        .map(|(id, state)| (id.as_uuid(), state.as_ref()))
        .unzip();
    let mut tx = pools.begin_write_tx(caller).await?;
    sqlx::query("SELECT context.end_file_changes($1, $2)")
        .bind(ids)
        .bind(states)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

/// The connector supplies the details that identify a file to the owner.
#[derive(Debug, Serialize, Deserialize)]
pub struct FileToDelete<P> {
    pub item: ConnectedAccountItem,
    pub key: ExternalKey,
    pub snapshot: P,
}

#[derive(Debug)]
pub struct FileDeletion<P> {
    pub connected_account_id: ConnectedAccountUuid,
    pub seen: Sha256Hex,
    pub files: Vec<FileToDelete<P>>,
}

#[derive(Debug)]
pub struct ClaimedFileDeletion<P> {
    pub request: FileDeletion<P>,
    pub selected: Vec<(usize, FileChangeUuid)>,
}

#[derive(Debug)]
pub enum FileDeleteAnswer {
    Pending(Timestamp),
    Running,
    Denied(Timestamp),
    Done {
        connected_account_id: ConnectedAccountUuid,
        /// The original order. None means the owner left it alone.
        results: Vec<(ConnectedAccountItem, Option<FileChangeState>)>,
    },
}

/// Ask once for the ordered list, keeping file names and titles out of PostgreSQL.
pub async fn ask_file_delete<P: Serialize>(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    account: AccountRevision,
    why: &AuditReason,
    files: &[FileToDelete<P>],
) -> Result<AskedAction, ServiceError> {
    // The same sealed list on a question as for mail. Only the rows of the actual moves get FileChangeUuid.
    let id = MailChangeUuid::now_v7();
    let json = serde_json::to_vec(files).map_err(|err| ServiceError::Internal(err.into()))?;
    let items: Vec<_> = files.iter().map(|one| (&one.item, &one.key)).collect();
    let ids = serde_json::to_vec(&items).map_err(|err| ServiceError::Internal(err.into()))?;
    let digest = Sha256Hex::try_from_bytes(Sha256::digest(ids).into())?;
    let sealed = keys.seal_mail_change(id, &json.into()).map_err(key_error)?;
    let references: Vec<_> = files.iter().map(|one| one.key.as_str()).collect();
    let mut tx = pools.begin_write_tx(caller).await?;
    let row = sqlx::query("SELECT * FROM context.ask_file_delete($1, $2, $3, $4, $5, $6, $7)")
        .bind(account.id.as_uuid())
        .bind(account.updated_at.to_sqlx())
        .bind(references)
        .bind(why.as_str())
        .bind(id.as_uuid())
        .bind(sealed.as_bytes())
        .bind(digest.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(AskedAction {
        status: row.validated("status")?,
        ends_at: row.opt_timestamp("ends_at"),
        id: row.opt_entity_uuid("request_id")?,
    })
}

/// Only the owner can open the sealed list.
pub async fn open_file_delete<P: DeserializeOwned>(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<FileDeletion<P>>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(
        "SELECT q.id, (q.action ->> 'connected_account_id')::uuid AS connected_account_id, q.item_list::bytea
         FROM context.action_requests q WHERE q.id = $1 AND q.action ->> 'do' = 'delete_connected_file'
           AND q.item_list IS NOT NULL AND context.request_open(q)",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    let Some(row) = row else { return Ok(None) };
    let list = row.sealed("item_list")?;
    Ok(Some(FileDeletion {
        connected_account_id: row.entity_uuid("connected_account_id")?,
        seen: Sha256Hex::try_from_bytes(Sha256::digest(list.as_bytes()).into())?,
        files: open(keys, &row, &list)?,
    }))
}

fn choose(selected: &[usize], count: usize) -> Result<Vec<(usize, FileChangeUuid)>, ServiceError> {
    let mut positions = selected.to_vec();
    positions.sort_unstable();
    positions.dedup();
    if positions.is_empty()
        || positions.len() != selected.len()
        || positions.last().is_some_and(|&n| n >= count)
    {
        return Err(ServiceError::Invalid(
            "Choose one or more files from the list, each only once.".into(),
        ));
    }
    Ok(positions
        .into_iter()
        .map(|index| (index, FileChangeUuid::now_v7()))
        .collect())
}

/// Reserve the selected moves once. The caller can now ask the other server, outside any transaction.
pub async fn claim_file_delete<P: DeserializeOwned>(
    db: &Database,
    caller: &Caller,
    id: QuestionUuid,
    seen: Sha256Hex,
    selected: &[usize],
    time: Duration,
) -> Result<Option<ClaimedFileDeletion<P>>, ServiceError> {
    let Some(request) = open_file_delete::<P>(db, caller, id).await? else {
        return Ok(None);
    };
    if seen != request.seen {
        return Err(ServiceError::tool(
            ErrorCode::VersionConflict,
            "The file list changed. Load the page again.",
        ));
    }
    let selected = choose(selected, request.files.len())?;
    let mut ids = vec![None; request.files.len()];
    selected
        .iter()
        .for_each(|(index, change)| ids[*index] = Some(change.as_uuid()));
    let mut tx = db.pools.begin_write_tx(caller).await?;
    let claimed: bool = sqlx::query_scalar("SELECT context.claim_file_delete($1, $2, $3)")
        .bind(id.as_uuid())
        .bind(ids)
        .bind(seconds(time))
        .fetch_one(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(claimed.then_some(ClaimedFileDeletion { request, selected }))
}

/// Report only item IDs and results, never the details on the owner's page.
pub async fn file_delete_answer(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<FileDeleteAnswer>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query("SELECT * FROM context.file_delete_answer($1)")
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    let Some(row) = row else { return Ok(None) };
    if row.get::<bool, _>("running") {
        return Ok(Some(FileDeleteAnswer::Running));
    }
    let Some(states) = row.get::<Option<Vec<Option<String>>>, _>("states") else {
        let ends = row.timestamp("ends_at");
        return Ok(Some(if row.get("denied") {
            FileDeleteAnswer::Denied(ends)
        } else {
            FileDeleteAnswer::Pending(ends)
        }));
    };
    let files: Vec<FileToDelete<IgnoredAny>> = open(keys, &row, &row.sealed("item_list")?)?;
    if files.len() != states.len() {
        return Ok(None);
    }
    let results = files
        .into_iter()
        .zip(states)
        .map(|(file, state)| {
            let outcome = state
                .map(|s| s.parse::<FileChangeState>())
                .transpose()
                .map_err(|err| ServiceError::Internal(err.into()))?;
            Ok::<_, ServiceError>((file.item, outcome))
        })
        .collect::<Result<_, _>>()?;
    Ok(Some(FileDeleteAnswer::Done {
        connected_account_id: row.entity_uuid("connected_account_id")?,
        results,
    }))
}

#[derive(Debug)]
pub struct FileOfCall {
    pub call_id: CallUuid,
    pub state: FileChangeState,
}

/// The console shows what happened to the files in each of these calls.
pub async fn files_of_calls(
    Database { pools, .. }: &Database,
    caller: &Caller,
    ids: &[CallUuid],
) -> Result<Vec<FileOfCall>, ServiceError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = ids.iter().map(|id| id.as_uuid()).collect();
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(
        "SELECT call_id, state::text FROM ingest.file_changes WHERE call_id = ANY($1) ORDER BY id",
    )
    .bind(ids)
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    rows.iter()
        .map(|row| {
            Ok(FileOfCall {
                call_id: row.entity_uuid("call_id")?,
                state: row.validated("state")?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_distinct_files_in_the_list_can_be_chosen() -> anyhow::Result<()> {
        [&[][..], &[1, 1], &[3]].into_iter().for_each(|selected| {
            assert!(matches!(choose(selected, 3), Err(ServiceError::Invalid(_))));
        });
        let chosen = choose(&[2, 0], 3)?;
        assert_eq!(
            chosen.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
            [0, 2]
        );
        assert_ne!(chosen[0].1, chosen[1].1);
        Ok(())
    }
}
