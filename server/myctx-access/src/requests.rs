//! Changes that an assistant asks the person for: the request, the answer, and the result for the assistant.
//! `myctx-requests` shows what would change and makes the change.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{
    RowEntityUuid, RowTimestamp, RowValidated, collect_entity_uuids, from_sqlx, to_raw_uuids,
};
use myctx_types::{
    AssistantAction, AuditReason, CircleName, QuestionUuid, RecordKind, RecordUuid, RequestStatus,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::types::Json;

use crate::Access;
use crate::rights::RecordChange;
use crate::sharing::FileLeftOut;

/// What the assistant learns.
#[derive(Debug, Clone)]
pub struct AskedAction {
    pub status: RequestStatus,
    /// The end of the request or of the denial.
    pub ends_at: Option<Timestamp>,
    pub id: Option<QuestionUuid>,
}

/// What the person said about this action, or a new request if they said nothing yet and `create` is set.
pub async fn ask(
    tx: &mut UserTx,
    action: &AssistantAction,
    why: &AuditReason,
    create: bool,
) -> Result<AskedAction, ServiceError> {
    let row = sqlx::query("SELECT * FROM context.ask_action($1, $2, $3, $4, $5)")
        .bind(Json(action))
        .bind(to_raw_uuids(action.records()))
        .bind(action.circle().map(CircleName::as_str))
        .bind(why.as_str())
        .bind(create)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(AskedAction {
        status: row.validated("status")?,
        ends_at: row.opt_timestamp("ends_at"),
        id: row.opt_entity_uuid("request_id")?,
    })
}

/// Answer a request. Returns what the assistant asked for, or `None` if there is no such open request. Whoever allows
/// it makes the change in the same transaction.
pub async fn answer(
    tx: &mut UserTx,
    id: QuestionUuid,
    allow: bool,
) -> Result<Option<AssistantAction>, ServiceError> {
    let action: Option<Json<AssistantAction>> =
        sqlx::query_scalar("SELECT context.answer_request($1, $2)")
            .bind(id.as_uuid())
            .bind(allow)
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    Ok(action.map(|Json(action)| action))
}

/// Keep the result of the change that the person just allowed, in the same transaction. The database adds the
/// revisions of the records.
pub async fn finish(
    tx: &mut UserTx,
    id: QuestionUuid,
    unchanged: &[RecordUuid],
    kept: &[RecordUuid],
    files_left_out: &[FileLeftOut],
    purge_at: Option<Timestamp>,
) -> Result<(), ServiceError> {
    let files: Vec<_> = files_left_out.iter().map(|left| left.file.id).collect();
    let stuck = files_left_out.iter().filter(|left| left.cannot_change);
    let stuck: Vec<_> = stuck.map(|left| left.file.id).collect();
    sqlx::query("SELECT context.finish_request($1, $2, $3, $4, $5, $6)")
        .bind(id.as_uuid())
        .bind(to_raw_uuids(unchanged))
        .bind(to_raw_uuids(&files))
        .bind(purge_at.map(|at| at.to_sqlx()))
        .bind(to_raw_uuids(kept))
        .bind(to_raw_uuids(&stuck))
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// What became of a request.
#[derive(Debug, Clone)]
pub struct RequestResult {
    /// Pending, done or denied.
    pub status: RequestStatus,
    /// The end of the request, of the denial or of this result.
    pub ends_at: Timestamp,
    pub records: Vec<RequestedRecord>,
    /// Records where somebody keeps a higher role.
    pub kept: Vec<RecordUuid>,
    /// Attached files that the call did not name.
    pub files_left_out: Vec<FileLeftOut>,
    /// After a deletion: the last day in the trash.
    pub purge_at: Option<Timestamp>,
}

/// A record of a request. If the assistant cannot find it any more, it learns only the ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedRecord {
    pub id: RecordUuid,
    #[serde(flatten)]
    pub found: Option<FoundRecord>,
}

impl From<RecordChange> for RequestedRecord {
    fn from(done: RecordChange) -> Self {
        Self {
            id: done.id,
            found: Some(FoundRecord {
                kind: done.kind,
                title: done.title,
                revision: Some(done.revision),
                changed: done.changed,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundRecord {
    pub kind: RecordKind,
    pub title: String,
    /// The one from right after the change. Missing if the person lost the record with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i32>,
    /// False if it was like this already.
    pub changed: bool,
}

/// The result of a request for the assistant that made it. `None` for everybody else, and if it ended or never existed.
pub async fn result(
    Access { pools }: &Access,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<RequestResult>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let row = sqlx::query("SELECT * FROM context.request_result($1)")
        .bind(id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    row.map(|row| {
        let (Json(records), Json(files_left_out)) = (row.get("records"), row.get("files_left_out"));
        Ok(RequestResult {
            status: row.validated("status")?,
            ends_at: row.timestamp("ends_at"),
            records,
            kept: collect_entity_uuids(row.get("kept"))?,
            files_left_out,
            purge_at: row.opt_timestamp("purge_at"),
        })
    })
    .transpose()
}
