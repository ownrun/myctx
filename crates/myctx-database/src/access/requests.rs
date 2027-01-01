//! Changes that an assistant asks the person for: the request, the answer, and the result for the assistant.
//! `changes` shows what would change and makes the change.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_types::{AuditReason, CircleName, QuestionUuid, RecordKind, RecordUuid};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::types::Json;
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use crate::access::assistant_action::{AskedSecret, AssistantAction};
use crate::access::rights::RecordChange;
use crate::access::sharing::FileLeftOut;
use crate::tx::UserTx;
use crate::{Caller, Database, ServiceError};
use crate::{
    RowEntityUuid, RowTimestamp, RowValidated, collect_entity_uuids, from_sqlx, to_raw_uuids,
};

/// What an assistant learns when it asks for a change.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RequestStatus {
    /// Nobody asked for it yet.
    New,
    /// The person can answer.
    Pending,
    /// The person allowed it, and the server did it.
    Done,
    /// The person said no. It cannot ask about the same record or circle for a day.
    Denied,
    /// Too many other requests wait for an answer.
    RateLimited,
    /// There is no request for this. The person does it on the page.
    Link,
}

impl RequestStatus {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// What the assistant learns.
#[derive(Debug, Clone)]
pub struct AskedAction {
    pub status: RequestStatus,
    /// The end of the request or of the denial.
    pub ends_at: Option<Timestamp>,
    pub id: Option<QuestionUuid>,
}

/// What the person said about this action, or a new request if they said nothing yet and `create` is set.
pub(crate) async fn ask(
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
pub(crate) async fn answer(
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
pub(crate) async fn finish(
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

/// What the assistant learns with the ID of its request.
#[derive(Debug)]
pub enum RequestAnswer {
    /// The person can still answer until then.
    Waits(Timestamp),
    /// It cannot ask about the same before that.
    Denied(Timestamp),
    Done {
        records: Vec<RequestedRecord>,
        /// Records where somebody keeps a higher role.
        kept: Vec<RecordUuid>,
        /// Attached files that the call did not name.
        files_left_out: Vec<FileLeftOut>,
        /// After a deletion: the last day in the trash.
        purge_at: Option<Timestamp>,
    },
}

/// What became of a request, for the assistant that made it. `None` for everybody else, and if it ended or never
/// existed. This changes nothing.
pub async fn request_answer(
    Database { pools, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<RequestAnswer>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let Some(row) = sqlx::query("SELECT * FROM context.request_result($1)")
        .bind(id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?
    else {
        return Ok(None);
    };
    let ends_at = row.timestamp("ends_at");
    Ok(Some(match row.validated("status")? {
        RequestStatus::Denied => RequestAnswer::Denied(ends_at),
        RequestStatus::Done => {
            let Json(records) = row.try_get("records").map_err(from_sqlx)?;
            let Json(files_left_out) = row.try_get("files_left_out").map_err(from_sqlx)?;
            RequestAnswer::Done {
                records,
                kept: collect_entity_uuids(row.get("kept"))?,
                files_left_out,
                purge_at: row.opt_timestamp("purge_at"),
            }
        }
        _ => RequestAnswer::Waits(ends_at),
    }))
}

/// Which secret this request of the caller is about, if it is about one. This crate cannot know if the password manager
/// still has it.
pub async fn asked_secret(
    Database { pools, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<AskedSecret>, ServiceError> {
    let action: Option<Json<AssistantAction>> = pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT action FROM context.action_requests WHERE id = $1 AND action ->> 'do' = 'show_password'")
                    .bind(id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await?;
    Ok(match action {
        Some(Json(AssistantAction::ShowPassword(secret))) => Some(secret),
        _ => None,
    })
}
