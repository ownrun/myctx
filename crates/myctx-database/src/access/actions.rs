//! What the assistants of a person changed.
use jiff::Timestamp;
use myctx_types::{
    AgentId, CallAction, CallUuid, CircleName, ConnectedAccountUuid, LinkRelation, RecordKind,
    RecordUuid, Username,
};
use serde::Deserialize;
use sqlx::Row;
use sqlx::types::Json;

use crate::{Caller, Database, ServiceError};
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

const PAGE: usize = 50;

#[derive(Debug, Clone, Default)]
pub struct ActionsFilter {
    pub assistant: Option<AgentId>,
    pub access_only: bool,
    /// The last call of the page before.
    pub before: Option<CallUuid>,
}

#[derive(Debug, Clone)]
pub struct Action {
    pub id: CallUuid,
    pub at: Timestamp,
    pub agent_id: AgentId,
    pub agent_name: Option<String>,
    pub action: CallAction,
    pub allowed: bool,
    pub reason: Option<String>,
    pub records: Vec<ActionRecord>,
    pub circle: Option<CircleName>,
    pub member: Option<Username>,
    pub other: Option<ActionRecord>,
    pub relation: Option<LinkRelation>,
    pub was: Option<String>,
    pub became: Option<String>,
    pub changed: Vec<String>,
    pub effects: Vec<ActionEffect>,
    pub item_count: Option<i64>,
    pub feed_account: Option<ConnectedAccountUuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActionRecord {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: Option<String>,
    pub version: Option<i32>,
    pub in_trash: bool,
    pub restore_revision: Option<i32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActionEffect {
    pub action: CallAction,
    pub records: Vec<ActionRecord>,
    pub circle: Option<CircleName>,
    pub member: Option<Username>,
    pub other: Option<ActionRecord>,
    pub relation: Option<LinkRelation>,
    pub became: Option<String>,
}

/// One page, the latest call first, and if there are more. The database gives them only to the person in the console.
pub async fn list(
    Database { pools, .. }: &Database,
    caller: &Caller,
    filter: ActionsFilter,
) -> Result<(Vec<Action>, bool), ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let mut actions = sqlx::query("SELECT * FROM context.assistant_actions($1, $2, $3, $4)")
        .bind(filter.assistant.as_ref().map(AgentId::as_str))
        .bind(filter.access_only)
        .bind(filter.before.map(CallUuid::into_uuid))
        .bind(PAGE as i32 + 1)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(|row| {
            let Json(records) = row.try_get("records").map_err(from_sqlx)?;
            let other: Option<Json<ActionRecord>> = row.try_get("other").map_err(from_sqlx)?;
            let Json(effects) = row.try_get("effects").map_err(from_sqlx)?;
            Ok(Action {
                id: row.entity_uuid("call_id")?,
                at: row.timestamp("changed_at"),
                agent_id: row.validated("agent_id")?,
                agent_name: row.get("agent_name"),
                action: row.validated("action")?,
                allowed: row.get("allowed"),
                reason: row.get("reason"),
                records,
                circle: row.opt_validated("circle")?,
                member: row.opt_validated("member")?,
                other: other.map(|Json(other)| other),
                relation: row.opt_validated("relation")?,
                was: row.get("was"),
                became: row.get("became"),
                changed: row.get::<Option<_>, _>("changed").unwrap_or_default(),
                effects,
                item_count: row.get("item_count"),
                feed_account: row.opt_entity_uuid("feed_account")?,
            })
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    let more = actions.len() > PAGE;
    actions.truncate(PAGE);
    Ok((actions, more))
}
