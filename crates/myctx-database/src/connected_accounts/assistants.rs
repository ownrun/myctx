//! Which connected accounts an assistant may use: the settings, and what the person changes.
use std::collections::HashMap;

use myctx_types::{
    AccountAccess, AgentId, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind,
};
use sqlx::Row;
use sqlx::types::Json;

use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError};
use crate::{RowEntityUuid, RowValidated, from_sqlx};

/// A connected account of the person, for the calling assistant. Nothing from inside, because it may be set to Ask or
/// Deny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MyAccount {
    pub id: ConnectedAccountUuid,
    pub name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub access: AccountAccess,
}

/// Why an assistant sees no accounts, also not if there are some.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeesNoAccounts {
    /// The person lets it use only a selection of records and circles.
    Selected,
    /// Its app cannot be told apart from others.
    Unidentified,
}

pub(crate) async fn my_accounts_in_tx(tx: &mut UserTx) -> Result<Vec<MyAccount>, ServiceError> {
    sqlx::query("SELECT id, name, kind, access FROM context.my_accounts()")
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .iter()
        .map(|row| {
            Ok(MyAccount {
                id: row.entity_uuid("id")?,
                name: row.validated("name")?,
                kind: row.validated("kind")?,
                access: row.validated("access")?,
            })
        })
        .collect()
}

/// All accounts of the person for the calling assistant, also those that it may not use.
pub async fn my_accounts(
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Result<Vec<MyAccount>, SeesNoAccounts>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let (selected, unidentified): (bool, bool) = sqlx::query_as(
        "SELECT NOT context.agent_allows_circle(NULL::text),
           coalesce(nullif(current_setting('myctx.secret_client', true), '')::jsonb ->> 'client_id' = 'external-as', false)",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(match (unidentified, selected) {
        (true, _) => Err(SeesNoAccounts::Unidentified),
        (_, true) => Err(SeesNoAccounts::Selected),
        _ => Ok(my_accounts_in_tx(tx).await?),
    })
}

/// An assistant that can have a setting of its own for an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantSettings {
    pub id: AgentId,
    pub name: String,
    /// While it is limited to a selection of records, it sees no account.
    pub selected: bool,
    pub own: HashMap<ConnectedAccountUuid, AccountAccess>,
}

/// The assistants of the person, the last seen first. An app that cannot be identified is not one of them.
pub async fn assistant_settings(
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Vec<AssistantSettings>, ServiceError> {
    sqlx::query(
        "SELECT g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app') AS name, g.selected_only,
           (SELECT coalesce(jsonb_object_agg(o.connected_account_id, o.access), '{}') FROM context.agent_accounts o
            WHERE o.user_id = g.user_id AND o.agent_id = g.agent_id) AS own
         FROM context.agents g WHERE g.client_id IS DISTINCT FROM 'external-as' AND (g.last_seen IS NOT NULL
           OR EXISTS (SELECT FROM context.agent_accounts o WHERE o.user_id = g.user_id AND o.agent_id = g.agent_id))
         ORDER BY g.last_seen DESC NULLS LAST, g.agent_id",
    )
    .fetch_all(&mut *pools.begin_read_tx(caller).await?)
    .await
    .map_err(from_sqlx)?
    .iter()
    .map(|row| {
        let Json(own) = row.try_get("own").map_err(from_sqlx)?;
        Ok(AssistantSettings {
            id: row.validated("agent_id")?,
            name: row.get("name"),
            selected: row.get("selected_only"),
            own,
        })
    })
    .collect()
}

/// The person sets what assistants may do with an account. It does not change those with a setting of their own.
pub async fn set_account_access(
    Database { pools, .. }: &Database,
    caller: &Caller,
    account: ConnectedAccountUuid,
    access: AccountAccess,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let saved = sqlx::query_scalar("SELECT context.set_account_access($1, $2)")
                    .bind(account.as_uuid())
                    .bind(access.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                found(saved)
            })
        })
        .await
}

/// The person sets it for one assistant. Without a value the setting of the account counts again.
pub async fn set_assistant_account(
    Database { pools, .. }: &Database,
    caller: &Caller,
    assistant: AgentId,
    account: ConnectedAccountUuid,
    access: Option<AccountAccess>,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(
                async move { set_assistant_account_in_tx(tx, &assistant, account, access).await },
            )
        })
        .await
}

pub(crate) async fn set_assistant_account_in_tx(
    tx: &mut UserTx,
    assistant: &AgentId,
    account: ConnectedAccountUuid,
    access: Option<AccountAccess>,
) -> Result<(), ServiceError> {
    let saved = sqlx::query_scalar("SELECT context.set_agent_account($1, $2, $3)")
        .bind(assistant.as_str())
        .bind(account.as_uuid())
        .bind(access.map(AccountAccess::as_str))
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    found(saved)
}

fn found(saved: bool) -> Result<(), ServiceError> {
    if saved { Ok(()) } else { Err(not_found()) }
}

fn not_found() -> ServiceError {
    ServiceError::tool(
        ErrorCode::NotFound,
        "Connected account or assistant not found.",
    )
}

/// What the page of a request says about an account of the person.
pub(crate) async fn account_name(
    tx: &mut UserTx,
    account: ConnectedAccountUuid,
) -> Result<(ConnectedAccountName, ConnectorKind), ServiceError> {
    let row = sqlx::query("SELECT name, kind FROM ingest.connected_accounts WHERE id = $1")
        .bind(account.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .ok_or_else(not_found)?;
    Ok((row.validated("name")?, row.validated("kind")?))
}
