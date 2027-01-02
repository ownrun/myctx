//! One person sees one sealed message and can let the server submit it once.
//! No transaction stays open during submission. Only the result can change after the click.

use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_sealing::{Keys, SealedValue};
use myctx_types::{
    AuditReason, ConnectedAccountUuid, MailAddress, MailChangeState, MailChangeUuid, MailPreview,
    MailSetupUuid, QuestionUuid, RecordText, Sha256Hex,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;

use crate::access::requests::AskedAction;
use crate::connected_accounts::mail_changes::{MailChange, ShownMail, open};
use crate::connected_accounts::syncs::AccountRevision;
use crate::db::DbPools;
use crate::records::texts::{RowSealed as _, key_error};
use crate::{
    Caller, Database, ErrorCode, RowEntityUuid as _, RowTimestamp as _, RowValidated as _,
    ServiceError, from_sqlx,
};

/// Only from the owner's outgoing settings. A change of login also needs a new setup ID.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub struct MailRoute {
    pub account: ConnectedAccountUuid,
    pub setup: MailSetupUuid,
    pub host: String,
    pub port: u16,
    pub from: MailAddress,
}

/// The connector resolves these together. Keep even the generated message ID unchanged after review.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailToSend {
    pub route: MailRoute,
    pub preview: MailPreview,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub message: RecordText,
    pub saved_keys: Vec<String>,
}

pub struct MailSend {
    pub connected_account_id: ConnectedAccountUuid,
    pub seen: Sha256Hex,
    pub preview: MailPreview,
}

/// Only the first click gets the message. No constructor, Clone or serialization.
pub struct ClaimedMailSend {
    change: MailChange<ShownMail>,
    message: RecordText,
}

impl ClaimedMailSend {
    /// Give the host the sealed envelope and message once. A failure to record the result
    /// never gives the host another attempt. No transaction spans the call to submit.
    pub async fn finish<F>(
        self,
        pools: &DbPools,
        caller: &Caller,
        submit: impl FnOnce(Vec<MailAddress>, Vec<MailAddress>, RecordText) -> F,
    ) -> Result<MailChangeState, ServiceError>
    where
        F: Future<Output = MailChangeState>,
    {
        let shown = self.change.mail;
        let state = submit(shown.to, shown.cc, self.message).await;
        let mut tx = pools.begin_write_tx(caller).await?;
        let saved: bool = sqlx::query_scalar("SELECT context.end_mail_send($1, $2)")
            .bind(self.change.id.as_uuid())
            .bind(state.as_ref())
            .fetch_one(&mut *tx)
            .await
            .map_err(from_sqlx)?;
        tx.commit().await?;
        Ok(if saved {
            state
        } else {
            MailChangeState::Unknown
        })
    }
}

#[derive(Debug)]
pub enum MailSendAnswer {
    Pending(Timestamp),
    Running,
    Denied(Timestamp),
    Done(MailChangeState),
}

/// Check permissions, disclosure and explicit opt-in before reading an original for a reply.
pub async fn check_mail_send(
    Database { pools, .. }: &Database,
    caller: &Caller,
    route: &MailRoute,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    sqlx::query(
        "SELECT context.check_mail_change(id) FROM ingest.connected_accounts
         WHERE id = $1 AND mail_setup_id = $2 AND account_changes_explained_at IS NOT NULL
           AND context.is_assistant() AND nullif(current_setting('myctx.agent_id', true), '') IS NOT NULL",
    )
    .bind(route.account.as_uuid())
    .bind(route.setup.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await
}

fn seal<T: Serialize>(
    keys: &Keys,
    id: MailChangeUuid,
    value: &T,
) -> Result<SealedValue, ServiceError> {
    let json = serde_json::to_vec(value).map_err(|err| ServiceError::Internal(err.into()))?;
    keys.seal_mail_change(id, &json.into()).map_err(key_error)
}

/// Only the host has both the resolved message and the keys to seal it.
pub async fn ask_mail_send(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    account: AccountRevision,
    why: &AuditReason,
    mail: MailToSend,
) -> Result<AskedAction, ServiceError> {
    if mail.route.account != account.id || mail.preview.from != mail.route.from {
        return Err(changed());
    }
    let id = MailChangeUuid::now_v7();
    let sealed = seal(keys, id, &mail)?;
    let mut tx = pools.begin_write_tx(caller).await?;
    let row = sqlx::query("SELECT * FROM context.ask_mail_send($1, $2, $3, $4, $5, $6)")
        .bind(account.id.as_uuid())
        .bind(account.updated_at.to_sqlx())
        .bind(mail.route.setup.as_uuid())
        .bind(why.as_str())
        .bind(id.as_uuid())
        .bind(sealed.as_bytes())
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

fn changed() -> ServiceError {
    ServiceError::tool(
        ErrorCode::VersionConflict,
        "The message or outgoing settings changed. Load the page again.",
    )
}

struct Pending {
    mail: MailToSend,
    sealed: SealedValue,
    seen: Sha256Hex,
}

impl Pending {
    fn check(&self, route: &MailRoute, seen: &Sha256Hex) -> Result<(), ServiceError> {
        if &self.mail.route != route || &self.seen != seen {
            return Err(changed());
        }
        Ok(())
    }
}

async fn pending(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<Pending>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(
        "SELECT q.id, (q.action ->> 'connected_account_id')::uuid AS account,
                (q.action ->> 'setup_id')::uuid AS setup, q.item_list::bytea
         FROM context.action_requests q WHERE q.id = $1 AND q.action ->> 'do' = 'send_mail'
           AND context.is_console() AND q.item_list IS NOT NULL AND context.request_open(q)",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    let Some(row) = row else { return Ok(None) };
    let sealed = row.sealed("item_list")?;
    let mail: MailToSend = open(keys, &row, &sealed)?;
    if mail.route.account != row.entity_uuid::<ConnectedAccountUuid>("account")?
        || mail.route.setup != row.entity_uuid::<MailSetupUuid>("setup")?
        || mail.preview.from != mail.route.from
    {
        return Err(changed());
    }
    let seen = Sha256Hex::try_from_bytes(Sha256::digest(sealed.as_bytes()).into())?;
    Ok(Some(Pending { mail, sealed, seen }))
}

/// Give the owner just the complete preview. The encoded message is never a form field.
pub async fn open_mail_send(
    db: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<MailSend>, ServiceError> {
    Ok(pending(db, caller, id).await?.map(|request| MailSend {
        connected_account_id: request.mail.route.account,
        seen: request.seen,
        preview: request.mail.preview,
    }))
}

/// Reopen the message after the owner's click and compare it again under the database lock.
/// A lost commit response leaves no permission to submit anything.
pub async fn claim_mail_send(
    db: &Database,
    caller: &Caller,
    id: QuestionUuid,
    seen: Sha256Hex,
    route: &MailRoute,
    time: Duration,
) -> Result<Option<ClaimedMailSend>, ServiceError> {
    let Some(request) = pending(db, caller, id).await? else {
        return Ok(None);
    };
    request.check(route, &seen)?;
    let preview = request.mail.preview;
    let change = MailChange {
        id: MailChangeUuid::now_v7(),
        key: None,
        undoes: None,
        mail: ShownMail {
            subject: preview.subject.map(|s| s.to_string()).unwrap_or_default(),
            sender: preview.from.to_string(),
            to: preview.to,
            cc: preview.cc,
        },
    };
    let shown = seal(&db.keys, change.id, &change.mail)?;
    let mut tx = db.pools.begin_write_tx(caller).await?;
    let claimed: bool =
        sqlx::query_scalar("SELECT context.claim_mail_send($1, $2, $3, $4, $5, $6, $7)")
            .bind(id.as_uuid())
            .bind(route.setup.as_uuid())
            .bind(request.sealed.as_bytes())
            .bind(change.id.as_uuid())
            .bind(shown.as_bytes())
            .bind(request.mail.saved_keys)
            .bind(i32::try_from(time.as_secs().saturating_add(1)).unwrap_or(i32::MAX))
            .fetch_one(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(claimed.then_some(ClaimedMailSend {
        change,
        message: request.mail.message,
    }))
}

/// Polling never reads the message or grants permission to submit it.
pub async fn mail_send_answer(
    Database { pools, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<MailSendAnswer>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query("SELECT * FROM context.mail_send_answer($1)")
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    let Some(row) = row else { return Ok(None) };
    if row.get("running") {
        return Ok(Some(MailSendAnswer::Running));
    }
    let ends = row.timestamp("ends_at");
    Ok(Some(match row.opt_validated("state")? {
        Some(state) => MailSendAnswer::Done(state),
        None if row.get("denied") => MailSendAnswer::Denied(ends),
        None => MailSendAnswer::Pending(ends),
    }))
}

#[cfg(test)]
mod tests;
