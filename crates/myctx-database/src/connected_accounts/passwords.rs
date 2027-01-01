//! The list of a password manager, and the sign-ins that wait for the phone of its owner. Only its connector can read
//! what is in them.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_sealing::{Keys, SealedValue};
use myctx_secret::SecretBytes;
use myctx_types::{ConnectedAccountUuid, QuestionUuid};
use serde_json::Value;
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::access::assistant_action::{AskedSecret, AssistantAction};
use crate::connected_accounts::accounts::parse_connected_account_row;
use crate::connected_accounts::audit::{
    ConnectedAccountAuditAction, ConnectedAccountAuditMeta, ConnectedAccountOwner,
    insert_connected_account_audit_in_tx,
};
use crate::connected_accounts::logins::LoginBinding;
use crate::connected_accounts::record::ConnectedAccountRecord;
use crate::connected_accounts::syncs::AccountRevision;
use crate::db::DbPools;
use crate::records::texts::RowSealed as _;
use crate::tx::UserTx;
use crate::{AuthUser, Caller, Database, RowTimestamp as _, ServiceError, from_sqlx};

/// The parts of a connected account that are encrypted. The names must stay.
const LIST: &str = "password list";
const SIGN_IN: &str = "password sign-in";

/// So nobody can use the answer for one request for another one, or for the list.
fn sign_in_part(request: Option<QuestionUuid>) -> String {
    match request {
        Some(request) => format!("{SIGN_IN} {request}"),
        None => SIGN_IN.to_owned(),
    }
}

/// The saved list, encrypted for another data key.
pub fn seal_list_again(
    binding: &LoginBinding,
    from: &Keys,
    to: &Keys,
    list: &SealedValue,
) -> Result<SealedValue, ServiceError> {
    binding.seal_part(to, LIST, &binding.open_part(from, LIST, list)?)
}

/// A list as it was read from the password manager at one time.
pub struct SealedList {
    list: SealedValue,
    pub read_at: Timestamp,
}

impl SealedList {
    pub fn seal(
        keys: &Keys,
        binding: &LoginBinding,
        list: &SecretBytes,
        read_at: Timestamp,
    ) -> Result<Self, ServiceError> {
        Ok(Self {
            list: binding.seal_part(keys, LIST, list)?,
            read_at,
        })
    }

    pub fn open(&self, keys: &Keys, binding: &LoginBinding) -> Result<SecretBytes, ServiceError> {
        binding.open_part(keys, LIST, &self.list)
    }

    fn of_row(row: &PgRow) -> Result<Self, ServiceError> {
        Ok(Self {
            list: row.sealed("list")?,
            read_at: row.timestamp("read_at"),
        })
    }
}

/// What the other server needs to say if the person answered on the phone.
pub struct SealedSignIn {
    /// The request of an assistant. `None` if the person asked for the list.
    request: Option<QuestionUuid>,
    sign_in: SealedValue,
}

impl SealedSignIn {
    pub fn seal(
        keys: &Keys,
        binding: &LoginBinding,
        request: Option<QuestionUuid>,
        sign_in: &SecretBytes,
    ) -> Result<Self, ServiceError> {
        Ok(Self {
            request,
            sign_in: binding.seal_part(keys, &sign_in_part(request), sign_in)?,
        })
    }

    pub fn open(&self, keys: &Keys, binding: &LoginBinding) -> Result<SecretBytes, ServiceError> {
        binding.open_part(keys, &sign_in_part(self.request), &self.sign_in)
    }
}

pub enum Poll {
    Now(SealedSignIn),
    TooEarly,
    Nothing,
}

/// What ends the sign-in for a request of an assistant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneAnswer {
    Approved,
    Denied,
    /// The other server no longer knows the sign-in.
    Gone,
}

impl PhoneAnswer {
    /// The word of `context.end_password_sign_in`.
    fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Gone => "gone",
        }
    }
}

/// A request of an assistant that the person allowed.
pub struct AssistantPoll {
    pub asked: AskedSecret,
    /// `None` if the phone cannot be asked now.
    pub sign_in: Option<SealedSignIn>,
    /// After how many seconds the phone can be asked again. Without this and a sign-in, nobody can answer on the phone.
    pub again_in: Option<i32>,
}

impl AssistantPoll {
    fn of_row(row: &PgRow, request: QuestionUuid) -> Result<Option<Self>, ServiceError> {
        let action = row.try_get("action").map_err(from_sqlx)?;
        let Json(AssistantAction::ShowPassword(asked)) = action else {
            return Ok(None);
        };
        let sign_in = row.opt_sealed("sign_in")?;
        Ok(Some(Self {
            asked,
            sign_in: sign_in.map(|sign_in| SealedSignIn {
                request: Some(request),
                sign_in,
            }),
            again_in: row.get("again_in"),
        }))
    }
}

/// Lock the connected account, unless it changed since it was loaded or is paused.
async fn lock_unchanged(tx: &mut UserTx, account: AccountRevision) -> Result<(), ServiceError> {
    let found = sqlx::query(
        "SELECT FROM ingest.connected_accounts WHERE id = $1 AND enabled AND updated_at = $2 FOR UPDATE",
    )
    .bind(account.id.as_uuid())
    .bind(account.updated_at.to_sqlx())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    match found {
        Some(_) => Ok(()),
        None => Err(ServiceError::Conflict(
            "The connected account changed in the meantime. Try again.".into(),
        )),
    }
}

/// The list as it was read the last time.
pub async fn saved_list(
    Database { pools, .. }: &Database,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
) -> Result<Option<SealedList>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(
        "SELECT list, read_at FROM ingest.password_lists WHERE connected_account_id = $1",
    )
    .bind(connected_account_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    row.as_ref().map(SealedList::of_row).transpose()
}

/// All accounts of the caller that are not paused, with the list of those that have one.
pub async fn accounts_with_lists(
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Vec<(ConnectedAccountRecord<Value>, Option<SealedList>)>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    // One statement, so that a connected account and its list belong together.
    let rows = sqlx::query(
        "SELECT s.*, l.list, l.read_at
         FROM ingest.connected_accounts s LEFT JOIN ingest.password_lists l ON l.connected_account_id = s.id
         WHERE s.enabled ORDER BY s.created_at",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    rows.iter()
        .map(|row| {
            let list = row
                .opt_timestamp("read_at")
                .map(|_| SealedList::of_row(row))
                .transpose()?;
            Ok((parse_connected_account_row(row)?, list))
        })
        .collect()
}

/// A new request to the phone takes the place of an older one.
pub async fn save_sign_in(
    pools: &DbPools,
    caller: &Caller,
    account: AccountRevision,
    SealedSignIn { request, sign_in }: &SealedSignIn,
    ends_at: Timestamp,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    lock_unchanged(&mut tx, account).await?;
    sqlx::query(
        "INSERT INTO ingest.password_sign_ins (connected_account_id, sign_in, ends_at, request_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (connected_account_id, request_id) DO UPDATE
         SET sign_in = excluded.sign_in, ends_at = excluded.ends_at, polled_at = NULL",
    )
    .bind(account.id.as_uuid())
    .bind(sign_in.as_bytes())
    .bind(ends_at.to_sqlx())
    .bind(request.map(|request| request.as_uuid()))
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await
}

/// The request for the list that waits, unless it was looked at a moment ago.
pub async fn next_poll(
    pools: &DbPools,
    caller: &Caller,
    account: AccountRevision,
) -> Result<Poll, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    lock_unchanged(&mut tx, account).await?;
    let request = sqlx::query(
        "WITH due AS (
           UPDATE ingest.password_sign_ins s SET polled_at = now()
           WHERE connected_account_id = $1 AND request_id IS NULL AND ingest.may_poll_phone(s)
           RETURNING sign_in)
         SELECT (SELECT sign_in FROM due) AS sign_in FROM ingest.password_sign_ins
         WHERE connected_account_id = $1 AND request_id IS NULL AND ends_at > now()",
    )
    .bind(account.id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    let Some(request) = request else {
        tx.commit().await?;
        return Ok(Poll::Nothing);
    };
    let sign_in = request.opt_sealed("sign_in")?;
    tx.commit().await?;
    Ok(sign_in.map_or(Poll::TooEarly, |sign_in| {
        Poll::Now(SealedSignIn {
            request: None,
            sign_in,
        })
    }))
}

/// When this request ended, or nothing if another check was faster. A check that began before a change of the connected
/// account does not end the request that came after it.
pub async fn end_request(
    pools: &DbPools,
    caller: &Caller,
    account: AccountRevision,
    SealedSignIn { sign_in, .. }: &SealedSignIn,
) -> Result<Option<Timestamp>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    lock_unchanged(&mut tx, account).await?;
    let ended = sqlx::query(
        "DELETE FROM ingest.password_sign_ins WHERE connected_account_id = $1 AND sign_in = $2
         RETURNING clock_timestamp() AS ended_at",
    )
    .bind(account.id.as_uuid())
    .bind(sign_in.as_bytes())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(ended.map(|row| row.timestamp("ended_at")))
}

/// `None` if the calling assistant has no such request that the person allowed.
pub async fn poll_for_assistant(
    pools: &DbPools,
    caller: &Caller,
    request: QuestionUuid,
) -> Result<Option<AssistantPoll>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let row = sqlx::query("SELECT * FROM context.poll_password_request($1)")
        .bind(request.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    let polled = row
        .map(|row| AssistantPoll::of_row(&row, request))
        .transpose()?
        .flatten();
    tx.commit().await?;
    Ok(polled)
}

/// Whether this answer counts. Not if another call was faster, or if an approval came too late.
pub async fn end_for_assistant(
    pools: &DbPools,
    caller: &Caller,
    SealedSignIn { request, sign_in }: &SealedSignIn,
    answer: PhoneAnswer,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let counts = sqlx::query_scalar("SELECT context.end_password_sign_in($1, $2, $3)")
        .bind(request.map(|request| request.as_uuid()))
        .bind(sign_in.as_bytes())
        .bind(answer.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(counts)
}

/// Whether it was saved. A list that was read later stays.
pub async fn save_list(
    pools: &DbPools,
    auth: &AuthUser,
    account: AccountRevision,
    SealedList { list, read_at }: &SealedList,
    details: Value,
    audit: ConnectedAccountAuditMeta<'_>,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(&auth.caller).await?;
    lock_unchanged(&mut tx, account).await?;
    let saved = sqlx::query(
        "INSERT INTO ingest.password_lists AS l (connected_account_id, list, read_at) VALUES ($1, $2, $3)
         ON CONFLICT (connected_account_id) DO UPDATE SET list = excluded.list, read_at = excluded.read_at
         WHERE l.read_at < excluded.read_at",
    )
    .bind(account.id.as_uuid())
    .bind(list.as_bytes())
    .bind(read_at.to_sqlx())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    if saved.rows_affected() == 0 {
        return Ok(false);
    }
    insert_connected_account_audit_in_tx(
        &mut tx,
        ConnectedAccountOwner::from(auth),
        account.id,
        ConnectedAccountAuditAction::PasswordListUpdated,
        audit,
        details,
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use myctx_test_database::new_data_key;
    use myctx_types::{ConnectedAccountEndpoint, ConnectorKind, UserId};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn a_sign_in_opens_only_for_its_own_request() -> anyhow::Result<()> {
        let keys = Keys::from(new_data_key()?.1);
        let binding = LoginBinding::new(
            ConnectedAccountUuid::now_v7(),
            UserId::from_non_nil(Uuid::now_v7())?,
            &ConnectedAccountEndpoint::of(ConnectorKind::Bitwarden, "https://vault.example.com"),
        );
        let request = || QuestionUuid::from_non_nil(Uuid::now_v7());
        let (own, other) = (Some(request()?), Some(request()?));
        let saved = SealedSignIn::seal(&keys, &binding, own, &b"approval"[..].into())?;
        let list = SealedSignIn::seal(&keys, &binding, None, &b"approval"[..].into())?;
        let opens = |saved: &SealedSignIn, request| {
            let sign_in = saved.sign_in.clone();
            let sign_in = SealedSignIn { request, sign_in };
            sign_in.open(&keys, &binding).is_ok()
        };
        assert!(opens(&saved, own) && opens(&list, None));
        assert!(!opens(&saved, other) && !opens(&saved, None));
        assert!(!opens(&list, own));
        Ok(())
    }
}
