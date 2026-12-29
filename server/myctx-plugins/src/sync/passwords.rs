//! The list of a password manager. The person approves on their phone each time that it is read.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{RowTimestamp as _, from_sqlx};
use myctx_plugin_api::{Answer, Login, PasswordList, Passwords, SignIn};
use myctx_types::{PluginUuid, SealedValue};
use serde_json::json;
use sqlx::Row as _;

use super::PluginSyncEngine;
use crate::error::service_error;
use crate::store::{
    PluginAuditAction, PluginAuditMeta, PluginOwner, PluginRecord, insert_plugin_audit_in_tx,
};

/// What the console shows while the phone asks.
pub struct PasswordRequest {
    /// Only for the person who is signed in to the console. Nothing saves them.
    pub words: String,
    pub ends_at: Timestamp,
}

pub struct SavedPasswordList {
    pub list: PasswordList,
    pub read_at: Timestamp,
}

pub enum PasswordAnswer {
    Waiting,
    Updated(SavedPasswordList),
    Denied,
    /// Nobody can answer any more. The person has to be asked again.
    Gone,
}

/// The parts of a plugin that are encrypted. The names must stay.
const LIST: &str = "password list";
const SIGN_IN: &str = "password sign-in";

enum Poll {
    Now(SealedValue),
    TooEarly,
    Nothing,
}

fn sealed(bytes: Vec<u8>) -> Result<SealedValue, ServiceError> {
    SealedValue::try_new(bytes).map_err(|err| ServiceError::Internal(err.into()))
}

/// Lock the plugin, unless it changed since it was loaded or is paused.
async fn lock_unchanged(tx: &mut UserTx, plugin: &PluginRecord) -> Result<(), ServiceError> {
    let found = sqlx::query(
        "SELECT FROM ingest.plugins WHERE id = $1 AND enabled AND updated_at = $2 FOR UPDATE",
    )
    .bind(plugin.id.as_uuid())
    .bind(plugin.updated_at.to_sqlx())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    match found {
        Some(_) => Ok(()),
        None => Err(ServiceError::Conflict(
            "The plugin changed in the meantime. Try again.".into(),
        )),
    }
}

impl PluginSyncEngine {
    async fn open_password_manager(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
    ) -> Result<(PluginRecord, &dyn Passwords, Login), ServiceError> {
        let (plugin, system, login) = self.open_plugin(auth, plugin_id).await?;
        let passwords = system.passwords().ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::InvalidInput,
                "This plugin is not a password manager.",
            )
        })?;
        Ok((plugin, passwords, login))
    }

    /// The list as it was read the last time.
    pub async fn password_list(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
    ) -> Result<Option<SavedPasswordList>, ServiceError> {
        let plugin = self.plugin_of_item(auth, plugin_id).await?;
        let row = self
            .pools
            .with_read_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    sqlx::query(
                        "SELECT list, read_at FROM ingest.password_lists WHERE plugin_id = $1",
                    )
                    .bind(plugin_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)
                })
            })
            .await?;
        row.map(|row| {
            let list = sealed(row.try_get("list").map_err(from_sqlx)?)?;
            let list = plugin
                .login_binding()
                .open_part(self.pools.keys(), LIST, &list)?;
            Ok(SavedPasswordList {
                list: PasswordList::from_bytes(&list).map_err(service_error)?,
                read_at: row.timestamp("read_at"),
            })
        })
        .transpose()
    }

    /// Ask the phone of the person for the list. A new request takes the place of an older one.
    pub async fn request_password_list(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
    ) -> Result<PasswordRequest, ServiceError> {
        let (plugin, passwords, login) = self.open_password_manager(auth, plugin_id).await?;
        let started = passwords
            .start(&self.connection(&plugin, &login))
            .await
            .map_err(service_error)?;
        let sign_in = plugin.login_binding().seal_part(
            self.pools.keys(),
            SIGN_IN,
            started.sign_in.as_bytes(),
        )?;
        let ends_at = started.ends_at;
        self.pools
            .with_write_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    lock_unchanged(tx, &plugin).await?;
                    sqlx::query(
                        "INSERT INTO ingest.password_sign_ins (plugin_id, sign_in, ends_at) VALUES ($1, $2, $3)
                         ON CONFLICT (plugin_id) DO UPDATE
                         SET sign_in = excluded.sign_in, ends_at = excluded.ends_at, polled_at = NULL",
                    )
                    .bind(plugin.id.as_uuid())
                    .bind(sign_in.as_bytes())
                    .bind(ends_at.to_sqlx())
                    .execute(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                    Ok(())
                })
            })
            .await?;
        Ok(PasswordRequest {
            words: started.words,
            ends_at,
        })
    }

    /// Look if the person answered, and read the list if they approved.
    pub async fn check_password_request(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
        audit: PluginAuditMeta<'_>,
    ) -> Result<PasswordAnswer, ServiceError> {
        let (plugin, passwords, login) = self.open_password_manager(auth, plugin_id).await?;
        let connection = self.connection(&plugin, &login);
        let saved = match self.next_poll(auth, &plugin).await? {
            Poll::Now(saved) => saved,
            Poll::TooEarly => return Ok(PasswordAnswer::Waiting),
            // It ended, or PostgreSQL crashed, which empties the table.
            Poll::Nothing => return Ok(PasswordAnswer::Gone),
        };
        let sign_in = plugin
            .login_binding()
            .open_part(self.pools.keys(), SIGN_IN, &saved)?;
        let sign_in = SignIn::from_bytes(sign_in);
        let approval = match passwords
            .poll(&connection, &sign_in)
            .await
            .map_err(service_error)?
        {
            Answer::Waiting => return Ok(PasswordAnswer::Waiting),
            Answer::Approved(approval) => approval,
            Answer::Denied => {
                self.end_request(auth, &plugin, &saved).await?;
                return Ok(PasswordAnswer::Denied);
            }
            Answer::Gone => {
                self.end_request(auth, &plugin, &saved).await?;
                return Ok(PasswordAnswer::Gone);
            }
        };
        // Whoever deletes the request uses the approval, so it works once.
        let Some(read_at) = self.end_request(auth, &plugin, &saved).await? else {
            return Ok(PasswordAnswer::Gone);
        };
        let list = passwords
            .list(&connection, sign_in, approval)
            .await
            .map_err(service_error)?;
        if self
            .save_password_list(auth, plugin, &list, read_at, audit)
            .await?
        {
            return Ok(PasswordAnswer::Updated(SavedPasswordList { list, read_at }));
        }
        // A request that was approved later was faster, so its list is newer.
        let newer = self.password_list(auth, plugin_id).await?;
        Ok(newer.map_or(PasswordAnswer::Gone, PasswordAnswer::Updated))
    }

    /// The request that waits, unless it was looked at a moment ago. Vaultwarden allows an address 50 requests at once
    /// and then one a minute (`unauthenticated_ratelimit_*` in its `src/config.rs`). Every 4 seconds in the first of the
    /// 15 minutes and every 20 seconds after it are about 57, and it allows about 65 in that time.
    async fn next_poll(
        &self,
        auth: &AuthUser,
        plugin: &PluginRecord,
    ) -> Result<Poll, ServiceError> {
        let plugin = plugin.clone();
        self.pools
            .with_write_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    lock_unchanged(tx, &plugin).await?;
                    let request: Option<Option<Vec<u8>>> = sqlx::query_scalar(
                        "WITH due AS (
                           UPDATE ingest.password_sign_ins SET polled_at = now()
                           WHERE plugin_id = $1 AND (polled_at IS NULL OR polled_at <= now() - CASE
                             WHEN ends_at > now() + interval '14 minutes' THEN interval '4 seconds'
                             ELSE interval '20 seconds' END)
                           RETURNING sign_in)
                         SELECT (SELECT sign_in FROM due)::bytea FROM ingest.password_sign_ins
                         WHERE plugin_id = $1 AND ends_at > now()",
                    )
                    .bind(plugin.id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                    Ok(match request {
                        Some(Some(saved)) => Poll::Now(sealed(saved)?),
                        Some(None) => Poll::TooEarly,
                        None => Poll::Nothing,
                    })
                })
            })
            .await
    }

    /// When this request ended, or nothing if another check was faster. A check that began before a change of the plugin
    /// does not end the request that came after it.
    async fn end_request(
        &self,
        auth: &AuthUser,
        plugin: &PluginRecord,
        sign_in: &SealedValue,
    ) -> Result<Option<Timestamp>, ServiceError> {
        let plugin = plugin.clone();
        let sign_in = sign_in.clone();
        self.pools
            .with_write_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    lock_unchanged(tx, &plugin).await?;
                    let ended = sqlx::query(
                        "DELETE FROM ingest.password_sign_ins WHERE plugin_id = $1 AND sign_in = $2
                         RETURNING clock_timestamp() AS ended_at",
                    )
                    .bind(plugin.id.as_uuid())
                    .bind(sign_in.as_bytes())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                    Ok(ended.map(|row| row.timestamp("ended_at")))
                })
            })
            .await
    }

    /// Whether it was saved. A list that was read later stays.
    async fn save_password_list(
        &self,
        auth: &AuthUser,
        plugin: PluginRecord,
        list: &PasswordList,
        read_at: Timestamp,
        audit: PluginAuditMeta<'_>,
    ) -> Result<bool, ServiceError> {
        // Not the names: the log is not encrypted.
        let details = json!({ "items": list.items.len(), "unreadable": list.unreadable });
        let list = plugin.login_binding().seal_part(
            self.pools.keys(),
            LIST,
            &list.to_bytes().map_err(service_error)?,
        )?;
        let mut tx = self.pools.begin_write_tx(&auth.caller).await?;
        lock_unchanged(&mut tx, &plugin).await?;
        let saved = sqlx::query(
            "INSERT INTO ingest.password_lists AS l (plugin_id, list, read_at) VALUES ($1, $2, $3)
             ON CONFLICT (plugin_id) DO UPDATE SET list = excluded.list, read_at = excluded.read_at
             WHERE l.read_at < excluded.read_at",
        )
        .bind(plugin.id.as_uuid())
        .bind(list.as_bytes())
        .bind(read_at.to_sqlx())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
        if saved.rows_affected() == 0 {
            return Ok(false);
        }
        insert_plugin_audit_in_tx(
            &mut tx,
            PluginOwner::from(auth),
            plugin.id,
            PluginAuditAction::PasswordListUpdated,
            audit,
            details,
        )
        .await?;
        tx.commit().await.map_err(from_sqlx)?;
        Ok(true)
    }
}
