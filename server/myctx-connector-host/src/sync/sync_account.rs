//! Sync one connected account that the caller has claimed.

use anyhow::{Context, Result};
use myctx_connector_api::{Draft, Found};
use myctx_database::auth::users::find_enabled_user;
use myctx_database::connected_accounts::audit::ConnectedAccountAuditAction;
use myctx_database::connected_accounts::imports::{
    SyncStep, SyncedItem, add_synced_item, may_sync_files,
};
use myctx_database::connected_accounts::syncs::{
    get_place, record_sync_error, record_sync_success, save_place,
};
use myctx_database::records::quotas::UploadTarget;
use myctx_database::{Caller, ServiceError};
use myctx_types::{
    AuthScope, ConnectedAccountName, ConnectedAccountUuid, EffectiveScopes, SpaceName, SyncPart,
    UserId, Username,
};
use serde_json::Value;

use crate::accounts::{ConnectedAccountRecord, get_user_connected_account, open_login};
use crate::error::ConnectedAccountError;
use crate::sync::claim::{SYNC_TIMEOUT, SyncClaim};
use crate::sync::{ConnectedAccountSyncEngine, SYNC_ACTOR, SyncAuditContext};

/// Summary returned after syncing one connected account.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub owner_user_id: UserId,
    pub owner_role: Username,
    pub fetched_messages: u32,
    pub imported_documents: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

/// Explicit least-privilege scopes used by background auto-sync (`email-sync`):
/// writes documents and attaches files
/// (never `sharing:write` or `console:full`).
fn background_sync_scopes() -> Result<EffectiveScopes> {
    Ok(EffectiveScopes::from_scopes([
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
    ])?
    .for_background())
}

/// A sync acts for the owner of the connected account, whoever started it.
#[expect(clippy::disallowed_methods, reason = "a sync acts for the owner")]
pub(super) fn sync_caller(owner: UserId) -> Result<Caller> {
    Ok(Caller::new(owner, background_sync_scopes()?, SYNC_ACTOR))
}

impl ConnectedAccountSyncEngine {
    /// The connected account as it is now, because it can have changed since the caller saw it.
    pub(super) async fn load_claimed(&self, claim: &SyncClaim) -> Result<ConnectedAccountRecord> {
        let caller = sync_caller(claim.owner)?;
        let connected_account =
            get_user_connected_account(&self.connections, &caller, claim.account.id)
                .await?
                .filter(|s| s.enabled)
                .context("Connected account is disabled or no longer available")?;
        if connected_account.updated_at != claim.account.updated_at {
            return Err(connected_account_changed().into());
        }
        anyhow::ensure!(
            self.can_sync(connected_account.kind),
            "connected account {:?} ({}) finds nothing on its own, so it has no sync",
            connected_account.name,
            connected_account.kind.as_str()
        );
        Ok(connected_account)
    }

    /// The caller has its claim. An error is saved with the connected account, which also sets when to try again.
    pub(super) async fn sync_loaded(
        &self,
        connected_account: &ConnectedAccountRecord,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome> {
        let caller = sync_caller(connected_account.owner_user_id)?;
        let owner = find_enabled_user(&self.pools, connected_account.owner_user_id).await;
        let owner_username = match &owner {
            Ok(Some(owner)) => owner.username.as_str().to_owned(),
            _ => connected_account.owner_user_id.to_string(),
        };
        let sync = async {
            let owner = owner?.context("the owner is disabled or not registered")?;
            self.sync_connected_account_inner(&caller, connected_account, &owner.username)
                .await
        };
        let res = tokio::time::timeout(SYNC_TIMEOUT, sync)
            .await
            .unwrap_or_else(|_| {
                Err(anyhow::anyhow!(
                    "the sync took longer than {} minutes",
                    SYNC_TIMEOUT.as_secs() / 60
                ))
            });

        match res {
            Ok(outcome) => {
                record_sync_success(
                    &self.pools,
                    &caller,
                    connected_account.revision(),
                    connected_account.settings.sync_every,
                    outcome.imported_documents,
                )
                .await?;
                self.record_audit(
                    &caller,
                    owner_username.as_str(),
                    connected_account.id,
                    ConnectedAccountAuditAction::ConnectedAccountSynced,
                    audit,
                    serde_json::json!({
                        "fetched_messages": outcome.fetched_messages,
                        "imported_documents": outcome.imported_documents,
                        "attached_files": outcome.attached_files,
                        "skipped_filtered": outcome.skipped_filtered,
                        "skipped_oversized": outcome.skipped_oversized,
                    }),
                )
                .await;
                self.invalidate_feed_cache(connected_account.owner_user_id);
                Ok(outcome)
            }
            // The connected account changed meanwhile. Do not overwrite its status.
            Err(err) if is_conflict(&err) => Err(err),
            Err(err) => {
                let full_err = format!("{err:#}");
                if let Err(error) = record_sync_error(
                    &self.pools,
                    &caller,
                    connected_account.revision(),
                    connected_account.settings.sync_every,
                    connected_account.consecutive_errors,
                    &full_err,
                )
                .await
                {
                    tracing::warn!(%error, "could not record sync failure");
                }
                let bounded_err: String = full_err.chars().take(200).collect();
                self.record_audit(
                    &caller,
                    owner_username.as_str(),
                    connected_account.id,
                    ConnectedAccountAuditAction::ConnectedAccountSyncFailed,
                    audit,
                    serde_json::json!({ "error": bounded_err }),
                )
                .await;
                Err(err)
            }
        }
    }

    async fn sync_connected_account_inner(
        &self,
        caller: &Caller,
        connected_account: &ConnectedAccountRecord,
        owner_username: &Username,
    ) -> Result<SyncOutcome> {
        let finder = self
            .system(connected_account.kind)?
            .finds_new()
            .context("this connected account has no sync")?;
        let login = open_login(connected_account, &self.keys)?;
        let connection = self.connection(connected_account, &login);

        let mut outcome = SyncOutcome {
            connected_account_id: connected_account.id,
            connected_account_name: connected_account.name.clone(),
            owner_user_id: connected_account.owner_user_id,
            owner_role: owner_username.clone(),
            fetched_messages: 0,
            imported_documents: 0,
            attached_files: 0,
            skipped_filtered: 0,
            skipped_oversized: 0,
        };

        for part in &connected_account.settings.parts {
            let mut place = get_place(&self.pools, caller, connected_account.id, part)
                .await
                .map_err(|e| anyhow::anyhow!("failed reading cursor for folder {part:?}: {e}"))?;
            let news = finder.find_new(&connection, part, place.as_ref()).await?;

            outcome.skipped_oversized = outcome
                .skipped_oversized
                .saturating_add(news.skipped_oversized);

            for item in news.items {
                outcome.fetched_messages = outcome.fetched_messages.saturating_add(1);

                let found = tokio::task::spawn_blocking(item.open)
                    .await
                    .context("the task that reads a new item failed")??;
                match found {
                    Found::Draft(draft) => {
                        let saved = self
                            .save_new_item(
                                caller,
                                connected_account,
                                owner_username,
                                part,
                                place.as_ref(),
                                *draft,
                            )
                            .await
                            .with_context(|| format!("failed saving {}", item.name))?;
                        if let Some(files) = saved {
                            outcome.imported_documents =
                                outcome.imported_documents.saturating_add(1);
                            outcome.attached_files = outcome.attached_files.saturating_add(files);
                        }
                    }
                    Found::Unwanted => {
                        outcome.skipped_filtered = outcome.skipped_filtered.saturating_add(1);
                    }
                    Found::Unreadable => {}
                }

                self.move_to(caller, connected_account, part, &mut place, item.place)
                    .await?;
            }

            self.move_to(caller, connected_account, part, &mut place, news.place)
                .await?;
        }

        tracing::info!(
            connected_account_id = %outcome.connected_account_id,
            owner_role = %outcome.owner_role,
            fetched = outcome.fetched_messages,
            imported = outcome.imported_documents,
            attached_files = outcome.attached_files,
            skipped_filtered = outcome.skipped_filtered,
            skipped_oversized = outcome.skipped_oversized,
            "completed connected account sync"
        );

        Ok(outcome)
    }

    async fn move_to(
        &self,
        caller: &Caller,
        connected_account: &ConnectedAccountRecord,
        part: &SyncPart,
        place: &mut Option<Value>,
        next: Value,
    ) -> Result<()> {
        if place.as_ref() != Some(&next) {
            save_place(
                &self.pools,
                caller,
                connected_account.revision(),
                part,
                place.as_ref(),
                &next,
            )
            .await
            .context("failed to save the place of a sync")?;
            *place = Some(next);
        }
        Ok(())
    }

    /// Save a new item with its files in the space of the owner, all in one transaction. Returns how many files it
    /// got, or `None` if the person has the item already.
    ///
    /// Files are stored only after a first look says that the item is new and may have files. So an item that comes
    /// again, and a person who may not add files, leave no contents behind.
    async fn save_new_item(
        &self,
        caller: &Caller,
        connected_account: &ConnectedAccountRecord,
        owner_username: &Username,
        part: &SyncPart,
        place: Option<&Value>,
        mut draft: Draft<'_>,
    ) -> Result<Option<u32>> {
        let space =
            SpaceName::try_new(owner_username.as_str()).map_err(|err| anyhow::anyhow!(err))?;
        let reason = format!("Synced email from {} ({part})", connected_account.name);

        let saved_keys = std::mem::take(&mut draft.saved_keys);
        let can_add_files = may_sync_files(&self.database, caller, &space, &saved_keys)
            .await
            .map_err(|e| anyhow::anyhow!("database email preflight failed: {e}"))?;
        let Some(can_add_files) = can_add_files else {
            return Ok(None);
        };

        let label = draft.label;
        let staged = self
            .stage(
                caller,
                connected_account.kind,
                draft,
                UploadTarget::NewDocument,
                can_add_files,
            )
            .await
            .map_err(|e| anyhow::anyhow!("failed writing attachment blob: {e}"))?;
        let external_key = staged.external_key.clone();

        let step = SyncStep {
            account: connected_account.revision(),
            part,
            place,
        };
        let synced = add_synced_item(
            &self.pools,
            &self.keys,
            &caller.with_reason(reason),
            &step,
            &space,
            &saved_keys,
            &staged.to_save(),
        )
        .await
        .map_err(ConnectedAccountError::from)
        .and_then(|synced| match synced {
            SyncedItem::Added { files } => Ok(Some(u32::try_from(files).unwrap_or(u32::MAX))),
            SyncedItem::Known => Ok(None),
            SyncedItem::AccountChanged => Err(connected_account_changed()),
        });
        let files = synced.context("database atomic email upsert failed")?;

        if files.is_some() {
            self.clear_dismissed_triage_keys(caller, connected_account.id, &[external_key], label)
                .await;
        }
        Ok(files)
    }
}

fn connected_account_changed() -> ConnectedAccountError {
    ConnectedAccountError::Changed("The connected account changed during sync.".into())
}

pub(super) fn is_conflict(error: &anyhow::Error) -> bool {
    // `myctx-database` says it too, if the account changed before the result was saved.
    let of_database = match error.downcast_ref() {
        Some(ConnectedAccountError::Changed(_)) => return true,
        Some(ConnectedAccountError::Database(err)) => Some(err),
        _ => error.downcast_ref(),
    };
    matches!(of_database, Some(ServiceError::Conflict(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_of_the_account_is_found_in_each_error() {
        let changed = || ServiceError::Conflict("test".into());
        let other = || ServiceError::Unavailable("test".into());
        [
            (connected_account_changed().into(), true),
            (changed().into(), true),
            (ConnectedAccountError::from(changed()).into(), true),
            (
                anyhow::Error::from(ConnectedAccountError::from(changed())).context("saving"),
                true,
            ),
            (other().into(), false),
            (ConnectedAccountError::from(other()).into(), false),
            (ConnectedAccountError::Failed("test".into()).into(), false),
            (anyhow::anyhow!("test"), false),
        ]
        .into_iter()
        .for_each(|(error, expected): (anyhow::Error, bool)| {
            assert_eq!(is_conflict(&error), expected, "{error:?}");
        });
    }

    #[test]
    fn background_sync_has_only_document_and_file_access() -> Result<()> {
        let scopes = background_sync_scopes()?;
        assert!(scopes.is_background());
        assert!(!scopes.is_console_full());
        assert!(!scopes.has(AuthScope::SharingWrite));
        [
            AuthScope::ContextRead,
            AuthScope::ContextWrite,
            AuthScope::VaultRead,
            AuthScope::VaultWrite,
        ]
        .into_iter()
        .for_each(|grant| {
            assert!(scopes.has(grant), "missing {grant:?}");
        });
        Ok(())
    }
}
