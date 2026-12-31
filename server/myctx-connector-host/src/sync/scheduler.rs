use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff_sqlx::ToSqlx;
use myctx_access::users::find_enabled_user;
use myctx_caller::{Caller, ServiceError};
use myctx_connector_api::{Draft, FIND_NEW_TIMEOUT, Found};
use myctx_records::imports::{add_import, may_add_files};
use myctx_records::quotas::UploadTarget;
use myctx_transactions::from_sqlx;
use myctx_transactions::tx::UserTx;
use myctx_types::{
    AuthScope, ConnectedAccountUuid, EffectiveScopes, RecordPrefix, SpaceName, SyncMode, SyncPart,
    UserId, Username,
};
use serde_json::Value;
use tokio::sync::watch;

use super::claim::SyncClaim;
use super::import::add_file_contents;
use super::types::{SyncAuditContext, SyncOutcome};
use super::{ConnectedAccountSyncEngine, SYNC_ACTOR};
use crate::store::{
    ConnectedAccountAuditAction, ConnectedAccountAuditActor, ConnectedAccountRecord, SyncTarget,
    get_place, get_user_connected_account, list_connected_accounts_to_sync, record_sync_error,
    record_sync_success, save_place,
};

/// Each worker syncs one connected account at a time, so that a slow mail server does not hold up the others.
const WORKERS: usize = 4;
/// Between two looks for a connected account whose turn it is.
const LOOK_FOR_WORK: Duration = Duration::from_secs(2);
const AFTER_ERROR: Duration = Duration::from_secs(60);
/// Longer than a connector has for one part, so that what it found until then still gets saved.
pub(super) const SYNC_TIMEOUT: Duration = Duration::from_secs(FIND_NEW_TIMEOUT.as_secs() + 120);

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
fn sync_caller(owner: UserId) -> Result<Caller> {
    Ok(Caller::new(owner, background_sync_scopes()?, SYNC_ACTOR))
}

impl ConnectedAccountSyncEngine {
    /// Sync the connected accounts whose turn it is until `shutdown`.
    pub async fn run_background_loop(self: Arc<Self>, shutdown: watch::Receiver<bool>) {
        tracing::info!("connected accounts background sync loop started");
        futures_util::future::join_all((0..WORKERS).map(|_| self.run_worker(shutdown.clone())))
            .await;
        tracing::info!("connected accounts background sync loop stopped");
    }

    async fn run_worker(&self, mut shutdown: watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            let wait = match self.sync_next(Some(&shutdown)).await {
                Ok(Some(Some(_))) => continue,
                // After a failure too, because it may still be due if the failure could not be saved.
                Ok(_) => LOOK_FOR_WORK,
                Err(error) => {
                    tracing::warn!(%error, "could not look for connected accounts to sync");
                    AFTER_ERROR
                }
            };
            tokio::select! {
                _ = shutdown.wait_for(|stop| *stop) => return,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Sync the connected accounts whose turn it is, one after the other. The log says which ones failed.
    pub async fn sync_due_connected_accounts(&self) -> Result<Vec<SyncOutcome>> {
        let mut outcomes = Vec::new();
        while let Some(outcome) = self.sync_next(None).await? {
            outcomes.extend(outcome);
        }
        Ok(outcomes)
    }

    /// Sync the next connected account whose turn it is. `None` if there is none, and `Some(None)` if the sync failed.
    async fn sync_next(
        &self,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<Option<Option<SyncOutcome>>, ServiceError> {
        let Some(claim) = SyncClaim::take(&self.pools, None).await? else {
            return Ok(None);
        };
        let connected_account_id = claim.account;
        let audit = SyncAuditContext {
            actor: ConnectedAccountAuditActor::Scheduler,
            auth_key_id: None,
            session_jti: None,
        };
        let ready = match self.load_claimed(&claim).await {
            Ok(ready) => ready,
            Err(error) => {
                // It stays due, so without the claim it would be the next one again.
                claim.leave();
                tracing::error!(%connected_account_id, error = %format!("{error:#}"), "skipping a connected account that cannot sync");
                return Ok(Some(None));
            }
        };
        let synced = self.sync_loaded(&ready, shutdown, audit).await;
        claim.release().await;
        Ok(Some(
            synced
                .inspect_err(|error| {
                    tracing::warn!(
                        %connected_account_id,
                        owner_user_id = %ready.owner_user_id,
                        error = %format!("{error:#}"),
                        "scheduled connected account sync failed"
                    );
                })
                .ok(),
        ))
    }

    /// Sync all enabled connected accounts that find new items (used by `myctx sync-connected-accounts`). Also returns how many could not be
    /// loaded.
    pub async fn sync_all_enabled(
        &self,
        owner_filter: Option<UserId>,
    ) -> Result<(Vec<(ConnectedAccountRecord, Result<SyncOutcome>)>, usize)> {
        let targets = list_connected_accounts_to_sync(&self.pools)
            .await
            .context("failed listing enabled connected accounts")?;
        let mut connected_accounts = Vec::new();
        let mut failed = 0;
        for target in targets
            .into_iter()
            .filter(|t| owner_filter.is_none_or(|owner| t.owner_user_id == owner))
        {
            let SyncTarget {
                connected_account_id,
                owner_user_id,
            } = target;
            let caller = sync_caller(owner_user_id)?;
            match get_user_connected_account(&self.connections, &caller, connected_account_id).await
            {
                Ok(found) => {
                    connected_accounts.extend(found.filter(|s| s.enabled && self.can_sync(s.kind)))
                }
                Err(error) => {
                    failed += 1;
                    tracing::error!(%connected_account_id, %error, "skipping a connected account that could not be loaded");
                }
            }
        }

        let mut results = Vec::with_capacity(connected_accounts.len());
        for connected_account in connected_accounts {
            let outcome = self.sync_connected_account_record(&connected_account).await;
            results.push((connected_account, outcome));
        }
        Ok((results, failed))
    }

    /// Sync a specific connected account by ID (must belong to an enabled `mcp.users` entry).
    pub async fn sync_connected_account_by_id(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<SyncOutcome> {
        let targets = list_connected_accounts_to_sync(&self.pools)
            .await
            .with_context(|| format!("failed finding connected account {connected_account_id}"))?;
        let target = targets
            .into_iter()
            .find(|t| t.connected_account_id == connected_account_id)
            .with_context(|| {
                format!("connected account {connected_account_id} not found or owner is disabled")
            })?;
        let caller = sync_caller(target.owner_user_id)?;
        let connected_account = get_user_connected_account(
            &self.connections,
            &caller,
            connected_account_id,
        )
        .await
        .with_context(|| format!("failed loading connected account {connected_account_id}"))?
        .with_context(|| {
            format!(
                "connected account {connected_account_id} is gone, or only the console can use it"
            )
        })?;
        self.sync_connected_account_record(&connected_account).await
    }

    /// Execute an incremental sync for one `ConnectedAccountRecord`, if nobody else syncs it.
    pub async fn sync_connected_account_record(
        &self,
        connected_account: &ConnectedAccountRecord,
    ) -> Result<SyncOutcome> {
        self.sync_connected_account_record_with_audit(
            connected_account,
            SyncAuditContext {
                actor: ConnectedAccountAuditActor::Cli,
                auth_key_id: None,
                session_jti: None,
            },
        )
        .await
    }

    /// Execute an incremental sync with explicit caller attribution for `ingest.audit_log`.
    pub async fn sync_connected_account_record_with_audit(
        &self,
        connected_account: &ConnectedAccountRecord,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome> {
        let claim = SyncClaim::take(&self.pools, Some(connected_account.id))
            .await
            .context("failed to claim a connected account for a sync")?
            .with_context(|| {
                format!(
                    "sync is already in progress for connected account {:?}",
                    connected_account.name
                )
            })?;
        let synced = async {
            let ready = self.load_claimed(&claim).await?;
            let by_request = matches!(
                audit.actor,
                ConnectedAccountAuditActor::McpClient(_) | ConnectedAccountAuditActor::Ui
            );
            anyhow::ensure!(
                !by_request || ready.settings.sync_mode != SyncMode::Manual,
                "Connected account is configured for on-demand access"
            );
            self.sync_loaded(&ready, None, audit).await
        }
        .await;
        claim.release().await;
        synced
    }

    /// The connected account as it is now, because it can have changed since the caller saw it.
    async fn load_claimed(&self, claim: &SyncClaim) -> Result<ConnectedAccountRecord> {
        let caller = sync_caller(claim.owner)?;
        let connected_account =
            get_user_connected_account(&self.connections, &caller, claim.account)
                .await?
                .filter(|s| s.enabled)
                .context("Connected account is disabled or no longer available")?;
        anyhow::ensure!(
            self.can_sync(connected_account.kind),
            "connected account {:?} ({}) finds nothing on its own, so it has no sync",
            connected_account.name,
            connected_account.kind.as_str()
        );
        Ok(connected_account)
    }

    /// The caller has its claim. An error is saved with the connected account, which also sets when to try again.
    async fn sync_loaded(
        &self,
        connected_account: &ConnectedAccountRecord,
        shutdown: Option<&watch::Receiver<bool>>,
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
            self.sync_connected_account_inner(&caller, connected_account, &owner.username, shutdown)
                .await
        };
        let res = tokio::time::timeout(SYNC_TIMEOUT, sync)
            .await
            .unwrap_or_else(|_| {
                Err(anyhow::anyhow!(
                    "the sync took longer than {} seconds",
                    SYNC_TIMEOUT.as_secs()
                ))
            });

        match res {
            Ok((outcome, completed)) => {
                if completed {
                    record_sync_success(
                        &self.pools,
                        &caller,
                        connected_account,
                        outcome.imported_documents,
                    )
                    .await?;
                }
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
                        "completed": completed,
                    }),
                )
                .await;
                self.invalidate_feed_cache(connected_account.owner_user_id);
                Ok(outcome)
            }
            // The connected account changed meanwhile. Do not overwrite its status.
            Err(err)
                if matches!(
                    err.downcast_ref::<ServiceError>(),
                    Some(ServiceError::Conflict(_))
                ) =>
            {
                Err(err)
            }
            Err(err) => {
                let full_err = format!("{err:#}");
                if let Err(error) =
                    record_sync_error(&self.pools, &caller, connected_account, &full_err).await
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
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(SyncOutcome, bool)> {
        let finder = self
            .system(connected_account.kind)?
            .finds_new()
            .context("this connected account has no sync")?;
        let login = connected_account.open_login(&self.keys)?;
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

        let mut interrupted = false;
        for part in &connected_account.settings.parts {
            if shutdown.is_some_and(|s| *s.borrow()) {
                tracing::info!(
                    connected_account_id = %connected_account.id,
                    folder = %part,
                    "stopping connected account sync early between folders due to shutdown"
                );
                interrupted = true;
                break;
            }

            let mut place = get_place(&self.pools, caller, connected_account.id, part)
                .await
                .map_err(|e| anyhow::anyhow!("failed reading cursor for folder {part:?}: {e}"))?;
            let news = finder.find_new(&connection, part, place.as_ref()).await?;

            outcome.skipped_oversized = outcome
                .skipped_oversized
                .saturating_add(news.skipped_oversized);

            for item in news.items {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    tracing::info!(
                        connected_account_id = %connected_account.id,
                        item = %item.name,
                        "stopping connected account sync early mid-folder due to shutdown"
                    );
                    interrupted = true;
                    break;
                }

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

            if interrupted {
                break;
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
            interrupted,
            "completed connected account sync"
        );

        Ok((outcome, !interrupted))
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
                connected_account,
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
        let (preflight_space, preflight_keys) = (space.clone(), saved_keys.clone());
        let can_add_files = self
            .pools
            .with_read_tx(caller, move |tx| {
                Box::pin(async move {
                    if is_known(tx, &preflight_keys).await? {
                        return Ok(None);
                    }
                    may_add_files(tx, &preflight_space).await.map(Some)
                })
            })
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

        let connected_account_id = connected_account.id;
        let revision = connected_account.updated_at;
        let part = part.as_str().to_owned();
        let place = place.cloned();
        let keys = self.keys.clone();
        let files = self
            .pools
            .with_write_tx(&caller.with_reason(reason), move |tx| {
                Box::pin(async move {
                    let current: bool = sqlx::query_scalar(
                        "SELECT context.lock_sync_connected_account($1,$2,$3,$4)",
                    )
                    .bind(connected_account_id.as_uuid())
                    .bind(revision.to_sqlx())
                    .bind(part)
                    .bind(place)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                    if !current {
                        return Err(ServiceError::Conflict(
                            "The connected account changed during sync.".into(),
                        ));
                    }
                    // Ask again, because an import on demand may have been faster.
                    if is_known(tx, &saved_keys).await? {
                        return Ok(None);
                    }
                    add_file_contents(tx, &staged.files).await?;
                    let prefix = RecordPrefix::default();
                    let Some(id) = add_import(tx, &staged.document(&space, &prefix)).await? else {
                        return Ok(None);
                    };
                    let files = staged.attach_files(tx, id, false, &keys).await?;
                    Ok(Some(u32::try_from(files.len()).unwrap_or(u32::MAX)))
                })
            })
            .await
            .context("database atomic email upsert failed")?;

        if files.is_some() {
            self.clear_dismissed_triage_keys(caller, connected_account.id, &[external_key], label)
                .await;
        }
        Ok(files)
    }
}

/// Whether the person has this mail already, also archived, in another space or in the trash. A mail of a sensitive
/// conversation counts too, so that no ordinary copy appears without the person.
async fn is_known(tx: &mut UserTx, saved_keys: &[String]) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.mail_is_known($1)")
        .bind(saved_keys)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

#[cfg(test)]
mod tests {
    use super::*;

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
