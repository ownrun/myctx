use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff_sqlx::ToSqlx;
use myctx_access::users::find_enabled_user;
use myctx_caller::{Caller, ServiceError};
use myctx_connector_api::{Draft, FIND_NEW_TIMEOUT, FindsNew, Found};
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

use super::import::add_file_contents;
use super::locks::{InFlightGuard, advisory_lock_key};
use super::types::{SyncAuditContext, SyncOutcome};
use super::{ConnectedAccountSyncEngine, SYNC_ACTOR};
use crate::store::{
    ConnectedAccountAuditAction, ConnectedAccountAuditActor, ConnectedAccountRecord, SyncTarget,
    get_place, get_user_connected_account, list_connected_accounts_to_sync, record_sync_error,
    record_sync_success, save_place,
};

/// Between two looks for connected accounts whose turn it is.
const LOOK_FOR_WORK: Duration = Duration::from_secs(2);
/// A connected account that cannot be loaded stays due, so this keeps it from filling the log.
const AFTER_ERROR: Duration = Duration::from_secs(60);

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
    /// The server's login cannot read connected accounts, so each one is loaded as its owner. One that cannot
    /// be loaded does not hold up the others. Also returns how many those were.
    async fn load_connected_accounts(
        &self,
        targets: impl IntoIterator<Item = SyncTarget>,
        keep: impl Fn(&SyncTarget, &ConnectedAccountRecord) -> bool,
    ) -> Result<(Vec<ConnectedAccountRecord>, usize)> {
        let mut connected_accounts = Vec::new();
        let mut failed = 0;
        for target in targets {
            let caller = sync_caller(target.owner_user_id)?;
            match get_user_connected_account(
                &self.connections,
                &caller,
                target.connected_account_id,
            )
            .await
            {
                Ok(connected_account) => {
                    connected_accounts.extend(connected_account.filter(|s| keep(&target, s)))
                }
                Err(error) => {
                    failed += 1;
                    tracing::error!(connected_account_id = %target.connected_account_id, %error, "skipping a connected account that could not be loaded");
                }
            }
        }
        Ok((connected_accounts, failed))
    }

    /// Background polling loop spawned by `myctx worker` when connected accounts are on.
    pub async fn run_background_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        tracing::info!("connected accounts background sync loop started");

        loop {
            if *shutdown.borrow() {
                break;
            }

            let wait = match self
                .sync_due_connected_accounts_with_shutdown(Some(&shutdown))
                .await
            {
                Ok((_, 0)) => LOOK_FOR_WORK,
                Ok(_) => AFTER_ERROR,
                Err(err) => {
                    tracing::warn!(error = %format!("{err:#}"), "background connected accounts sweep encountered an error");
                    AFTER_ERROR
                }
            };

            if *shutdown.borrow() {
                break;
            }

            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(wait) => {}
            }
        }

        tracing::info!("connected accounts background sync loop stopped");
    }

    /// Sync all enabled connected accounts whose `poll_interval_secs` has elapsed.
    pub async fn sync_due_connected_accounts(&self) -> Result<Vec<SyncOutcome>> {
        let (outcomes, _failed) = self.sync_due_connected_accounts_with_shutdown(None).await?;
        Ok(outcomes)
    }

    /// Also returns how many could not be loaded.
    async fn sync_due_connected_accounts_with_shutdown(
        &self,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(Vec<SyncOutcome>, usize)> {
        let targets = list_connected_accounts_to_sync(&self.pools)
            .await
            .context("failed listing due connected accounts")?;
        // A connected account that changed since it was listed may no longer be due.
        let (due, failed) = self
            .load_connected_accounts(
                targets.into_iter().filter(|t| t.due),
                SyncTarget::is_current,
            )
            .await?;

        // Run due connected account syncs with bounded concurrency and a per-connected-account wall-clock deadline
        // so one slow/tarpit IMAP server cannot starve other users.
        use futures_util::StreamExt as _;
        // Longer than a connector has for one part, so what it found until its own deadline still gets saved.
        const PER_CONNECTED_ACCOUNT_DEADLINE: Duration =
            Duration::from_secs(FIND_NEW_TIMEOUT.as_secs() + 120);
        const MAX_CONCURRENT_SCHEDULED_SYNCS: usize = 4;

        let results: Vec<Option<SyncOutcome>> = futures_util::stream::iter(due)
            .map(|connected_account| async move {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    return None;
                }
                let res = tokio::time::timeout(
                    PER_CONNECTED_ACCOUNT_DEADLINE,
                    self.sync_connected_account_record_with_shutdown(
                        &connected_account,
                        shutdown,
                        SyncAuditContext {
                            actor: ConnectedAccountAuditActor::Scheduler,
                            auth_key_id: None,
                            session_jti: None,
                        },
                    ),
                )
                .await;
                match res {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(err)) => {
                        tracing::warn!(
                            connected_account_id = %connected_account.id,
                            owner_user_id = %connected_account.owner_user_id,
                            error = %format!("{err:#}"),
                            "scheduled connected account sync failed"
                        );
                        None
                    }
                    Err(_) => {
                        tracing::warn!(
                            connected_account_id = %connected_account.id,
                            owner_user_id = %connected_account.owner_user_id,
                            deadline_secs = PER_CONNECTED_ACCOUNT_DEADLINE.as_secs(),
                            "scheduled connected account sync timed out"
                        );
                        // The dropped future never reached its own error arm.
                        let recorded = async {
                            let caller = sync_caller(connected_account.owner_user_id)?;
                            let message = "sync exceeded the per-connected-account deadline";
                            record_sync_error(&self.pools, &caller, &connected_account, message)
                                .await?;
                            anyhow::Ok(())
                        };
                        if let Err(error) = recorded.await {
                            tracing::warn!(%error, "could not record sync timeout");
                        }
                        None
                    }
                }
            })
            .buffer_unordered(MAX_CONCURRENT_SCHEDULED_SYNCS)
            .collect()
            .await;

        Ok((results.into_iter().flatten().collect(), failed))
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
        let (connected_accounts, failed) = self
            .load_connected_accounts(
                targets
                    .into_iter()
                    .filter(|t| owner_filter.is_none_or(|owner| t.owner_user_id == owner)),
                |_, connected_account| {
                    connected_account.enabled && self.can_sync(connected_account.kind)
                },
            )
            .await?;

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

    /// Execute an incremental sync for one `ConnectedAccountRecord` with in-process & cross-process single-flight protection.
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
        self.sync_connected_account_record_with_shutdown(connected_account, None, audit)
            .await?
            .ok_or_else(|| anyhow::anyhow!("Connected account is disabled or no longer available"))
    }

    async fn sync_connected_account_record_with_shutdown(
        &self,
        connected_account: &ConnectedAccountRecord,
        shutdown: Option<&watch::Receiver<bool>>,
        audit: SyncAuditContext<'_>,
    ) -> Result<Option<SyncOutcome>> {
        let scheduled = audit.actor == ConnectedAccountAuditActor::Scheduler;
        let Some(_in_flight_guard) =
            InFlightGuard::try_acquire(&self.in_flight, connected_account.id)
        else {
            if scheduled {
                return Ok(None);
            }
            return Err(anyhow::anyhow!(
                "sync is already in progress for connected account {:?}",
                connected_account.name
            ));
        };
        let Some(pg_lock) = self
            .pools
            .try_session_lock(advisory_lock_key(connected_account.id))
            .await
            .context("failed to take the lock for syncing a connected account")?
        else {
            if scheduled {
                return Ok(None);
            }
            return Err(anyhow::anyhow!(
                "sync is already in progress for connected account {:?} in another process",
                connected_account.name
            ));
        };
        let result = self.sync_locked(connected_account, shutdown, audit).await;
        pg_lock.release().await;
        result
    }

    async fn sync_locked(
        &self,
        listed: &ConnectedAccountRecord,
        shutdown: Option<&watch::Receiver<bool>>,
        audit: SyncAuditContext<'_>,
    ) -> Result<Option<SyncOutcome>> {
        // A queued request can wait behind a sync or a configuration edit.
        // Scheduled work must still be the due revision. An explicit request
        // can use the latest settings. After an ownership change the row rules hide the connected account.
        let caller = sync_caller(listed.owner_user_id)?;
        let Some(current) = get_user_connected_account(&self.connections, &caller, listed.id)
            .await?
            .filter(|s| s.enabled)
        else {
            return Ok(None);
        };
        if audit.actor == ConnectedAccountAuditActor::Scheduler
            && current.updated_at != listed.updated_at
        {
            return Ok(None);
        }
        if matches!(
            audit.actor,
            ConnectedAccountAuditActor::McpClient(_) | ConnectedAccountAuditActor::Ui
        ) && current.settings.sync_mode == SyncMode::Manual
        {
            return Err(anyhow::anyhow!(
                "Connected account is configured for on-demand access"
            ));
        }
        let connected_account = &current;
        let Some(finder) = self.system(connected_account.kind)?.finds_new() else {
            return Err(anyhow::anyhow!(
                "connected account {:?} ({}) finds nothing on its own, so it has no sync",
                connected_account.name,
                connected_account.kind.as_str()
            ));
        };
        let owner_user = find_enabled_user(&self.pools, connected_account.owner_user_id)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed looking up connected account owner {}: {e}",
                    connected_account.owner_user_id
                )
            })?;
        let owner_username = owner_user
            .as_ref()
            .map(|u| u.username.as_str().to_string())
            .unwrap_or_else(|| connected_account.owner_user_id.to_string());

        let res = match owner_user {
            Some(ref u) => {
                self.sync_connected_account_inner(
                    &caller,
                    connected_account,
                    finder,
                    &u.username,
                    shutdown,
                )
                .await
            }
            None => Err(anyhow::anyhow!(
                "connected account {:?} owner {} is disabled or not registered",
                connected_account.name,
                connected_account.owner_user_id
            )),
        };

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
                Ok(Some(outcome))
            }
            // Another sync advanced the mailbox. Do not overwrite its status.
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
        finder: &dyn FindsNew,
        owner_username: &Username,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(SyncOutcome, bool)> {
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
