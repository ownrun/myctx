use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_db::from_sqlx;
use myctx_db::tx::UserTx;
use myctx_plugin_api::{Draft, FIND_NEW_TIMEOUT, Found};
use myctx_records::imports::{add_import, may_add_files};
use myctx_records::quotas::UploadTarget;
use myctx_types::{
    AuthScope, EffectiveScopes, RecordPrefix, SourceUuid, SpaceName, SyncMode, SyncPart, UserId,
    Username,
};
use serde_json::Value;
use tokio::sync::watch;

use super::import::add_file_contents;
use super::locks::{InFlightGuard, PgAdvisoryLockGuard};
use super::types::{SyncAuditContext, SyncOutcome};
use super::{SYNC_ACTOR, SourceSyncEngine};
use crate::store::{
    SourceAuditAction, SourceAuditActor, SourceRecord, SyncTarget, get_place, get_user_source,
    list_sources_to_sync, record_sync_error, record_sync_success, save_place,
};

/// Explicit least-privilege scopes used by background auto-sync (`email-sync`):
/// writes documents, attaches files, and tracks source state
/// (never `sharing:write` or `console:full`).
fn background_sync_scopes() -> Result<EffectiveScopes> {
    Ok(EffectiveScopes::from_scopes([
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
        AuthScope::SourcesRead,
        AuthScope::SourcesWrite,
    ])?
    .for_background())
}

/// A sync acts for the owner of the source, whoever started it.
#[expect(clippy::disallowed_methods, reason = "a sync acts for the owner")]
fn sync_caller(owner: UserId) -> Result<Caller> {
    Ok(Caller::new(owner, background_sync_scopes()?, SYNC_ACTOR))
}

impl SourceSyncEngine {
    /// The server's login cannot read sources, so each one is loaded as its owner. One that cannot
    /// be loaded does not hold up the others. Also returns how many those were.
    async fn load_sources(
        &self,
        targets: impl IntoIterator<Item = SyncTarget>,
        keep: impl Fn(&SyncTarget, &SourceRecord) -> bool,
    ) -> Result<(Vec<SourceRecord>, usize)> {
        let mut sources = Vec::new();
        let mut failed = 0;
        for target in targets {
            let caller = sync_caller(target.owner_user_id)?;
            match get_user_source(&self.connections, &caller, target.source_id).await {
                Ok(source) => sources.extend(source.filter(|s| keep(&target, s))),
                Err(error) => {
                    failed += 1;
                    tracing::error!(source_id = %target.source_id, %error, "skipping a source that could not be loaded");
                }
            }
        }
        Ok((sources, failed))
    }

    /// Background polling loop spawned by `myctx worker` when `sources.enabled = true`.
    pub async fn run_background_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let tick = self.options.poll_tick;
        tracing::info!(
            poll_tick_secs = tick.as_secs(),
            "email sources background sync loop started"
        );

        loop {
            if *shutdown.borrow() {
                break;
            }

            if let Err(err) = self.sync_due_sources_with_shutdown(Some(&shutdown)).await {
                tracing::warn!(error = %format!("{err:#}"), "background email sources sweep encountered an error");
            }

            if *shutdown.borrow() {
                break;
            }

            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                () = self.wake.notified() => {}
                () = tokio::time::sleep(tick) => {}
            }
        }

        tracing::info!("email sources background sync loop stopped");
    }

    /// Sync all enabled sources whose `poll_interval_secs` has elapsed.
    pub async fn sync_due_sources(&self) -> Result<Vec<SyncOutcome>> {
        self.sync_due_sources_with_shutdown(None).await
    }

    async fn sync_due_sources_with_shutdown(
        &self,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<Vec<SyncOutcome>> {
        let targets = list_sources_to_sync(&self.pools)
            .await
            .context("failed listing due email sources")?;
        // A source that changed since it was listed may no longer be due.
        let (due, _failed) = self
            .load_sources(
                targets.into_iter().filter(|t| t.due),
                SyncTarget::is_current,
            )
            .await?;

        // Run due source syncs with bounded concurrency and a per-source wall-clock deadline
        // so one slow/tarpit IMAP server cannot starve other users.
        use futures_util::StreamExt as _;
        // Longer than a plugin has for one part, so what it found until its own deadline still gets saved.
        const PER_SOURCE_DEADLINE: Duration = Duration::from_secs(FIND_NEW_TIMEOUT.as_secs() + 120);
        const MAX_CONCURRENT_SCHEDULED_SYNCS: usize = 4;

        let results: Vec<Option<SyncOutcome>> = futures_util::stream::iter(due)
            .map(|source| async move {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    return None;
                }
                let res = tokio::time::timeout(
                    PER_SOURCE_DEADLINE,
                    self.sync_source_record_with_shutdown(
                        &source,
                        shutdown,
                        SyncAuditContext {
                            actor: SourceAuditActor::Scheduler,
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
                            source_id = %source.id,
                            owner_user_id = %source.owner_user_id,
                            error = %format!("{err:#}"),
                            "scheduled email source sync failed"
                        );
                        None
                    }
                    Err(_) => {
                        tracing::warn!(
                            source_id = %source.id,
                            owner_user_id = %source.owner_user_id,
                            deadline_secs = PER_SOURCE_DEADLINE.as_secs(),
                            "scheduled email source sync timed out"
                        );
                        // The dropped future never reached its own error arm.
                        let recorded = async {
                            let caller = sync_caller(source.owner_user_id)?;
                            let message = "sync exceeded the per-source deadline";
                            record_sync_error(&self.pools, &caller, &source, message).await?;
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

        let outcomes = results.into_iter().flatten().collect();
        Ok(outcomes)
    }

    /// Sync all enabled sources (used by `myctx sync-sources`). Also returns how many could not be
    /// loaded.
    pub async fn sync_all_enabled(
        &self,
        owner_filter: Option<UserId>,
    ) -> Result<(Vec<(SourceRecord, Result<SyncOutcome>)>, usize)> {
        let targets = list_sources_to_sync(&self.pools)
            .await
            .context("failed listing enabled email sources")?;
        let (sources, failed) = self
            .load_sources(
                targets
                    .into_iter()
                    .filter(|t| owner_filter.is_none_or(|owner| t.owner_user_id == owner)),
                |_, source| source.enabled,
            )
            .await?;

        let mut results = Vec::with_capacity(sources.len());
        for source in sources {
            let outcome = self.sync_source_record(&source).await;
            results.push((source, outcome));
        }
        Ok((results, failed))
    }

    /// Sync a specific source by ID (must belong to an enabled `mcp.users` entry).
    pub async fn sync_source_by_id(&self, source_id: SourceUuid) -> Result<SyncOutcome> {
        let targets = list_sources_to_sync(&self.pools)
            .await
            .with_context(|| format!("failed finding source {source_id}"))?;
        let target = targets
            .into_iter()
            .find(|t| t.source_id == source_id)
            .with_context(|| format!("source {source_id} not found or owner is disabled"))?;
        let caller = sync_caller(target.owner_user_id)?;
        let source = get_user_source(&self.connections, &caller, source_id)
            .await
            .with_context(|| format!("failed loading source {source_id}"))?
            .with_context(|| format!("source {source_id} is gone"))?;
        self.sync_source_record(&source).await
    }

    /// Execute an incremental sync for one `SourceRecord` with in-process & cross-process single-flight protection.
    pub async fn sync_source_record(&self, source: &SourceRecord) -> Result<SyncOutcome> {
        self.sync_source_record_with_audit(
            source,
            SyncAuditContext {
                actor: SourceAuditActor::Cli,
                auth_key_id: None,
                session_jti: None,
            },
        )
        .await
    }

    /// Execute an incremental sync with explicit caller attribution for `ingest.audit_log`.
    pub async fn sync_source_record_with_audit(
        &self,
        source: &SourceRecord,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome> {
        self.sync_source_record_with_shutdown(source, None, audit)
            .await?
            .ok_or_else(|| anyhow::anyhow!("Source is disabled or no longer available"))
    }

    async fn sync_source_record_with_shutdown(
        &self,
        source: &SourceRecord,
        shutdown: Option<&watch::Receiver<bool>>,
        audit: SyncAuditContext<'_>,
    ) -> Result<Option<SyncOutcome>> {
        let scheduled = audit.actor == SourceAuditActor::Scheduler;
        let Some(_in_flight_guard) = InFlightGuard::try_acquire(&self.in_flight, source.id) else {
            if scheduled {
                return Ok(None);
            }
            return Err(anyhow::anyhow!(
                "sync is already in progress for source {:?}",
                source.name
            ));
        };
        let Some(pg_lock) = PgAdvisoryLockGuard::try_acquire(&self.pools, source.id).await? else {
            if scheduled {
                return Ok(None);
            }
            return Err(anyhow::anyhow!(
                "sync is already in progress for source {:?} in another process",
                source.name
            ));
        };
        let result = self.sync_locked(source, shutdown, audit).await;
        pg_lock.release().await;
        result
    }

    async fn sync_locked(
        &self,
        listed: &SourceRecord,
        shutdown: Option<&watch::Receiver<bool>>,
        audit: SyncAuditContext<'_>,
    ) -> Result<Option<SyncOutcome>> {
        // A queued request can wait behind a sync or a configuration edit.
        // Scheduled work must still be the due revision. An explicit request
        // can use the latest settings. After an ownership change the row rules hide the source.
        let caller = sync_caller(listed.owner_user_id)?;
        let Some(current) = get_user_source(&self.connections, &caller, listed.id)
            .await?
            .filter(|s| s.enabled)
        else {
            return Ok(None);
        };
        if audit.actor == SourceAuditActor::Scheduler && current.updated_at != listed.updated_at {
            return Ok(None);
        }
        if matches!(audit.actor, SourceAuditActor::McpClient(_))
            && current.settings.sync_mode == SyncMode::Manual
        {
            return Err(anyhow::anyhow!("Source is configured for on-demand access"));
        }
        let source = &current;
        let owner_user = self
            .pools
            .lookup_user_by_id(source.owner_user_id)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed looking up source owner {}: {e}",
                    source.owner_user_id
                )
            })?;
        let owner_username = owner_user
            .as_ref()
            .map(|u| u.username.as_str().to_string())
            .unwrap_or_else(|| source.owner_user_id.to_string());

        let res = match owner_user {
            Some(ref u) => {
                self.sync_source_inner(&caller, source, &u.username, shutdown)
                    .await
            }
            None => Err(anyhow::anyhow!(
                "source {:?} owner {} is disabled or not registered",
                source.name,
                source.owner_user_id
            )),
        };

        match res {
            Ok((outcome, completed)) => {
                if completed {
                    record_sync_success(&self.pools, &caller, source, outcome.imported_documents)
                        .await?;
                }
                self.record_audit(
                    &caller,
                    owner_username.as_str(),
                    source.id,
                    SourceAuditAction::SourceSynced,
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
                self.invalidate_feed_cache(source.owner_user_id);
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
                if let Err(error) = record_sync_error(&self.pools, &caller, source, &full_err).await
                {
                    tracing::warn!(%error, "could not record sync failure");
                }
                let bounded_err: String = full_err.chars().take(200).collect();
                self.record_audit(
                    &caller,
                    owner_username.as_str(),
                    source.id,
                    SourceAuditAction::SourceSyncFailed,
                    audit,
                    serde_json::json!({ "error": bounded_err }),
                )
                .await;
                Err(err)
            }
        }
    }

    async fn sync_source_inner(
        &self,
        caller: &Caller,
        source: &SourceRecord,
        owner_username: &Username,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(SyncOutcome, bool)> {
        let plugin = self.plugin(source.kind)?;
        let Some(finder) = plugin.finds_new() else {
            return Err(anyhow::anyhow!(
                "source {:?} ({}) operates on-demand and does not support background IMAP sync",
                source.name,
                source.kind.as_str()
            ));
        };

        let login = source.open_login(self.pools.keys())?;
        let connection = self.connection(source, &login);

        let mut outcome = SyncOutcome {
            source_id: source.id,
            source_name: source.name.clone(),
            owner_user_id: source.owner_user_id,
            owner_role: owner_username.clone(),
            fetched_messages: 0,
            imported_documents: 0,
            attached_files: 0,
            skipped_filtered: 0,
            skipped_oversized: 0,
        };

        let mut interrupted = false;
        for part in &source.settings.parts {
            if shutdown.is_some_and(|s| *s.borrow()) {
                tracing::info!(
                    source_id = %source.id,
                    folder = %part,
                    "stopping email source sync early between folders due to shutdown"
                );
                interrupted = true;
                break;
            }

            let mut place = get_place(&self.pools, caller, source.id, part)
                .await
                .map_err(|e| anyhow::anyhow!("failed reading cursor for folder {part:?}: {e}"))?;
            let news = finder.find_new(&connection, part, place.as_ref()).await?;

            outcome.skipped_oversized = outcome
                .skipped_oversized
                .saturating_add(news.skipped_oversized);

            for item in news.items {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    tracing::info!(
                        source_id = %source.id,
                        item = %item.name,
                        "stopping email source sync early mid-folder due to shutdown"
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
                                source,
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

                self.move_to(caller, source, part, &mut place, item.place)
                    .await?;
            }

            if interrupted {
                break;
            }

            self.move_to(caller, source, part, &mut place, news.place)
                .await?;
        }

        tracing::info!(
            source_id = %outcome.source_id,
            owner_role = %outcome.owner_role,
            fetched = outcome.fetched_messages,
            imported = outcome.imported_documents,
            attached_files = outcome.attached_files,
            skipped_filtered = outcome.skipped_filtered,
            skipped_oversized = outcome.skipped_oversized,
            interrupted,
            "completed email source sync"
        );

        Ok((outcome, !interrupted))
    }

    async fn move_to(
        &self,
        caller: &Caller,
        source: &SourceRecord,
        part: &SyncPart,
        place: &mut Option<Value>,
        next: Value,
    ) -> Result<()> {
        if place.as_ref() != Some(&next) {
            save_place(&self.pools, caller, source, part, place.as_ref(), &next)
                .await
                .context("failed updating IMAP cursor")?;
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
        source: &SourceRecord,
        owner_username: &Username,
        part: &SyncPart,
        place: Option<&Value>,
        mut draft: Draft<'_>,
    ) -> Result<Option<u32>> {
        let space =
            SpaceName::try_new(owner_username.as_str()).map_err(|err| anyhow::anyhow!(err))?;
        let reason = format!("Synced email from {} ({part})", source.name);

        let mut saved_keys = std::mem::take(&mut draft.saved_keys);
        if draft.in_conversations {
            saved_keys = self
                .with_conversations(source.owner_user_id, source.id, saved_keys)
                .await
                .context("failed looking for the conversation of an email")?;
        }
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
            .stage(caller, draft, UploadTarget::NewDocument, can_add_files)
            .await
            .map_err(|e| anyhow::anyhow!("failed writing attachment blob: {e}"))?;
        let external_key = staged.external_key.clone();

        let source_id = source.id;
        let revision = source.updated_at;
        let part = part.as_str().to_owned();
        let place = place.cloned();
        let keys = self.pools.keys().clone();
        let files = self
            .pools
            .with_write_tx(&caller.with_reason(reason), move |tx| {
                Box::pin(async move {
                    let current: bool =
                        sqlx::query_scalar("SELECT context.lock_sync_source($1,$2,$3,$4)")
                            .bind(source_id.as_uuid())
                            .bind(revision.to_sqlx())
                            .bind(part)
                            .bind(place)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(from_sqlx)?;
                    if !current {
                        return Err(ServiceError::Conflict(
                            "Mailbox changed during sync.".into(),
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

        if let Some(files) = files {
            self.wake_after_import(files > 0);
            self.clear_dismissed_triage_keys(caller, source.id, &[external_key], label)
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
    fn background_sync_has_only_document_file_and_source_access() -> Result<()> {
        let scopes = background_sync_scopes()?;
        assert!(scopes.is_background());
        assert!(!scopes.is_console_full());
        assert!(!scopes.has(AuthScope::SharingWrite));
        [
            AuthScope::ContextRead,
            AuthScope::ContextWrite,
            AuthScope::VaultRead,
            AuthScope::VaultWrite,
            AuthScope::SourcesRead,
            AuthScope::SourcesWrite,
        ]
        .into_iter()
        .for_each(|grant| {
            assert!(scopes.has(grant), "missing {grant:?}");
        });
        Ok(())
    }
}
