use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff_sqlx::ToSqlx;
use myctx_caller::{AuthUser, Caller, ServiceError};
use myctx_db::from_sqlx;
use myctx_db::tx::UserTx;
use myctx_plugin_api::{Draft, FIND_NEW_TIMEOUT, FindsNew, Found};
use myctx_records::imports::{add_import, may_add_files};
use myctx_records::quotas::UploadTarget;
use myctx_types::{
    AuthScope, EffectiveScopes, PluginUuid, RecordPrefix, SpaceName, SyncMode, SyncPart, UserId,
    Username,
};
use serde_json::Value;
use tokio::sync::watch;

use super::import::add_file_contents;
use super::locks::{InFlightGuard, PgAdvisoryLockGuard};
use super::types::{SyncAuditContext, SyncOutcome};
use super::{PluginSyncEngine, SYNC_ACTOR};
use crate::store::{
    PluginAuditAction, PluginAuditActor, PluginRecord, SyncTarget, get_place, get_user_plugin,
    list_plugins_to_sync, record_sync_error, record_sync_success, save_place,
};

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

/// Nothing was synced. The text is our own, unlike that of a sync that failed.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
struct NotStarted(ServiceError);

fn already_syncing(plugin: &PluginRecord) -> anyhow::Error {
    NotStarted(ServiceError::LimitReached(format!(
        "{:?} is syncing already. Try again when it is done.",
        plugin.name
    )))
    .into()
}

/// A sync acts for the owner of the plugin, whoever started it.
#[expect(clippy::disallowed_methods, reason = "a sync acts for the owner")]
fn sync_caller(owner: UserId) -> Result<Caller> {
    Ok(Caller::new(owner, background_sync_scopes()?, SYNC_ACTOR))
}

impl PluginSyncEngine {
    /// The server's login cannot read plugins, so each one is loaded as its owner. One that cannot
    /// be loaded does not hold up the others. Also returns how many those were.
    async fn load_plugins(
        &self,
        targets: impl IntoIterator<Item = SyncTarget>,
        keep: impl Fn(&SyncTarget, &PluginRecord) -> bool,
    ) -> Result<(Vec<PluginRecord>, usize)> {
        let mut plugins = Vec::new();
        let mut failed = 0;
        for target in targets {
            let caller = sync_caller(target.owner_user_id)?;
            match get_user_plugin(&self.connections, &caller, target.plugin_id).await {
                Ok(plugin) => plugins.extend(plugin.filter(|s| keep(&target, s))),
                Err(error) => {
                    failed += 1;
                    tracing::error!(plugin_id = %target.plugin_id, %error, "skipping a plugin that could not be loaded");
                }
            }
        }
        Ok((plugins, failed))
    }

    /// Background polling loop spawned by `myctx worker` when plugins are on.
    pub async fn run_background_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let tick = self.options.poll_tick;
        tracing::info!(
            poll_tick_secs = tick.as_secs(),
            "email plugins background sync loop started"
        );

        loop {
            if *shutdown.borrow() {
                break;
            }

            if let Err(err) = self.sync_due_plugins_with_shutdown(Some(&shutdown)).await {
                tracing::warn!(error = %format!("{err:#}"), "background email plugins sweep encountered an error");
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

        tracing::info!("email plugins background sync loop stopped");
    }

    /// Sync all enabled plugins whose `poll_interval_secs` has elapsed.
    pub async fn sync_due_plugins(&self) -> Result<Vec<SyncOutcome>> {
        self.sync_due_plugins_with_shutdown(None).await
    }

    async fn sync_due_plugins_with_shutdown(
        &self,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<Vec<SyncOutcome>> {
        let targets = list_plugins_to_sync(&self.pools)
            .await
            .context("failed listing due email plugins")?;
        // A plugin that changed since it was listed may no longer be due.
        let (due, _failed) = self
            .load_plugins(
                targets.into_iter().filter(|t| t.due),
                SyncTarget::is_current,
            )
            .await?;

        // Run due plugin syncs with bounded concurrency and a per-plugin wall-clock deadline
        // so one slow/tarpit IMAP server cannot starve other users.
        use futures_util::StreamExt as _;
        // Longer than a plugin has for one part, so what it found until its own deadline still gets saved.
        const PER_PLUGIN_DEADLINE: Duration = Duration::from_secs(FIND_NEW_TIMEOUT.as_secs() + 120);
        const MAX_CONCURRENT_SCHEDULED_SYNCS: usize = 4;

        let results: Vec<Option<SyncOutcome>> = futures_util::stream::iter(due)
            .map(|plugin| async move {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    return None;
                }
                let res = tokio::time::timeout(
                    PER_PLUGIN_DEADLINE,
                    self.sync_plugin_record_with_shutdown(
                        &plugin,
                        shutdown,
                        SyncAuditContext {
                            actor: PluginAuditActor::Scheduler,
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
                            plugin_id = %plugin.id,
                            owner_user_id = %plugin.owner_user_id,
                            error = %format!("{err:#}"),
                            "scheduled email plugin sync failed"
                        );
                        None
                    }
                    Err(_) => {
                        tracing::warn!(
                            plugin_id = %plugin.id,
                            owner_user_id = %plugin.owner_user_id,
                            deadline_secs = PER_PLUGIN_DEADLINE.as_secs(),
                            "scheduled email plugin sync timed out"
                        );
                        // The dropped future never reached its own error arm.
                        let recorded = async {
                            let caller = sync_caller(plugin.owner_user_id)?;
                            let message = "sync exceeded the per-plugin deadline";
                            record_sync_error(&self.pools, &caller, &plugin, message).await?;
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

    /// Sync all enabled plugins that find new items (used by `myctx sync-plugins`). Also returns how many could not be
    /// loaded.
    pub async fn sync_all_enabled(
        &self,
        owner_filter: Option<UserId>,
    ) -> Result<(Vec<(PluginRecord, Result<SyncOutcome>)>, usize)> {
        let targets = list_plugins_to_sync(&self.pools)
            .await
            .context("failed listing enabled email plugins")?;
        let (plugins, failed) = self
            .load_plugins(
                targets
                    .into_iter()
                    .filter(|t| owner_filter.is_none_or(|owner| t.owner_user_id == owner)),
                |_, plugin| plugin.enabled && self.can_sync(plugin.kind),
            )
            .await?;

        let mut results = Vec::with_capacity(plugins.len());
        for plugin in plugins {
            let outcome = self.sync_plugin_record(&plugin).await;
            results.push((plugin, outcome));
        }
        Ok((results, failed))
    }

    /// Sync a specific plugin by ID (must belong to an enabled `mcp.users` entry).
    pub async fn sync_plugin_by_id(&self, plugin_id: PluginUuid) -> Result<SyncOutcome> {
        let targets = list_plugins_to_sync(&self.pools)
            .await
            .with_context(|| format!("failed finding plugin {plugin_id}"))?;
        let target = targets
            .into_iter()
            .find(|t| t.plugin_id == plugin_id)
            .with_context(|| format!("plugin {plugin_id} not found or owner is disabled"))?;
        let caller = sync_caller(target.owner_user_id)?;
        let plugin = get_user_plugin(&self.connections, &caller, plugin_id)
            .await
            .with_context(|| format!("failed loading plugin {plugin_id}"))?
            .with_context(|| {
                format!("plugin {plugin_id} is gone, or only the console can use it")
            })?;
        self.sync_plugin_record(&plugin).await
    }

    /// Execute an incremental sync for one `PluginRecord` with in-process & cross-process single-flight protection.
    pub async fn sync_plugin_record(&self, plugin: &PluginRecord) -> Result<SyncOutcome> {
        self.sync_plugin_record_with_audit(
            plugin,
            SyncAuditContext {
                actor: PluginAuditActor::Cli,
                auth_key_id: None,
                session_jti: None,
            },
        )
        .await
    }

    /// Execute an incremental sync with explicit caller attribution for `ingest.audit_log`.
    pub async fn sync_plugin_record_with_audit(
        &self,
        plugin: &PluginRecord,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome> {
        self.sync_plugin_record_with_shutdown(plugin, None, audit)
            .await?
            .ok_or_else(|| {
                NotStarted(ServiceError::NotFound(
                    "Plugin is disabled or no longer available.".into(),
                ))
                .into()
            })
    }

    /// The sync that a person or their assistant asks for. Only `PluginFailed` can repeat an answer of the other system.
    pub async fn sync_now(
        &self,
        auth: &AuthUser,
        plugin: &PluginRecord,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome, ServiceError> {
        self.check_may_sync(auth, self.sync_adds_files(plugin.kind, &plugin.settings))
            .await?;
        self.sync_plugin_record_with_audit(plugin, audit)
            .await
            .map_err(|err| match err.downcast() {
                Ok(NotStarted(refusal)) => refusal,
                Err(err) if matches!(err.downcast_ref(), Some(ServiceError::Conflict(_))) => {
                    ServiceError::Conflict("The plugin changed during the sync. Try again.".into())
                }
                Err(err) => {
                    tracing::warn!(plugin_id = %plugin.id, error = %format!("{err:#}"), "sync failed");
                    ServiceError::PluginFailed(err.to_string())
                }
            })
    }

    /// Refuse a sync that a person or their assistant asks for, if this plugin does not sync now.
    pub fn check_syncs(&self, plugin: &PluginRecord) -> Result<(), ServiceError> {
        let name = &plugin.name;
        let why = if !self.can_sync(plugin.kind) {
            format!("{name:?} never syncs.")
        } else if !plugin.enabled {
            format!("{name:?} is paused. Resume it first.")
        } else if plugin.settings.sync_mode == SyncMode::Manual {
            format!(
                "{name:?} does not sync by itself. A person can turn that on in Settings. Single items can still be imported."
            )
        } else {
            return Ok(());
        };
        Err(ServiceError::Invalid(why))
    }

    async fn sync_plugin_record_with_shutdown(
        &self,
        plugin: &PluginRecord,
        shutdown: Option<&watch::Receiver<bool>>,
        audit: SyncAuditContext<'_>,
    ) -> Result<Option<SyncOutcome>> {
        let scheduled = audit.actor == PluginAuditActor::Scheduler;
        let Some(_in_flight_guard) = InFlightGuard::try_acquire(&self.in_flight, plugin.id) else {
            if scheduled {
                return Ok(None);
            }
            return Err(already_syncing(plugin));
        };
        let Some(pg_lock) = PgAdvisoryLockGuard::try_acquire(&self.pools, plugin.id).await? else {
            if scheduled {
                return Ok(None);
            }
            return Err(already_syncing(plugin));
        };
        let result = self.sync_locked(plugin, shutdown, audit).await;
        pg_lock.release().await;
        result
    }

    async fn sync_locked(
        &self,
        listed: &PluginRecord,
        shutdown: Option<&watch::Receiver<bool>>,
        audit: SyncAuditContext<'_>,
    ) -> Result<Option<SyncOutcome>> {
        // A queued request can wait behind a sync or a configuration edit.
        // Scheduled work must still be the due revision. An explicit request
        // can use the latest settings. After an ownership change the row rules hide the plugin.
        let caller = sync_caller(listed.owner_user_id)?;
        let Some(current) = get_user_plugin(&self.connections, &caller, listed.id).await? else {
            return Ok(None);
        };
        if matches!(
            audit.actor,
            PluginAuditActor::McpClient(_) | PluginAuditActor::Ui
        ) {
            self.check_syncs(&current).map_err(NotStarted)?;
        }
        let changed = current.updated_at != listed.updated_at;
        if !current.enabled || audit.actor == PluginAuditActor::Scheduler && changed {
            return Ok(None);
        }
        let plugin = &current;
        let Some(finder) = self.system(plugin.kind)?.finds_new() else {
            return Err(anyhow::anyhow!(
                "plugin {:?} ({}) finds nothing on its own, so it has no sync",
                plugin.name,
                plugin.kind.as_str()
            ));
        };
        let owner_user = self
            .pools
            .lookup_user_by_id(plugin.owner_user_id)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed looking up plugin owner {}: {e}",
                    plugin.owner_user_id
                )
            })?;
        let owner_username = owner_user
            .as_ref()
            .map(|u| u.username.as_str().to_string())
            .unwrap_or_else(|| plugin.owner_user_id.to_string());

        let res = match owner_user {
            Some(ref u) => {
                self.sync_plugin_inner(&caller, plugin, finder, &u.username, shutdown)
                    .await
            }
            None => Err(anyhow::anyhow!(
                "plugin {:?} owner {} is disabled or not registered",
                plugin.name,
                plugin.owner_user_id
            )),
        };

        match res {
            Ok((outcome, completed)) => {
                if completed {
                    record_sync_success(&self.pools, &caller, plugin, outcome.imported_documents)
                        .await?;
                }
                self.record_audit(
                    &caller,
                    owner_username.as_str(),
                    plugin.id,
                    PluginAuditAction::PluginSynced,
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
                self.invalidate_feed_cache(plugin.owner_user_id);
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
                if let Err(error) = record_sync_error(&self.pools, &caller, plugin, &full_err).await
                {
                    tracing::warn!(%error, "could not record sync failure");
                }
                let bounded_err: String = full_err.chars().take(200).collect();
                self.record_audit(
                    &caller,
                    owner_username.as_str(),
                    plugin.id,
                    PluginAuditAction::PluginSyncFailed,
                    audit,
                    serde_json::json!({ "error": bounded_err }),
                )
                .await;
                Err(err)
            }
        }
    }

    async fn sync_plugin_inner(
        &self,
        caller: &Caller,
        plugin: &PluginRecord,
        finder: &dyn FindsNew,
        owner_username: &Username,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(SyncOutcome, bool)> {
        let login = plugin.open_login(self.pools.keys())?;
        let connection = self.connection(plugin, &login);

        let mut outcome = SyncOutcome {
            plugin_id: plugin.id,
            plugin_name: plugin.name.clone(),
            owner_user_id: plugin.owner_user_id,
            owner_role: owner_username.clone(),
            fetched_messages: 0,
            imported_documents: 0,
            attached_files: 0,
            skipped_filtered: 0,
            skipped_oversized: 0,
        };

        let mut interrupted = false;
        for part in &plugin.settings.parts {
            if shutdown.is_some_and(|s| *s.borrow()) {
                tracing::info!(
                    plugin_id = %plugin.id,
                    folder = %part,
                    "stopping email plugin sync early between folders due to shutdown"
                );
                interrupted = true;
                break;
            }

            let mut place = get_place(&self.pools, caller, plugin.id, part)
                .await
                .map_err(|e| anyhow::anyhow!("failed reading cursor for folder {part:?}: {e}"))?;
            let news = finder.find_new(&connection, part, place.as_ref()).await?;

            outcome.skipped_oversized = outcome
                .skipped_oversized
                .saturating_add(news.skipped_oversized);

            for item in news.items {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    tracing::info!(
                        plugin_id = %plugin.id,
                        item = %item.name,
                        "stopping email plugin sync early mid-folder due to shutdown"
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
                                plugin,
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

                self.move_to(caller, plugin, part, &mut place, item.place)
                    .await?;
            }

            if interrupted {
                break;
            }

            self.move_to(caller, plugin, part, &mut place, news.place)
                .await?;
        }

        tracing::info!(
            plugin_id = %outcome.plugin_id,
            owner_role = %outcome.owner_role,
            fetched = outcome.fetched_messages,
            imported = outcome.imported_documents,
            attached_files = outcome.attached_files,
            skipped_filtered = outcome.skipped_filtered,
            skipped_oversized = outcome.skipped_oversized,
            interrupted,
            "completed email plugin sync"
        );

        Ok((outcome, !interrupted))
    }

    async fn move_to(
        &self,
        caller: &Caller,
        plugin: &PluginRecord,
        part: &SyncPart,
        place: &mut Option<Value>,
        next: Value,
    ) -> Result<()> {
        if place.as_ref() != Some(&next) {
            save_place(&self.pools, caller, plugin, part, place.as_ref(), &next)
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
        plugin: &PluginRecord,
        owner_username: &Username,
        part: &SyncPart,
        place: Option<&Value>,
        mut draft: Draft<'_>,
    ) -> Result<Option<u32>> {
        let space =
            SpaceName::try_new(owner_username.as_str()).map_err(|err| anyhow::anyhow!(err))?;
        let reason = format!("Synced {} from {} ({part})", draft.label, plugin.name);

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
                plugin.kind,
                draft,
                UploadTarget::NewDocument,
                can_add_files,
            )
            .await
            .map_err(|e| anyhow::anyhow!("failed writing attachment blob: {e}"))?;
        let external_key = staged.external_key.clone();

        let plugin_id = plugin.id;
        let revision = plugin.updated_at;
        let part = part.as_str().to_owned();
        let place = place.cloned();
        let keys = self.pools.keys().clone();
        let files = self
            .pools
            .with_write_tx(&caller.with_reason(reason), move |tx| {
                Box::pin(async move {
                    let current: bool =
                        sqlx::query_scalar("SELECT context.lock_sync_plugin($1,$2,$3,$4)")
                            .bind(plugin_id.as_uuid())
                            .bind(revision.to_sqlx())
                            .bind(part)
                            .bind(place)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(from_sqlx)?;
                    if !current {
                        return Err(ServiceError::Conflict(
                            "The plugin changed during sync.".into(),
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
            self.clear_dismissed_triage_keys(caller, plugin.id, &[external_key], label)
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
