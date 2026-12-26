#![expect(
    clippy::disallowed_methods,
    reason = "the sync lock is a session lock and reads no tables"
)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff_sqlx::ToSqlx;
use myctx_core::RowEntityUuid;
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_types::{
    AuthScope, DocumentUuid, EffectiveScopes, ExternalKey, ImapFolder, SourceUuid, UserId, Username,
};
use tokio::sync::watch;

use super::import::{
    StagedAttachment, check_vault_files_insert_privilege_in_tx, insert_staged_attachments_in_tx,
    stage_attachments_for_import,
};
use super::locks::{InFlightGuard, PgAdvisoryLockGuard};
use super::types::{SyncAuditContext, SyncOutcome};
use super::{SourceSyncEngine, SyncActor};
use crate::email::{EmailSource, PreparedEmailDocument, parse_rfc5322, prepare_email_document};
use crate::store::{
    ImapCursor, SourceAuditAction, SourceAuditActor, SourceConfig, SourceRecord, SyncTarget,
    advance_imap_cursor, get_imap_cursor, get_user_source, list_sources_to_sync, record_sync_error,
    record_sync_success,
};

/// Explicit least-privilege scopes used by background auto-sync (`email-sync`):
/// reads/writes context documents, attaches vault files, and tracks source state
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

enum EmailPreflight {
    AlreadyExists,
    ReadyToInsert { can_access_vault: bool },
}

struct UpsertEmailResult {
    inserted: bool,
    attached_files: u32,
}

impl SourceSyncEngine {
    /// A sync acts for the owner of the source, whoever started it.
    fn sync_ctx(&self, owner: UserId) -> Result<TxContext> {
        Ok(TxContext::read_write(
            owner,
            background_sync_scopes()?,
            "email-sync".to_string(),
            None,
            self.pools.default_statement_timeout(),
        ))
    }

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
            let ctx = self.sync_ctx(target.owner_user_id)?;
            match get_user_source(&self.pools, &ctx, target.source_id).await {
                Ok(source) => sources.extend(source.filter(|s| keep(&target, s))),
                Err(error) => {
                    failed += 1;
                    tracing::error!(source_id = %target.source_id, %error, "skipping a source that could not be loaded");
                }
            }
        }
        Ok((sources, failed))
    }

    /// Background polling loop spawned by `myctx serve` when `sources.enabled = true`.
    pub async fn run_background_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let tick = self.config.sources.poll_tick;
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
        // Longer than one IMAP session, so a folder pass that runs to its own deadline still gets
        // its partial result committed.
        const PER_SOURCE_DEADLINE: Duration =
            Duration::from_secs(crate::imap::IMAP_SESSION_TIMEOUT.as_secs() + 120);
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
                            let ctx = self.sync_ctx(source.owner_user_id)?;
                            let message = "sync exceeded the per-source deadline";
                            record_sync_error(&self.pools, &ctx, &source, message).await?;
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
        let ctx = self.sync_ctx(target.owner_user_id)?;
        let source = get_user_source(&self.pools, &ctx, source_id)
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
        let Some(pg_lock) =
            PgAdvisoryLockGuard::try_acquire(self.pools.main_pool(), source.id).await?
        else {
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
        let ctx = self.sync_ctx(listed.owner_user_id)?;
        let Some(current) = get_user_source(&self.pools, &ctx, listed.id)
            .await?
            .filter(|s| s.enabled)
        else {
            return Ok(None);
        };
        if audit.actor == SourceAuditActor::Scheduler && current.updated_at != listed.updated_at {
            return Ok(None);
        }
        if matches!(audit.actor, SourceAuditActor::McpClient(_))
            && current.config.sync_mode() == crate::store::SyncMode::Manual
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
                self.sync_source_inner(&ctx, source, &u.username, shutdown)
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
                    record_sync_success(&self.pools, &ctx, source, outcome.imported_documents)
                        .await?;
                }
                self.record_audit(
                    &ctx,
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
            Err(err) if matches!(err.downcast_ref::<AppError>(), Some(AppError::Conflict(_))) => {
                Err(err)
            }
            Err(err) => {
                let full_err = format!("{err:#}");
                if let Err(error) = record_sync_error(&self.pools, &ctx, source, &full_err).await {
                    tracing::warn!(%error, "could not record sync failure");
                }
                let bounded_err: String = full_err.chars().take(200).collect();
                self.record_audit(
                    &ctx,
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
        ctx: &TxContext,
        source: &SourceRecord,
        owner_username: &Username,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(SyncOutcome, bool)> {
        let SourceConfig::Imap(imap_cfg) = &source.config else {
            return Err(anyhow::anyhow!(
                "source {:?} ({}) operates on-demand and does not support background IMAP sync",
                source.name,
                source.kind.as_str()
            ));
        };

        let binding = source.endpoint_binding().ok_or_else(|| {
            anyhow::anyhow!("missing IMAP endpoint binding for source {:?}", source.name)
        })?;
        let creds = self.cipher.decrypt_for_endpoint(
            &binding,
            source.key_version,
            &source.credentials_enc,
            &source.credentials_nonce,
        )?;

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

        let max_attachment_bytes = self.max_attachment_bytes();

        let mut interrupted = false;
        for folder in &imap_cfg.folders {
            if shutdown.is_some_and(|s| *s.borrow()) {
                tracing::info!(
                    source_id = %source.id,
                    folder = %folder,
                    "stopping email source sync early between folders due to shutdown"
                );
                interrupted = true;
                break;
            }

            let mut cursor = get_imap_cursor(&self.pools, ctx, source.id, folder)
                .await
                .map_err(|e| anyhow::anyhow!("failed reading cursor for folder {folder:?}: {e}"))?;

            let fetched = self
                .transport
                .fetch_folder(
                    imap_cfg,
                    &creds,
                    folder,
                    cursor.as_ref(),
                    self.config.sources.max_message_bytes,
                    &self.config.sources.allowed_private_hosts,
                )
                .await
                .with_context(|| format!("IMAP fetch failed for folder {folder:?}"))?;

            outcome.skipped_oversized = outcome
                .skipped_oversized
                .saturating_add(fetched.skipped_oversized);

            let mut last_committed_uid = cursor
                .as_ref()
                .filter(|c| c.uidvalidity == fetched.uidvalidity && fetched.uidvalidity.is_some())
                .and_then(|c| c.last_uid);

            for msg in fetched.messages {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    tracing::info!(
                        source_id = %source.id,
                        folder = %folder,
                        uid = %msg.uid,
                        "stopping email source sync early mid-folder due to shutdown"
                    );
                    interrupted = true;
                    break;
                }

                outcome.fetched_messages = outcome.fetched_messages.saturating_add(1);

                let raw_bytes = msg.raw_rfc822;
                let raw_len = raw_bytes.len();
                let save_attachments = imap_cfg.save_attachments;
                let parsed = tokio::task::spawn_blocking(move || {
                    parse_rfc5322(&raw_bytes, save_attachments, max_attachment_bytes)
                })
                .await
                .context("email parser task failed")?;

                if let Some(parsed) = parsed {
                    if let Some(prepared) = prepare_email_document(
                        EmailSource {
                            id: source.id,
                            name: &source.name,
                            account_username: &creds.username,
                        },
                        folder,
                        imap_cfg,
                        parsed,
                    )? {
                        let upsert = self
                            .upsert_email_document(
                                ctx,
                                source,
                                owner_username,
                                folder,
                                cursor.as_ref(),
                                prepared,
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "failed saving email UID {} from folder {:?}",
                                    msg.uid,
                                    folder.as_str()
                                )
                            })?;
                        if upsert.inserted {
                            outcome.imported_documents =
                                outcome.imported_documents.saturating_add(1);
                        }
                        outcome.attached_files =
                            outcome.attached_files.saturating_add(upsert.attached_files);
                    } else {
                        outcome.skipped_filtered = outcome.skipped_filtered.saturating_add(1);
                    }
                } else {
                    tracing::warn!(
                        source_id = %source.id,
                        owner_user_id = %source.owner_user_id,
                        folder = %folder,
                        uid = %msg.uid,
                        bytes = raw_len,
                        "skipping unparseable RFC 5322 email message"
                    );
                }

                last_committed_uid = last_committed_uid.max(Some(msg.uid));
                cursor = Some(
                    advance_imap_cursor(
                        &self.pools,
                        ctx,
                        source,
                        folder,
                        cursor.as_ref(),
                        fetched.uidvalidity,
                        last_committed_uid,
                    )
                    .await
                    .context("failed updating IMAP cursor")?,
                );
            }

            if interrupted {
                break;
            }

            let validity_changed = cursor
                .as_ref()
                .is_none_or(|c| c.uidvalidity != fetched.uidvalidity);
            if fetched.highest_seen_uid > last_committed_uid || validity_changed {
                advance_imap_cursor(
                    &self.pools,
                    ctx,
                    source,
                    folder,
                    cursor.as_ref(),
                    fetched.uidvalidity,
                    fetched.highest_seen_uid.max(last_committed_uid),
                )
                .await
                .context("failed updating IMAP cursor")?;
            }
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

    /// Idempotently insert one prepared email AND its safe attachments into the owner's userspace
    /// (`space = owner_username`) under `myctx.user_id = source.owner_user_id` in a single atomic DB transaction.
    ///
    /// - Read-only preflight checks whether `(space, external_key)` already exists (active or
    ///   soft-archived) and verifies `vault` schema privilege BEFORE writing any blobs to `blob_dir`.
    /// - Blobs are fsynced to `blob_dir` before opening the write transaction.
    /// - `context.documents` + all `vault.files` rows commit together in ONE transaction (closing both
    ///   spoofed `Message-ID` attachment poisoning AND mid-sync crash attachment loss).
    async fn upsert_email_document(
        &self,
        ctx: &TxContext,
        source: &SourceRecord,
        owner_username: &Username,
        folder: &ImapFolder,
        cursor: Option<&ImapCursor>,
        mut document: PreparedEmailDocument,
    ) -> Result<UpsertEmailResult> {
        let target_space = owner_username.as_str().to_string();
        let reason = format!("Synced email from {} ({folder})", source.name);
        let has_attachments = !document.attachments.is_empty();

        let sync_scopes = background_sync_scopes()?;
        let preflight_ctx = TxContext::read_only(
            source.owner_user_id,
            sync_scopes.clone(),
            "email-sync".to_string(),
            self.pools.default_statement_timeout(),
        );
        let preflight_space = target_space.clone();
        let preflight_key = document.external_key.clone();
        let preflight = self
            .pools
            .with_user_tx(&preflight_ctx, move |tx| {
                Box::pin(async move {
                    let exists: bool = sqlx::query_scalar(
                        "SELECT EXISTS (
                           SELECT 1
                           FROM context.documents
                           WHERE space = $1 AND external_key = $2
                         )",
                    )
                    .bind(&preflight_space)
                    .bind(preflight_key.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if exists {
                        return Ok(EmailPreflight::AlreadyExists);
                    }

                    let can_access_vault = if has_attachments {
                        check_vault_files_insert_privilege_in_tx(tx).await?
                    } else {
                        false
                    };

                    Ok(EmailPreflight::ReadyToInsert { can_access_vault })
                })
            })
            .await
            .map_err(|e| anyhow::anyhow!("database email preflight failed: {e}"))?;

        let can_access_vault = match preflight {
            EmailPreflight::AlreadyExists => {
                return Ok(UpsertEmailResult {
                    inserted: false,
                    attached_files: 0,
                });
            }
            EmailPreflight::ReadyToInsert { can_access_vault } => can_access_vault,
        };

        // Stage attachments only AFTER verifying `can_access_vault == true` and confirming
        // the email is new so restricted roles (e.g. `kid1`) and duplicate messages never create
        // orphan blobs in `blob_dir`.
        let (staged, has_inline_bytea, write_lock) = stage_attachments_for_import(
            self,
            &preflight_ctx,
            &mut document,
            myctx_core::db::UploadTarget::NewDocument,
            can_access_vault,
        )
        .await
        .map_err(|e| anyhow::anyhow!("failed writing attachment blob: {e}"))?;

        let triage_clear_key = document.external_key.clone();
        let payload = AtomicEmailInsert {
            target_space,
            title: document.title,
            body: document.body,
            tags: document.tags,
            starts_on: document.starts_on,
            external_key: document.external_key,
            attachments: staged,
        };

        let source_id = source.id;
        let revision = source.updated_at;
        let folder = folder.as_str().to_owned();
        let previous = cursor.map(|c| {
            (
                c.uidvalidity.map_or(0i64, i64::from),
                c.last_uid.map_or(0i64, i64::from),
            )
        });
        let outcome = self
            .run_write_tx(
                SyncActor::Scheduler {
                    owner: source.owner_user_id,
                    scopes: sync_scopes,
                },
                reason,
                has_inline_bytea,
                move |tx| {
                    Box::pin(async move {
                        let current: bool =
                            sqlx::query_scalar("SELECT context.lock_sync_source($1,$2,$3,$4,$5)")
                                .bind(source_id.as_uuid())
                                .bind(revision.to_sqlx())
                                .bind(folder)
                                .bind(previous.map(|p| p.0))
                                .bind(previous.map(|p| p.1))
                                .fetch_one(&mut **tx)
                                .await?;
                        if !current {
                            return Err(AppError::Conflict("Mailbox changed during sync.".into()));
                        }
                        insert_email_and_attachments_in_tx(tx, payload).await
                    })
                },
            )
            .await
            .context("database atomic email upsert failed")?;
        drop(write_lock);

        if outcome.inserted {
            self.wake_after_import(outcome.attached_files > 0);
            self.clear_dismissed_triage_keys(
                ctx,
                source.id,
                std::slice::from_ref(&triage_clear_key),
                "failed auto-clearing dismissed triage row after background email sync",
            )
            .await;
        }
        Ok(outcome)
    }
}

struct AtomicEmailInsert {
    target_space: String,
    title: String,
    body: String,
    tags: Vec<String>,
    starts_on: Option<jiff::Timestamp>,
    external_key: ExternalKey,
    attachments: Vec<StagedAttachment>,
}

async fn insert_email_and_attachments_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: AtomicEmailInsert,
) -> Result<UpsertEmailResult, AppError> {
    // Re-check archived rows inside the write tx in case a document was archived concurrently.
    let archived_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1
           FROM context.documents
           WHERE space = $1 AND external_key = $2 AND archived_at IS NOT NULL
         )",
    )
    .bind(&payload.target_space)
    .bind(payload.external_key.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if archived_exists {
        return Ok(UpsertEmailResult {
            inserted: false,
            attached_files: 0,
        });
    }

    let inserted_row = sqlx::query(
        "INSERT INTO context.documents (space, title, body, tags, starts_on, external_key)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (space, external_key)
           WHERE external_key IS NOT NULL AND archived_at IS NULL
         DO NOTHING
         RETURNING id",
    )
    .bind(&payload.target_space)
    .bind(&payload.title)
    .bind(&payload.body)
    .bind(&payload.tags)
    .bind(payload.starts_on.map(ToSqlx::to_sqlx))
    .bind(payload.external_key.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(row) = inserted_row else {
        // Concurrent sync already inserted this `(space, external_key)`; skip attachments.
        return Ok(UpsertEmailResult {
            inserted: false,
            attached_files: 0,
        });
    };
    let document_id: DocumentUuid = row.entity_uuid("id")?;
    let attached_files =
        insert_staged_attachments_in_tx(tx, document_id, payload.attachments).await?;

    Ok(UpsertEmailResult {
        inserted: true,
        attached_files,
    })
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
