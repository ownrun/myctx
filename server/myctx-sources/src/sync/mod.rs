mod cache;
mod feed;
mod import;
mod locks;
mod management;
mod paperless;
mod scheduler;
#[cfg(test)]
mod tests;
mod types;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use anyhow::Result;
pub use import::query_source_import_stats;
pub use management::ConnectionTest;
use myctx_blobs::{BlobStore, StoreRegistry};
use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext, TxMode};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::{AuthUser, BoxFuture};
use myctx_types::{DocumentUuid, EffectiveScopes, SourceUuid, UserId};
use tokio::sync::Notify;
pub use types::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest, EmailFeedSourceStatus,
    EmailImportStatus, EmailThreadMember, GetEmailOutcome, ImportEmailOutcome, ImportEmailRequest,
    ImportEmailStatus, ImportEmailThreadOutcome, ImportEmailThreadRequest, ImportLink,
    ImportOptions, ImportPaperlessOutcome, ImportPaperlessRequest, ImportThreadMessageInput,
    MAX_THREAD_IMPORT_MESSAGES, PaperlessPreviewOutcome, PaperlessTriageOutcome, SearchEmailHit,
    SearchEmailsOutcome, SourceImportStats, SourceImportedEmailSummary, SourcesHandle,
    SyncAuditContext, SyncOutcome, ThreadMessages,
};

use self::cache::{
    FEED_CACHE_MAX_GLOBAL, FEED_CACHE_MAX_PER_OWNER, FEED_CACHE_TTL, FeedHeaderCache,
};
use self::import::upsert_document_link_in_tx;
use crate::crypto::{ImapCredentials, PaperlessCredentials, SourceCipher};
use crate::imap::{ImapTransport, LiveImapTransport};
use crate::paperless::{LivePaperlessTransport, PaperlessTransport};
use crate::store::{
    self, AuditEvent, SourceAuditAction, SourceKind, SourceRecord, get_user_source,
    insert_audit_event, undismiss_triage_key,
};

/// Coordinates per-user connector syncing and on-demand feeds/imports (IMAP & Paperless-ngx).
pub struct SourceSyncEngine {
    config: Arc<Config>,
    pools: DbPools,
    blobs: Arc<dyn BlobStore>,
    registry: Option<Arc<StoreRegistry>>,
    cipher: Arc<SourceCipher>,
    transport: Arc<dyn ImapTransport>,
    paperless: Arc<dyn PaperlessTransport>,
    in_flight: Mutex<HashSet<SourceUuid>>,
    feed_cache: Mutex<FeedHeaderCache>,
    wake: Notify,
}

enum SyncActor<'a> {
    User(&'a AuthUser),
    Scheduler {
        owner: UserId,
        scopes: EffectiveScopes,
    },
}

impl SourceSyncEngine {
    fn paperless_credentials(
        &self,
        source: &SourceRecord,
    ) -> Result<PaperlessCredentials, AppError> {
        let binding = source.paperless_endpoint_binding().ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!("missing Paperless endpoint binding"))
        })?;
        self
            .cipher
            .decrypt_paperless_for_endpoint(
                &binding,
                source.key_version,
                &source.credentials_enc,
                &source.credentials_nonce,
            )
            .map_err(|e| {
                tracing::error!(error = %e, source_id = %source.id, "failed decrypting Paperless credentials");
                AppError::Internal(anyhow::anyhow!("Failed decrypting Paperless credentials."))
            })
    }

    fn imap_credentials(&self, source: &SourceRecord) -> Result<ImapCredentials, AppError> {
        let binding = source
            .endpoint_binding()
            .ok_or_else(|| AppError::Internal(anyhow::anyhow!("missing IMAP endpoint binding")))?;
        self
            .cipher
            .decrypt_for_endpoint(
                &binding,
                source.key_version,
                &source.credentials_enc,
                &source.credentials_nonce,
            )
            .map_err(|e| {
                tracing::error!(error = %e, source_id = %source.id, "failed decrypting source credentials");
                AppError::Internal(anyhow::anyhow!("Failed decrypting source credentials."))
            })
    }

    fn wake_after_import(&self, has_files: bool) {
        if has_files {
            self.pools.wake_file_indexing();
        } else {
            self.pools.wake_embeddings();
        }
    }

    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        cipher: Arc<SourceCipher>,
    ) -> Self {
        Self::with_transports(
            config,
            pools,
            blobs,
            cipher,
            Arc::new(LiveImapTransport),
            Arc::new(LivePaperlessTransport),
        )
    }

    pub fn with_transport(
        config: Arc<Config>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        cipher: Arc<SourceCipher>,
        transport: Arc<dyn ImapTransport>,
    ) -> Self {
        Self::with_transports(
            config,
            pools,
            blobs,
            cipher,
            transport,
            Arc::new(LivePaperlessTransport),
        )
    }

    pub fn with_transports(
        config: Arc<Config>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        cipher: Arc<SourceCipher>,
        transport: Arc<dyn ImapTransport>,
        paperless: Arc<dyn PaperlessTransport>,
    ) -> Self {
        Self {
            config,
            pools,
            blobs,
            registry: None,
            cipher,
            transport,
            paperless,
            in_flight: Mutex::new(HashSet::new()),
            feed_cache: Mutex::new(FeedHeaderCache::new(
                FEED_CACHE_TTL,
                FEED_CACHE_MAX_GLOBAL,
                FEED_CACHE_MAX_PER_OWNER,
            )),
            wake: Notify::new(),
        }
    }

    /// Attach a [`StoreRegistry`] so email attachment ingestion acquires and holds the
    /// `LocalEncrypted` shared write lock (`.maintenance.lock`) from `blobs.put` through
    /// PostgreSQL `vault.files` commit (RFC 0008 Section 5.5).
    pub fn with_registry(mut self, registry: Arc<StoreRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Purge all cached raw header entries for `owner_user_id` (called on logout and source changes).
    pub fn invalidate_feed_cache(&self, owner_user_id: UserId) {
        let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.invalidate_owner(owner_user_id);
    }

    pub fn transport(&self) -> &dyn ImapTransport {
        self.transport.as_ref()
    }

    pub fn paperless(&self) -> &dyn PaperlessTransport {
        self.paperless.as_ref()
    }

    pub fn cipher(&self) -> &Arc<SourceCipher> {
        &self.cipher
    }

    pub fn wake_scheduler(&self) {
        self.wake.notify_one();
    }

    fn max_attachment_bytes(&self) -> u64 {
        self.config
            .files
            .max_blob_bytes
            .min(self.config.sources.max_message_bytes as u64)
    }

    fn read_ctx(&self, auth: &AuthUser) -> TxContext {
        TxContext::read_only(
            auth.user_id,
            auth.scopes.clone(),
            auth.actor.clone(),
            self.pools.default_statement_timeout(),
        )
        .with_credential_id(auth.credential_id.clone())
    }

    fn write_ctx(&self, auth: &AuthUser) -> TxContext {
        TxContext {
            mode: TxMode::ReadWrite,
            ..self.read_ctx(auth)
        }
    }

    async fn record_audit(
        &self,
        ctx: &TxContext,
        owner_role: &str,
        source_id: SourceUuid,
        action: SourceAuditAction,
        audit: SyncAuditContext<'_>,
        details: serde_json::Value,
    ) {
        insert_audit_event(
            &self.pools,
            ctx,
            &AuditEvent {
                owner_user_id: Some(ctx.user_id),
                owner_role,
                source_id: Some(source_id),
                action,
                actor: audit.actor,
                auth_key_id: audit.auth_key_id,
                session_jti: audit.session_jti,
                enc_key_id: Some(self.cipher.key_id()),
                details,
            },
        )
        .await;
    }

    async fn run_write_tx<T, F>(
        &self,
        actor: SyncActor<'_>,
        reason: String,
        use_file_pool: bool,
        f: F,
    ) -> Result<T, AppError>
    where
        F: for<'c> FnOnce(
            &'c mut sqlx::Transaction<'_, sqlx::Postgres>,
        ) -> BoxFuture<'c, Result<T, AppError>>,
    {
        let statement_timeout = if use_file_pool {
            self.pools.file_statement_timeout()
        } else {
            self.pools.default_statement_timeout()
        };
        let ctx = match actor {
            SyncActor::User(auth) => TxContext::read_write(
                auth.user_id,
                auth.scopes.clone(),
                auth.actor.clone(),
                Some(reason),
                statement_timeout,
            )
            .with_credential_id(auth.credential_id.clone()),
            SyncActor::Scheduler { owner, scopes } => TxContext::read_write(
                owner,
                scopes,
                "email-sync".into(),
                Some(reason),
                statement_timeout,
            ),
        };
        if use_file_pool {
            self.pools.with_file_user_tx(&ctx, f).await
        } else {
            self.pools.with_user_tx(&ctx, f).await
        }
    }

    async fn upsert_document_link_if_requested(
        &self,
        auth: &AuthUser,
        document_id: DocumentUuid,
        link: Option<ImportLink>,
        reason: String,
    ) -> Result<bool, AppError> {
        let Some(link) = link else {
            return Ok(false);
        };
        self.run_write_tx(SyncActor::User(auth), reason, false, move |tx| {
            Box::pin(async move { upsert_document_link_in_tx(tx, document_id, &link).await })
        })
        .await
    }

    async fn clear_dismissed_triage_keys<S: AsRef<str>>(
        &self,
        ctx: &TxContext,
        source_id: SourceUuid,
        keys: &[S],
        warn_context: &'static str,
    ) {
        for key in keys {
            if let Err(err) = undismiss_triage_key(&self.pools, ctx, source_id, key.as_ref()).await
            {
                tracing::warn!(
                    source_id = %source_id,
                    owner_user_id = %ctx.user_id,
                    error = %err,
                    "{warn_context}"
                );
            }
        }
    }

    async fn load_user_source_of_kind(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        expected_kind: SourceKind,
        not_found_msg: &'static str,
        wrong_kind_msg: &'static str,
        disabled_msg: Option<&'static str>,
    ) -> Result<SourceRecord, AppError> {
        let Some(source) = get_user_source(&self.pools, &self.read_ctx(auth), source_id).await?
        else {
            return Err(AppError::tool(ErrorCode::NotFound, not_found_msg));
        };
        if source.kind != expected_kind {
            return Err(AppError::tool(ErrorCode::InvalidInput, wrong_kind_msg));
        }
        if let Some(msg) = disabled_msg
            && !source.enabled
        {
            return Err(AppError::tool(ErrorCode::InvalidInput, msg));
        }
        Ok(source)
    }

    async fn load_enabled_user_source(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
    ) -> Result<(SourceRecord, store::ImapSourceConfig, ImapCredentials), AppError> {
        let source = self
            .load_user_source_of_kind(
                auth,
                source_id,
                SourceKind::Imap,
                "Email source not found.",
                "Source is not an IMAP email connector.",
                Some("Email source is disabled; enable it in /sources before accessing emails."),
            )
            .await?;
        let Some(imap_cfg) = source.imap_config().cloned() else {
            return Err(AppError::tool(
                ErrorCode::InvalidInput,
                "Source is not an IMAP email connector.",
            ));
        };
        let creds = self.imap_credentials(&source)?;
        Ok((source, imap_cfg, creds))
    }
}
