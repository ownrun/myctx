mod cache;
mod feed;
mod import;
mod locks;
mod management;
pub mod old_items;
mod scheduler;
#[cfg(test)]
mod tests;
mod types;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use anyhow::Result;
pub use import::query_source_import_stats;
pub use management::TestFailure;
use myctx_blobs::BlobStore;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_db::db::DbPools;
pub use myctx_plugin_api::{Asked, ItemRef, Query};
use myctx_plugin_api::{Connection, Limits, Login, Plugin};
use myctx_records::Records;
use myctx_records::imports::ImportLink;
use myctx_types::{ExternalKey, RecordUuid, SourceKind, SourceUuid, UserId};
use tokio::sync::Notify;
pub use types::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest, EmailFeedSourceStatus,
    EmailImportStatus, EmailThreadMember, ImportEmailStatus, ImportOptions, ImportOutcome,
    ImportRequest, Original, PreviewOutcome, SearchOutcome, SourceImportStats,
    SourceImportedEmailSummary, SourcesHandle, SyncAuditContext, SyncOutcome,
};

use self::cache::{
    FEED_CACHE_MAX_GLOBAL, FEED_CACHE_MAX_PER_OWNER, FEED_CACHE_TTL, FeedHeaderCache,
};
use crate::options::SyncOptions;
use crate::store::{
    AuditEvent, SourceAuditAction, SourceRecord, get_user_source, insert_audit_event,
    undismiss_triage_key,
};
use crate::{Connections, Plugins};

/// The app that the history shows for a sync.
const SYNC_ACTOR: &str = "email-sync";

/// Syncs the sources of people, and lists, previews and imports what is in them.
pub struct SourceSyncEngine {
    options: SyncOptions,
    pools: DbPools,
    connections: Connections,
    records: Records,
    blobs: Arc<dyn BlobStore>,
    limits: Limits,
    in_flight: Mutex<HashSet<SourceUuid>>,
    feed_cache: Mutex<FeedHeaderCache>,
    wake: Notify,
}

impl SourceSyncEngine {
    fn wake_after_import(&self, has_files: bool) {
        if has_files {
            self.pools.wake_file_indexing();
        } else {
            self.pools.wake_embeddings();
        }
    }

    pub fn new(
        options: SyncOptions,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        plugins: Plugins,
    ) -> Self {
        Self {
            limits: Limits {
                allowed_private_hosts: options.allowed_private_hosts.clone(),
                max_item_bytes: options.max_message_bytes,
                max_file_bytes: options.max_blob_bytes.min(options.max_message_bytes as u64),
            },
            options,
            connections: Connections::new(pools.clone(), plugins),
            records: Records::new(pools.clone()),
            pools,
            blobs,
            in_flight: Mutex::new(HashSet::new()),
            feed_cache: Mutex::new(FeedHeaderCache::new(
                FEED_CACHE_TTL,
                FEED_CACHE_MAX_GLOBAL,
                FEED_CACHE_MAX_PER_OWNER,
            )),
            wake: Notify::new(),
        }
    }

    /// Purge all cached raw header entries for `owner_user_id` (called on logout and source changes).
    pub fn invalidate_feed_cache(&self, owner_user_id: UserId) {
        let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.invalidate_owner(owner_user_id);
    }

    fn plugin(&self, kind: SourceKind) -> Result<&dyn Plugin, ServiceError> {
        self.connections.plugins.get(kind)
    }

    fn connection<'a>(&'a self, source: &'a SourceRecord, login: &'a Login) -> Connection<'a> {
        Connection {
            id: source.id,
            name: &source.name,
            settings: &source.settings.saved,
            login,
            limits: &self.limits,
        }
    }

    /// Names the key of the logins in the log.
    pub fn key_id(&self) -> Option<String> {
        self.pools.keys().id()
    }

    pub fn wake_scheduler(&self) {
        self.wake.notify_one();
    }

    async fn record_audit(
        &self,
        caller: &Caller,
        owner_role: &str,
        source_id: SourceUuid,
        action: SourceAuditAction,
        audit: SyncAuditContext<'_>,
        details: serde_json::Value,
    ) {
        insert_audit_event(
            &self.connections,
            caller,
            &AuditEvent {
                owner_user_id: Some(caller.user_id()),
                owner_role,
                source_id: Some(source_id),
                action,
                actor: audit.actor,
                auth_key_id: audit.auth_key_id,
                session_jti: audit.session_jti,
                enc_key_id: self.key_id().as_deref(),
                details,
            },
        )
        .await;
    }

    async fn upsert_document_link_if_requested(
        &self,
        auth: &AuthUser,
        document_id: RecordUuid,
        link: Option<ImportLink>,
        reason: String,
    ) -> Result<bool, ServiceError> {
        let Some(link) = link else {
            return Ok(false);
        };
        self.pools
            .with_write_tx(&auth.caller.with_reason(reason), move |tx| {
                Box::pin(async move { link.save(tx, document_id).await })
            })
            .await
    }

    /// What is saved now needs no place in the list of hidden items.
    async fn clear_dismissed_triage_keys(
        &self,
        caller: &Caller,
        source_id: SourceUuid,
        keys: &[ExternalKey],
        label: &str,
    ) {
        for key in keys {
            if let Err(err) = undismiss_triage_key(&self.pools, caller, source_id, key).await {
                tracing::warn!(
                    source_id = %source_id,
                    owner_user_id = %caller.user_id(),
                    error = %err,
                    "failed auto-clearing dismissed triage row after {label} import"
                );
            }
        }
    }

    /// The source, its plugin and its login, if the person may use it now.
    async fn open_source(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        kind: SourceKind,
    ) -> Result<(SourceRecord, &dyn Plugin, Login), ServiceError> {
        let plugin = self.plugin(kind)?;
        let words = plugin.wording();
        let source = get_user_source(&self.connections, &auth.caller, source_id)
            .await?
            .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, words.not_found))?;
        if source.kind != kind {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                words.other_kind,
            ));
        }
        if !source.enabled {
            return Err(ServiceError::tool(ErrorCode::InvalidInput, words.paused));
        }
        let login = source.open_login(self.pools.keys())?;
        Ok((source, plugin, login))
    }
}
