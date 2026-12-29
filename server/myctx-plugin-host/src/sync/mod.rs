mod cache;
mod feed;
mod import;
mod item;
mod locks;
mod management;
mod passwords;
mod scheduler;
#[cfg(test)]
mod tests;
mod types;

use std::collections::HashSet;
use std::sync::Mutex;

use anyhow::Result;
pub use import::query_plugin_import_stats;
pub use management::TestFailure;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_db::db::DbPools;
use myctx_plugin_api::{Connection, ItemRef, Items, Limits, Login, Plugin, PluginError};
use myctx_records::Records;
use myctx_records::imports::ImportLink;
use myctx_transfers::FileStore;
use myctx_types::{ExternalKey, PluginKind, PluginUuid, RecordUuid, UserId};
pub use passwords::{
    ITEM_CHANGED, ListedSecret, PasswordAnswer, PasswordForAssistant, PasswordRequest,
    SavedPasswordList,
};
use tokio::sync::Notify;
pub use types::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedPluginStatus, EmailFeedRequest,
    EmailImportStatus, EmailThreadMember, ImportEmailStatus, ImportOptions, ImportOutcome,
    ImportRequest, Original, PluginImportStats, PluginImportedEmailSummary, PluginsHandle,
    PreviewOutcome, SyncAuditContext, SyncOutcome,
};

use self::cache::{
    FEED_CACHE_MAX_GLOBAL, FEED_CACHE_MAX_PER_OWNER, FEED_CACHE_TTL, FeedHeaderCache,
};
use crate::options::SyncOptions;
use crate::store::{
    AuditEvent, PluginAuditAction, PluginRecord, get_user_plugin, insert_audit_event,
    undismiss_triage_key,
};
use crate::{Connections, Plugins, service_error};

/// The app that the history shows for a sync.
const SYNC_ACTOR: &str = "email-sync";

/// Only some systems have mails or documents.
fn items_of(system: &dyn Plugin) -> Result<&dyn Items, ServiceError> {
    system.items().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "This plugin has no mails or documents.",
        )
    })
}

/// Syncs the plugins of people, and lists, previews and imports what is in them.
pub struct PluginSyncEngine {
    options: SyncOptions,
    pools: DbPools,
    connections: Connections,
    records: Records,
    store: FileStore,
    limits: Limits,
    in_flight: Mutex<HashSet<PluginUuid>>,
    feed_cache: Mutex<FeedHeaderCache>,
    wake: Notify,
}

impl PluginSyncEngine {
    fn wake_after_import(&self, has_files: bool) {
        if has_files {
            self.pools.wake_file_indexing();
        } else {
            self.pools.wake_embeddings();
        }
    }

    pub fn new(options: SyncOptions, pools: DbPools, store: FileStore, systems: Plugins) -> Self {
        Self {
            limits: Limits {
                allowed_private_hosts: options.allowed_private_hosts.clone(),
                max_item_bytes: options.max_message_bytes,
                max_file_bytes: options.max_blob_bytes.min(options.max_message_bytes as u64),
            },
            options,
            connections: Connections::new(pools.clone(), systems),
            records: Records::new(pools.clone()),
            pools,
            store,
            in_flight: Mutex::new(HashSet::new()),
            feed_cache: Mutex::new(FeedHeaderCache::new(
                FEED_CACHE_TTL,
                FEED_CACHE_MAX_GLOBAL,
                FEED_CACHE_MAX_PER_OWNER,
            )),
            wake: Notify::new(),
        }
    }

    /// Purge all cached raw header entries for `owner_user_id` (called on logout and plugin changes).
    pub fn invalidate_feed_cache(&self, owner_user_id: UserId) {
        let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.invalidate_owner(owner_user_id);
    }

    fn system(&self, kind: PluginKind) -> Result<&dyn Plugin, ServiceError> {
        self.connections.systems.get(kind)
    }

    fn connection<'a>(&'a self, plugin: &'a PluginRecord, login: &'a Login) -> Connection<'a> {
        Connection {
            id: plugin.id,
            name: &plugin.name,
            settings: &plugin.settings.saved,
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
        plugin_id: PluginUuid,
        action: PluginAuditAction,
        audit: SyncAuditContext<'_>,
        details: serde_json::Value,
    ) {
        insert_audit_event(
            &self.connections,
            caller,
            &AuditEvent {
                owner_user_id: Some(caller.user_id()),
                owner_role,
                plugin_id: Some(plugin_id),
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
        plugin_id: PluginUuid,
        keys: &[ExternalKey],
        label: &str,
    ) {
        for key in keys {
            if let Err(err) = undismiss_triage_key(&self.pools, caller, plugin_id, key).await {
                tracing::warn!(
                    plugin_id = %plugin_id,
                    owner_user_id = %caller.user_id(),
                    error = %err,
                    "failed auto-clearing dismissed triage row after {label} import"
                );
            }
        }
    }

    /// Anybody can write the text of an item, so the plugin in it can belong to somebody else.
    async fn plugin_of_item(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
    ) -> Result<PluginRecord, ServiceError> {
        get_user_plugin(&self.connections, &auth.caller, plugin_id)
            .await?
            .ok_or_else(|| service_error(PluginError::NotFound))
    }

    /// For a plugin that the person chose, not one that an item names.
    async fn own_plugin(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
    ) -> Result<PluginRecord, ServiceError> {
        get_user_plugin(&self.connections, &auth.caller, plugin_id)
            .await?
            .ok_or_else(|| ServiceError::NotFound("Plugin not found.".into()))
    }

    /// Its system and its login, if the person may use it now.
    fn open_plugin(&self, plugin: &PluginRecord) -> Result<(&dyn Plugin, Login), ServiceError> {
        let system = self.system(plugin.kind)?;
        if !plugin.enabled {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                system.wording().paused,
            ));
        }
        let login = plugin.open_login(self.pools.keys())?;
        Ok((system, login))
    }
}
