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
pub use feed::{MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS, NoPage, account_of_cursor};
pub use import::query_connected_account_import_stats;
pub use item::account_of_item;
pub use management::TestFailure;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_connector_api::{Connection, Connector, ConnectorError, ItemRef, Items, Limits, Login};
use myctx_records::Records;
use myctx_records::imports::ImportLink;
use myctx_records::signals::Signals;
use myctx_sealing::Keys;
use myctx_transactions::db::DbPools;
use myctx_transfers::FileStore;
use myctx_types::{ConnectedAccountUuid, ConnectorKind, ExternalKey, RecordUuid, UserId};
pub use passwords::{
    ITEM_CHANGED, ListedSecret, PasswordAnswer, PasswordForAssistant, PasswordRequest,
    SavedPasswordList,
};
use tokio::sync::Notify;
pub use types::{
    ConnectedAccountImportStats, ConnectedAccountImportedEmailSummary, ConnectedAccountsHandle,
    EmailFeedConnectedAccountStatus, EmailFeedCounts, EmailFeedHit, EmailFeedOutcome,
    EmailFeedRequest, EmailImportStatus, EmailThreadMember, ImportEmailStatus, ImportOptions,
    ImportOutcome, ImportRequest, Original, PreviewOutcome, SyncAuditContext, SyncOutcome,
};

use self::cache::{
    FEED_CACHE_MAX_GLOBAL, FEED_CACHE_MAX_PER_OWNER, FEED_CACHE_TTL, FeedHeaderCache,
};
use crate::options::SyncOptions;
use crate::store::{
    AuditEvent, ConnectedAccountAuditAction, ConnectedAccountRecord, get_user_connected_account,
    insert_audit_event, undismiss_triage_key,
};
use crate::{Connections, Connectors, service_error};

/// The app that the history shows for a sync.
const SYNC_ACTOR: &str = "email-sync";

/// Only some systems have mails or documents.
fn items_of(system: &dyn Connector) -> Result<&dyn Items, ServiceError> {
    system.items().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "This connected account has no mails or documents.",
        )
    })
}

/// Syncs the connected accounts of people, and lists, previews and imports what is in them.
pub struct ConnectedAccountSyncEngine {
    options: SyncOptions,
    pools: DbPools,
    keys: Keys,
    signals: Signals,
    connections: Connections,
    records: Records,
    store: FileStore,
    limits: Limits,
    in_flight: Mutex<HashSet<ConnectedAccountUuid>>,
    feed_cache: Mutex<FeedHeaderCache>,
    wake: Notify,
}

impl ConnectedAccountSyncEngine {
    fn wake_after_import(&self, has_files: bool) {
        if has_files {
            self.signals.wake_file_indexing();
        } else {
            self.signals.wake_embeddings();
        }
    }

    pub fn new(
        options: SyncOptions,
        pools: DbPools,
        keys: Keys,
        signals: Signals,
        store: FileStore,
        systems: Connectors,
    ) -> Self {
        Self {
            limits: Limits {
                allowed_private_hosts: options.allowed_private_hosts.clone(),
                max_item_bytes: options.max_message_bytes,
                max_file_bytes: options.max_blob_bytes.min(options.max_message_bytes as u64),
            },
            options,
            connections: Connections::new(pools.clone(), keys.clone(), systems),
            records: Records::new(pools.clone(), keys.clone(), signals.clone()),
            pools,
            keys,
            signals,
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

    /// Purge all cached raw header entries for `owner_user_id` (called on logout and connected account changes).
    pub fn invalidate_feed_cache(&self, owner_user_id: UserId) {
        let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.invalidate_owner(owner_user_id);
    }

    fn system(&self, kind: ConnectorKind) -> Result<&dyn Connector, ServiceError> {
        self.connections.systems.get(kind)
    }

    fn connection<'a>(
        &'a self,
        connected_account: &'a ConnectedAccountRecord,
        login: &'a Login,
    ) -> Connection<'a> {
        Connection {
            id: connected_account.id,
            name: &connected_account.name,
            settings: &connected_account.settings.saved,
            login,
            limits: &self.limits,
        }
    }

    /// Names the data key in the log.
    pub fn key_id(&self) -> Option<String> {
        self.keys.id()
    }

    pub fn wake_scheduler(&self) {
        self.wake.notify_one();
    }

    async fn record_audit(
        &self,
        caller: &Caller,
        owner_role: &str,
        connected_account_id: ConnectedAccountUuid,
        action: ConnectedAccountAuditAction,
        audit: SyncAuditContext<'_>,
        details: serde_json::Value,
    ) {
        insert_audit_event(
            &self.connections,
            caller,
            &AuditEvent {
                owner_user_id: Some(caller.user_id()),
                owner_role,
                connected_account_id: Some(connected_account_id),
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
        connected_account_id: ConnectedAccountUuid,
        keys: &[ExternalKey],
        label: &str,
    ) {
        for key in keys {
            if let Err(err) =
                undismiss_triage_key(&self.pools, caller, connected_account_id, key).await
            {
                tracing::warn!(
                    connected_account_id = %connected_account_id,
                    owner_user_id = %caller.user_id(),
                    error = %err,
                    "failed auto-clearing dismissed triage row after {label} import"
                );
            }
        }
    }

    /// Anybody can write the text of an item, so the connected account in it can belong to somebody else.
    async fn connected_account_of_item(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<ConnectedAccountRecord, ServiceError> {
        get_user_connected_account(&self.connections, &auth.caller, connected_account_id)
            .await?
            .ok_or_else(|| service_error(ConnectorError::NotFound))
    }

    /// The connected account, its system and its login, if the person may use it now.
    async fn open_connected_account(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<(ConnectedAccountRecord, &dyn Connector, Login), ServiceError> {
        let connected_account = self
            .connected_account_of_item(auth, connected_account_id)
            .await?;
        let system = self.system(connected_account.kind)?;
        if !connected_account.enabled {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                system.wording().paused,
            ));
        }
        let login = connected_account.open_login(&self.keys)?;
        Ok((connected_account, system, login))
    }
}
