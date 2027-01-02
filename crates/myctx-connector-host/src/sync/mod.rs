mod cache;
mod claim;
mod dismiss;
mod feed;
mod feed_request;
mod feed_types;
mod file_deletions;
mod file_uploads;
mod import;
mod import_status;
mod item;
mod mail_changes;
mod mail_deletions;
mod mail_drafts;
mod management;
mod password_requests;
mod passwords;
mod preview;
mod scheduler;
mod stage;
mod sync_account;
mod thread;

use std::sync::{Arc, Mutex, MutexGuard};

pub use feed::{MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS, NoPage};
pub use feed_request::account_of_cursor;
pub use feed_types::{
    EmailFeedConnectedAccountStatus, EmailFeedCounts, EmailFeedHit, EmailFeedOutcome,
    EmailFeedRequest, EmailThreadMember,
};
pub use file_deletions::{AskedFile, AskedFileDelete, FileDelete};
pub use import::{
    ImportOptions, ImportOutcome, ImportRequest, Original, query_connected_account_import_stats,
};
pub use item::account_of_item;
pub use mail_changes::ChangedMail;
pub use mail_deletions::{AskedMail, AskedMailDelete, MailDelete, MailDeleteResult};
pub use mail_drafts::{AskedMailSend, DraftFor, DraftOutcome, NewDraft, OutgoingAccount};
pub use management::TestFailure;
use myctx_connector_api::{Connection, Connector, ConnectorError, Items, Limits, Login};
use myctx_database::connected_accounts::audit::{
    AuditEvent, ConnectedAccountAuditAction, ConnectedAccountAuditActor, insert_audit_event,
};
use myctx_database::db::DbPools;
use myctx_database::{AuthUser, Caller, Database};
use myctx_sealing::Keys;
use myctx_transfers::FileStore;
use myctx_types::{ConnectedAccountUuid, ConnectorKind, UserId};
pub use myctx_types::{EmailImportStatus, ImportEmailStatus};
pub use password_requests::{
    OpenRequest, PasswordAnswer, PasswordForAssistant, PasswordRequest, answer_request,
    open_request,
};
pub use passwords::{ListedSecret, SavedPasswordList, SecretToAsk};
pub use preview::PreviewOutcome;
pub use sync_account::SyncOutcome;
pub use thread::{ThreadMail, ThreadOutcome};

use crate::accounts::{ConnectedAccountRecord, get_user_connected_account, open_login};
use crate::error::ConnectedAccountError;
use crate::options::SyncOptions;
use crate::sync::cache::{
    FEED_CACHE_MAX_GLOBAL, FEED_CACHE_MAX_PER_OWNER, FEED_CACHE_TTL, FeedHeaderCache,
};
use crate::sync::claim::SyncClaims;
use crate::{Connections, Connectors};

/// Only some systems have mails or documents.
fn items_of(system: &dyn Connector) -> Result<&dyn Items, ConnectedAccountError> {
    system.items().ok_or_else(|| {
        ConnectedAccountError::invalid("This connected account has no mails or documents.")
    })
}

/// Runtime handle to enabled connected account services (sync engine).
#[derive(Clone)]
pub struct ConnectedAccountsHandle {
    pub sync: Arc<ConnectedAccountSyncEngine>,
}

/// Caller attribution passed to `ConnectedAccountSyncEngine` for `ingest.audit_log`.
#[derive(Debug, Clone, Copy)]
pub struct SyncAuditContext<'a> {
    pub actor: ConnectedAccountAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
}

/// Does everything with the connected accounts of people that needs the other system, such as a sync, a list or an import.
pub struct ConnectedAccountSyncEngine {
    options: SyncOptions,
    pools: DbPools,
    keys: Keys,
    connections: Connections,
    database: Database,
    store: FileStore,
    limits: Limits,
    feed_cache: Mutex<FeedHeaderCache>,
    claims: SyncClaims,
}

impl ConnectedAccountSyncEngine {
    pub fn new(
        options: SyncOptions,
        database: Database,
        pools: DbPools,
        keys: Keys,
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
            connections: Connections::new(database.clone(), pools.clone(), keys.clone(), systems),
            database,
            claims: SyncClaims::new(pools.clone()),
            pools,
            keys,
            store,
            feed_cache: Mutex::new(FeedHeaderCache::new(
                FEED_CACHE_TTL,
                FEED_CACHE_MAX_GLOBAL,
                FEED_CACHE_MAX_PER_OWNER,
            )),
        }
    }

    /// Purge all cached raw header entries for `owner_user_id` (called on logout and connected account changes).
    pub fn invalidate_feed_cache(&self, owner_user_id: UserId) {
        self.feed_cache().invalidate_owner(owner_user_id);
    }

    fn feed_cache(&self) -> MutexGuard<'_, FeedHeaderCache> {
        self.feed_cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn system(&self, kind: ConnectorKind) -> Result<&dyn Connector, ConnectedAccountError> {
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
            &self.database,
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

    /// Anybody can write the text of an item, so the connected account in it can belong to somebody else.
    async fn connected_account_of_item(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<ConnectedAccountRecord, ConnectedAccountError> {
        get_user_connected_account(&self.connections, &auth.caller, connected_account_id)
            .await?
            .ok_or_else(|| ConnectorError::NotFound.into())
    }

    /// The connected account, its system and its login, if the person may use it now.
    async fn open_connected_account(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<(ConnectedAccountRecord, &dyn Connector, Login), ConnectedAccountError> {
        let connected_account = self
            .connected_account_of_item(auth, connected_account_id)
            .await?;
        let system = self.system(connected_account.kind)?;
        if !connected_account.enabled {
            return Err(ConnectedAccountError::invalid(system.wording().paused));
        }
        let login = open_login(&connected_account, &self.keys)?;
        Ok((connected_account, system, login))
    }
}
