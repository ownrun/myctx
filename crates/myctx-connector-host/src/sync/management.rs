use myctx_connector_api::{Settings, Tested};
use myctx_database::connected_accounts::audit::{
    ConnectedAccountAuditAction, ConnectedAccountAuditMeta, ConnectedAccountOwner,
};
use myctx_database::connected_accounts::syncs::check_may_sync;
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{ConnectedAccountUuid, ConnectorKind};

use crate::accounts::{self, ConnectedAccountChange, ConnectedAccountRecord, open_login};
use crate::error::ConnectedAccountError;
use crate::sync::{ConnectedAccountSyncEngine, SyncAuditContext};

/// `error` can repeat an answer of the other system. A chat gets `short` instead.
pub struct TestFailure {
    pub error: ConnectedAccountError,
    pub short: &'static str,
}

impl ConnectedAccountSyncEngine {
    pub fn can_sync(&self, kind: ConnectorKind) -> bool {
        self.system(kind)
            .is_ok_and(|system| system.finds_new().is_some())
    }

    /// Whether a sync with these settings adds files. The files of a connected account that never syncs come only with an import.
    pub fn sync_adds_files(&self, kind: ConnectorKind, settings: &Settings) -> bool {
        settings.saves_files && self.can_sync(kind)
    }

    pub async fn create_connected_account(
        &self,
        auth: &AuthUser,
        change: ConnectedAccountChange,
        audit: ConnectedAccountAuditMeta<'_>,
    ) -> Result<(ConnectedAccountRecord, Option<String>), ConnectedAccountError> {
        let created = accounts::create_connected_account_with_limit(
            &self.connections,
            &auth.caller,
            ConnectedAccountOwner::from(auth),
            self.options.max_connected_accounts_per_user,
            change,
            ConnectedAccountAuditMeta {
                enc_key_id: self.key_id().as_deref(),
                ..audit
            },
        )
        .await?;
        self.invalidate_feed_cache(created.0.owner_user_id);
        Ok(created)
    }

    pub async fn update_connected_account(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
        change: ConnectedAccountChange,
        audit: ConnectedAccountAuditMeta<'_>,
    ) -> Result<(ConnectedAccountRecord, Option<String>), ConnectedAccountError> {
        let updated = accounts::update_connected_account_tx(
            &self.connections,
            &auth.caller,
            ConnectedAccountOwner::from(auth),
            connected_account_id,
            change,
            ConnectedAccountAuditMeta {
                enc_key_id: self.key_id().as_deref(),
                ..audit
            },
        )
        .await?
        .ok_or_else(|| ConnectedAccountError::NotFound("Connected account not found.".into()))?;
        self.invalidate_feed_cache(updated.0.owner_user_id);
        Ok(updated)
    }

    /// Refuse an assistant that may not add itself what a sync adds. The sync has the rights of the person.
    pub async fn check_may_sync(&self, auth: &AuthUser, files: bool) -> Result<(), ServiceError> {
        check_may_sync(&self.database, &auth.caller, files).await
    }

    /// The username in the login. `None` if logins of this kind have none.
    pub fn connected_account_username(
        &self,
        connected_account: &ConnectedAccountRecord,
    ) -> Result<Option<String>, ConnectedAccountError> {
        let system = self.system(connected_account.kind)?;
        if !system.has_username() {
            return Ok(None);
        }
        let login = open_login(connected_account, &self.keys)?;
        Ok(system.username(&login)?)
    }

    /// A disabled connected account may still be tested before it is re-enabled.
    pub async fn test_connected_account(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
        audit: ConnectedAccountAuditMeta<'_>,
    ) -> Result<Tested, TestFailure> {
        let connected_account = accounts::get_user_connected_account(
            &self.connections,
            &auth.caller,
            connected_account_id,
        )
        .await
        .map_err(|error| TestFailure {
            error,
            short: "Unable to read this connected account. Try again.",
        })?
        .ok_or_else(|| TestFailure {
            error: ConnectedAccountError::NotFound("Connected account not found.".into()),
            short: "Connected account not found.",
        })?;
        let system = self
            .system(connected_account.kind)
            .map_err(|error| TestFailure {
                error,
                short: "This server does not know this kind of connected account.",
            })?;
        let login = open_login(&connected_account, &self.keys).map_err(|error| TestFailure {
            error,
            short: system.wording().login_locked,
        })?;
        let result = system
            .test(&self.connection(&connected_account, &login))
            .await
            .map_err(|err| TestFailure {
                short: system.explain(&err),
                error: err.into(),
            });
        let mut details = result
            .as_ref()
            .map(|tested| tested.noted.clone())
            .unwrap_or_default();
        details.insert("ok".to_owned(), result.is_ok().into());
        details.insert("kind".to_owned(), connected_account.kind.as_str().into());
        self.record_audit(
            &auth.caller,
            auth.db_role.as_str(),
            connected_account.id,
            ConnectedAccountAuditAction::ConnectedAccountTested,
            SyncAuditContext {
                actor: audit.actor,
                auth_key_id: audit.auth_key_id,
                session_jti: audit.session_jti,
            },
            details.into(),
        )
        .await;
        result
    }
}
