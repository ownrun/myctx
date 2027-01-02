use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_database::AuthUser;
use myctx_database::connected_accounts::audit::ConnectedAccountAuditActor;
use myctx_database::connected_accounts::syncs::{
    SyncTarget, check_may_sync, list_connected_accounts_to_sync,
};
use myctx_types::{ConnectedAccountUuid, SyncMode, UserId};
use tokio::sync::{Mutex, watch};

use crate::accounts::{ConnectedAccountRecord, get_user_connected_account};
use crate::error::ConnectedAccountError;
use crate::sync::claim::SyncClaim;
use crate::sync::sync_account::{SyncOutcome, is_conflict, of_sync, sync_caller, turned_off};
use crate::sync::{ConnectedAccountSyncEngine, SyncAuditContext};

/// Each worker syncs one connected account at a time, so that one slow mailbox does not hold up the others.
const WORKERS: usize = 4;
const AFTER_ERROR: Duration = Duration::from_secs(60);

impl ConnectedAccountSyncEngine {
    /// Sync the connected accounts whose turn it is until `shutdown`. A sync that still runs then is dropped. It saved
    /// its place after each item, so the next one goes on from there. Call [`Self::give_back_claims`] at the end.
    pub async fn run_background_loop(
        self: Arc<Self>,
        poll_interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) {
        tracing::info!("connected accounts background sync loop started");
        let looking = Mutex::new(());
        let workers = (0..WORKERS).map(|_| self.run_worker(poll_interval, &looking));
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => {}
            _ = futures_util::future::join_all(workers) => {}
        }
        tracing::info!("connected accounts background sync loop stopped");
    }

    /// After syncs were dropped, wait until others can sync these connected accounts. Call it before the pools close, and
    /// only when no request can sync any more, because it waits for those too.
    pub async fn give_back_claims(&self) {
        self.claims.all_given_back().await;
    }

    /// Only the worker that has `looking` asks PostgreSQL. The other idle ones wait for it.
    async fn run_worker(&self, poll_interval: Duration, looking: &Mutex<()>) {
        loop {
            let claim = {
                let _looking = looking.lock().await;
                self.next_claim(poll_interval).await
            };
            if self.sync_claimed(claim).await.is_err() {
                // It may still be due if the failure could not be saved.
                tokio::time::sleep(poll_interval).await;
            }
        }
    }

    /// Wait until it is the turn of a connected account.
    async fn next_claim(&self, poll_interval: Duration) -> SyncClaim {
        loop {
            let wait = match self.claims.take(None).await {
                Ok(Some(claim)) => return claim,
                Ok(None) => poll_interval,
                Err(error) => {
                    tracing::warn!(%error, "could not look for connected accounts to sync");
                    AFTER_ERROR
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// Sync the connected accounts whose turn it is, one after the other. The log says which ones failed.
    pub async fn sync_due_connected_accounts(&self) -> Result<Vec<SyncOutcome>> {
        let mut outcomes = Vec::new();
        while let Some(claim) = self.claims.take(None).await? {
            outcomes.extend(self.sync_claimed(claim).await);
        }
        Ok(outcomes)
    }

    /// Sync an account whose turn it is. The log already has the error.
    async fn sync_claimed(&self, claim: SyncClaim) -> Result<SyncOutcome> {
        let connected_account_id = claim.account.id;
        let audit = SyncAuditContext {
            actor: ConnectedAccountAuditActor::Scheduler,
            auth_key_id: None,
            session_jti: None,
        };
        let ready = match self.load_claimed(&claim, None).await {
            Ok(ready) => ready,
            Err(error) => {
                tracing::error!(%connected_account_id, error = %format!("{error:#}"), "skipping a connected account that cannot sync");
                if is_conflict(&error) {
                    claim.release().await;
                } else {
                    claim.release_for_later().await;
                }
                return Err(error);
            }
        };
        let synced = self.sync_loaded(&ready, audit).await;
        claim.release().await;
        synced.inspect_err(|error| {
            tracing::warn!(
                %connected_account_id,
                owner_user_id = %ready.owner_user_id,
                error = %format!("{error:#}"),
                "scheduled connected account sync failed"
            );
        })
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
        let mut connected_accounts = Vec::new();
        let mut failed = 0;
        for target in targets
            .into_iter()
            .filter(|t| owner_filter.is_none_or(|owner| t.owner_user_id == owner))
        {
            let SyncTarget {
                connected_account_id,
                owner_user_id,
            } = target;
            let caller = sync_caller(owner_user_id)?;
            match get_user_connected_account(&self.connections, &caller, connected_account_id).await
            {
                Ok(found) => {
                    connected_accounts.extend(found.filter(|s| s.enabled && self.can_sync(s.kind)))
                }
                Err(error) => {
                    failed += 1;
                    let error = anyhow::Error::from(error);
                    tracing::error!(%connected_account_id, error = %format!("{error:#}"), "skipping a connected account that could not be loaded");
                }
            }
        }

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

    /// Execute an incremental sync for one `ConnectedAccountRecord`, if nobody else syncs it.
    pub async fn sync_connected_account_record(
        &self,
        connected_account: &ConnectedAccountRecord,
    ) -> Result<SyncOutcome> {
        self.sync_if_free(
            connected_account,
            None,
            SyncAuditContext {
                actor: ConnectedAccountAuditActor::Cli,
                auth_key_id: None,
                session_jti: None,
            },
        )
        .await
    }

    /// Sync because a person or an assistant asks for it. `audit` says who. An account that is only used on demand does
    /// not sync.
    pub async fn sync_connected_account_record_with_audit(
        &self,
        auth: &AuthUser,
        connected_account: &ConnectedAccountRecord,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome, ConnectedAccountError> {
        // Before the claim, because that changes the account. Then again with the account as it is after the claim.
        self.check_requested_sync(auth, connected_account).await?;
        self.sync_if_free(connected_account, Some(auth), audit)
            .await
            .map_err(of_sync)
    }

    async fn check_requested_sync(
        &self,
        auth: &AuthUser,
        connected_account: &ConnectedAccountRecord,
    ) -> Result<(), ConnectedAccountError> {
        if auth.caller.user_id() != connected_account.owner_user_id {
            return Err(ConnectedAccountError::NotFound(
                "Connected account not found.".into(),
            ));
        }
        if !connected_account.enabled {
            return Err(turned_off());
        }
        self.check_can_sync(connected_account)?;
        if connected_account.settings.sync_mode == SyncMode::Manual {
            return Err(ConnectedAccountError::invalid(
                "This account does not sync by itself. Turn on automatic sync first, or import single items.",
            ));
        }
        // The sync itself has the rights of the owner, including for attachments.
        let files = self.sync_adds_files(connected_account.kind, &connected_account.settings);
        check_may_sync(&self.database, &auth.caller, files).await?;
        Ok(())
    }

    async fn sync_if_free(
        &self,
        connected_account: &ConnectedAccountRecord,
        requested_by: Option<&AuthUser>,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome> {
        let claim = self
            .claims
            .take(Some(connected_account.id))
            .await
            .context("failed to claim a connected account for a sync")?
            .ok_or_else(|| {
                ConnectedAccountError::Changed(format!(
                    "A sync of connected account {:?} is already in progress, or was interrupted. Try again in a few minutes.",
                    connected_account.name
                ))
            })?;
        let synced = async {
            let ready = self.load_claimed(&claim, requested_by).await?;
            if let Some(auth) = requested_by {
                self.check_requested_sync(auth, &ready).await?;
            }
            self.sync_loaded(&ready, audit).await
        }
        .await;
        claim.release().await;
        synced
    }
}
