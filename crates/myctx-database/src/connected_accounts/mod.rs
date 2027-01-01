//! Which systems did a person connect, and what may assistants do there?
//!
//! Never knows: Any single system, or how to reach it.
//!
//! A connected account is one mailbox or server of one person. The queries of imports are still
//! in `myctx-connector-host`.

pub mod accounts;
pub mod assistants;
pub mod audit;
pub mod drafts;
pub mod import_stats;
pub mod logins;
pub mod mail_changes;
pub mod originals;
pub mod passwords;
pub mod record;
pub mod syncs;
pub mod triage;

use myctx_caller::ServiceError;

use crate::db::DbPools;
use crate::from_sqlx;

/// Remove the setup links that nobody opened, and the requests to a phone whose time is over.
pub async fn prune_expired(pools: &DbPools) -> Result<(), ServiceError> {
    sqlx::query("SELECT ingest.prune_expired()")
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}
