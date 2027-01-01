//! Fail-closed startup checks of the database security boundary.

use anyhow::{Context, Result};
use myctx_database::auth::users::{EnabledUser, list_enabled_users};
use myctx_database::db::DbPools;
use myctx_database::self_check::{refuse_unknown_caller, require_server_login};

/// Check the login and that a request without a person gets nothing. Then return the enabled users. The rights of the
/// login are checked before, by [`myctx_schema::check_and_open_keys`].
pub async fn boot_self_check(pools: &DbPools) -> Result<Vec<EnabledUser>> {
    require_server_login(pools).await?;
    refuse_unknown_caller(pools).await?;
    list_enabled_users(pools)
        .await
        .context("failed to read the enabled users")
}
