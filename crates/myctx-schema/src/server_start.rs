//! What a server needs from this crate when it starts, on a connection of its own.

use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_age_keys::AgeIdentities;
use myctx_sealing::Keys;
use myctx_secret::SecretText;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::access_rules::check_access;
use crate::data_key::open_data_key;
use crate::upgrade::check_version;

/// Refuse a database that does not fit this binary or whose rights were changed, and open its data key. `url` has the
/// login of the server.
pub async fn check_and_open_keys(
    url: &SecretText,
    main_key: Option<&AgeIdentities>,
) -> Result<Keys> {
    let options: PgConnectOptions = url
        .expose()
        .parse()
        .context("cannot use the address of the database")?;
    // A pool of one, because a single connection of sqlx has no time limit for the login.
    let db = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
        .context("failed to connect to PostgreSQL for the checks at the start")?;
    let keys = check_and_open(&db, main_key).await;
    db.close().await;
    keys
}

async fn check_and_open(db: &PgPool, main_key: Option<&AgeIdentities>) -> Result<Keys> {
    // An upgrade saves the version and a new key together. Reading the key first could miss it.
    check_version(db).await?;
    let keys = open_data_key(db, main_key)
        .await
        .context("failed to open the data key")?;
    check_access(db).await?;
    Ok(keys)
}
