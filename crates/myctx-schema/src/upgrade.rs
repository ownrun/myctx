//! Brings a database to the version of this binary and back, and refuses one of another version.

use anyhow::{Context as _, Result};
use sqlx::{Connection as _, Executor as _, PgConnection, PgExecutor};

use crate::access_rules::{access_problems, has_these_rules, load_rules, remove_rules};
use crate::data_key::{UpgradeKey, save_data_key};
use crate::imports::prepare_imports;
use crate::migrations::{
    MIGRATOR, applied_migrations, records_migrations, run_migrations, up_migrations,
};
use crate::names::mark_names;
use crate::old_versions::{
    FILL_RECORDS, OldSecrets, SEALED_TEXTS, adopt_baseline, prepare_sealing,
};

/// Refuse a database whose migrations or access rules are not exactly the ones of this binary.
pub async fn check_version(db: impl PgExecutor<'_> + Copy) -> Result<()> {
    let applied = applied_migrations(db)
        .await
        .context("cannot read the schema version. Run `myctx db migrate` as the database owner")?;
    if let Some(missing) = up_migrations().find(|m| {
        !applied
            .iter()
            .any(|a| a.version == m.version && a.success && a.checksum == *m.checksum)
    }) {
        anyhow::bail!(
            "migration {} of this myctx version is missing, failed or differs in the database. Run `myctx db migrate` as the database owner",
            missing.version
        );
    }
    if let Some(unknown) = applied
        .iter()
        .rfind(|a| !up_migrations().any(|m| m.version == a.version))
    {
        anyhow::bail!(
            "the database has migration {}, which this myctx version does not know. Start the version that applied it, or undo that upgrade first",
            unknown.version
        );
    }
    anyhow::ensure!(
        has_these_rules(db).await?,
        "the access rules in the database are not the ones of this myctx version. Run `myctx db migrate` as the database owner"
    );
    Ok(())
}

/// Bring the tables and rules to the version of this binary, or change nothing. Load the rules
/// again if someone changed the rights.
///
/// A database refuses the upgrade without the `key` or the `old` secrets that it needs.
///
/// This takes the connection because sqlx may still hold a lock on it after an error.
pub async fn migrate(
    mut conn: PgConnection,
    key: Option<&UpgradeKey>,
    old: &OldSecrets<'_>,
) -> Result<()> {
    let mut tx = conn.begin().await?;
    tx.execute("SELECT pg_advisory_xact_lock(hashtextextended('myctx.migrate', 0))")
        .await
        .context("failed to wait for another migration")?;
    let newest: Option<i64> = if records_migrations(&mut *tx).await? {
        adopt_baseline(&mut tx).await?;
        sqlx::query_scalar("SELECT max(version) FROM public._sqlx_migrations")
            .fetch_one(&mut *tx)
            .await?
    } else {
        None
    };
    let outdated = newest != up_migrations().map(|m| m.version).max()
        || !has_these_rules(&mut *tx).await?
        || !access_problems(&mut *tx).await?.is_empty();
    // Rules use the tables, so they would block or run during a migration.
    if outdated && newest.is_some() {
        remove_rules(&mut tx).await?;
    }
    let new_key = match key {
        Some(UpgradeKey::New(sealed, opened)) => Some((sealed, opened)),
        _ => None,
    };
    let seals_texts = newest.is_none_or(|version| version < SEALED_TEXTS);
    if seals_texts {
        prepare_sealing(&mut tx, newest, new_key.map(|(_, opened)| opened), old).await?;
    }
    if newest.is_some() {
        prepare_imports(&mut tx, key.map(UpgradeKey::data_key)).await?;
    }
    run_migrations(&mut tx, None).await?;
    if outdated {
        mark_names(&mut tx).await?;
        load_rules(&mut tx).await?;
    }
    if let Some((sealed, _)) = new_key {
        save_data_key(&mut tx, sealed, !seals_texts).await?;
    }
    // pgvector may have been installed after the last upgrade.
    tx.execute("SELECT context.enable_native_embeddings()")
        .await
        .context("failed to enable native embedding storage")?;
    // This also forgets the words of the sensitive texts. The search still finds their titles and tags.
    if seals_texts {
        tx.execute(FILL_RECORDS)
            .await
            .context("failed to make the search index")?;
    }
    tx.commit().await?;
    conn.close().await?;
    Ok(())
}

/// Undo migrations. The rules go too, because they belong to the newer tables.
pub async fn revert(mut conn: PgConnection, target: i64) -> Result<()> {
    let mut tx = conn.begin().await?;
    remove_rules(&mut tx).await?;
    MIGRATOR
        .undo(&mut *tx, target)
        .await
        .context("failed to revert sqlx migrations")?;
    tx.commit().await?;
    conn.close().await?;
    Ok(())
}
