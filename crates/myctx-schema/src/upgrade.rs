//! Brings a database to the version of this binary and back, and refuses one of another version.

use anyhow::{Context as _, Result};
use myctx_sealing::{DataKey, SealedKey};
use sqlx::migrate::{Migration, Migrator};
use sqlx::{Connection as _, Executor as _, PgConnection, PgExecutor, Postgres, Transaction};

use crate::access_rules::{access_problems, has_these_rules, load_rules, remove_rules};
use crate::data_key::save_data_key;
use crate::imports::read_mails;
use crate::names::mark_names;

/// The last migration of v0.2.0. No upgrade starts from an older version.
const OLDEST_UPGRADABLE: i64 = 20270103000001;
/// The last migration before the one that adds `context.record_imports` and needs the imported mails for it.
const BEFORE_RECORD_IMPORTS: i64 = 20270108000001;

/// All migrations with their way back. To run them, use [`migrate`] and [`revert`], which also care for the access rules.
pub static MIGRATOR: Migrator = sqlx::migrate!("sql/migrations");

/// Forward migrations only.
pub fn up_migrations() -> impl Iterator<Item = &'static Migration> {
    MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
}

/// A migration that the database has recorded.
#[derive(sqlx::FromRow)]
pub struct AppliedMigration {
    pub version: i64,
    checksum: Vec<u8>,
    pub success: bool,
}

/// From the oldest to the newest. Empty before the first [`migrate`].
pub async fn applied_migrations(
    db: impl PgExecutor<'_> + Copy,
) -> sqlx::Result<Vec<AppliedMigration>> {
    if !records_migrations(db).await? {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT version, checksum, success FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(db)
    .await
}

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

/// Refuse the database of a version that an upgrade no longer knows. [`migrate`] does it too. Call it before if you
/// change something else first, such as making a key.
pub async fn refuse_old_database(conn: &mut PgConnection) -> Result<()> {
    if let Some(newest) = newest_migration(conn).await? {
        anyhow::ensure!(
            newest >= OLDEST_UPGRADABLE,
            "the database is from a version before v0.2.0, at migration {newest}. First upgrade it to v0.2.0 with that version, then run this again. Nothing was changed. See CHANGELOG.md"
        );
    }
    Ok(())
}

/// The key of the database, before or after the upgrade.
pub enum UpgradeKey {
    /// For a database without one. Nothing is encrypted there yet.
    New(SealedKey),
    /// The one that the database has. Needed if there are sensitive mails from before `context.record_imports`.
    Present(DataKey),
}

/// Bring the tables and rules to the version of this binary, or change nothing. Load the rules
/// again if someone changed the rights.
///
/// A database refuses the upgrade without the `key` that it needs, and one from before v0.2.0 always does.
///
/// This takes the connection because sqlx may still hold a lock on it after an error.
pub async fn migrate(mut conn: PgConnection, key: Option<&UpgradeKey>) -> Result<()> {
    let mut tx = conn.begin().await?;
    wait_for_others(&mut tx).await?;
    // Behind the lock, because somebody can undo an upgrade during the wait.
    refuse_old_database(&mut tx).await?;
    let newest = newest_migration(&mut tx).await?;
    let outdated = newest != up_migrations().map(|m| m.version).max()
        || !has_these_rules(&mut *tx).await?
        || !access_problems(&mut *tx).await?.is_empty();
    // Rules use the tables, so they would block or run during a migration.
    if outdated && newest.is_some() {
        remove_rules(&mut tx).await?;
    }
    if newest.is_some() && !remembers_imports(&mut tx).await? {
        MIGRATOR
            .run_to(BEFORE_RECORD_IMPORTS, &mut *tx)
            .await
            .context("failed to apply sqlx migrations")?;
        let present = match key {
            Some(UpgradeKey::Present(key)) => Some(key),
            Some(UpgradeKey::New(_)) | None => None,
        };
        read_mails(&mut tx, present).await?;
    }
    MIGRATOR
        .run(&mut *tx)
        .await
        .context("failed to apply sqlx migrations")?;
    if outdated {
        mark_names(&mut tx).await?;
        load_rules(&mut tx).await?;
    }
    if let Some(UpgradeKey::New(sealed)) = key {
        save_data_key(&mut tx, sealed).await?;
    }
    // pgvector may have been installed after the last upgrade.
    tx.execute("SELECT context.enable_native_embeddings()")
        .await
        .context("failed to enable native embedding storage")?;
    tx.commit().await?;
    conn.close().await?;
    Ok(())
}

/// Undo exactly the `planned` migrations, from the newest to the oldest, or change nothing. The rules go too, because they
/// belong to the newer tables.
pub async fn revert(mut conn: PgConnection, planned: &[i64]) -> Result<()> {
    let mut tx = conn.begin().await?;
    wait_for_others(&mut tx).await?;
    let applied: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM public._sqlx_migrations ORDER BY version DESC")
            .fetch_all(&mut *tx)
            .await?;
    // An upgrade can end between the plan and the lock.
    let kept = applied.strip_prefix(planned).context(
        "the migrations in the database are not the planned ones any more, because somebody upgraded it or went back meanwhile. Nothing was changed. Look at the new plan with --dry-run first",
    )?;
    let target = kept.first().copied().unwrap_or(0);
    remove_rules(&mut tx).await?;
    MIGRATOR
        .undo(&mut *tx, target)
        .await
        .context("failed to revert sqlx migrations")?;
    tx.commit().await?;
    conn.close().await?;
    Ok(())
}

/// Until the transaction ends, no other upgrade or way back runs in this database.
#[expect(
    clippy::disallowed_types,
    reason = "without a transaction the lock would end at once, and only the owner gets here"
)]
async fn wait_for_others(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    tx.execute("SELECT pg_advisory_xact_lock(hashtextextended('myctx.migrate', 0))")
        .await
        .context("failed to wait for another migration")?;
    Ok(())
}

/// `None` for a new database.
async fn newest_migration(conn: &mut PgConnection) -> sqlx::Result<Option<i64>> {
    if !records_migrations(&mut *conn).await? {
        return Ok(None);
    }
    sqlx::query_scalar("SELECT max(version) FROM public._sqlx_migrations")
        .fetch_one(conn)
        .await
}

async fn records_migrations(db: impl PgExecutor<'_>) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
        .fetch_one(db)
        .await
}

/// Not by the number of its migration, because a later one can be applied already.
async fn remembers_imports(conn: &mut PgConnection) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT to_regclass('context.record_imports') IS NOT NULL")
        .fetch_one(conn)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrator_has_exact_one_to_one_up_and_down_pairs() {
        let up: Vec<(i64, &str)> = up_migrations()
            .map(|m| (m.version, m.description.as_ref()))
            .collect();
        let down: Vec<(i64, &str)> = MIGRATOR
            .iter()
            .filter(|m| m.migration_type.is_down_migration())
            .map(|m| (m.version, m.description.as_ref()))
            .collect();
        assert!(!up.is_empty(), "expected at least one forward migration");
        assert_eq!(
            up.len(),
            down.len(),
            "every forward migration must have a paired down migration"
        );
        up.windows(2).for_each(|pair| {
            assert!(
                pair[0].0 < pair[1].0,
                "migration versions must be strictly increasing and unique: {} vs {}",
                pair[0].0,
                pair[1].0
            );
        });
        assert_eq!(
            up, down,
            "every .up.sql migration must have a matching .down.sql with identical version and description"
        );
        assert_eq!(
            MIGRATOR.iter().count(),
            up.len() + down.len(),
            "no unpaired simple .sql migrations allowed"
        );
    }
}
