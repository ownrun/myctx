//! Migrations change tables and data. The access rules are files that an upgrade loads as a whole.

use std::ops::RangeInclusive;

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};
use sqlx::migrate::{Migration, Migrator};
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, PgExecutor};

/// Roles, extensions and owner of the database.
pub const SETUP_SQL: &str = include_str!("../../sql/setup.sql");

pub static MIGRATOR: Migrator = sqlx::migrate!("../sql/migrations");

/// All of `database/sql/rules/` in the order of the numbers. The first file removes the loaded rules.
static RULES: Migrator = sqlx::migrate!("../sql/rules");

// shortcut: only one installation is older than the baseline. Remove this once it is upgraded.
const BASELINE: i64 = 20261227000001;
/// The last migration before the baseline changed only rules, so the tables are the same without it.
const LAST_BEFORE_BASELINE: RangeInclusive<i64> = 20261226000003..=20261226000004;

/// Forward migrations only.
pub fn up_migrations() -> impl Iterator<Item = &'static Migration> {
    MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
}

/// Identifies the rules of this binary.
pub fn rules_version() -> String {
    let hash = RULES.iter().fold(Sha256::new(), |hash, file| {
        hash.chain_update(file.sql.as_ref())
    });
    format!("access rules {}", hex::encode(hash.finalize()))
}

/// The database keeps the version as a comment on a schema, which every login can read.
pub async fn loaded_rules_version(db: impl PgExecutor<'_>) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT obj_description(to_regnamespace('context'), 'pg_namespace')")
        .fetch_one(db)
        .await
}

/// Bring the tables and rules to the version of this binary, or change nothing.
///
/// Close the connection after an error. sqlx may still hold a lock on it.
pub async fn migrate(conn: &mut PgConnection) -> Result<()> {
    let mut tx = conn.begin().await?;
    tx.execute("SELECT pg_advisory_xact_lock(hashtextextended('myctx.migrate', 0))")
        .await
        .context("failed to wait for another migration")?;
    let installed: bool =
        sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
    let newest: Option<i64> = if installed {
        adopt_baseline(&mut tx).await?;
        sqlx::query_scalar("SELECT max(version) FROM public._sqlx_migrations")
            .fetch_one(&mut *tx)
            .await?
    } else {
        None
    };
    let outdated = newest != up_migrations().map(|m| m.version).max()
        || loaded_rules_version(&mut *tx).await? != Some(rules_version());
    // Rules use the tables, so they would block or run during a migration.
    if outdated && newest.is_some() {
        remove_rules(&mut tx).await?;
    }
    MIGRATOR
        .run(&mut *tx)
        .await
        .context("failed to apply sqlx migrations")?;
    if outdated {
        for file in RULES.iter() {
            tx.execute(AssertSqlSafe(file.sql.as_ref()))
                .await
                .with_context(|| {
                    format!(
                        "failed to load the access rules ({}). Create the roles first with `myctx db setup-sql`",
                        file.description
                    )
                })?;
        }
        tx.execute(AssertSqlSafe(format!(
            "COMMENT ON SCHEMA context IS '{}'",
            rules_version()
        )))
        .await?;
    }
    // pgvector may have been installed after the last upgrade.
    tx.execute("SELECT context.enable_native_embeddings()")
        .await
        .context("failed to enable native embedding storage")?;
    tx.commit().await?;
    Ok(())
}

/// Undo migrations. The rules go too, because they belong to the newer tables.
pub async fn revert(conn: &mut PgConnection, target: i64) -> Result<()> {
    let mut tx = conn.begin().await?;
    remove_rules(&mut tx).await?;
    MIGRATOR
        .undo(&mut *tx, target)
        .await
        .context("failed to revert sqlx migrations")?;
    tx.commit().await?;
    Ok(())
}

async fn remove_rules(conn: &mut PgConnection) -> Result<()> {
    if let Some(file) = RULES.iter().next() {
        conn.execute(AssertSqlSafe(file.sql.as_ref()))
            .await
            .context("failed to remove the access rules")?;
    }
    Ok(())
}

/// The baseline creates what the migrations before it created. Record it instead of running it.
async fn adopt_baseline(conn: &mut PgConnection) -> Result<()> {
    let newest: Option<i64> = sqlx::query_scalar(
        "SELECT max(version) FROM public._sqlx_migrations HAVING max(version) < $1",
    )
    .bind(BASELINE)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(newest) = newest else {
        return Ok(());
    };
    anyhow::ensure!(
        LAST_BEFORE_BASELINE.contains(&newest),
        "the database is at migration {newest}. First upgrade it to {} with an older myctx version. See CHANGELOG.md",
        LAST_BEFORE_BASELINE.end()
    );
    conn.execute("DELETE FROM public._sqlx_migrations").await?;
    MIGRATOR.skip(conn, Some(BASELINE)).await?;
    Ok(())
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
