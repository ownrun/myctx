//! The changes of tables and data, and which of them a database has.

use anyhow::{Context as _, Result};
use sqlx::migrate::{Migration, Migrator};
use sqlx::{PgConnection, PgExecutor};

pub static MIGRATOR: Migrator = sqlx::migrate!("sql/migrations");

/// Forward migrations only.
pub fn up_migrations() -> impl Iterator<Item = &'static Migration> {
    MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
}

/// Run what is missing, up to the version `last` or all.
pub(crate) async fn run_migrations(conn: &mut PgConnection, last: Option<i64>) -> Result<()> {
    match last {
        Some(last) => MIGRATOR.run_to(last, conn).await,
        None => MIGRATOR.run(conn).await,
    }
    .context("failed to apply sqlx migrations")
}

/// A migration that the database has recorded.
#[derive(sqlx::FromRow)]
pub struct AppliedMigration {
    pub version: i64,
    pub(crate) checksum: Vec<u8>,
    pub success: bool,
}

/// From the oldest to the newest. Empty before the first [`migrate`](crate::migrate).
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

/// `None` for a new database.
pub(crate) async fn newest_migration(conn: &mut PgConnection) -> sqlx::Result<Option<i64>> {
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
