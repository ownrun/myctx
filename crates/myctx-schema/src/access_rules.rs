//! Who may do what. The rules are loaded as a whole, and the database keeps their version.

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};
use sqlx::migrate::Migrator;
use sqlx::{AssertSqlSafe, Executor as _, PgConnection, PgExecutor};

use crate::names;

/// All of `sql/rules/` in the order of the numbers. The first file removes the loaded rules.
static RULES: Migrator = sqlx::migrate!("sql/rules");

/// Identifies the rules of this binary.
fn rules_version() -> String {
    let hash = RULES
        .iter()
        .fold(Sha256::new_with_prefix(names::RULE), |hash, file| {
            hash.chain_update(file.sql.as_ref())
        });
    format!("access rules {}", hex::encode(hash.finalize()))
}

/// The database keeps the version as a comment on a schema, which every login can read.
async fn loaded_rules_version(db: impl PgExecutor<'_>) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT obj_description(to_regnamespace('context'), 'pg_namespace')")
        .fetch_one(db)
        .await
}

/// Whether the database has exactly the rules of this binary.
pub(crate) async fn has_these_rules(db: impl PgExecutor<'_>) -> sqlx::Result<bool> {
    Ok(loaded_rules_version(db).await? == Some(rules_version()))
}

pub(crate) async fn access_problems(db: impl PgExecutor<'_>) -> Result<Vec<String>> {
    sqlx::query_scalar(include_str!("../sql/check.sql"))
        .fetch_all(db)
        .await
        .context("failed to check the roles and rights in the database")
}

/// Refuse a database whose roles or rights were changed. The owner and the server can both ask.
pub async fn check_access(db: impl PgExecutor<'_>) -> Result<()> {
    let problems = access_problems(db).await?;
    anyhow::ensure!(
        problems.is_empty(),
        "the roles or rights in the database are wrong: {}. Load the output of `myctx db setup-sql` with psql as the administrator, then run `myctx db migrate`. Undo by hand what is still wrong",
        problems.join("; ")
    );
    Ok(())
}

pub(crate) async fn remove_rules(conn: &mut PgConnection) -> Result<()> {
    if let Some(file) = RULES.iter().next() {
        conn.execute(AssertSqlSafe(file.sql.as_ref()))
            .await
            .context("failed to remove the access rules")?;
    }
    Ok(())
}

pub(crate) async fn load_rules(conn: &mut PgConnection) -> Result<()> {
    for file in RULES.iter() {
        conn.execute(AssertSqlSafe(file.sql.as_ref()))
            .await
            .with_context(|| {
                format!(
                    "failed to load the access rules ({}). Create the roles first with `myctx db setup-sql`",
                    file.description
                )
            })?;
    }
    conn.execute(AssertSqlSafe(format!(
        "COMMENT ON SCHEMA context IS '{}'",
        rules_version()
    )))
    .await?;
    Ok(())
}
