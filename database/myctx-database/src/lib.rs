//! Migrations change tables and data. The access rules are files that an upgrade loads as a whole.

use std::ops::RangeInclusive;

use anyhow::{Context as _, Result};
use myctx_types::{EncryptedValue, RecordUuid};
use sha2::{Digest as _, Sha256};
use sqlx::migrate::{Migration, Migrator};
use sqlx::types::Uuid;
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, PgExecutor, PgPool};

/// Roles, extensions and owner of the database.
pub const SETUP_SQL: &str = include_str!("../../sql/setup.sql");

pub static MIGRATOR: Migrator = sqlx::migrate!("../sql/migrations");

/// All of `database/sql/rules/` in the order of the numbers. The first file removes the loaded rules.
static RULES: Migrator = sqlx::migrate!("../sql/rules");

// shortcut: only one installation is older than the baseline. Remove this once it is upgraded.
const BASELINE: i64 = 20261227000001;
/// The last migration before the baseline changed only rules, so the tables are the same without it.
const LAST_BEFORE_BASELINE: RangeInclusive<i64> = 20261226000003..=20261226000004;

/// Turns documents and files into records, and adds secret fields to the text of their documents.
const RECORDS: i64 = 20270101000001;
const LAST_BEFORE_RECORDS: i64 = 20261231000006;
/// Moves the words of texts to a table of their own.
const LONG_TEXTS: i64 = 20270102000001;
/// What the records and their words need from the rules, which are not there during a migration.
const FILL_RECORDS: &str = "
    SELECT context.search_set_languages(languages) FROM context.search_settings;
    SELECT context.enqueue_parents(ARRAY(SELECT id FROM context.records WHERE kind = 'file' OR sensitive));
    ANALYZE context.records, context.record_texts, context.record_words, context.record_titles, context.record_keys,
      context.record_members, context.record_circles, context.record_links, context.record_versions, context.record_pages, context.record_chunks,
      context.agent_records, context.record_grants, context.audit_log";

/// A secret field from before the records. Its value can be decrypted only with the document and the name.
pub struct SecretField {
    pub document: RecordUuid,
    pub name: String,
    pub value: EncryptedValue,
}

/// Decrypts a field and returns the text that people see.
pub type OpenField<'a> = dyn Fn(&SecretField) -> Result<String> + Send + Sync + 'a;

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

/// A migration that the database has recorded.
#[derive(sqlx::FromRow)]
pub struct AppliedMigration {
    pub version: i64,
    pub checksum: Vec<u8>,
    pub success: bool,
}

/// From the oldest to the newest. Empty before the first [`migrate`].
pub async fn applied_migrations(pool: &PgPool) -> sqlx::Result<Vec<AppliedMigration>> {
    if !records_migrations(pool).await? {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT version, checksum, success FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
}

async fn records_migrations(db: impl PgExecutor<'_>) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
        .fetch_one(db)
        .await
}

/// Refuse a database whose migrations or access rules are not exactly the ones of this binary.
pub async fn check_version(pool: &PgPool) -> Result<()> {
    let applied = applied_migrations(pool)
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
        loaded_rules_version(pool).await? == Some(rules_version()),
        "the access rules in the database are not the ones of this myctx version. Run `myctx db migrate` as the database owner"
    );
    Ok(())
}

async fn access_problems(db: impl PgExecutor<'_>) -> Result<Vec<String>> {
    sqlx::query_scalar(include_str!("../../sql/check.sql"))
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

/// Bring the tables and rules to the version of this binary, or change nothing. Load the rules
/// again if someone changed the rights.
///
/// A database with secret fields needs `open_field` once, and refuses to upgrade without it.
///
/// This takes the connection because sqlx may still hold a lock on it after an error.
pub async fn migrate(mut conn: PgConnection, open_field: Option<&OpenField<'_>>) -> Result<()> {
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
        || loaded_rules_version(&mut *tx).await? != Some(rules_version())
        || !access_problems(&mut *tx).await?.is_empty();
    // Rules use the tables, so they would block or run during a migration.
    if outdated && newest.is_some() {
        remove_rules(&mut tx).await?;
    }
    if newest.is_none_or(|version| version < RECORDS) {
        MIGRATOR
            .run_to(LAST_BEFORE_RECORDS, &mut *tx)
            .await
            .context("failed to apply sqlx migrations")?;
        if let Some(open_field) = open_field {
            read_fields(&mut tx, open_field).await?;
        }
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
    if newest.is_none_or(|version| version < LONG_TEXTS) {
        tx.execute(FILL_RECORDS)
            .await
            .context("failed to make the search index")?;
    }
    tx.commit().await?;
    conn.close().await?;
    Ok(())
}

/// Put the text of every version of every field where the migration to records looks for it.
async fn read_fields(conn: &mut PgConnection, open_field: &OpenField<'_>) -> Result<()> {
    let rows: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT v.id, e.document_id, e.name, v.value::text
         FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let (ids, texts): (Vec<Uuid>, Vec<String>) = rows
        .into_iter()
        .map(|(id, document, name, value)| {
            let field = SecretField {
                document: RecordUuid::from_non_nil(document)?,
                name,
                value: value.parse()?,
            };
            let text = open_field(&field).with_context(|| {
                format!(
                    "cannot read a secret field of the document {document}. Nothing was changed"
                )
            })?;
            Ok((id, text))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    conn.execute(
        "CREATE TEMP TABLE field_values (version_id uuid PRIMARY KEY, value text NOT NULL) ON COMMIT DROP",
    )
    .await?;
    sqlx::query("INSERT INTO field_values SELECT * FROM unnest($1::uuid[], $2::text[])")
        .bind(ids)
        .bind(texts)
        .execute(conn)
        .await
        .context("failed to keep the values of the secret fields for the upgrade")?;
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
