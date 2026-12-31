//! Brings a database to the version of this binary and back, and refuses one of another version.

use std::collections::HashMap;

use anyhow::{Context as _, Result};
use myctx_sealing::{DataKey, OpenedKey, SealedKey};
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, PgExecutor};

use crate::access_rules::{
    RULES, access_problems, loaded_rules_version, remove_rules, rules_version,
};
use crate::data_key::allow_all_keys;
use crate::migrations::{MIGRATOR, applied_migrations, records_migrations, up_migrations};
use crate::old_versions::{
    FILL_RECORDS, LAST_BEFORE_RECORDS, LONG_TEXTS, OpenField, RECORDS, SEALED_TEXTS, SealLogin,
    adopt_baseline, read_fields, seal_logins, seal_texts, seal_uploads,
};
use crate::{imports, names};

/// Sources are called plugins.
const PLUGIN_NAMES: i64 = 20270108000001;

/// What an upgrade needs besides the database.
#[derive(Default)]
pub struct Secrets<'a> {
    /// Needed if there are secret fields from before the records.
    pub open_field: Option<&'a OpenField<'a>>,
    /// Needed if there are logins from before the data key.
    pub seal_login: Option<&'a SealLogin<'a>>,
    /// The key that a database without one gets.
    pub new_key: Option<(SealedKey, OpenedKey)>,
    /// The key that the database has. Needed if there are sensitive mails from before `context.record_imports`.
    pub data_key: Option<DataKey>,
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
        loaded_rules_version(db).await? == Some(rules_version()),
        "the access rules in the database are not the ones of this myctx version. Run `myctx db migrate` as the database owner"
    );
    Ok(())
}

/// Bring the tables and rules to the version of this binary, or change nothing. Load the rules
/// again if someone changed the rights.
///
/// A database refuses the upgrade without the `secrets` that it needs.
///
/// This takes the connection because sqlx may still hold a lock on it after an error.
pub async fn migrate(mut conn: PgConnection, secrets: &Secrets<'_>) -> Result<()> {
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
    let makes_records = newest.is_none_or(|version| version < RECORDS);
    if makes_records {
        MIGRATOR
            .run_to(LAST_BEFORE_RECORDS, &mut *tx)
            .await
            .context("failed to apply sqlx migrations")?;
    }
    let seals_texts = newest.is_none_or(|version| version < SEALED_TEXTS);
    if seals_texts {
        let fields = match secrets.open_field {
            Some(open_field) if makes_records => read_fields(&mut tx, open_field).await?,
            _ => HashMap::new(),
        };
        MIGRATOR
            .run_to(LONG_TEXTS, &mut *tx)
            .await
            .context("failed to apply sqlx migrations")?;
        if let Some((_, opened)) = &secrets.new_key {
            // Without a restore key, the migration refuses a database that has something sensitive.
            if opened.restore_key().is_some() {
                seal_texts(&mut tx, &opened.key, &fields).await?;
                seal_uploads(&mut tx, &opened.key).await?;
            }
            if let Some(seal_login) = secrets.seal_login {
                seal_logins(&mut tx, &opened.key, seal_login).await?;
            }
        }
    }
    // Not by its number, because a later one can be applied already.
    let remembers_imports: bool =
        sqlx::query_scalar("SELECT to_regclass('context.record_imports') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
    if newest.is_some() && !remembers_imports {
        MIGRATOR
            .run_to(PLUGIN_NAMES, &mut *tx)
            .await
            .context("failed to apply sqlx migrations")?;
        let new_key = secrets.new_key.as_ref().map(|(_, opened)| &opened.key);
        imports::read_mails(&mut tx, new_key.or(secrets.data_key.as_ref())).await?;
    }
    MIGRATOR
        .run(&mut *tx)
        .await
        .context("failed to apply sqlx migrations")?;
    if outdated {
        names::mark_names(&mut tx).await?;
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
    if let Some((new_key, _)) = &secrets.new_key {
        // After an incomplete restore, a new key would hide that nobody can read the old values.
        let lost_key: bool = !seals_texts
            && sqlx::query_scalar(
                "SELECT NOT EXISTS (SELECT FROM mcp.database_key) AND (
                   EXISTS (SELECT FROM context.record_versions WHERE sealed IS NOT NULL)
                   OR EXISTS (SELECT FROM ingest.connected_accounts)
                   OR EXISTS (SELECT FROM mcp.blob_uploads WHERE sealed_description IS NOT NULL))",
            )
            .fetch_one(&mut *tx)
            .await?;
        anyhow::ensure!(
            !lost_key,
            "the database has encrypted texts or logins, but the row of mcp.database_key that opens them is missing. Restore that row from a backup. Nothing was changed"
        );
        let saved = sqlx::query(
            "INSERT INTO mcp.database_key (sealed, proof) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&new_key.sealed)
        .bind(&new_key.proof)
        .execute(&mut *tx)
        .await
        .context("failed to save the data key")?;
        if saved.rows_affected() == 1 {
            allow_all_keys(&mut tx).await?;
        }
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
