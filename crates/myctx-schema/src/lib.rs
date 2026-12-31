//! What does the database look like?
//!
//! Never knows: Who uses the database, and for what.
//!
//! Migrations change tables and data. The access rules are files that an upgrade loads as a whole. Before the first
//! upgrade, an administrator runs [`SETUP_SQL`].
//!
//! It talks to PostgreSQL, because an upgrade also does what SQL cannot, such as encrypting. [`migrate`], [`revert`] and
//! [`allow_all_keys`] need the login of the owner. The others only read, and the login of the server is enough.
//!
//! It promises that an upgrade and the way back change everything or nothing. It does not log.

use std::collections::HashMap;
use std::ops::RangeInclusive;

use anyhow::{Context as _, Result};
use myctx_age_keys::AgeIdentities;
use myctx_sealing::{DataKey, Keys, OpenedKey, SealedKey, SealedValue};
use myctx_types::{RecordUuid, VersionUuid};
use sha2::{Digest as _, Sha256};
use sqlx::migrate::{Migration, Migrator};
use sqlx::types::Uuid;
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, PgExecutor};
use zeroize::Zeroizing;

mod imports;
mod names;

/// Roles, extensions and owner of the database.
pub const SETUP_SQL: &str = include_str!("../../../database/sql/setup.sql");

pub static MIGRATOR: Migrator = sqlx::migrate!("../../database/sql/migrations");

/// All of `database/sql/rules/` in the order of the numbers. The first file removes the loaded rules.
static RULES: Migrator = sqlx::migrate!("../../database/sql/rules");

// shortcut: only one installation is older than the baseline. Remove this once it is upgraded.
const BASELINE: i64 = 20261227000001;
/// The last migration before the baseline changed only rules, so the tables are the same without it.
const LAST_BEFORE_BASELINE: RangeInclusive<i64> = 20261226000003..=20261226000004;

/// Turns documents and files into records, and adds secret fields to the text of their documents.
const RECORDS: i64 = 20270101000001;
const LAST_BEFORE_RECORDS: i64 = 20261231000006;
/// Moves the words of texts to a table of their own.
const LONG_TEXTS: i64 = 20270102000001;
/// Sensitive texts and logins are encrypted.
const SEALED_TEXTS: i64 = 20270103000001;
/// Sources are called plugins.
const PLUGIN_NAMES: i64 = 20270108000001;
/// What the records and their words need from the rules, which are not there during a migration.
const FILL_RECORDS: &str = "
    SELECT context.search_set_languages(languages) FROM context.search_settings;
    SELECT context.enqueue_parents(ARRAY(SELECT id FROM context.records WHERE kind = 'file'));
    ANALYZE context.records, context.record_texts, context.record_words, context.record_titles, context.record_keys,
      context.record_members, context.record_circles, context.record_links, context.record_versions, context.record_pages, context.record_chunks,
      context.agent_records, context.record_grants, context.audit_log";

/// A secret field from before the records. Its value can be decrypted only with the document and the name.
pub struct SecretField {
    pub document: RecordUuid,
    pub name: String,
    /// `v1:<key ID>:<nonce and ciphertext>`
    pub value: String,
}

/// Decrypts a field and returns the text that people see.
pub type OpenField<'a> = dyn Fn(&SecretField) -> Result<String> + Send + Sync + 'a;

/// The login of a connected service from before the data key.
#[derive(sqlx::FromRow)]
pub struct OldLogin {
    pub id: Uuid,
    pub owner_user_id: Uuid,
    pub aad_owner: String,
    pub name: String,
    pub kind: String,
    pub config: serde_json::Value,
    pub credentials_enc: Vec<u8>,
    pub credentials_nonce: Vec<u8>,
    pub key_version: i16,
}

/// Decrypts a login with its old key and encrypts it with the new one.
pub type SealLogin<'a> = dyn Fn(&DataKey, &OldLogin) -> Result<SealedValue> + Send + Sync + 'a;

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

/// Forward migrations only.
pub fn up_migrations() -> impl Iterator<Item = &'static Migration> {
    MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
}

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

async fn records_migrations(db: impl PgExecutor<'_>) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
        .fetch_one(db)
        .await
}

/// Open the key that the database holds. A database without one, or from before the keys, gives an empty set.
pub async fn load_keys(
    db: impl PgExecutor<'_> + Copy,
    main_key: Option<&AgeIdentities>,
) -> Result<Keys> {
    let known: bool =
        sqlx::query_scalar("SELECT to_regprocedure('mcp.sealed_database_key()') IS NOT NULL")
            .fetch_one(db)
            .await?;
    if !known {
        return Ok(Keys::default());
    }
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT sealed, proof FROM mcp.sealed_database_key()")
            .fetch_optional(db)
            .await?;
    let Some((sealed, proof)) = row else {
        return Ok(Keys::default());
    };
    let main_key = main_key.context(
        "the database has encrypted texts or logins, but MYCTX_MAIN_KEY_FILE and MYCTX_MAIN_KEY are missing (before: MYCTX_SERVER_KEY)",
    )?;
    Ok(SealedKey { sealed, proof }.open(main_key)?.into())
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

async fn access_problems(db: impl PgExecutor<'_>) -> Result<Vec<String>> {
    sqlx::query_scalar(include_str!("../../../database/sql/check.sql"))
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

/// `myctx db key replace-data-key` lets PostgreSQL refuse values of every other data key. Another new key needs that to
/// end first.
pub async fn allow_all_keys(conn: &mut PgConnection) -> sqlx::Result<()> {
    conn.execute(
        "ALTER DOMAIN context.sealed_value DROP CONSTRAINT IF EXISTS sealed_value_data_key",
    )
    .await?;
    Ok(())
}

/// What stands for the values of the fields of each document until they are encrypted.
type Fields = HashMap<Uuid, Vec<(String, Zeroizing<String>)>>;

/// Read the secret fields. The migration to records puts them into the texts, but PostgreSQL never gets a value: it
/// works with random placeholders.
async fn read_fields(conn: &mut PgConnection, open_field: &OpenField<'_>) -> Result<Fields> {
    let rows: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT v.id, e.document_id, e.name, v.value::text
         FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut fields = Fields::new();
    let (ids, placeholders): (Vec<Uuid>, Vec<String>) = rows
        .into_iter()
        .map(|(id, document, name, value)| {
            let field = SecretField {
                document: RecordUuid::from_non_nil(document)?,
                name,
                value,
            };
            let text = Zeroizing::new(open_field(&field).with_context(|| {
                format!(
                    "cannot read a secret field of the document {document}. Nothing was changed"
                )
            })?);
            let known = fields.entry(document).or_default();
            // The same value looks the same, so the migration sees whether a text changed.
            let placeholder = match known.iter().find(|(_, value)| *value == text) {
                Some((placeholder, _)) => placeholder.clone(),
                None => {
                    let placeholder = placeholder(&text);
                    known.push((placeholder.clone(), text));
                    placeholder
                }
            };
            Ok((id, placeholder))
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
        .bind(placeholders)
        .execute(conn)
        .await
        .context("failed to prepare the secret fields for the upgrade")?;
    Ok(fields)
}

/// The migration makes a fence around the value that is longer than any row of `~` in it.
fn placeholder(value: &str) -> String {
    let longest = value.split(|c| c != '~').map(str::len).max().unwrap_or(0);
    format!("{:032x}{}", rand::random::<u128>(), "~".repeat(longest))
}

/// Encrypt each different text of each sensitive record for the migration that stores them so.
// shortcut: holds all of them in memory and sends them at once, fine up to some hundred MB. Batch them beyond that.
async fn seal_texts(conn: &mut PgConnection, key: &DataKey, fields: &Fields) -> Result<()> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT r.id, t.body::text FROM context.record_texts t JOIN context.records r ON r.id = t.record_id
         WHERE r.sensitive
         UNION SELECT r.id, v.body FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
         WHERE r.sensitive",
    )
    .fetch_all(&mut *conn)
    .await?;
    let sealed = rows
        .iter()
        .map(|(record, body)| {
            let text = fields.get(record).into_iter().flatten().fold(
                Zeroizing::new(body.clone()),
                |text, (placeholder, value)| {
                    Zeroizing::new(text.replace(placeholder.as_str(), value))
                },
            );
            Ok(key
                .seal_text(RecordUuid::from_non_nil(*record)?, &text.parse()?)?
                .into_inner())
        })
        .collect::<Result<Vec<_>>>()?;
    let (records, bodies): (Vec<Uuid>, Vec<String>) = rows.into_iter().unzip();
    conn.execute(
        "CREATE TEMP TABLE sealed_texts (record_id uuid, body text, sealed bytea) ON COMMIT DROP",
    )
    .await?;
    sqlx::query(
        "INSERT INTO sealed_texts SELECT * FROM unnest($1::uuid[], $2::text[], $3::bytea[])",
    )
    .bind(records)
    .bind(bodies)
    .bind(sealed)
    .execute(conn)
    .await
    .context("failed to prepare the sensitive texts for the upgrade")?;
    Ok(())
}

/// Encrypt the descriptions of sensitive uploads.
async fn seal_uploads(conn: &mut PgConnection, key: &DataKey) -> Result<()> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT file_id, description FROM mcp.blob_uploads WHERE sensitive AND description <> ''",
    )
    .fetch_all(&mut *conn)
    .await?;
    let (files, sealed): (Vec<Uuid>, Vec<Vec<u8>>) = rows
        .iter()
        .map(|(file, description)| {
            let sealed =
                key.seal_upload(VersionUuid::from_non_nil(*file)?, &description.parse()?)?;
            Ok((*file, sealed.into_inner()))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    conn.execute("CREATE TEMP TABLE sealed_uploads (file_id uuid, sealed bytea) ON COMMIT DROP")
        .await?;
    sqlx::query("INSERT INTO sealed_uploads SELECT * FROM unnest($1::uuid[], $2::bytea[])")
        .bind(files)
        .bind(sealed)
        .execute(conn)
        .await
        .context("failed to prepare the descriptions of uploads for the upgrade")?;
    Ok(())
}

/// Encrypt the login of each source with the data key.
async fn seal_logins(
    conn: &mut PgConnection,
    key: &DataKey,
    seal_login: &SealLogin<'_>,
) -> Result<()> {
    let rows: Vec<OldLogin> = sqlx::query_as(
        "SELECT id, owner_user_id, aad_owner, name::text, kind::text, config, credentials_enc, credentials_nonce,
           key_version::smallint
         FROM ingest.sources",
    )
    .fetch_all(&mut *conn)
    .await?;
    let (ids, logins): (Vec<Uuid>, Vec<Vec<u8>>) = rows
        .iter()
        .map(|old| {
            let login = seal_login(key, old).with_context(|| {
                format!(
                    "cannot read the login of the source {:?} ({}). Nothing was changed. Give the right MYCTX_SOURCES_KEY, or first remove the source with the old version",
                    old.name, old.id
                )
            })?;
            Ok((old.id, login.into_inner()))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    conn.execute("CREATE TEMP TABLE sealed_logins (source_id uuid, login bytea) ON COMMIT DROP")
        .await?;
    sqlx::query("INSERT INTO sealed_logins SELECT * FROM unnest($1::uuid[], $2::bytea[])")
        .bind(ids)
        .bind(logins)
        .execute(conn)
        .await
        .context("failed to prepare the logins for the upgrade")?;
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
