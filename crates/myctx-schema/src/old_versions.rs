//! Upgrades from versions before v0.2.0, which had secret fields and did not encrypt sensitive texts. A new database
//! passes through the same migrations.

use std::collections::HashMap;
use std::ops::RangeInclusive;

use anyhow::{Context as _, Result};
use myctx_sealing::{DataKey, OpenedKey, SealedValue};
use myctx_types::{RecordUuid, VersionUuid};
use sqlx::types::Uuid;
use sqlx::{Executor as _, PgConnection};
use zeroize::Zeroizing;

use crate::migrations::{MIGRATOR, run_migrations};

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
pub(crate) const SEALED_TEXTS: i64 = 20270103000001;

/// What the records and their words need from the rules, which are not there during a migration.
pub(crate) const FILL_RECORDS: &str = "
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

/// Reads what older versions encrypted with other keys.
#[derive(Default)]
pub struct OldSecrets<'a> {
    /// Needed if there are secret fields from before the records.
    pub open_field: Option<&'a OpenField<'a>>,
    /// Needed if there are logins from before the data key.
    pub seal_login: Option<&'a SealLogin<'a>>,
}

/// Run the migrations before [`SEALED_TEXTS`], and encrypt what that one stores. `newest` is the last one that the
/// database has.
pub(crate) async fn prepare_sealing(
    conn: &mut PgConnection,
    newest: Option<i64>,
    new_key: Option<&OpenedKey>,
    old: &OldSecrets<'_>,
) -> Result<()> {
    let mut fields = Fields::new();
    if newest.is_none_or(|version| version < RECORDS) {
        run_migrations(conn, Some(LAST_BEFORE_RECORDS)).await?;
        if let Some(open_field) = old.open_field {
            fields = read_fields(conn, open_field).await?;
        }
    }
    run_migrations(conn, Some(LONG_TEXTS)).await?;
    let Some(new_key) = new_key else {
        return Ok(());
    };
    // Without a restore key, the migration refuses a database that has something sensitive.
    if new_key.restore_key().is_some() {
        seal_texts(conn, &new_key.key, &fields).await?;
        seal_uploads(conn, &new_key.key).await?;
    }
    if let Some(seal_login) = old.seal_login {
        seal_logins(conn, &new_key.key, seal_login).await?;
    }
    Ok(())
}

/// The baseline creates what the migrations before it created. Record it instead of running it.
pub(crate) async fn adopt_baseline(conn: &mut PgConnection) -> Result<()> {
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
