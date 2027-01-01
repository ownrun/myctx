//! Encrypts everything again for a new data key, after somebody else could open the old one.
use std::time::Duration;

use anyhow::{Context as _, Result};
use jiff_sqlx::ToSqlx as _;
use myctx_connector_host::Connectors;
use myctx_connector_host::sync::seal_list_again;
use myctx_database::connected_accounts::accounts::parse_connected_account_row;
use myctx_database::records::texts::{RowSealed as _, key_error};
use myctx_database::{RowEntityUuid as _, RowTimestamp as _};
use myctx_sealing::KeyId;
use myctx_sealing::Keys;
use myctx_types::{MailChangeUuid, RecordUuid, VersionUuid};
use sqlx::{AssertSqlSafe, Executor as _, PgConnection};
use uuid::Uuid;

/// What was encrypted again.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Counts {
    pub texts: usize,
    pub logins: usize,
    pub uploads: usize,
    pub mail_changes: usize,
}

const IN_USE: &str = "another program uses this database. Stop the server, the worker and all other commands first. Nothing was changed";

/// Nobody else may read or write what this encrypts, or wait for it. This sees only programs that are connected now.
/// What one of the others writes later with the old key, [`allow_only_key`] refuses. But PostgreSQL does not check a
/// value that goes from one column of this type into another one, as in `context._save`. So nobody may read an old value
/// now and save it after the end.
pub(super) async fn lock_alone(tx: &mut PgConnection) -> Result<()> {
    // The connection of a program that has just stopped can stay for a moment.
    for wait in [300, 700, 2000, 0] {
        // Otherwise a transaction sees the same list each time.
        tx.execute("SELECT pg_stat_clear_snapshot()").await?;
        let alone: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT FROM pg_stat_activity
               WHERE datname = current_database() AND usename IN ('myctx_mcp', 'context')
                 AND pid <> pg_backend_pid())",
        )
        .fetch_one(&mut *tx)
        .await?;
        if alone {
            tx.execute("SET LOCAL lock_timeout = '5s'").await?;
            tx.execute(
                "LOCK TABLE mcp.database_key, context.record_texts, context.record_versions, context.record_imports,
                   ingest.connected_accounts, ingest.password_lists, ingest.password_sign_ins, ingest.mail_changes, mcp.blob_uploads,
                   mcp.file_links
                 IN ACCESS EXCLUSIVE MODE",
            )
            .await
            .context(IN_USE)?;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    anyhow::bail!(IN_USE)
}

/// From now on PostgreSQL refuses every value of another data key, in all columns. A server that was not stopped still
/// has the old key, and would save texts that nobody can open. This also checks all values that are there.
pub(super) async fn allow_only_key(tx: &mut PgConnection, key: KeyId) -> Result<()> {
    // The ID is behind the byte for the format.
    let rule = format!(
        "ALTER DOMAIN context.sealed_value ADD CONSTRAINT sealed_value_data_key
         CHECK (substring(value FROM 2 FOR 8) = '\\x{key}'::bytea)"
    );
    tx.execute(AssertSqlSafe(rule))
        .await
        .context("not everything was encrypted again. Nothing was changed")?;
    Ok(())
}

/// Encrypt all values again. If both keys are the same, this only checks that it opens all of them.
///
/// The same text at the same place always looks the same with one key, so a value changes only with another key.
pub(super) async fn encrypt_again(
    tx: &mut PgConnection,
    connectors: &Connectors,
    from: &Keys,
    to: &Keys,
) -> Result<Counts> {
    Ok(Counts {
        texts: texts(tx, from, to).await?,
        logins: logins(tx, connectors, from, to).await?,
        uploads: uploads(tx, from, to).await?,
        mail_changes: mail_changes(tx, from, to).await?,
    })
}

/// The texts of records in all versions, and the senders of their mails.
async fn texts(tx: &mut PgConnection, from: &Keys, to: &Keys) -> Result<usize> {
    let records: Vec<Uuid> = sqlx::query_scalar(
        "SELECT record_id FROM context.record_texts WHERE sealed IS NOT NULL
         UNION SELECT record_id FROM context.record_versions WHERE sealed IS NOT NULL
         UNION SELECT record_id FROM context.record_imports WHERE sealed IS NOT NULL",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut count = 0;
    // One record after the other, because all texts together can be large.
    for id in records {
        let record = RecordUuid::try_from(id)?;
        let texts = sqlx::query(
            "SELECT sealed::bytea FROM context.record_texts WHERE record_id = $1 AND sealed IS NOT NULL
             UNION SELECT sealed::bytea FROM context.record_versions WHERE record_id = $1 AND sealed IS NOT NULL
             UNION SELECT sealed::bytea FROM context.record_imports WHERE record_id = $1 AND sealed IS NOT NULL",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        count += texts.len();
        for text in &texts {
            let old = text.sealed("sealed")?;
            let new = from
                .open_text(record, &old)
                .and_then(|text| to.seal_text(record, &text))
                .map_err(key_error)
                .with_context(|| format!("a text of the record {record} does not open"))?;
            if new == old {
                continue;
            }
            for update in [
                "UPDATE context.record_texts SET sealed = $3 WHERE record_id = $1 AND sealed = $2",
                "UPDATE context.record_versions SET sealed = $3 WHERE record_id = $1 AND sealed = $2",
                "UPDATE context.record_imports SET sealed = $3 WHERE record_id = $1 AND sealed = $2",
            ] {
                sqlx::query(update)
                    .bind(id)
                    .bind(old.as_bytes())
                    .bind(new.as_bytes())
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    Ok(count)
}

/// The logins of connected accounts, and the lists of password managers.
async fn logins(
    tx: &mut PgConnection,
    connectors: &Connectors,
    from: &Keys,
    to: &Keys,
) -> Result<usize> {
    let rows = sqlx::query(
        "SELECT a.*, l.list, l.read_at FROM ingest.connected_accounts a LEFT JOIN ingest.password_lists l ON l.connected_account_id = a.id",
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in &rows {
        let account = connectors.read_account(parse_connected_account_row(row)?)?;
        let closed = || {
            format!(
                "the login of the connected account {:?} ({}) does not open",
                account.name, account.id
            )
        };
        let endpoint = &account.settings.endpoint;
        let login = account
            .seal_login_again(from, to, endpoint)
            .with_context(closed)?;
        let binding = account.login_binding(endpoint);
        let list = row
            .opt_sealed("list")?
            .map(|list| seal_list_again(&binding, from, to, &list))
            .transpose()
            .with_context(|| {
                format!(
                    "the list of the connected account {:?} ({}) does not open",
                    account.name, account.id
                )
            })?;
        let Some(login) = login else {
            continue;
        };
        // This also deletes the list, and the sign-ins that wait for the phone.
        sqlx::query("UPDATE ingest.connected_accounts SET login = $2 WHERE id = $1")
            .bind(account.id.as_uuid())
            .bind(login.as_bytes())
            .execute(&mut *tx)
            .await?;
        if let Some(list) = list {
            sqlx::query(
                "INSERT INTO ingest.password_lists (connected_account_id, list, read_at) VALUES ($1, $2, $3)",
            )
            .bind(account.id.as_uuid())
            .bind(list.as_bytes())
            .bind(row.timestamp("read_at").to_sqlx())
            .execute(&mut *tx)
            .await?;
        }
    }
    Ok(rows.len())
}

/// The descriptions of uploads that are not finished.
async fn uploads(tx: &mut PgConnection, from: &Keys, to: &Keys) -> Result<usize> {
    let rows = sqlx::query(
        "SELECT file_id, sealed_description FROM mcp.blob_uploads WHERE sealed_description IS NOT NULL",
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in &rows {
        let file: VersionUuid = row.entity_uuid("file_id")?;
        let old = row.sealed("sealed_description")?;
        let new = from
            .open_upload(file, &old)
            .and_then(|description| to.seal_upload(file, &description))
            .map_err(key_error)
            .with_context(|| format!("the description of the upload {file} does not open"))?;
        if new != old {
            sqlx::query("UPDATE mcp.blob_uploads SET sealed_description = $2 WHERE file_id = $1")
                .bind(file.as_uuid())
                .bind(new.as_bytes())
                .execute(&mut *tx)
                .await?;
        }
    }
    Ok(rows.len())
}

/// Where the mails were that somebody moved.
async fn mail_changes(tx: &mut PgConnection, from: &Keys, to: &Keys) -> Result<usize> {
    let rows = sqlx::query("SELECT id, sealed FROM ingest.mail_changes WHERE sealed IS NOT NULL")
        .fetch_all(&mut *tx)
        .await?;
    for row in &rows {
        let change: MailChangeUuid = row.entity_uuid("id")?;
        let old = row.sealed("sealed")?;
        let new = from
            .open_mail_change(change, &old)
            .and_then(|mail| to.seal_mail_change(change, &mail))
            .map_err(key_error)
            .with_context(|| format!("the moved mail {change} does not open"))?;
        if new != old {
            sqlx::query("UPDATE ingest.mail_changes SET sealed = $2 WHERE id = $1")
                .bind(change.as_uuid())
                .bind(new.as_bytes())
                .execute(&mut *tx)
                .await?;
        }
    }
    Ok(rows.len())
}
