//! Brings names, titles and tags to the rule of `myctx-hidden-text`. The server reads them with strict types, so an old
//! one with a hidden character would stop a whole list. PostgreSQL has no Unicode data, so this is no migration.

use anyhow::{Context as _, Result};
use myctx_hidden_text::mark_hidden;
use myctx_types::RecordPrefix;
use sqlx::{AssertSqlSafe, PgConnection};

/// Raise this when `myctx-hidden-text` hides or marks something else, so that the next upgrade reads all names again.
pub(crate) const RULE: &str = "hidden text 1";

const OTHER_THAN_ASCII: &str = r"~ '[^\u0001-\u007f]'";

/// The types that refuse a hidden character. An ID such as a mail folder or the subject of a sign-in stays as it is,
/// because the server compares it with what another system sends.
const NAMES: &[&str] = &[
    "agent_name",
    "audit_reason",
    "display_name",
    "external_key",
    "plugin_name",
    "record_prefix",
    "record_title",
    "short_description",
    "upload_filename",
];

/// Old versions and the texts of documents stay as they are.
const LAST_VERSION: &str = "replaced_at IS NULL";

pub(crate) async fn mark_names(conn: &mut PgConnection) -> Result<()> {
    // A table of another owner is not ours to change.
    let columns: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT a.attrelid::regclass::text, quote_ident(a.attname), t.typname::text
         FROM pg_attribute a JOIN pg_class r ON r.oid = a.attrelid JOIN pg_type t ON t.oid = a.atttypid
         WHERE r.relkind = 'r' AND r.relowner = current_user::regrole AND a.attnum > 0 AND NOT a.attisdropped
           AND t.typnamespace = 'context'::regnamespace AND t.typname = ANY($1)",
    )
    .bind(NAMES)
    .fetch_all(&mut *conn)
    .await?;
    for (table, column, kind) in columns {
        let mark = match kind.as_str() {
            "record_prefix" => marked_prefix,
            _ => marked_name,
        };
        mark_column(conn, &table, &column, "true", mark).await?;
    }
    let versions = "context.record_versions";
    mark_column(conn, versions, "title", LAST_VERSION, marked_name).await?;
    mark_tags(conn, "context.records", "true").await?;
    mark_tags(conn, "context.record_versions", LAST_VERSION).await
}

async fn mark_column(
    conn: &mut PgConnection,
    table: &str,
    column: &str,
    rows: &str,
    mark: fn(&str) -> Result<String>,
) -> Result<()> {
    let names = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT DISTINCT {column}::text FROM {table} WHERE {rows} AND {column} {OTHER_THAN_ASCII}"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let (old, new) = changed(names, mark)?;
    if old.is_empty() {
        return Ok(());
    }
    sqlx::query(AssertSqlSafe(format!(
        "UPDATE {table} SET {column} = m.new FROM unnest($1::text[], $2::text[]) AS m (old, new)
         WHERE {rows} AND {column} = m.old"
    )))
    .bind(old)
    .bind(new)
    .execute(conn)
    .await
    .with_context(|| format!("failed to mark hidden characters in {table}.{column}"))?;
    Ok(())
}

async fn mark_tags(conn: &mut PgConnection, table: &str, rows: &str) -> Result<()> {
    let tags = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT DISTINCT tag FROM {table}, unnest(tags) AS tag WHERE {rows} AND tag {OTHER_THAN_ASCII}"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let (old, new) = changed(tags, marked_name)?;
    if old.is_empty() {
        return Ok(());
    }
    sqlx::query(AssertSqlSafe(format!(
        "UPDATE {table} SET tags = (
           SELECT array_agg(coalesce(m.new, x.tag) ORDER BY x.n)
           FROM unnest(tags) WITH ORDINALITY AS x (tag, n)
           LEFT JOIN unnest($1::text[], $2::text[]) AS m (old, new) ON m.old = x.tag)
         WHERE {rows} AND tags && $1::text[]"
    )))
    .bind(old)
    .bind(new)
    .execute(conn)
    .await
    .with_context(|| format!("failed to mark hidden characters in the tags of {table}"))?;
    Ok(())
}

fn changed(
    names: Vec<String>,
    mark: fn(&str) -> Result<String>,
) -> Result<(Vec<String>, Vec<String>)> {
    names
        .into_iter()
        .map(|old| mark(&old).map(|new| (old, new)))
        .filter(|pair| !matches!(pair, Ok((old, new)) if old == new))
        .collect()
}

fn marked_name(old: &str) -> Result<String> {
    Ok(match mark_hidden(old).trim() {
        // A name of nothing but noise still needs a character.
        "" => "\u{FFFD}",
        name => name,
    }
    .to_owned())
}

/// Without its noise, a folder can have an empty part, which its type removes.
fn marked_prefix(old: &str) -> Result<String> {
    Ok(RecordPrefix::try_new(mark_hidden(old))?.into_inner())
}
