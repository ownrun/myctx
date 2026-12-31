//! Reads the texts of the imported documents for the migration that adds `context.record_imports`. Before, only they
//! named the mails.

use anyhow::{Context as _, Result};
use futures_util::TryStreamExt as _;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_sealing::{DataKey, SealedValue};
use myctx_types::{RecordText, RecordUuid, ShortDescription};
use sqlx::types::Uuid;
use sqlx::{Executor as _, PgConnection};

use crate::migrations::run_migrations;

/// The last migration before `context.record_imports`.
const PLUGIN_NAMES: i64 = 20270108000001;

/// Of a single mail only the first version counts, because that is what the import saved.
/// The import wrote what counts above the first line `---`. PostgreSQL can only cut there if it can read the text.
/// A record that left its space can have more behind its key.
const TEXTS: &str = "
    SELECT v.record_id, split_part(r.external_key, ':detached:', 1),
      split_part(v.body, E'\\n---\\n', 1), v.sealed::bytea
    FROM context.records r JOIN context.record_versions v ON v.record_id = r.id
    WHERE r.kind = 'document' AND r.external_key ~ '^(email|thread):[0-9a-f]{32}:'
      AND (v.version = 1 OR r.external_key LIKE 'thread:%')";

struct Mail {
    record: Uuid,
    key: String,
    sender: Option<String>,
    sealed: Option<Vec<u8>>,
    sent_at: Option<Timestamp>,
}

/// Run the migrations before `context.record_imports`, and read the mails for it. Does nothing if the database has it.
pub(crate) async fn prepare_imports(conn: &mut PgConnection, key: Option<&DataKey>) -> Result<()> {
    // Not by its number, because a later one can be applied already.
    let remembers_imports: bool =
        sqlx::query_scalar("SELECT to_regclass('context.record_imports') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if remembers_imports {
        return Ok(());
    }
    run_migrations(conn, Some(PLUGIN_NAMES)).await?;
    read_mails(conn, key).await
}

/// Put the mails into a temporary table for the migration.
async fn read_mails(conn: &mut PgConnection, key: Option<&DataKey>) -> Result<()> {
    let mut mails = Vec::new();
    {
        // One text at a time, because all of them can be large.
        let mut texts =
            sqlx::query_as::<_, (Uuid, String, String, Option<Vec<u8>>)>(TEXTS).fetch(&mut *conn);
        while let Some((record, own_key, body, sealed)) = texts.try_next().await? {
            let id = RecordUuid::from_non_nil(record)?;
            let body = match &sealed {
                None => RecordText::try_new(body.into())?,
                Some(sealed) => key
                    .context("the database has sensitive mails, and only the main key opens them. Run this again with MYCTX_MAIN_KEY_FILE or MYCTX_MAIN_KEY (before: MYCTX_SERVER_KEY) as the server has it. If it is the right one, the row of mcp.database_key is missing. Restore that row from a backup. Nothing was changed")?
                    .open_text(id, &SealedValue::try_new(sealed.clone())?)
                    .with_context(|| format!("cannot read the sensitive mail {record}. Nothing was changed"))?,
            };
            let body = body.as_ref().expose();
            if own_key.starts_with("thread:") {
                // Somebody may have shortened the list later, so each version counts.
                mails.extend(listed_mails(body, &own_key).map(|key| Mail {
                    record,
                    key,
                    sender: None,
                    sealed: None,
                    sent_at: None,
                }));
            } else {
                let sender = header(body, "- **From:** ").map(ShortDescription::try_shortened);
                let sender = sender.transpose()?.filter(|s| !s.as_str().is_empty());
                let (sender, sealed) = match (sender, key.filter(|_| sealed.is_some())) {
                    (Some(sender), Some(key)) => {
                        let sender = RecordText::try_new(sender.into_inner().into())?;
                        (None, Some(key.seal_text(id, &sender)?.into_inner()))
                    }
                    (sender, _) => (sender.map(ShortDescription::into_inner), None),
                };
                mails.push(Mail {
                    record,
                    key: own_key,
                    sender,
                    sealed,
                    // The mail can have had no valid date.
                    sent_at: header(body, "- **Date:** ").and_then(|date| date.parse().ok()),
                });
            }
        }
    }
    let mut records = Vec::with_capacity(mails.len());
    let mut keys = Vec::with_capacity(mails.len());
    let mut senders = Vec::with_capacity(mails.len());
    let mut sealed = Vec::with_capacity(mails.len());
    let mut sent = Vec::with_capacity(mails.len());
    mails.into_iter().for_each(|mail| {
        records.push(mail.record);
        keys.push(mail.key);
        senders.push(mail.sender);
        sealed.push(mail.sealed);
        sent.push(mail.sent_at.map(|at| at.to_sqlx()));
    });
    conn.execute(
        "CREATE TEMP TABLE imported_mails (record_id uuid, external_key text, sender text, sealed bytea, sent_at timestamptz)
         ON COMMIT DROP",
    )
    .await?;
    sqlx::query(
        "INSERT INTO imported_mails
         SELECT * FROM unnest($1::uuid[], $2::text[], $3::text[], $4::bytea[], $5::timestamptz[])",
    )
    .bind(records)
    .bind(keys)
    .bind(senders)
    .bind(sealed)
    .bind(sent)
    .execute(conn)
    .await
    .context("failed to prepare the imported mails for the upgrade")?;
    Ok(())
}

/// A line above the text of the mail, which can have such lines too.
fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .take_while(|line| *line != "---")
        .find_map(|line| line.strip_prefix(name))
}

/// The keys in the line `- **Message-Keys:**` that belong to the mailbox of the conversation. No import can name a
/// damaged one, so it would keep out all replies.
fn listed_mails(text: &str, conversation: &str) -> impl Iterator<Item = String> {
    let mailbox = conversation.split(':').nth(1).unwrap_or_default();
    let prefix = format!("email:{mailbox}:");
    header(text, "- **Message-Keys:**")
        .unwrap_or_default()
        .split([',', ' ', '\t'])
        .map(|key| key.trim_matches('`'))
        .filter(move |key| {
            key.strip_prefix(&prefix).is_some_and(|hash| {
                hash.len() == 24 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        })
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_lines_above_the_mail_count() {
        let key = |mailbox: char, n: u8| {
            let mailbox = mailbox.to_string().repeat(32);
            format!("email:{mailbox}:{}", n.to_string().repeat(24))
        };
        let text = format!(
            "Email thread\n\n- **Message-Keys:** `{}`, `{}`, `{}`, `{}0`, `{}`, `email:short`\n\n---\n\n- **Message-Keys:** `{}`\n",
            key('a', 1),
            key('a', 2),
            key('b', 3),
            key('a', 5),
            key('a', 6).replace('6', "F"),
            key('a', 4)
        );
        let conversation = format!("thread:{}:{}", "a".repeat(32), "0".repeat(24));
        let listed: Vec<_> = listed_mails(&text, &conversation).collect();
        assert_eq!(listed, [key('a', 1), key('a', 2)]);
        assert_eq!(listed_mails("Email thread", &conversation).count(), 0);
        let mail = "Email from Lee\n\n- **From:** Lee\n\n---\n\n- **Date:** today\n";
        assert_eq!(header(mail, "- **From:** "), Some("Lee"));
        assert_eq!(header(mail, "- **Date:** "), None);
    }
}
