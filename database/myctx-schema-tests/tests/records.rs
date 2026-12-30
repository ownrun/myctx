//! The upgrade that turns documents, files and secret fields into records, on data that the rules from before it
//! made. The rules come from the history of this repository.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use myctx_age_keys::{ClassicalKeys, ParsedIdentities, new_identity};
use myctx_schema::{OldLogin, OpenField, SecretField, Secrets};
use myctx_schema_tests::{TestDatabase, describe, exclusive};
use myctx_sealing::{DatabaseKey, LoginPlace, SealedKey};
use myctx_types::{PluginUuid, RecordUuid, SealedValue};
use rstest::rstest;
use sqlx::types::Uuid;
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection};

/// The last commit with the rules from before the records, and its last migration.
const OLD_RULES: &str = "090e3521";
const OLD_TABLES: i64 = 20261231000006;
const NEW_TABLES: i64 = 20270101000001;

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(args)
        .output()
        .context("running git")?;
    anyhow::ensure!(
        output.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

async fn load_old_rules(conn: &mut PgConnection) -> Result<()> {
    let folder = "database/sql/rules/";
    let mut tx = conn.begin().await?;
    let files = git(&["ls-tree", "--name-only", OLD_RULES, folder])?;
    for file in files.lines().filter(|file| file.ends_with(".sql")) {
        let sql = git(&["show", &format!("{OLD_RULES}:{file}")])?;
        tx.execute(AssertSqlSafe(sql))
            .await
            .with_context(|| file.to_owned())?;
    }
    tx.commit().await?;
    Ok(())
}

/// A database as it was before the upgrade, with a family that used everything.
async fn old_family(db: &TestDatabase, pgvector: bool) -> Result<()> {
    db.admin.execute(myctx_schema::SETUP_SQL).await?;
    let mut owner = PgConnection::connect(&db.owner_url).await?;
    myctx_schema::MIGRATOR
        .run_to(OLD_TABLES, &mut owner)
        .await?;
    load_old_rules(&mut owner).await?;
    owner.close().await?;
    let mut seed = include_str!("upgrade/seed.sql").to_owned();
    if !pgvector {
        seed = seed
            .replace("CREATE EXTENSION vector;", "")
            .replace("::vector", "");
    }
    // Every paragraph is a request, so it needs its own transaction.
    let mut admin = db.admin.acquire().await?;
    for paragraph in seed.split("\n\n") {
        let mut tx = admin.begin().await?;
        tx.execute(AssertSqlSafe(paragraph))
            .await
            .with_context(|| paragraph.to_owned())?;
        tx.commit().await?;
    }
    Ok(())
}

/// Record what everyone gets from the old or new rules.
async fn look(db: &TestDatabase, state: &str, rules: &str) -> Result<()> {
    sqlx::query("CALL test.look($1, $2)")
        .bind(state)
        .bind(rules)
        .execute(&db.admin)
        .await?;
    Ok(())
}

async fn differences(db: &TestDatabase, old: &str, new: &str) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(include_str!("upgrade/differences.sql"))
        .bind(old)
        .bind(new)
        .fetch_all(&db.admin)
        .await?)
}

/// A key for the database, and the server key that opens it.
fn new_key() -> Result<((SealedKey, DatabaseKey), ParsedIdentities)> {
    let (secret, server) = new_identity()?;
    let (_, recovery) = new_identity()?;
    let opens = ParsedIdentities::parse(secret.expose_secret(), ClassicalKeys::Refused)?;
    Ok((SealedKey::generate(&[server, recovery], &opens)?, opens))
}

fn login_place(old: &OldLogin) -> Result<LoginPlace<'static>> {
    Ok(LoginPlace {
        plugin: PluginUuid::from_non_nil(old.id)?,
        owner: "",
        endpoint: "imap.example.com:993",
    })
}

/// Encrypts the bytes that the old column has, instead of decrypting them first.
fn seal_login(key: &DatabaseKey, old: &OldLogin) -> Result<SealedValue> {
    Ok(key.seal_login(&login_place(old)?, &old.credentials_enc)?)
}

/// What the server reads from the database after the upgrade.
async fn open_texts(db: &TestDatabase, server_key: &ParsedIdentities) -> Result<()> {
    let (sealed, proof) = sqlx::query_as("SELECT sealed, proof FROM mcp.sealed_database_key()")
        .fetch_one(&db.admin)
        .await?;
    let (key, _) = SealedKey { sealed, proof }.open(server_key)?;
    db.admin
        .execute("CREATE TABLE test.opened (sealed bytea PRIMARY KEY, body text)")
        .await?;
    let rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT record_id, sealed FROM context.record_texts WHERE sealed IS NOT NULL
         UNION SELECT record_id, sealed FROM context.record_versions WHERE sealed IS NOT NULL",
    )
    .fetch_all(&db.admin)
    .await?;
    for (record, sealed) in rows {
        let text = key.open_text(
            RecordUuid::from_non_nil(record)?,
            &SealedValue::try_new(sealed.clone())?,
        )?;
        sqlx::query("INSERT INTO test.opened VALUES ($1, $2)")
            .bind(sealed)
            .bind(text)
            .execute(&db.admin)
            .await?;
    }
    Ok(())
}

/// Returns the server key.
async fn upgrade(db: &TestDatabase) -> Result<ParsedIdentities> {
    let values: HashMap<(String, String, String), String> =
        sqlx::query_as::<_, (String, String, String, String)>(
            "SELECT e.document_id::text, e.name::text, x.stored, x.value FROM test.field_values x
             JOIN vault.field_versions v ON v.id = x.version_id JOIN vault.entries e ON e.id = v.entry_id",
        )
        .fetch_all(&db.admin)
        .await?
        .into_iter()
        .map(|(document, name, stored, value)| ((document, name, stored), value))
        .collect();
    // The server can decrypt a value only with its document and name.
    let open = |field: &SecretField| {
        values
            .get(&(
                field.document.to_string(),
                field.name.clone(),
                field.value.as_str().to_owned(),
            ))
            .cloned()
            .context("the value, name and document do not belong together")
    };
    let (new_key, server_key) = new_key()?;
    let secrets = Secrets {
        open_field: Some(&open),
        seal_login: Some(&seal_login),
        new_key: Some(new_key),
        database_key: None,
    };
    myctx_schema::migrate(PgConnection::connect(&db.owner_url).await?, &secrets).await?;
    Ok(server_key)
}

#[tokio::test]
async fn everyone_keeps_what_they_had() -> Result<()> {
    exclusive(async |db| {
        old_family(db, true).await?;
        db.admin.execute(include_str!("upgrade/before.sql")).await?;
        look(db, "old", "old").await?;
        db.admin.execute(include_str!("upgrade/traps.sql")).await?;
        let server_key = upgrade(db).await?;
        db.admin
            .execute("DROP EVENT TRIGGER traps; DROP FUNCTION test.trap() CASCADE")
            .await?;
        open_texts(db, &server_key).await?;
        db.admin.execute(include_str!("upgrade/after.sql")).await?;
        look(db, "new", "new").await?;
        for check in [
            include_str!("upgrade/wrong_dates.sql"),
            include_str!("upgrade/wrong_state.sql"),
        ] {
            let wrong: Vec<String> = sqlx::query_scalar(check).fetch_all(&db.admin).await?;
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        }
        let mut expected: Vec<&str> = include_str!("upgrade/differences.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        expected.sort_unstable();
        let found = differences(db, "old", "new").await?;
        assert!(found == expected, "{}", found.join("\n"));

        let conn = PgConnection::connect(&db.owner_url).await?;
        let error = myctx_schema::revert(conn, NEW_TABLES)
            .await
            .err()
            .context("nobody can undo the encryption")?;
        assert!(
            format!("{error:#}").contains("Restore the backup"),
            "{error:#}"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_upgrade_without_the_values_of_the_fields_changes_nothing() -> Result<()> {
    exclusive(async |db| {
        old_family(db, true).await?;
        db.admin.execute(include_str!("upgrade/before.sql")).await?;
        look(db, "old", "old").await?;
        let tables = describe(&db.admin).await?;
        let wrong_key = |_: &SecretField| anyhow::bail!("wrong key");
        let attempts: [(Option<&OpenField<'_>>, &str); 2] = [
            (None, "The database has secret fields"),
            (Some(&wrong_key), "wrong key"),
        ];
        for (open_field, reason) in attempts {
            let conn = PgConnection::connect(&db.owner_url).await?;
            let secrets = Secrets {
                open_field,
                seal_login: Some(&seal_login),
                new_key: Some(new_key()?.0),
                database_key: None,
            };
            let error = myctx_schema::migrate(conn, &secrets)
                .await
                .err()
                .context("the upgrade must fail")?;
            let error = format!("{error:#}");
            assert!(error.contains(reason), "{error}");
            assert!(!error.contains("zq") && !error.contains("v1:"), "{error}");
        }
        assert!(tables == describe(&db.admin).await?);
        look(db, "again", "old").await?;
        assert_eq!(differences(db, "old", "again").await?, [""; 0]);

        db.admin
            .execute(
                "UPDATE context.documents SET body = repeat('long ', 50000) WHERE id = test.d(1)",
            )
            .await?;
        let error = format!(
            "{:#}",
            upgrade(db).await.err().context("the upgrade must fail")?
        );
        assert!(
            error
                .contains("d0000000-0000-7000-8000-000000000001 has no room for its secret fields"),
            "{error}"
        );
        Ok(())
    })
    .await
}

#[rstest]
#[tokio::test]
async fn the_upgrade_can_be_undone_while_the_old_tables_can_hold_everything(
    #[values(true, false)] pgvector: bool,
) -> Result<()> {
    exclusive(async |db| {
        old_family(db, pgvector).await?;
        // Fields cannot go back, and neither can the level of an assistant without files, which counts for documents too.
        db.admin
            .execute(
                "DELETE FROM vault.field_versions; DELETE FROM vault.entries WHERE kind = 'field';
                 UPDATE vault.agents SET files_enabled = true",
            )
            .await?;
        db.admin.execute(include_str!("upgrade/before.sql")).await?;
        look(db, "old", "old").await?;
        let server_key = upgrade(db).await?;
        // Encrypted texts cannot go back either, so somebody with the key has to open them first.
        open_texts(db, &server_key).await?;
        db.admin
            .execute(
                "SET LOCAL session_replication_role = replica;
                 UPDATE context.record_texts t SET body = o.body, sealed = NULL FROM test.opened o WHERE o.sealed = t.sealed;
                 UPDATE context.record_versions v SET body = o.body, sealed = NULL FROM test.opened o WHERE o.sealed = v.sealed",
            )
            .await?;

        // Everything that the old tables cannot hold must stop it.
        // A failed migration can leave a lock on its connection.
        let mut admin = db.admin.acquire().await?.detach();
        let mut tx = admin.begin().await?;
        tx.execute(include_str!("../../sql/rules/00_reset.sql")).await?;
        for change in [
            "INSERT INTO context.audit_log (table_name, action, space, record_id) VALUES ('context.records', 'UPDATE', 'mom', uuidv7())",
            "UPDATE context.agents SET level = 'read'",
            "UPDATE context.agents SET level = 'find'",
            "INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at)
             SELECT a.user_id, a.agent_id, r.id, 'edit', 'edit', now() FROM context.agents a, context.records r WHERE r.title = 'lease.pdf'",
            "INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at, ends_at)
             SELECT a.user_id, a.agent_id, r.id, 'read', 'read', now(), now() FROM context.agents a, context.records r WHERE r.title = 'lease.pdf'",
            "UPDATE context.record_versions SET purge_at = now() WHERE replaced_at IS NOT NULL",
            "UPDATE context.records SET deleted_at = now(), purge_at = now()",
            "UPDATE context.records SET prefix = 'travel'",
            "UPDATE context.records SET sensitive = true WHERE title = 'Visa for Lee'",
            "UPDATE context.records SET ends_on = now() WHERE title = 'lease.pdf'",
            "UPDATE context.records SET external_key = 'paperless:0123456789abcdef0123456789abcdef:1' WHERE title = 'lease.pdf'",
            "UPDATE context.records SET space = 'family' WHERE title = 'lease.pdf'",
            "UPDATE context.records SET tags = '{home}' WHERE title = 'lease.pdf'",
            "UPDATE context.record_links SET relation = 'needs' WHERE relation = 'attachment'",
            "DELETE FROM context.record_links WHERE relation = 'attachment'",
            "INSERT INTO context.record_links (from_id, to_id, relation)
             SELECT d.id, f.id, 'attachment' FROM context.records d, context.records f WHERE d.title = 'Wifi' AND f.title = 'lease.pdf'",
            "DELETE FROM context.record_members WHERE record_id = (SELECT id FROM context.records WHERE title = 'lease.pdf')",
            "DELETE FROM context.record_circles WHERE record_id = (SELECT id FROM context.records WHERE title = 'back.pdf')",
            "DELETE FROM context.agent_records WHERE record_id = (SELECT id FROM context.records WHERE title = 'lease.pdf')",
        ] {
            let mut attempt = tx.begin().await?;
            attempt.execute("SET LOCAL session_replication_role = replica").await?;
            let changed = attempt.execute(change).await?.rows_affected();
            assert!(changed > 0, "{change}");
            let error = myctx_schema::MIGRATOR.undo(&mut *attempt, OLD_TABLES).await.err();
            let error = format!("{error:?}");
            assert!(error.contains("55000"), "{change}: {error}");
            attempt.rollback().await?;
        }
        tx.rollback().await?;
        admin.close().await?;

        myctx_schema::revert(PgConnection::connect(&db.owner_url).await?, OLD_TABLES).await?;
        load_old_rules(&mut PgConnection::connect(&db.owner_url).await?).await?;
        look(db, "back", "old").await?;
        assert_eq!(
            differences(db, "old", "back").await?,
            [
                // The upgrade removes the names of fields from the log.
                "gained: opened dad (dad)",
                // The worker makes the vector of a name with a description again.
                "lost: meaning front-sharp.pdf 0 (dad, dad-home, dad-unknown)",
                // The upgrade deletes the text of a sensitive file. The server reads it again from the file.
                "lost: meaning front-sharp.pdf 1 (dad, dad-home)",
                "lost: meaning lease.pdf 0 (mom, mom-home, mom-nofiles, mom-selected)",
                // The upgrade ends all approvals.
                "lost: open with approval front-sharp.pdf (dad-home, mom-selected)",
                "lost: opened Passport dad (dad)",
                "lost: page front-sharp.pdf 1 1 (bob, dad, lee, mom)",
                "lost: search Passport zqfrontpage (bob, dad, dad-home, lee, mom, mom-selected)",
                "lost: search front-sharp.pdf passport (bob, dad, dad-home, lee, mom, mom-selected)",
                "lost: search front-sharp.pdf zqfrontpage (bob, dad, dad-home, lee, mom, mom-selected)",
            ]
        );
        Ok(())
    })
    .await
}
