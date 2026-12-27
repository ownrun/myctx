//! The upgrade that turns documents, files and secret fields into records, on data that the rules from before it
//! made. The rules come from the history of this repository.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use myctx_database::{OpenField, SecretField};
use myctx_database_tests::{TestDatabase, describe, exclusive};
use rstest::rstest;
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection};

/// The last commit with the rules from before the records, and its last migration.
const OLD_RULES: &str = "090e3521";
const OLD_TABLES: i64 = 20261231000006;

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
    db.admin.execute(myctx_database::SETUP_SQL).await?;
    let mut owner = PgConnection::connect(&db.owner_url).await?;
    myctx_database::MIGRATOR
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

async fn upgrade(db: &TestDatabase) -> Result<()> {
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
    myctx_database::migrate(PgConnection::connect(&db.owner_url).await?, Some(&open)).await
}

#[tokio::test]
async fn everyone_keeps_what_they_had() -> Result<()> {
    exclusive(async |db| {
        old_family(db, true).await?;
        db.admin.execute(include_str!("upgrade/before.sql")).await?;
        look(db, "old", "old").await?;
        upgrade(db).await?;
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
            let error = myctx_database::migrate(conn, open_field)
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
        // Fields cannot go back.
        db.admin
            .execute("DELETE FROM vault.field_versions; DELETE FROM vault.entries WHERE kind = 'field'")
            .await?;
        db.admin.execute(include_str!("upgrade/before.sql")).await?;
        look(db, "old", "old").await?;
        upgrade(db).await?;

        // Everything that the old tables cannot hold must stop it.
        // A failed migration can leave a lock on its connection.
        let mut admin = db.admin.acquire().await?.detach();
        let mut tx = admin.begin().await?;
        tx.execute(include_str!("../../sql/rules/00_reset.sql")).await?;
        for change in [
            "INSERT INTO context.audit_log (table_name, action, space, record_id) VALUES ('context.records', 'UPDATE', 'mom', uuidv7())",
            "UPDATE context.agents SET documents_level = 'read'",
            "UPDATE context.agents SET files_level = 'read'",
            "UPDATE context.record_grants SET level = 'edit'",
            "UPDATE context.record_grants SET ends_at = now()",
            "UPDATE context.record_texts SET body = repeat('a', 250001)",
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
            let error = myctx_database::MIGRATOR.undo(&mut *attempt, OLD_TABLES).await.err();
            let error = format!("{error:?}");
            assert!(error.contains("55000"), "{change}: {error}");
            attempt.rollback().await?;
        }
        tx.rollback().await?;
        admin.close().await?;

        myctx_database::revert(PgConnection::connect(&db.owner_url).await?, OLD_TABLES).await?;
        load_old_rules(&mut PgConnection::connect(&db.owner_url).await?).await?;
        look(db, "back", "old").await?;
        assert_eq!(
            differences(db, "old", "back").await?,
            [
                // The upgrade removes the names of fields from the log.
                "gained: opened dad (dad)",
                // The worker makes the vector of a name with a description again.
                "lost: meaning front-sharp.pdf 0 (dad, dad-home, dad-unknown)",
                "lost: meaning lease.pdf 0 (mom, mom-home, mom-selected)",
                "lost: opened Passport dad (dad)",
            ]
        );
        Ok(())
    })
    .await
}
