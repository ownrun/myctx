//! The upgrade of a server that runs the last release, as docs/operations.md describes it for an
//! installation that `myctx db bootstrap` set up.
//!
//! In a file of its own, because Cargo runs these one after the other.

use anyhow::Result;
use myctx_e2e_tests::agent::{ALICE, Agent, BOB, put_file};
use myctx_e2e_tests::console::{CONSOLE_URL, sign_in_to_console};
use myctx_e2e_tests::key::Key;
use myctx_e2e_tests::stack::{CONFIG, Settings, Stack, compose};
use serde_json::{Value, json};

/// After a release, set this to it. `save` and the names of the keys must fit this version.
const LAST_RELEASE: &str = "ghcr.io/ownrun/myctx:v0.2.0";

const NOTE: &str = "The key of the boat is under the bench.";
const FILE: &str = "Two life jackets and a rope.";

#[tokio::test]
async fn an_upgrade_keeps_what_people_saved_and_who_may_open_it() -> Result<()> {
    let stack = Stack::empty()?;
    let (main_key, restore_key) = (Key::new()?, Key::new()?);
    // v0.2.0 has the address of the database in a variable.
    let (address, other_lines): (Vec<_>, Vec<_>) = CONFIG
        .lines()
        .partition(|line| line.starts_with("db_url = "));
    let address = address.concat().replace("db_url = ", "").replace('"', "");
    let old = Settings::from([
        (
            "MYCTX_DB_URL",
            address.replacen("://myctx_runtime:", "://myctx_mcp:", 1),
        ),
        ("MYCTX_CONFIG_TOML", other_lines.join("\n")),
        ("MYCTX_IMAGE", LAST_RELEASE.to_owned()),
        ("MYCTX_CREATE_DATABASE_KEY", String::new()),
        ("MYCTX_SERVER_KEY", main_key.private.clone()),
        ("MYCTX_RECOVERY_RECIPIENT", restore_key.public.clone()),
    ]);
    stack.start_all(&old).await?;
    let (note, file) = save().await?;

    compose(&old, "down", b"")?;
    let mut new = Settings::new();
    // The roles belong to the cluster. Rename them while all clients are stopped.
    compose(&new, "up -d --wait --wait-timeout 120 postgres", b"")?;
    compose(
        &new,
        "exec -T postgres psql -X -U postgres -d postgres -v ON_ERROR_STOP=1",
        include_bytes!("../../myctx-schema/sql/rename_roles.sql"),
    )?;
    let config = CONFIG.replacen(
        "[server]",
        "[server]\ndatabase_key = { file = '/var/lib/myctx-keys/database_key' }",
        1,
    );
    new.insert("MYCTX_CONFIG_TOML", config);
    // Only the job can write the key volume. The server and worker mount the same file read-only.
    let import = "run --rm -T bootstrap db migrate --old-main-key-file /dev/stdin --create-database-key-file /var/lib/myctx-keys/database_key";
    compose(&new, import, main_key.private.as_bytes())?;
    // Losing the answer after the commit is safe. A restore key verifies the same sealed row.
    compose(
        &new,
        &import.replace("--old-main-key-file", "--restore-key-file"),
        restore_key.private.as_bytes(),
    )?;
    stack.start_all(&new).await?;

    let search = json!({"query": "boat"});
    let alice = Agent::connect(ALICE, &[]).await?;
    let found = alice.call("search", search.clone()).await?["groups"][0]["hits"].take();
    let finds = |id: &Value| {
        let mut records = found.as_array().into_iter().flatten();
        records.any(|record| record["id"] == *id)
    };
    assert!(finds(&note) && finds(&file), "{found}");
    let console = sign_in_to_console(ALICE).await?;
    let get = async |path: &str, id: &Value| {
        let id = id.as_str().unwrap_or_default();
        let request = console.get(format!("{CONSOLE_URL}/api/content/{path}/{id}"));
        anyhow::Ok(request.send().await?.error_for_status()?.text().await?)
    };
    assert!(get("records", &note).await?.contains(NOTE));
    assert_eq!(get("files", &file).await?, FILE);

    let bob = Agent::connect(BOB, &[]).await?;
    assert_eq!(
        bob.call("search", search).await?["groups"][0]["hits"],
        json!([])
    );
    let refused = async |id: &Value| bob.call_refused("get_record", json!({"id": id})).await;
    assert_eq!(refused(&note).await?, "NOT_FOUND");
    assert_eq!(refused(&file).await?, "NOT_FOUND");
    Ok(())
}

/// Save a sensitive note with an ordinary file in the last release. Returns both IDs.
async fn save() -> Result<(Value, Value)> {
    let agent = Agent::connect(ALICE, &["vault:read", "vault:write"]).await?;
    let note = json!({"space": "alice", "title": "Boat", "body": NOTE, "reason": "test"});
    let note = agent.call("save_document", note).await?["id"].take();
    let link = json!({"document_id": note, "reason": "test"});
    let link = agent.call("create_upload_link", link).await?;
    let file = put_file(&link, "boat.txt", FILE).await?;

    // An agent cannot do this.
    let console = sign_in_to_console(ALICE).await?;
    let id = note.as_str().unwrap_or_default();
    let mark = console.put(format!("{CONSOLE_URL}/api/content/records/{id}/sensitive"));
    let sensitive = json!({"expected_revision": 1, "sensitive": true});
    mark.json(&sensitive).send().await?.error_for_status()?;
    Ok((note, file))
}
