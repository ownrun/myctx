//! The restore of a standalone stack in docs/operations/backup-and-restore.md, on a server that has
//! nothing but a backup and the restore key.
//!
//! In a file of its own, because Cargo runs these one after the other.

use std::process::Command;

use anyhow::{Context as _, Result};
use myctx_e2e_tests::agent::{ALICE, Agent, upload};
use myctx_e2e_tests::console::{CONSOLE_URL, sign_in_to_console};
use myctx_e2e_tests::stack::{Settings, Stack, compose, run};
use serde_json::{Value, json};

const NOTE: &str = "The safe opens with 48-15-16.";
const FILE: &str = "Only for tests: the number of the passport.";
const USERNAME: &str = "archive@mail.example.com";
const PASSWORD: &str = "only-for-tests-mail-password";

const FILE_STORE: &str = r#"
[connectors]
enabled = true
[files]
default_store = "local_enc"
[files.stores.local_enc]
type = "local"
blob_dir = "/var/lib/myctx/blobs-encrypted"
"#;

#[tokio::test]
async fn a_backup_and_the_restore_key_are_enough_for_a_new_server() -> Result<()> {
    let stack = Stack::empty()?;
    let (restore_key, server) = (Key::new()?, Key::new()?);
    let config = include_str!("../setup/myctx.toml").to_owned() + FILE_STORE;
    let recipients = [&server.public, &restore_key.public];
    let encryption = format!(
        "[files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
         recipient_policy = \"pq-required\"\nrecipients = {recipients:?}\n"
    );
    let old = settings(config.clone() + &encryption, &server, &restore_key);
    let init = "run --rm --no-deps -T myctx keys --store local_enc init";
    let config = config + str::from_utf8(&compose(&old, init, b"")?)?;
    let old = settings(config.clone(), &server, &restore_key);
    stack.start_all(&old).await?;
    let agent = Agent::connect(ALICE, &["vault:read", "vault:write"]).await?;
    let (note, file) = save(&agent).await?;
    check(&agent, &note, &file).await?;

    let psql = "exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres";
    let seed_unlogged =
        b"INSERT INTO ingest.password_sign_ins (connected_account_id, sign_in, ends_at) \
        SELECT id, decode('02' || repeat('5a', 48), 'hex'), now() + interval '15 minutes' \
        FROM ingest.connected_accounts LIMIT 1;";
    compose(&old, &format!("{psql} -d context"), seed_unlogged)?;
    let before_count = compose(
        &old,
        &format!("{psql} -XAt -d context"),
        b"SELECT count(*) FROM ingest.password_sign_ins;",
    )?;
    assert_eq!(str::from_utf8(&before_count)?.trim(), "1");

    let dump = compose(
        &old,
        "exec -T postgres pg_dump -U postgres -Fc --no-unlogged-table-data context",
        b"",
    )?;
    let readable = compose(
        &old,
        "exec -T postgres pg_dump -U postgres --no-unlogged-table-data context",
        b"",
    )?;
    let files = compose(&old, "cp -a myctx:/var/lib/myctx/. -", b"")?;
    compose(&old, "stop rauthy", b"")?;
    let accounts = compose(&old, "cp -a rauthy:/app/data/. -", b"")?;
    stack.lose()?;

    // Whoever has only the backup sees the names, but nothing that is sensitive, and no UNLOGGED rows.
    let has = |bytes: &[u8], text: &str| bytes.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(has(&readable, "passport.txt"));
    assert!(has(
        &readable,
        "CREATE UNLOGGED TABLE ingest.password_sign_ins"
    ));
    assert!(!has(&readable, "COPY ingest.password_sign_ins"));
    assert!(!has(&readable, "5a5a5a5a5a5a5a5a"));
    [NOTE, FILE, USERNAME, PASSWORD, &server.private]
        .iter()
        .for_each(|secret| assert!(!has(&readable, secret) && !has(&files, secret), "{secret}"));

    let new_server = Key::new()?;
    let config = config.replace(&server.public, &new_server.public);
    let new = settings(config, &new_server, &restore_key);
    compose(&new, "up -d --wait postgres", b"")?;
    compose(&new, "run --rm -T bootstrap", b"")?;
    let rename = b"ALTER DATABASE context RENAME TO context_empty;\nCREATE DATABASE context;";
    compose(&new, psql, rename)?;
    let setup = compose(&new, "run --rm -T bootstrap db setup-sql", b"")?;
    compose(&new, &format!("{psql} -d context"), &setup)?;
    let postgres = compose(&new, "ps -q postgres", b"")?;
    let mut restore = Command::new("bash");
    restore.arg("../.github/release/restore_pg.sh");
    restore.args([str::from_utf8(&postgres)?.trim(), "context"]);
    run(&mut restore, &dump)?;
    let restored_unlogged = compose(
        &new,
        &format!("{psql} -XAt -d context"),
        b"SELECT relpersistence, (SELECT count(*) FROM ingest.password_sign_ins) \
          FROM pg_class WHERE oid = 'ingest.password_sign_ins'::regclass;",
    )?;
    assert_eq!(str::from_utf8(&restored_unlogged)?.trim(), "u|0");
    compose(&new, "create", b"")?;
    compose(&new, "cp -a - myctx:/var/lib/myctx", &files)?;
    compose(&new, "cp -a - rauthy:/app/data", &accounts)?;

    let reseal = "run --rm -T bootstrap db key reseal --restore-key-file /dev/stdin";
    let rewrap = "run --rm --no-deps -T myctx \
        keys --store local_enc rewrap --all --identity /dev/stdin";
    [reseal, rewrap]
        .iter()
        .try_for_each(|command| -> Result<()> {
            let refused = compose(&new, command, new_server.private.as_bytes());
            assert!(
                refused.is_err(),
                "opened without the restore key: {command}"
            );
            compose(&new, command, restore_key.private.as_bytes()).map(drop)
        })?;
    stack.start_all(&new).await?;
    // An agent that was connected before goes on, and the person can sign in.
    check(&agent, &note, &file).await
}

fn settings(config: String, server: &Key, restore_key: &Key) -> Settings {
    Settings::from([
        ("MYCTX_CONFIG_TOML", config),
        ("MYCTX_MAIN_KEY", server.private.clone()),
        ("MYCTX_BLOBS_IDENTITIES", server.private.clone()),
        ("MYCTX_RESTORE_RECIPIENT", restore_key.public.clone()),
    ])
}

struct Key {
    private: String,
    public: String,
}

impl Key {
    fn new() -> Result<Self> {
        let new = "run --rm --no-deps -T bootstrap db key new";
        let printed = String::from_utf8(compose(&Settings::new(), new, b"")?)?;
        let (public, private) = printed.trim().split_once('\n').context("no key")?;
        Ok(Self {
            private: private.to_owned(),
            public: public.trim_start_matches("# public key: ").to_owned(),
        })
    }
}

/// Save a sensitive note with a sensitive file, and the login of a mailbox. Returns both IDs.
async fn save(agent: &Agent) -> Result<(String, String)> {
    let note = json!({"space": "alice", "title": "Safe", "text": NOTE, "reason": "test"});
    let note = agent.call("save_record", note).await?["id"].take();
    let file = upload(agent, &note, "passport.txt", FILE).await?;
    let id = |id: &Value| anyhow::Ok(id.as_str().context("no ID")?.to_owned());
    let (note, file) = (id(&note)?, id(&file)?);

    // An agent can do neither of these.
    let console = sign_in_to_console(ALICE).await?;
    let sensitive = json!({
        "ids": [note, file], "sensitive": true,
    });
    let mark = console.put(format!("{CONSOLE_URL}/api/content/records/sensitive"));
    mark.json(&sensitive).send().await?.error_for_status()?;
    let mailbox = json!({
        "name": "Mail", "enabled": false, "system": { "imap": {
            "settings": {
                "host": "mail.example.com", "port": 993, "tls_mode": "implicit", "folders": ["INBOX"],
                "default_tags": ["email"], "sender_rules": [], "only_matching_rules": false,
                "save_attachments": true, "max_initial_messages": 50, "poll_interval_secs": 300,
                "sync_mode": "manual"
            },
            "login": { "username": USERNAME, "password": PASSWORD },
        } },
    });
    let connect = console.post(format!("{CONSOLE_URL}/api/connected-accounts"));
    connect.json(&mailbox).send().await?.error_for_status()?;
    Ok((note, file))
}

async fn check(agent: &Agent, note: &str, file: &str) -> Result<()> {
    let found = agent
        .call("search_records", json!({"query": "safe"}))
        .await?;
    assert_eq!(found["records"][0]["id"], note);
    let console = sign_in_to_console(ALICE).await?;
    let get = async |path: String| {
        let request = console.get(format!("{CONSOLE_URL}/api/{path}"));
        anyhow::Ok(request.send().await?.error_for_status()?.text().await?)
    };
    assert!(get(format!("content/records/{note}")).await?.contains(NOTE));
    assert_eq!(get(format!("content/files/{file}")).await?, FILE);
    // The name and the password of a login are encrypted together.
    assert!(
        get("connected_accounts".to_owned())
            .await?
            .contains(USERNAME)
    );
    Ok(())
}
