//! The restore of a standalone stack in docs/operations/backup-and-restore.md, on a server that has
//! a backup and separate copies of the database and store keys.
//!
//! In a file of its own, because Cargo runs these one after the other.

use std::process::Command;

use anyhow::{Context as _, Result};
use myctx_e2e_tests::agent::{ALICE, Agent, upload};
use myctx_e2e_tests::console::{CONSOLE_URL, sign_in_to_console};
use myctx_e2e_tests::key::Key;
use myctx_e2e_tests::stack::{CONFIG, Settings, Stack, compose, run};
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
async fn a_backup_and_copies_of_the_keys_are_enough_for_a_new_server() -> Result<()> {
    let stack = Stack::empty()?;
    let store = Key::new()?;
    let config = CONFIG.replace(
        "[server]",
        "[server]\ndatabase_key.file = '/var/lib/myctx-keys/database_key'",
    ) + FILE_STORE;
    let recipients = [&store.public];
    let encryption = format!(
        "[files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
         recipient_policy = \"pq-required\"\nrecipients = {recipients:?}\n"
    );
    let old = settings(&(config.clone() + &encryption), &store.private);
    let init = "run --rm --no-deps -T myctx keys --store local_enc init";
    let config = config + str::from_utf8(&compose(&old, init, b"")?)?;
    let old = settings(&config, &store.private);
    stack.start_all(&old).await?;
    let volume = KeyVolume::find(&old)?;
    let saved = String::from_utf8(volume.read()?)?;
    let database_key = saved.trim();
    anyhow::ensure!(!database_key.is_empty(), "no database key");
    let prove = "run --rm -T bootstrap db key prove --database-key-file /dev/stdin";
    compose(&old, prove, database_key.as_bytes())?;
    compose(&old, "stop worker myctx", b"")?;
    stack.start_all(&old).await?;
    let show = "run --rm -T bootstrap db key show";
    let registered = compose(&old, show, b"")?;
    let agent = Agent::connect(ALICE, &["vault:read", "vault:write"]).await?;
    let (note, file) = save(&agent).await?;
    check(&agent, &note, &file).await?;

    let psql = "exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres";
    // Only its absence after restore matters. Reuse a value with the registered key ID.
    let seed_unlogged =
        b"INSERT INTO ingest.password_sign_ins (connected_account_id, sign_in, ends_at) \
        SELECT id, login, now() + interval '15 minutes' \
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
    [NOTE, FILE, USERNAME, PASSWORD, &store.private, database_key]
        .iter()
        .for_each(|secret| assert!(!has(&readable, secret) && !has(&files, secret)));

    let replacement = Key::new()?;
    let config = config.replace(&store.public, &replacement.public);
    let new = settings(&config, &replacement.private);
    compose(&new, "up -d --wait postgres", b"")?;
    // The saved .env requests creation. Override it before initializing the empty
    // database, while the copy of the original key is still off the server.
    let mut restore_settings = new.clone();
    restore_settings.insert("MYCTX_CREATE_DATABASE_KEY", String::new());
    compose(&restore_settings, "run --rm -T bootstrap", b"")?;
    compose(&restore_settings, "create --no-recreate bootstrap", b"")?;
    let restored = KeyVolume::find(&restore_settings)?;
    restored.check_empty()?;
    let rename = b"ALTER DATABASE context RENAME TO context_empty;\nCREATE DATABASE context;";
    compose(&new, psql, rename)?;
    let setup = compose(&new, "run --rm -T bootstrap db setup-sql", b"")?;
    compose(&new, &format!("{psql} -d context"), &setup)?;
    let postgres = compose(&new, "ps -q postgres", b"")?;
    let mut restore = Command::new("bash");
    restore.arg("restore_pg.sh");
    restore.args([str::from_utf8(&postgres)?.trim(), "context"]);
    run(&mut restore, &dump)?;
    let restored_unlogged = compose(
        &new,
        &format!("{psql} -XAt -d context"),
        b"SELECT relpersistence, (SELECT count(*) FROM ingest.password_sign_ins) \
          FROM pg_class WHERE oid = 'ingest.password_sign_ins'::regclass;",
    )?;
    assert_eq!(str::from_utf8(&restored_unlogged)?.trim(), "u|0");
    restored.copy_from(&saved)?;
    // A second attempt with a different file must leave the recovered key intact.
    assert!(restored.copy_from("DEMO-do-not-overwrite").is_err());
    assert!(restored.read()? == saved.as_bytes());
    assert_eq!(compose(&new, show, b"")?, registered);
    compose(&new, "create", b"")?;
    compose(&new, "cp -a - myctx:/var/lib/myctx", &files)?;
    compose(&new, "cp -a - rauthy:/app/data", &accounts)?;

    // A new recipient cannot open the backup until the original store key reseals it.
    let rewrap = "run --rm --no-deps -T myctx keys --store local_enc rewrap --all";
    assert!(compose(&new, rewrap, b"").is_err());
    let both = settings(
        &config,
        &format!("{}\n{}", store.private, replacement.private),
    );
    compose(&both, rewrap, b"")?;
    assert!(compose(&old, rewrap, b"").is_err());
    stack.start_all(&new).await?;
    // An agent that was connected before goes on, and the person can sign in.
    check(&agent, &note, &file).await
}

fn settings(config: &str, keys: &str) -> Settings {
    Settings::from([
        ("COMPOSE_ENV_FILES", "setup/standalone.env".to_owned()),
        (
            "MYCTX_CONFIG_TOML",
            format!("{config}\nstore_key = \"\"\"{keys}\"\"\"\n"),
        ),
    ])
}

/// As in the standalone restore guide, use the already available PostgreSQL
/// image for its shell. Only the key volume is mounted, with no network.
struct KeyVolume {
    name: String,
    image: String,
}

impl KeyVolume {
    fn find(settings: &Settings) -> Result<Self> {
        let container = String::from_utf8(compose(settings, "ps -aq bootstrap", b"")?)?;
        let mut inspect = Command::new("docker");
        inspect.args([
            "inspect", "-f",
            r#"{{range .Mounts}}{{if eq .Destination "/var/lib/myctx-keys"}}{{.Name}}{{end}}{{end}}"#,
            container.trim(),
        ]);
        let name = String::from_utf8(run(&mut inspect, b"")?)?;
        let image = String::from_utf8(compose(settings, "images -q postgres", b"")?)?;
        anyhow::ensure!(
            !name.trim().is_empty() && !image.trim().is_empty(),
            "missing volume or image"
        );
        Ok(Self {
            name: name.trim().to_owned(),
            image: image.trim().to_owned(),
        })
    }

    fn shell(&self, script: &str, input: &[u8]) -> Result<Vec<u8>> {
        let mut docker = Command::new("docker");
        docker.args([
            "run",
            "--rm",
            "-i",
            "--pull=never",
            "--network",
            "none",
            "--user",
            "65532:65532",
            "--mount",
            &format!("type=volume,src={},dst=/keys", self.name),
            "--entrypoint",
            "sh",
            &self.image,
            "-ec",
            script,
        ]);
        run(&mut docker, input)
    }

    fn read(&self) -> Result<Vec<u8>> {
        self.shell("cat /keys/database_key", b"")
    }

    fn check_empty(&self) -> Result<()> {
        self.shell("test ! -e /keys/database_key", b"").map(drop)
    }

    fn copy_from(&self, key: &str) -> Result<()> {
        let script = r#"umask 077
tmp=$(mktemp /keys/restore.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp"
test -s "$tmp"
ln -T "$tmp" /keys/database_key"#;
        self.shell(script, key.as_bytes()).map(drop)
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
    let found = agent.call("search", json!({"query": "safe"})).await?;
    assert_eq!(found["groups"][0]["hits"][0]["id"], note);
    let console = sign_in_to_console(ALICE).await?;
    let get = async |path: String| {
        let request = console.get(format!("{CONSOLE_URL}/api/{path}"));
        anyhow::Ok(request.send().await?.error_for_status()?.text().await?)
    };
    assert!(get(format!("content/records/{note}")).await?.contains(NOTE));
    assert_eq!(get(format!("content/files/{file}")).await?, FILE);
    // The name and the password of a login are encrypted together.
    assert!(
        get("connected-accounts".to_owned())
            .await?
            .contains(USERNAME)
    );
    Ok(())
}
