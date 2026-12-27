//! The steps of docs/operations/backup-and-restore.md for the standalone stack, on a server that
//! has nothing but a backup and the recovery key.
//!
//! In a file of its own, because Cargo runs these one after the other.

use std::process::Command;

use anyhow::{Context as _, Result};
use myctx_e2e_tests::agent::{ALICE, Agent, upload};
use myctx_e2e_tests::console::Console;
use myctx_e2e_tests::stack::{Settings, Stack, compose, run};
use reqwest::Method;
use serde_json::{Value, json};

const NOTE: &str = "The spare fuse is in the drawer.";
const SENSITIVE_NOTE: &str = "The safe opens with 48-15-16.";
const SENSITIVE_FILE: &str = "Only for tests: the number of the passport.";
const MAIL_USERNAME: &str = "archive@mail.example.com";
const MAIL_PASSWORD: &str = "only-for-tests-mail-password";

/// PostgreSQL and tar. The image of the server has no shell.
const TOOLS: &str = "pgvector/pgvector:1.0.0-pg18";
/// Holds the key files, because the server reads only files that no other user can read.
const KEY_FILES: &str = "myctx-e2e_key_files";

const FILE_STORE: &str = r#"
[sources]
enabled = true

[files]
default_store = "local_enc"

[files.stores.local_enc]
type = "local"
blob_dir = "/var/lib/myctx/blobs-encrypted"

"#;

#[tokio::test]
async fn a_backup_and_the_recovery_key_are_enough_for_a_new_server() -> Result<()> {
    let stack = Stack::empty()?;
    let recovery_key = Key::new()?;
    let old_server_key = Key::new()?;
    let old_server = set_up(&old_server_key, &recovery_key)?;
    stack.start_all(&old_server).await?;
    let agent = Agent::connect(ALICE, &["vault:read", "vault:write"]).await?;
    let saved = Saved::new(&agent).await?;
    saved.check(&agent).await?;

    let backup = Backup::take(&old_server)?;
    backup.check_that_it_needs_a_key()?;
    stack.lose()?;

    let server_key = Key::new()?;
    let new_server = backup.restore(&old_server_key, &server_key, &recovery_key)?;
    stack.start_all(&new_server).await?;
    // An agent that was connected before goes on, and a person can sign in.
    saved.check(&agent).await?;
    saved.check(&Agent::connect(ALICE, &[]).await?).await
}

/// Prepare the encrypted file store. Returns the settings of the server.
fn set_up(server_key: &Key, recovery_key: &Key) -> Result<Settings> {
    let config = [include_str!("../setup/myctx.toml"), FILE_STORE].concat();
    let before = format!(
        "{config}[files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
         recipient_policy = \"pq-required\"\nrecipients = [{:?}, {:?}]\n",
        server_key.public, recovery_key.public
    );
    let before = settings(before, server_key, recovery_key);
    let store = store_command(&before, &["keys", "--store", "local_enc", "init"])?;
    let store = String::from_utf8(store)?;
    Ok(settings(config + &store, server_key, recovery_key))
}

fn settings(config: String, server_key: &Key, recovery_key: &Key) -> Settings {
    Settings::from([
        ("MYCTX_CONFIG_TOML", config),
        ("MYCTX_SERVER_KEY", server_key.private.clone()),
        ("MYCTX_BLOBS_IDENTITIES", server_key.private.clone()),
        ("MYCTX_RECOVERY_RECIPIENT", recovery_key.public.clone()),
    ])
}

/// Run a command that needs the file store.
fn store_command(settings: &Settings, args: &[&str]) -> Result<Vec<u8>> {
    let volume = format!("{KEY_FILES}:/keys:ro");
    let run = ["run", "--rm", "--no-deps", "-T", "-v", &volume, "myctx"];
    compose(settings, &[&run, args].concat(), b"")
}

/// Run a command that needs the login of the database owner.
fn owner_command(settings: &Settings, args: &[&str]) -> Result<Vec<u8>> {
    let volume = format!("{KEY_FILES}:/keys:ro");
    let run = ["run", "--rm", "-T", "-v", &volume, "bootstrap"];
    compose(settings, &[&run, args].concat(), b"")
}

fn psql(settings: &Settings, database: &str, sql: &[u8]) -> Result<()> {
    let psql = [
        "exec",
        "-T",
        "postgres",
        "psql",
        "-Xq",
        "-v",
        "ON_ERROR_STOP=1",
    ];
    let login = ["-U", "postgres", "-d", database];
    compose(settings, &[&psql[..], &login].concat(), sql).map(drop)
}

/// Run a command of the image with the tools, with this volume at `/data`.
fn tool(volume: &str, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let volume = format!("{volume}:/data");
    let mut docker = Command::new("docker");
    docker.args([
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "-v",
        &volume,
        TOOLS,
    ]);
    run(docker.args(args), input)
}

struct Key {
    private: String,
    public: String,
}

impl Key {
    fn new() -> Result<Self> {
        let image = std::env::var("MYCTX_IMAGE").context("MYCTX_IMAGE")?;
        let mut docker = Command::new("docker");
        docker.args([
            "run",
            "--rm",
            "--network",
            "none",
            &image,
            "db",
            "key",
            "new",
        ]);
        let printed = String::from_utf8(run(&mut docker, b"")?)?;
        let (public, private) = printed.trim().split_once('\n').context("no key")?;
        Ok(Self {
            private: private.to_owned(),
            public: public
                .rsplit(' ')
                .next()
                .context("no public key")?
                .to_owned(),
        })
    }

    /// Put it into a file that only the server can read.
    fn save(&self, name: &str) -> Result<()> {
        let script = format!("umask 077; cat > /data/{name}; chown 65532:65532 /data /data/{name}");
        tool(KEY_FILES, &["sh", "-c", &script], self.private.as_bytes()).map(drop)
    }
}

/// What the person has on the server.
struct Saved {
    note: Value,
    sensitive_note: Value,
    sensitive_file: Value,
}

impl Saved {
    async fn new(agent: &Agent) -> Result<Self> {
        let save = async |title: &str, body: &str| {
            let note = json!({"space": "alice", "title": title, "body": body, "reason": "test"});
            agent.call("save_document", note).await
        };
        let note = save("Fuse", NOTE).await?;
        let safe = save("Safe", SENSITIVE_NOTE).await?;
        let file = upload(agent, &safe["id"], "passport.txt", SENSITIVE_FILE).await?;

        // Only the person can mark a record as sensitive or connect a mailbox.
        let console = Console::sign_in(ALICE).await?;
        let mark = async |id: &Value, revision: &Value| {
            let path = format!(
                "content/records/{}/sensitive",
                id.as_str().context("no ID")?
            );
            let change = json!({"expected_revision": revision, "sensitive": true});
            console.send(Method::PUT, &path, &change).await
        };
        mark(&safe["id"], &safe["revision"]).await?;
        mark(&file, &json!(1)).await?;
        let mail = json!({
            "kind": "imap", "name": "Mail", "host": "mail.example.com",
            "username": MAIL_USERNAME, "password": MAIL_PASSWORD, "enabled": false,
        });
        console.send(Method::POST, "sources", &mail).await?;
        Ok(Self {
            note: note["id"].clone(),
            sensitive_note: safe["id"].clone(),
            sensitive_file: file,
        })
    }

    async fn check(&self, agent: &Agent) -> Result<()> {
        let read = agent.call("get_document", json!({"id": self.note})).await?;
        assert_eq!(read["body"], NOTE);
        let console = Console::sign_in(ALICE).await?;
        let get = async |path: &str, id: &Value| {
            console
                .get(&format!("content/{path}/{}", id.as_str().context("no ID")?))
                .await
        };
        let note = get("records", &self.sensitive_note).await?;
        assert!(note.contains(SENSITIVE_NOTE), "{note}");
        assert_eq!(get("files", &self.sensitive_file).await?, SENSITIVE_FILE);
        // The name and the password of a login are encrypted together.
        let sources = console.get("sources").await?;
        assert!(sources.contains(MAIL_USERNAME), "{sources}");
        Ok(())
    }
}

struct Backup {
    config: String,
    database: Vec<u8>,
    files: Vec<u8>,
    sign_in: Vec<u8>,
}

impl Backup {
    fn take(settings: &Settings) -> Result<Self> {
        let dump = [
            "exec", "-T", "postgres", "pg_dump", "-U", "postgres", "-Fc", "context",
        ];
        let database = compose(settings, &dump, b"")?;
        let copy = |from| compose(settings, &["cp", "-a", from, "-"], b"");
        let files = copy("myctx:/var/lib/myctx/.")?;
        compose(settings, &["stop", "rauthy"], b"")?;
        Ok(Self {
            config: settings["MYCTX_CONFIG_TOML"].clone(),
            database,
            files,
            sign_in: copy("rauthy:/app/data/.")?,
        })
    }

    /// Whoever has only the backup sees the titles, but no sensitive text and no login.
    fn check_that_it_needs_a_key(&self) -> Result<()> {
        let read = ["sh", "-c", "cat > /tmp/dump && pg_restore -f - /tmp/dump"];
        let database = tool(KEY_FILES, &read, &self.database)?;
        let contains = |bytes: &[u8], text: &str| {
            bytes
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        assert!(contains(&database, NOTE) && contains(&database, "passport.txt"));
        [
            SENSITIVE_NOTE,
            SENSITIVE_FILE,
            MAIL_USERNAME,
            MAIL_PASSWORD,
            "AGE-SECRET-KEY-",
        ]
        .into_iter()
        .for_each(|secret| {
            assert!(!contains(&database, secret), "in the database: {secret}");
            assert!(!contains(&self.files, secret), "in the files: {secret}");
        });
        Ok(())
    }

    /// Returns the settings of the new server.
    fn restore(&self, lost: &Key, server_key: &Key, recovery_key: &Key) -> Result<Settings> {
        let config = self.config.replace(&lost.public, &server_key.public);
        let settings = settings(config, server_key, recovery_key);
        compose(&settings, &["up", "-d", "--wait", "postgres"], b"")?;

        // Prepare the roles with their passwords, and an empty database.
        compose(&settings, &["run", "--rm", "-T", "bootstrap"], b"")?;
        psql(
            &settings,
            "postgres",
            b"ALTER DATABASE context RENAME TO context_empty",
        )?;
        psql(&settings, "postgres", b"CREATE DATABASE context")?;
        let setup = compose(
            &settings,
            &["run", "--rm", "-T", "bootstrap", "db", "setup-sql"],
            b"",
        )?;
        psql(&settings, "context", &setup)?;

        let container = compose(&settings, &["ps", "-q", "postgres"], b"")?;
        let mut restore = Command::new("bash");
        restore.args([
            "../.github/release/restore_pg.sh",
            String::from_utf8(container)?.trim(),
            "context",
        ]);
        run(&mut restore, &self.database)?;
        compose(&settings, &["create"], b"")?;
        let fill = |to, tar: &[u8]| compose(&settings, &["cp", "-a", "-", to], tar);
        fill("myctx:/var/lib/myctx", &self.files)?;
        fill("rauthy:/app/data", &self.sign_in)?;

        // A new server key opens nothing until the recovery key has let it in.
        server_key.save("server_key")?;
        recovery_key.save("recovery_key")?;
        assert!(owner_command(&settings, &["db", "key", "show"]).is_err());
        let own = [
            "db",
            "key",
            "reseal",
            "--recovery-key-file",
            "/keys/server_key",
        ];
        assert!(owner_command(&settings, &own).is_err());
        let rewrap = |recovery_key| {
            let command = ["keys", "--store", "local_enc", "rewrap", "--all"];
            let keys = [
                "--identity",
                recovery_key,
                "--verify-identity",
                "/keys/server_key",
            ];
            store_command(&settings, &[&command[..], &keys].concat())
        };
        assert!(rewrap("/keys/server_key").is_err());

        let reseal = [
            "db",
            "key",
            "reseal",
            "--recovery-key-file",
            "/keys/recovery_key",
        ];
        owner_command(&settings, &reseal)?;
        rewrap("/keys/recovery_key")?;
        owner_command(&settings, &["db", "key", "show"])?;
        owner_command(&settings, &["db", "check"])?;
        run(
            Command::new("docker").args(["volume", "rm", KEY_FILES]),
            b"",
        )?;
        Ok(settings)
    }
}
