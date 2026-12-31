//! The upgrade of an installation that has secret fields and a login of a mailbox, with the commands that people run.
use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys, new_identity};
use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
use myctx_schema_tests::{describe, isolated};
use myctx_sealing::{DataKey, LoginPlace, OpenError, SealedKey, SealedValue};
use myctx_test_basics::TestTempDir;
use myctx_types::{
    ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, RecordUuid, UserId, VersionUuid,
};
use sqlx::{Connection as _, Executor as _, PgConnection};

use crate::cli::cli_with;
use crate::worker::config;

/// The values were encrypted by an older version for this document, with the public key of the demo.
/// The first value of the Wi-Fi password was replaced in the save that added it.
const OLD_DATA: &str = "
    INSERT INTO context.users (username) VALUES ('mom');
    INSERT INTO context.documents (id, space, title, body)
      VALUES ('01a2d000-0000-7000-8000-000000000042', 'mom', 'Home Wi-Fi', 'The guest network is Maple.');
    INSERT INTO vault.entries (id, document_id, kind, name, is_secret, archived_at)
      SELECT ('00000000-0000-7000-8000-00000000000' || n)::uuid, '01a2d000-0000-7000-8000-000000000042', kind, name, secret, ended
      FROM (VALUES
        (1, 'field', 'wifi_password', true, NULL::timestamptz), (2, 'field', 'router_pin', true, NULL),
        (3, 'file', NULL, false, NULL), (4, 'file', NULL, true, NULL), (5, 'file', NULL, false, '2026-02-01')
      ) e (n, kind, name, secret, ended);
    INSERT INTO vault.field_versions (entry_id, revision, value, replaced_at, created_at) VALUES
      ('00000000-0000-7000-8000-000000000001', 1, 'v1:9b3738f3e41c42d4:TipvQSNOwr09WNrdWuqgKxzk4bBWzhlknG4MveESNhotl1OvAbWIMiukdw', '2026-01-01', '2026-01-01'),
      ('00000000-0000-7000-8000-000000000001', 2, 'v1:9b3738f3e41c42d4:TipvQSNOwr09WNrdWuqgKxzk4bBWzhlknG4MveESNhotl1OvAbWIMiukdw', NULL, '2026-01-01'),
      ('00000000-0000-7000-8000-000000000002', 1, 'v1:9b3738f3e41c42d4:XQBI7VvfrpWMfRZpKq1JWpgjSchixZxHNvCcGjSE4KrWl9uIziAQlSx4', NULL, '2026-01-01')";

const DOCUMENT: &str = "01a2d000-0000-7000-8000-000000000042";
const SOURCE: &str = "01a2d000-0000-7000-8000-000000000051";
const UPLOAD: &str = "01a2d000-0000-7000-8000-000000000043";
/// Every encrypted value. `myctx db key replace-data-key` must know each of these columns, or it loses what is in them.
const SEALED: [(&str, &str); 7] = [
    ("context.record_imports", "sealed"),
    ("context.record_texts", "sealed"),
    ("context.record_versions", "sealed"),
    ("ingest.connected_accounts", "login"),
    ("ingest.password_lists", "list"),
    ("ingest.password_sign_ins", "sign_in"),
    ("mcp.blob_uploads", "sealed_description"),
];
const OLD_SOURCES_KEY: [u8; 32] = [0xa5; 32];
const LOGIN: &[u8] = br#"{"username":"mom@example.com","password":"DEMO-mail"}"#;

/// Add a mailbox as an older version did.
async fn add_old_login(admin: &sqlx::PgPool) -> Result<()> {
    let nonce = [7; 12];
    let place = format!("myctx:ingest.sources:v2:mom:{SOURCE}:imap.example.com:993:implicit");
    let login = Aes256Gcm::new(&OLD_SOURCES_KEY.into())
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: LOGIN,
                aad: place.as_bytes(),
            },
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    sqlx::query(
        "INSERT INTO ingest.sources
           (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         SELECT $1::uuid, id, 'mom', 'Mail', 'imap',
           '{\"host\":\"imap.example.com\",\"port\":993,\"tls_mode\":\"implicit\"}', $2, $3, 2
         FROM context.users WHERE username = 'mom'",
    )
    .bind(SOURCE)
    .bind(login)
    .bind(nonce)
    .execute(admin)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_upgrade_needs_the_key_of_secret_fields_and_keeps_all_contents() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        cli_with(db, &[], &["db", "revert", "--to", "20261231000006", "--yes"], None)?;
        db.admin.execute(OLD_DATA).await?;
        add_old_login(&db.admin).await?;
        // An unfinished upload of a secret file.
        sqlx::query(
            "INSERT INTO mcp.blob_uploads (file_id, user_id, actor, document_id, store_name, store_id, blob_id, s3_key,
               chunks_per_part, gen_id, gen_commitment, encrypted_dek, filename, description, reason, is_secret, total_size_bytes,
               part_size_bytes, total_parts, expires_at)
             SELECT $1::uuid, id, 'console', $2::uuid, 'primary', uuidv7(), uuidv7(), 'blobs/test', 5, 1, repeat('a', 64),
               decode(repeat('00', 72), 'hex'), 'scan.pdf', 'DEMO-upload', 'Scan', true, 1024, 5242880, 1, now() + interval '1 day'
             FROM context.users WHERE username = 'mom'",
        )
        .bind(UPLOAD)
        .bind(DOCUMENT)
        .execute(&db.admin)
        .await?;
        let dir = TestTempDir::new("cli-upgrade")?;
        let store = LocalPlaintextBlobStore::open(dir.join("blobs"))?;
        // An earlier version, the current one, a secret file and an archived one.
        for (contents, entry, version, replaced) in [
            ("first", 3, 1, Some("2026-01-02")),
            ("second", 3, 2, None),
            ("secret", 4, 1, None),
            ("archived", 5, 1, None),
        ] {
            let stored = store.put(Box::pin(contents.as_bytes()), 1024).await?;
            sqlx::query("INSERT INTO vault.blobs (sha256, size_bytes, uri) VALUES ($1, $2, $3)")
                .bind(stored.sha256_hex.as_str())
                .bind(stored.size_bytes as i64)
                .bind(stored.blob_ref.to_uri())
                .execute(&db.admin)
                .await?;
            sqlx::query(
                "INSERT INTO vault.file_versions (entry_id, revision, filename, mime_type, checksum, size_bytes, replaced_at, created_at)
                 VALUES (('00000000-0000-7000-8000-00000000000' || $1::integer)::uuid, $2, $3 || '.txt', 'text/plain', $4, $5, $6::text::timestamptz, '2026-01-01')",
            )
            .bind(entry)
            .bind(version)
            .bind(contents)
            .bind(stored.sha256_hex.as_str())
            .bind(stored.size_bytes as i64)
            .bind(replaced)
            .execute(&db.admin)
            .await?;
        }

        let before = describe(&db.admin).await?;
        let migrate = ["db", "migrate"];
        let refusal = cli_with(db, &[], &migrate, Some("--secrets-key-file"))?;
        assert!(refusal.contains("Nothing was changed"), "{refusal}");
        let key_file = dir.join("secrets_key");
        fs::write(&key_file, "08".repeat(32))?;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
        let key_path = key_file.to_str().context("path")?;
        let with_wrong_file = [("MYCTX_SECRETS_KEY_FILE", key_path)];
        let refusal = cli_with(db, &with_wrong_file, &migrate, Some("encrypted with key 9b3738f3e41c42d4"))?;
        assert!(refusal.contains("Nothing was changed"), "{refusal}");
        assert!(before == describe(&db.admin).await?);
        let fields: i64 = sqlx::query_scalar("SELECT count(*) FROM vault.field_versions")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(fields, 3);

        // The option counts before the environment. Without the new keys, or the old key of the logins, nothing changes.
        fs::write(&key_file, "de".repeat(32))?;
        let migrate_fields = ["db", "migrate", "--secrets-key-file", key_path];
        let old_key = ("MYCTX_SECRETS_KEY", "not a key");
        cli_with(db, &[old_key], &migrate_fields, Some("Upgrade with the server key and the recovery key"))?;
        let make_key = |name: &str| -> Result<(String, String)> {
            let made = cli_with(db, &[], &["db", "key", "new"], None)?;
            let file = dir.join(name);
            fs::write(&file, &made)?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
            let public = made
                .lines()
                .find_map(|line| line.strip_prefix("# public key: "))
                .context("public key")?;
            Ok((file.to_str().context("path")?.to_owned(), public.to_owned()))
        };
        let (main_file, main_public) = make_key("main")?;
        let (restore_file, restore_public) = make_key("restore")?;
        let main_key = ("MYCTX_MAIN_KEY_FILE", main_file.as_str());
        let same = ("MYCTX_RESTORE_RECIPIENT", main_public.as_str());
        cli_with(db, &[old_key, main_key, same], &migrate_fields, Some("the restore key is the main key"))?;
        let old_name = ("MYCTX_RECOVERY_RECIPIENT", restore_public.as_str());
        // There is no such setting, so it must not count as the new name.
        let no_setting = ("MYCTX_RESTORE_RECIPIENT_FILE", "/gone");
        cli_with(db, &[old_key, main_key, old_name, no_setting], &migrate_fields, Some("MYCTX_RECOVERY_RECIPIENT has a new name"))?;
        let restore = ("MYCTX_RESTORE_RECIPIENT", restore_public.as_str());
        cli_with(db, &[old_key, main_key, restore], &migrate_fields, Some("MYCTX_SOURCES_KEY_FILE"))?;
        let sources_key = "a5".repeat(32);
        // The main key alone is enough for logins, but not for something sensitive.
        cli_with(
            db,
            &[old_key, main_key, ("MYCTX_SOURCES_KEY", &sources_key)],
            &migrate_fields,
            Some("Upgrade with the server key and the recovery key"),
        )?;
        assert!(before == describe(&db.admin).await?);
        let done = cli_with(
            db,
            &[old_key, main_key, restore, ("MYCTX_SOURCES_KEY", &sources_key)],
            &migrate_fields,
            None,
        )?;
        assert!(done.contains("1 earlier values of secret fields were replaced"), "{done}");
        assert!(!done.contains("DEMO-"), "{done}");
        let (title, sensitive, text, sealed_text): (String, bool, String, Vec<u8>) = sqlx::query_as(
            "SELECT r.title, r.sensitive, t.body, t.sealed FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
             WHERE r.id = '01a2d000-0000-7000-8000-000000000042'",
        )
        .fetch_one(&db.admin)
        .await?;
        assert_eq!((title.as_str(), sensitive, text.as_str()), ("Home Wi-Fi", true, ""));
        let (login, mom): (Vec<u8>, uuid::Uuid) =
            sqlx::query_as("SELECT login, owner_user_id FROM ingest.connected_accounts")
                .fetch_one(&db.admin)
                .await?;
        // The restore key alone opens everything.
        let data_key = async || -> Result<_> {
            let (sealed, proof) = sqlx::query_as("SELECT sealed, proof FROM mcp.database_key")
                .fetch_one(&db.admin)
                .await?;
            let restore = AgeIdentities::parse(&fs::read_to_string(&restore_file)?.into(), ClassicalKeys::Refused)?;
            Ok(SealedKey { sealed, proof }.open_with_restore_key(&restore)?.key)
        };
        let key = data_key().await?;
        let text = key.open_text(RecordUuid::parse(DOCUMENT)?, &SealedValue::try_new(sealed_text)?)?;
        let text = text.as_ref().expose();
        assert!(text.contains("DEMO-maple-42") && text.contains("DEMO-private"), "{text}");
        let (readable, sealed): (String, Vec<u8>) =
            sqlx::query_as("SELECT description, sealed_description FROM mcp.blob_uploads")
                .fetch_one(&db.admin)
                .await?;
        let description = key.open_upload(VersionUuid::parse(UPLOAD)?, &SealedValue::try_new(sealed)?)?;
        assert_eq!((readable.as_str(), description.as_ref().expose()), ("", "DEMO-upload"));
        let place = LoginPlace {
            connected_account: ConnectedAccountUuid::parse(SOURCE)?,
            owner: UserId::from_non_nil(mom)?,
            endpoint: &ConnectedAccountEndpoint::of(ConnectorKind::Imap, "imap.example.com:993:implicit"),
            part: None,
        };
        assert_eq!(key.open_login(&place, &SealedValue::try_new(login)?)?.expose(), LOGIN);

        // The fields are gone, so the key can go too. A later upgrade keeps the data key.
        let gone = [("MYCTX_SECRETS_KEY_FILE", "/gone"), ("MYCTX_SOURCES_KEY_FILE", "/gone")];
        cli_with(db, &gone, &migrate, None)?;
        let shown = cli_with(db, &[main_key], &["db", "key", "show"], None)?;
        assert!(shown.contains(&main_public) && shown.contains(&restore_public), "{shown}");

        // A new server has a new key, and the person has the restore key.
        let (new_file, _) = make_key("new_server")?;
        let new_key = ("MYCTX_MAIN_KEY_FILE", new_file.as_str());
        let test = |file| ["db", "key", "test", "--restore-key-file", file];
        cli_with(db, &[], &test(&restore_file), None)?;
        cli_with(db, &[], &test(&new_file), Some("does not open the data key"))?;
        cli_with(db, &[], &test(&main_file), Some("not the restore key"))?;
        let warned = cli_with(db, &[new_key], &migrate, None)?;
        assert!(warned.contains("Warning: this main key does not open"), "{warned}");
        let reseal = ["db", "key", "reseal"];
        cli_with(db, &[new_key, restore], &reseal, Some("--old-main-key-file"))?;
        // It would open with the main key alone afterwards.
        cli_with(db, &[main_key], &reseal, Some("missing --restore-recipient"))?;
        let with_old = [&reseal[..], &["--old-main-key-file", &main_file]].concat();
        // Someone who can write to the database put in a key that they know. The old main key notices.
        let real: (Vec<u8>, Vec<u8>) = sqlx::query_as("SELECT sealed, proof FROM mcp.database_key")
            .fetch_one(&db.admin)
            .await?;
        let (thief, _) = new_identity()?;
        let (forged, _) = SealedKey::generate(
            &AgeIdentities::parse(thief.as_ref(), ClassicalKeys::Refused)?,
            Some(&AgeRecipient::try_new(&main_public)?),
        )?;
        let put = async |(sealed, proof): (Vec<u8>, Vec<u8>)| {
            sqlx::query("UPDATE mcp.database_key SET sealed = $1, proof = $2")
                .bind(sealed)
                .bind(proof)
                .execute(&db.admin)
                .await
        };
        put((forged.sealed, forged.proof)).await?;
        // Also when the old main key becomes the restore key.
        let as_restore = [&with_old[..], &["--restore-recipient", &main_public]].concat();
        cli_with(db, &[new_key], &as_restore, Some("was not sealed by a server with this main key"))?;
        cli_with(db, &[new_key, restore], &with_old, Some("was not sealed by a server with this main key"))?;
        put(real).await?;
        cli_with(db, &[new_key, restore], &with_old, None)?;
        cli_with(db, &[new_key], &["db", "key", "show"], None)?;

        // Or the old main key is lost, and the restore key is there.
        let (new_file, _) = make_key("newer_server")?;
        let new_key = ("MYCTX_MAIN_KEY_FILE", new_file.as_str());
        let (new_restore_file, new_restore) = make_key("newer_restore")?;
        let with_restore = [&reseal[..], &["--restore-key-file", &restore_file]].concat();
        // The restore key can change at the same time.
        cli_with(db, &[new_key, ("MYCTX_RESTORE_RECIPIENT", &new_restore)], &with_restore, None)?;
        cli_with(db, &[], &test(&new_restore_file), None)?;
        // Later it needs a new main key too. Otherwise somebody could put back the row for the old restore key.
        cli_with(db, &[new_key, restore], &reseal, Some("also needs a new main key"))?;
        let with_old = [&reseal[..], &["--old-main-key-file", &new_file]].concat();
        let (new_file, new_public) = make_key("newest_server")?;
        let new_key = ("MYCTX_MAIN_KEY_FILE", new_file.as_str());
        cli_with(db, &[new_key, restore], &with_old, None)?;
        let shown = cli_with(db, &[new_key], &["db", "key", "show"], None)?;
        assert!(shown.contains(&new_public) && !shown.contains(&main_public), "{shown}");
        assert_eq!(data_key().await?.id(), key.id());
        cli_with(db, &[], &["db", "check"], None)?;

        // Somebody else had the main key, so everything gets a new data key.
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT table_schema || '.' || table_name, column_name::text FROM information_schema.columns
             WHERE domain_name = 'sealed_value' AND (table_schema, table_name) IN (
               SELECT schemaname, tablename FROM pg_tables) ORDER BY 1",
        )
        .fetch_all(&db.admin)
        .await?;
        assert_eq!(columns, SEALED.map(|(table, column)| (table.to_owned(), column.to_owned())));
        let list_place = LoginPlace { part: Some("password list"), ..place };
        let sender = key.seal_text(RecordUuid::parse(DOCUMENT)?, &"DEMO-sender".parse()?)?;
        let list = key.seal_login(&list_place, &b"DEMO-list".as_slice().into())?;
        sqlx::query("INSERT INTO context.record_imports (record_id, external_key, sealed) VALUES ($1::uuid, 'DEMO-mail', $2)")
            .bind(DOCUMENT)
            .bind(sender.as_bytes())
            .execute(&db.admin)
            .await?;
        sqlx::query("INSERT INTO ingest.password_lists (connected_account_id, list, read_at) VALUES ($1::uuid, $2, '2026-01-01')")
            .bind(SOURCE)
            .bind(list.as_bytes())
            .execute(&db.admin)
            .await?;
        sqlx::query("INSERT INTO ingest.password_sign_ins (connected_account_id, sign_in, ends_at) VALUES ($1::uuid, $2, now())")
            .bind(SOURCE)
            .bind(list.as_bytes())
            .execute(&db.admin)
            .await?;
        let every_value = SEALED
            .map(|(table, column)| format!("SELECT '{table}', {column}::bytea FROM {table} WHERE {column} IS NOT NULL"))
            .join(" UNION ALL ")
            + " ORDER BY 1, 2";
        let values = async || -> sqlx::Result<Vec<(String, Vec<u8>)>> {
            sqlx::query_as(sqlx::AssertSqlSafe(every_value.as_str())).fetch_all(&db.admin).await
        };
        let versions = async |key: &DataKey| -> Result<Vec<(uuid::Uuid, String)>> {
            let rows: Vec<(uuid::Uuid, uuid::Uuid, Vec<u8>)> = sqlx::query_as(
                "SELECT id, record_id, sealed::bytea FROM context.record_versions WHERE sealed IS NOT NULL ORDER BY id",
            )
            .fetch_all(&db.admin)
            .await?;
            rows.into_iter()
                .map(|(id, record, sealed)| {
                    let text = key.open_text(RecordUuid::from_non_nil(record)?, &SealedValue::try_new(sealed)?)?;
                    Ok((id, text.as_ref().expose().to_owned()))
                })
                .collect()
        };
        let links = async || -> sqlx::Result<i64> {
            sqlx::query_scalar("SELECT count(*) FROM mcp.file_links").fetch_one(&db.admin).await
        };
        db.admin
            .execute(
                "INSERT INTO mcp.file_links (digest, owner_id, kind, payload, issued_at, expires_at)
                 SELECT sha256('DEMO'), id, 'upload', '{\"sealed\": \"DEMO\"}', now(), now() + interval '1 hour'
                 FROM context.users WHERE username = 'mom'",
            )
            .await?;
        let versions_before = versions(&key).await?;
        let before = values().await?;
        assert!(SEALED.iter().all(|(table, _)| before.iter().any(|(found, _)| found == table)), "{before:?}");

        let replace = ["db", "key", "replace-data-key"];
        cli_with(db, &[new_key, restore], &replace, Some("this main key opens the present data key"))?;
        let (last_file, last_public) = make_key("last_server")?;
        let last_key = ("MYCTX_MAIN_KEY_FILE", last_file.as_str());
        cli_with(db, &[last_key, restore], &replace, Some("--old-main-key-file"))?;
        let with_old = [&replace[..], &["--old-main-key-file", &new_file]].concat();
        cli_with(db, &[last_key], &with_old, Some("missing --restore-recipient"))?;
        let old_main = ("MYCTX_RESTORE_RECIPIENT", new_public.as_str());
        cli_with(db, &[last_key, old_main], &with_old, Some("this restore key is the old main key"))?;
        let server = PgConnection::connect(&db.owner_url).await?;
        cli_with(db, &[last_key, restore], &with_old, Some("another program uses this database"))?;
        server.close().await?;
        // The uploads come last, so the texts and logins were encrypted again before this stops.
        let damage = "UPDATE mcp.blob_uploads SET sealed_description = set_byte(sealed_description, 40, get_byte(sealed_description, 40) # 1)";
        db.admin.execute(damage).await?;
        cli_with(db, &[last_key, restore], &with_old, Some("the description of the upload"))?;
        db.admin.execute(damage).await?;
        assert_eq!((values().await?, links().await?), (before.clone(), 1));
        cli_with(db, &[new_key], &["db", "key", "show"], None)?;

        let old_row: (Vec<u8>, Vec<u8>) = sqlx::query_as("SELECT sealed, proof FROM mcp.database_key")
            .fetch_one(&db.admin)
            .await?;
        let done = cli_with(db, &[last_key, restore], &with_old, None)?;
        assert!(done.contains("1 logins and 1 uploads") && !done.contains("DEMO-"), "{done}");
        let shown = cli_with(db, &[last_key], &["db", "key", "show"], None)?;
        assert!(shown.contains(&last_public) && shown.contains(&restore_public), "{shown}");
        let old = key;
        let key = data_key().await?;
        assert_ne!(key.id(), old.id());
        assert!(!versions_before.is_empty());
        assert_eq!((versions(&key).await?, links().await?), (versions_before, 0));
        // A server that nobody stopped still has the old key.
        let late = old.seal_text(RecordUuid::parse(DOCUMENT)?, &"DEMO-late".parse()?)?;
        let late_login = old.seal_login(&place, &LOGIN.into())?;
        for (save, late) in [
            ("UPDATE context.record_texts SET sealed = $2 WHERE record_id = $1::uuid", (DOCUMENT, late)),
            ("UPDATE ingest.connected_accounts SET login = $2 WHERE id = $1::uuid", (SOURCE, late_login)),
        ] {
            let refused = sqlx::query(save).bind(late.0).bind(late.1.as_bytes()).execute(&db.admin).await;
            let shown = myctx_transactions::from_sqlx(refused.err().context(save)?).to_string();
            assert!(shown.contains("has to restart it"), "{save}: {shown}");
        }
        // The person starts the sign-in again. Everything else is there and opens only with the new key.
        let after = values().await?;
        assert_eq!(after.len(), before.len() - 1);
        after.into_iter().try_for_each(|(table, value)| {
            let value = SealedValue::try_new(value)?;
            let record = RecordUuid::parse(DOCUMENT)?;
            let upload = VersionUuid::parse(UPLOAD)?;
            match table.as_str() {
                "ingest.connected_accounts" => assert_eq!(key.open_login(&place, &value)?.expose(), LOGIN),
                "ingest.password_lists" => assert_eq!(key.open_login(&list_place, &value)?.expose(), b"DEMO-list"),
                "mcp.blob_uploads" => assert_eq!(key.open_upload(upload, &value)?.as_ref().expose(), "DEMO-upload"),
                "context.record_imports" => assert_eq!(key.open_text(record, &value)?.as_ref().expose(), "DEMO-sender"),
                // The command has opened each of them at its own record.
                _ => assert!(matches!(old.open_text(record, &value), Err(OpenError::OtherKey { .. })), "{table}"),
            }
            anyhow::Ok(())
        })?;
        let read_at: bool = sqlx::query_scalar("SELECT read_at = '2026-01-01' FROM ingest.password_lists")
            .fetch_one(&db.admin)
            .await?;
        assert!(read_at);
        let (text,): (Vec<u8>,) = sqlx::query_as("SELECT sealed::bytea FROM context.record_texts WHERE record_id = $1::uuid")
            .bind(DOCUMENT)
            .fetch_one(&db.admin)
            .await?;
        let text = key.open_text(RecordUuid::parse(DOCUMENT)?, &SealedValue::try_new(text)?)?;
        assert!(text.as_ref().expose().contains("DEMO-maple-42"));
        // Somebody puts the row with the leaked key back.
        let new_row: (Vec<u8>, Vec<u8>) = sqlx::query_as("SELECT sealed, proof FROM mcp.database_key")
            .fetch_one(&db.admin)
            .await?;
        put(old_row).await?;
        cli_with(db, &[last_key], &["db", "key", "show"], Some("was not sealed by a server with this main key"))?;
        put(new_row).await?;
        // It can leak again.
        let (again_file, _) = make_key("again_server")?;
        let again_key = ("MYCTX_MAIN_KEY_FILE", again_file.as_str());
        let with_last = [&replace[..], &["--old-main-key-file", &last_file]].concat();
        cli_with(db, &[again_key, restore], &with_last, None)?;
        cli_with(db, &[again_key], &["db", "key", "show"], None)?;
        cli_with(db, &[], &["db", "check"], None)?;

        // The clean-up needs the store of an unfinished upload, and this one never existed.
        db.admin.execute("DELETE FROM mcp.blob_uploads").await?;
        let toml = config(dir.path());
        let gc = cli_with(
            db,
            &[("MYCTX_CONFIG_TOML", &toml)],
            &["gc", "--grace-hours", "0", "--allow-short-grace"],
            None,
        )?;
        assert!(gc.contains("0 records and 0 earlier versions"), "{gc}");
        assert!(gc.contains("\"referenced\": 4") && gc.contains("\"deleted\": 0"), "{gc}");

        // A restore that forgot the key must not end with another one.
        db.admin.execute("DELETE FROM mcp.database_key").await?;
        cli_with(db, &[new_key, restore], &migrate, Some("Restore that row from a backup"))?;

        // If nothing is encrypted any more, a new data key works also after one was replaced.
        db.admin.execute("TRUNCATE context.records, ingest.connected_accounts, mcp.blob_uploads CASCADE").await?;
        cli_with(db, &[new_key, restore], &migrate, None)?;
        let rule: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_constraint WHERE conname = 'sealed_value_data_key'")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(rule, 0);
        Ok(())
    })
    .await
}
