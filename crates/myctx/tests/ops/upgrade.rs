//! The upgrade of an installation of v0.2.0 with encrypted contents, and its keys, with the commands that people run.
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys, new_identity};
use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
use myctx_sealing::{DataKey, LoginPlace, OpenError, SealedKey, SealedValue};
use myctx_test_basics::TestTempDir;
use myctx_test_database::{TestDatabase, describe, isolated, replace_db_and_creds};
use myctx_types::{
    ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, MailChangeUuid, RecordUuid,
    UserId, VersionUuid,
};
use sqlx::{Connection as _, Executor as _, PgConnection};

use crate::cli::cli_with;
use crate::worker::server_config;

/// As v0.2.0 saved it. The parameters are the two texts of the document, an empty text of the sensitive file, the login and
/// the description of the upload, all encrypted.
const V0_2_0_DATA: &str = "
    WITH mom AS (
      INSERT INTO context.users (id, username) VALUES ('01a2d000-0000-7000-8000-000000000001', 'mom') RETURNING id
    ), blobs AS (
      INSERT INTO context.blobs (sha256, size_bytes, uri) SELECT * FROM unnest($6::text[], $7::bigint[], $8::text[])
    ), records AS (
      INSERT INTO context.records (id, kind, space, title, sensitive, archived_at) VALUES
        ('01a2d000-0000-7000-8000-000000000042', 'document', 'mom', 'Home Wi-Fi', true, NULL),
        ('00000000-0000-7000-8000-000000000003', 'file', 'mom', 'plan.txt', false, NULL),
        ('00000000-0000-7000-8000-000000000004', 'file', 'mom', 'secret.txt', true, NULL),
        ('00000000-0000-7000-8000-000000000005', 'file', 'mom', 'archived.txt', false, '2026-02-01')
    ), texts AS (
      INSERT INTO context.record_texts (record_id, sealed) VALUES
        ('01a2d000-0000-7000-8000-000000000042', $2), ('00000000-0000-7000-8000-000000000003', NULL),
        ('00000000-0000-7000-8000-000000000004', $3), ('00000000-0000-7000-8000-000000000005', NULL)
    ), documents AS (
      INSERT INTO context.record_versions (record_id, kind, version, title, body, tags, sealed, replaced_at) VALUES
        ('01a2d000-0000-7000-8000-000000000042', 'document', 1, 'Home Wi-Fi', '', '{}', $1, '2026-01-02'),
        ('01a2d000-0000-7000-8000-000000000042', 'document', 2, 'Home Wi-Fi', '', '{}', $2, NULL)
    ), files AS (
      INSERT INTO context.record_versions
        (record_id, kind, version, title, body, sealed, checksum, size_bytes, mime_type, replaced_at)
      SELECT ('00000000-0000-7000-8000-00000000000' || n)::uuid, 'file', version, title, '',
        CASE WHEN n = 4 THEN $3::bytea END, ($6::text[])[i], ($7::bigint[])[i], 'text/plain', ended
      FROM (VALUES (1, 3, 1, 'plan.txt', '2026-01-02'::timestamptz), (2, 3, 2, 'plan.txt', NULL),
        (3, 4, 1, 'secret.txt', NULL), (4, 5, 1, 'archived.txt', NULL)) f (i, n, version, title, ended)
    ), sources AS (
      INSERT INTO ingest.sources (id, owner_user_id, name, kind, config, login)
      SELECT '01a2d000-0000-7000-8000-000000000051', id, 'Mail', 'imap',
        '{\"host\":\"imap.example.com\",\"port\":993,\"tls_mode\":\"implicit\"}', $4 FROM mom
    )
    INSERT INTO mcp.blob_uploads (file_id, user_id, actor, document_id, store_name, store_id, blob_id, s3_key,
      chunks_per_part, gen_id, gen_commitment, encrypted_dek, filename, sealed_description, reason, sensitive,
      total_size_bytes, part_size_bytes, total_parts, expires_at)
    SELECT '01a2d000-0000-7000-8000-000000000043', id, 'console', '01a2d000-0000-7000-8000-000000000042', 'primary',
      uuidv7(), uuidv7(), 'blobs/test', 5, 1, repeat('a', 64), decode(repeat('00', 72), 'hex'), 'scan.pdf', $5, 'Scan',
      true, 1024, 5242880, 1, now() + interval '1 day' FROM mom";

const MOM: &str = "01a2d000-0000-7000-8000-000000000001";
const DOCUMENT: &str = "01a2d000-0000-7000-8000-000000000042";
const SECRET_FILE: &str = "00000000-0000-7000-8000-000000000004";
const SOURCE: &str = "01a2d000-0000-7000-8000-000000000051";
const UPLOAD: &str = "01a2d000-0000-7000-8000-000000000043";
const MOVED_MAIL: &str = "01a2d000-0000-7000-8000-000000000044";
const MAIL_LIST: &str = "01a2d000-0000-7000-8000-000000000045";
/// Every encrypted value. `myctx db key replace-data-key` must know each of these columns, or it loses what is in them.
const SEALED: [(&str, &str); 9] = [
    ("context.action_requests", "mail_list"),
    ("context.record_imports", "sealed"),
    ("context.record_texts", "sealed"),
    ("context.record_versions", "sealed"),
    ("ingest.connected_accounts", "login"),
    ("ingest.mail_changes", "sealed"),
    ("ingest.password_lists", "list"),
    ("ingest.password_sign_ins", "sign_in"),
    ("mcp.blob_uploads", "sealed_description"),
];
const LOGIN: &[u8] = br#"{"username":"mom@example.com","password":"DEMO-mail"}"#;

const V0_2_0: &str = "20270103000001";
const BEFORE_V0_2_0: &str = "20270102000001";
const TOO_OLD: &str = "First upgrade it to v0.2.0";

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_upgrade_from_v0_2_0_keeps_all_contents_and_its_keys_can_change() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let migrate = ["db", "migrate"];
        cli_with(db, &[], &["db", "revert", "--to", V0_2_0, "--yes"], None)?;
        let dir = TestTempDir::new("cli-upgrade")?;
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
        cli_with(db, &[main_key, same], &migrate, Some("the restore key is the main key"))?;
        let old_name = ("MYCTX_RECOVERY_RECIPIENT", restore_public.as_str());
        // There is no such setting, so it must not count as the new name.
        let no_setting = ("MYCTX_RESTORE_RECIPIENT_FILE", "/gone");
        cli_with(db, &[main_key, old_name, no_setting], &migrate, Some("MYCTX_RECOVERY_RECIPIENT has a new name"))?;
        let restore = ("MYCTX_RESTORE_RECIPIENT", restore_public.as_str());

        let store = LocalPlaintextBlobStore::open(dir.join("blobs"))?;
        // An earlier version, the current one, a secret file and an archived one.
        let (mut sums, mut sizes, mut places) = (Vec::new(), Vec::new(), Vec::new());
        for contents in ["first", "second", "secret", "archived"] {
            let stored = store.put(Box::pin(contents.as_bytes()), 1024).await?;
            sums.push(stored.sha256_hex.as_str().to_owned());
            sizes.push(stored.size_bytes as i64);
            places.push(stored.blob_ref.to_uri());
        }
        let main = AgeIdentities::parse(&fs::read_to_string(&main_file)?.into(), ClassicalKeys::Refused)?;
        let (sealed, opened) = SealedKey::generate(&main, Some(&AgeRecipient::try_new(&restore_public)?))?;
        sqlx::query("INSERT INTO mcp.database_key (sealed, proof) VALUES ($1, $2)")
            .bind(sealed.sealed)
            .bind(sealed.proof)
            .execute(&db.admin)
            .await?;
        let key = opened.key;
        let document = RecordUuid::parse(DOCUMENT)?;
        let place = LoginPlace {
            connected_account: ConnectedAccountUuid::parse(SOURCE)?,
            owner: UserId::parse(MOM)?,
            endpoint: &ConnectedAccountEndpoint::of(ConnectorKind::Imap, "imap.example.com:993:implicit"),
            part: None,
        };
        sqlx::query(V0_2_0_DATA)
            .bind(key.seal_text(document, &"DEMO-first".parse()?)?.into_inner())
            .bind(key.seal_text(document, &"DEMO-maple-42".parse()?)?.into_inner())
            .bind(key.seal_text(RecordUuid::parse(SECRET_FILE)?, &"".parse()?)?.into_inner())
            .bind(key.seal_login(&place, &LOGIN.into())?.into_inner())
            .bind(key.seal_upload(VersionUuid::parse(UPLOAD)?, &"DEMO-upload".parse()?)?.into_inner())
            .bind(sums)
            .bind(sizes)
            .bind(places)
            .execute(&db.admin)
            .await?;
        // PostgreSQL cannot decrypt, so the way back would lose the texts.
        cli_with(db, &[], &["db", "revert", "--to", BEFORE_V0_2_0, "--yes"], Some("Restore the backup"))?;
        let done = cli_with(db, &[main_key, restore], &migrate, None)?;
        assert!(!done.contains("DEMO-"), "{done}");
        let (title, sensitive, text, sealed_text): (String, bool, String, Vec<u8>) = sqlx::query_as(
            "SELECT r.title, r.sensitive, t.body, t.sealed FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
             WHERE r.id = '01a2d000-0000-7000-8000-000000000042'",
        )
        .fetch_one(&db.admin)
        .await?;
        assert_eq!((title.as_str(), sensitive, text.as_str()), ("Home Wi-Fi", true, ""));
        let (login,): (Vec<u8>,) = sqlx::query_as("SELECT login FROM ingest.connected_accounts")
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
        let text = key.open_text(document, &SealedValue::try_new(sealed_text)?)?;
        assert_eq!(text.as_ref().expose(), "DEMO-maple-42");
        let (readable, sealed): (String, Vec<u8>) =
            sqlx::query_as("SELECT description, sealed_description FROM mcp.blob_uploads")
                .fetch_one(&db.admin)
                .await?;
        let description = key.open_upload(VersionUuid::parse(UPLOAD)?, &SealedValue::try_new(sealed)?)?;
        assert_eq!((readable.as_str(), description.as_ref().expose()), ("", "DEMO-upload"));
        assert_eq!(key.open_login(&place, &SealedValue::try_new(login)?)?.expose(), LOGIN);

        // A later upgrade needs no key, and keeps the data key.
        cli_with(db, &[], &migrate, None)?;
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
        let moved = key.seal_mail_change(MailChangeUuid::parse(MOVED_MAIL)?, &b"DEMO-moved".as_slice().into())?;
        sqlx::query("INSERT INTO ingest.mail_changes (id, connected_account_id, action, sealed) VALUES ($1::uuid, $2::uuid, 'archive', $3)")
            .bind(MOVED_MAIL)
            .bind(SOURCE)
            .bind(moved.as_bytes())
            .execute(&db.admin)
            .await?;
        let asked = key.seal_mail_change(MailChangeUuid::parse(MAIL_LIST)?, &b"DEMO-list-of-mails".as_slice().into())?;
        sqlx::query(
            "WITH assistant AS (
               INSERT INTO context.agents (user_id, agent_id, default_name)
               VALUES ($1::uuid, repeat('c', 64), 'Mail reader') RETURNING user_id, agent_id, access_revision)
             INSERT INTO context.action_requests (id, user_id, agent_id, access_revision, action, records, mail_list, mail_revision)
             SELECT $2::uuid, user_id, agent_id, access_revision, jsonb_build_object('do', 'delete_mail', 'connected_account_id', $4::uuid),
                    '{}', $3, now() FROM assistant",
        )
            .bind(MOM)
            .bind(MAIL_LIST)
            .bind(asked.as_bytes())
            .bind(SOURCE)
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
        assert!(done.contains("1 logins, 1 uploads and 1 moved mails") && !done.contains("DEMO-"), "{done}");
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
            let refused = refused.err().context(save)?;
            let rule = refused.as_database_error().and_then(|err| err.constraint());
            assert_eq!(rule, Some("sealed_value_data_key"), "{save}: {refused}");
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
                "context.action_requests" => {
                    let asked = MailChangeUuid::parse(MAIL_LIST)?;
                    assert_eq!(key.open_mail_change(asked, &value)?.expose(), b"DEMO-list-of-mails");
                }
                "ingest.mail_changes" => {
                    let change = MailChangeUuid::parse(MOVED_MAIL)?;
                    assert_eq!(key.open_mail_change(change, &value)?.expose(), b"DEMO-moved");
                }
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
        let toml = server_config(dir.path(), &db.prepare().await?);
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

/// Also after the restore of an old backup, because that has the same tables.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_database_from_before_v0_2_0_is_refused_before_anything_changes() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        db.create_user("mom").await?;
        cli_with(
            db,
            &[],
            &["db", "revert", "--to", BEFORE_V0_2_0, "--yes"],
            None,
        )?;
        let dir = TestTempDir::new("cli-too-old")?;
        let main_file = dir.join("main_key");
        // The setup makes a main key if this file is missing.
        let main_key = ("MYCTX_MAIN_KEY_FILE", main_file.to_str().context("path")?);
        let refuse = async |db: &TestDatabase| -> Result<()> {
            let before = describe(&db.admin).await?;
            cli_with(db, &[main_key], &["db", "migrate"], Some(TOO_OLD))?;
            assert!(
                before == describe(&db.admin).await?,
                "changed something before it refused"
            );
            assert!(!main_file.exists(), "made a key before it refused");
            Ok(())
        };
        refuse(db).await?;

        let backup = dir.join("backup");
        let run = |program: &str, url: &str, args: &[&std::ffi::OsStr]| -> Result<()> {
            let done = Command::new(program)
                .arg("--dbname")
                .arg(url)
                .args(args)
                .output()?;
            anyhow::ensure!(done.status.success(), "{program}: {done:?}");
            Ok(())
        };
        let admin = std::env::var("MYCTX_TEST_ADMIN_URL")?;
        let at = |db: &TestDatabase| replace_db_and_creds(&admin, None, None, &db.name);
        run(
            "pg_dump",
            &at(db)?,
            &[
                "--format=custom".as_ref(),
                "--file".as_ref(),
                backup.as_os_str(),
            ],
        )?;
        db.with_sibling(async |restored| {
            let args = [
                "--clean".as_ref(),
                "--if-exists".as_ref(),
                "--exit-on-error".as_ref(),
                backup.as_os_str(),
            ];
            run("pg_restore", &at(restored)?, &args)?;
            refuse(restored).await
        })
        .await
    })
    .await
}
