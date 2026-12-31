use anyhow::{Context, Result};
use myctx_admin::database::{
    DatabaseUrl, RevertArgs, SearchLanguagesArgs, cmd_migrate, cmd_revert, cmd_search_languages,
    connect,
};
use myctx_connector_host::Connectors;
use myctx_hidden_text::mark_hidden;
use myctx_schema::{MIGRATOR, Secrets, check_version};
use myctx_schema_tests::{
    TestDatabase, begin_role_tx, describe, exclusive, isolated, new_data_key,
};
use myctx_sealing::SealedValue;
use myctx_types::RecordUuid;
use sqlx::types::Uuid;
use sqlx::{Connection, Executor, PgConnection, PgPool};

async fn connect_owner(db: &TestDatabase) -> Result<PgPool> {
    connect(&DatabaseUrl::try_new(db.owner_url.as_str().into())?).await
}

/// No login of these tests has to be encrypted again, so they need no system that it opens.
async fn migrate(owner: &PgPool) -> Result<()> {
    cmd_migrate(owner, &Default::default(), &Connectors::new([])).await
}

#[tokio::test]
async fn setup_sql_sets_up_and_corrects() -> Result<()> {
    exclusive(async |db| {
        db.prepare().await?;
        db.admin
            .execute(sqlx::AssertSqlSafe(format!(
                "DROP EXTENSION pg_trgm, unaccent CASCADE;
                 ALTER DATABASE {name} OWNER TO CURRENT_USER;
                 GRANT ALL ON DATABASE {name} TO PUBLIC;
                 GRANT CREATE ON SCHEMA public TO PUBLIC;
                 ALTER ROLE context SUPERUSER;
                 ALTER ROLE myctx_mcp INHERIT CREATEROLE CREATEDB NOLOGIN CONNECTION LIMIT 7;
                 ALTER ROLE myctx_user LOGIN INHERIT BYPASSRLS REPLICATION;
                 GRANT myctx_user TO myctx_mcp WITH INHERIT TRUE, ADMIN TRUE;
                 ALTER ROLE myctx_mcp RESET ALL",
                name = db.name
            )))
            .await?;
        db.admin.execute(myctx_schema::SETUP_SQL).await?;

        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT concat_ws(' ', rolname,
                CASE WHEN rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
                       OR rolbypassrls THEN 'powerful' END,
                CASE WHEN rolcanlogin THEN 'login' END,
                CASE WHEN rolinherit THEN 'inherit' END,
                rolconnlimit)
             FROM pg_roles WHERE rolname ~ '^(context|myctx_.*)$' ORDER BY rolname",
        )
        .fetch_all(&db.admin)
        .await?;
        // A disabled login and a changed connection limit stay.
        assert_eq!(
            roles,
            [
                "context login inherit -1",
                "myctx_mcp 7",
                "myctx_user -1"
            ]
        );
        let wrong: Vec<String> = sqlx::query_scalar(
            "SELECT what FROM (VALUES
               ('owner', (SELECT datdba = 'context'::regrole FROM pg_database
                          WHERE datname = current_database())),
               ('extensions', (SELECT count(*) = 2 FROM pg_extension
                               WHERE extname IN ('pg_trgm', 'unaccent'))),
               ('open database', NOT has_database_privilege('public', current_database(),
                                                            'CONNECT, TEMP, CREATE')),
               ('server login', has_database_privilege('myctx_mcp', current_database(), 'CONNECT')),
               ('open schema', NOT has_schema_privilege('public', 'public', 'CREATE')),
               ('membership', (SELECT bool_and(set_option AND NOT inherit_option AND NOT admin_option)
                               FROM pg_auth_members WHERE member = 'myctx_mcp'::regrole)),
               ('timeouts', (SELECT count(*) = 1 FROM pg_db_role_setting
                             WHERE setrole = 'myctx_mcp'::regrole
                               AND 'statement_timeout=10s' = ANY(setconfig)))
             ) checks(what, ok) WHERE ok IS NOT TRUE",
        )
        .fetch_all(&db.admin)
        .await?;
        assert!(wrong.is_empty(), "not corrected: {wrong:?}");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn setup_sql_checks_before_it_changes_anything() -> Result<()> {
    exclusive(async |db| {
        let mut conn = db.admin.acquire().await?;
        conn.execute(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE provider CREATEROLE; ALTER DATABASE {} OWNER TO provider",
            db.name
        )))
        .await?;
        for (prepare, reason) in [
            ("SET ROLE provider", "another administrator"),
            // Without CREATEDB it could create the roles, but not hand over the database.
            (
                "RESET ROLE; GRANT context TO provider WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
                 SET ROLE provider",
                "CREATEROLE and CREATEDB",
            ),
            (
                "RESET ROLE; CREATE TABLE public.recipes ()",
                "is not for myctx",
            ),
        ] {
            conn.execute(prepare).await?;
            let error = conn
                .execute(myctx_schema::SETUP_SQL)
                .await
                .err()
                .context("accepted")?;
            assert!(error.to_string().contains(reason), "{error}");
            let started: bool = sqlx::query_scalar("SELECT to_regrole('myctx_mcp') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
            assert!(!started, "changed something before it refused");
        }
        conn.execute("DROP TABLE public.recipes; ALTER ROLE provider CREATEDB; SET ROLE provider")
            .await?;
        conn.execute(myctx_schema::SETUP_SQL).await?;
        let connects: bool = sqlx::query_scalar(
            "SELECT has_database_privilege(current_user, current_database(), 'CONNECT')
                    AND NOT pg_has_role(current_user, 'context', 'USAGE')
                    AND NOT pg_has_role(current_user, 'context', 'SET')",
        )
        .fetch_one(&mut *conn)
        .await?;
        assert!(
            connects,
            "the administrator is locked out or kept the rights of context"
        );
        // Again, now that the database belongs to context.
        conn.execute(myctx_schema::SETUP_SQL).await?;
        conn.execute("RESET ROLE; DROP OWNED BY provider; DROP ROLE provider")
            .await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn migrator_and_revert() -> Result<()> {
    exclusive(async |db| {
        let ctx_pool = connect_owner(db).await?;
        let error = migrate(&ctx_pool)
            .await
            .err()
            .context("loaded the rules without the roles")?;
        assert!(format!("{error:#}").contains("Create the roles first"));

        db.admin.execute(myctx_schema::SETUP_SQL).await?;
        // setup.sql revokes these too, but an upgrade through `db bootstrap` does not run it again.
        db.admin
            .execute(sqlx::AssertSqlSafe(format!(
                "GRANT CONNECT, TEMPORARY ON DATABASE {} TO PUBLIC",
                db.name
            )))
            .await?;
        migrate(&ctx_pool).await?;
        let languages: Vec<String> =
            sqlx::query_scalar("SELECT unnest(languages)::text FROM context.search_settings")
                .fetch_all(&ctx_pool)
                .await?;
        assert_eq!(languages, ["english"]);
        let open: bool = sqlx::query_scalar(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT, TEMP')",
        )
        .fetch_one(&db.admin)
        .await?;
        assert!(!open, "the rules left the database open to every login");

        // Versions up to v0.1.10 had a second role. Loading other rules must free it.
        db.admin
            .execute(
                "CREATE ROLE myctx_vault;
                 GRANT USAGE ON SCHEMA context TO myctx_vault;
                 GRANT SELECT, INSERT ON context.records TO myctx_vault;
                 GRANT EXECUTE ON FUNCTION context.forget_agent(text) TO myctx_vault;
                 COMMENT ON SCHEMA context IS 'other rules'",
            )
            .await?;
        migrate(&ctx_pool).await?;
        db.admin.execute("DROP ROLE myctx_vault").await?;

        // Search languages are an owner-set deployment setting; `--set` reindexes.
        cmd_search_languages(
            &ctx_pool,
            &SearchLanguagesArgs {
                database_url: None,
                set: Some(vec!["english".to_string(), " german ".to_string()]),
            },
        )
        .await?;
        let languages: Vec<String> = sqlx::query_scalar(
            "SELECT u.cfg::text FROM context.search_settings s
             CROSS JOIN LATERAL unnest(s.languages) WITH ORDINALITY AS u(cfg, ord) ORDER BY u.ord",
        )
        .fetch_all(&ctx_pool)
        .await?;
        assert_eq!(languages, vec!["english".to_string(), "german".to_string()]);
        cmd_search_languages(
            &ctx_pool,
            &SearchLanguagesArgs {
                database_url: None,
                set: Some(vec![String::new()]),
            },
        )
        .await?;
        let remaining: i64 = sqlx::query_scalar(
            "SELECT cardinality(languages)::bigint FROM context.search_settings",
        )
        .fetch_one(&ctx_pool)
        .await?;
        assert_eq!(remaining, 0);
        assert!(
            cmd_search_languages(
                &ctx_pool,
                &SearchLanguagesArgs {
                    database_url: None,
                    set: Some(vec!["no_such_configuration".to_string()]),
                },
            )
            .await
            .is_err()
        );

        // The baseline must protect the customized search configuration.
        let revert_err = cmd_revert(
            &ctx_pool,
            &RevertArgs {
                database_url: None,
                steps: None,
                to: Some(0),
                dry_run: false,
                yes: true,
            },
        )
        .await
        .err()
        .context("expected revert to protect the existing configuration")?;
        let msg = format!("{revert_err:#}");
        assert!(
            msg.contains("Cannot revert the initial schema with data in context.search_settings"),
            "unexpected revert error: {msg}"
        );
        // A refused revert keeps the rules.
        check_version(&ctx_pool).await?;
        ctx_pool.close().await;
        Ok(())
    })
    .await
}

async fn policies(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM pg_policy")
        .fetch_one(pool)
        .await?)
}

/// Act on a database as if another version had loaded its rules.
const OTHER_RULES: &str = "COMMENT ON SCHEMA context IS 'access rules of another version'";

#[tokio::test]
async fn an_upgrade_replaces_all_rules_or_none() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let expected = policies(&owner).await?;
        owner
            .execute(
                "CREATE FUNCTION context.obsolete() RETURNS int LANGUAGE sql AS 'SELECT 1';
                 GRANT EXECUTE ON FUNCTION context.obsolete() TO myctx_user;
                 CREATE POLICY obsolete ON context.records USING (true);
                 GRANT DELETE ON context.records TO myctx_user",
            )
            .await?;
        owner.execute(OTHER_RULES).await?;

        // Something outside the application uses a rule, so it cannot be removed.
        owner
            .execute("CREATE VIEW public.report AS SELECT * FROM context.catalog")
            .await?;
        let error = migrate(&owner)
            .await
            .err()
            .context("removed a view that something else uses")?;
        assert!(
            format!("{error:#}").contains("other objects depend on them"),
            "{error:#}"
        );
        assert_eq!(policies(&owner).await?, expected + 1);
        owner.execute("DROP VIEW public.report").await?;

        migrate(&owner).await?;
        check_version(&owner).await?;
        assert_eq!(policies(&owner).await?, expected);
        let left: bool = sqlx::query_scalar(
            "SELECT to_regproc('context.obsolete') IS NOT NULL
               OR has_table_privilege('myctx_user', 'context.records', 'DELETE')",
        )
        .fetch_one(&owner)
        .await?;
        assert!(!left, "an old rule or grant survived the upgrade");
        owner.close().await;
        Ok(())
    })
    .await
}

const EMBEDDINGS: &str = "
    INSERT INTO context.users(username) VALUES ('ana');
    SELECT set_config('myctx.user_id',id::text,false), set_config('myctx.scopes','console:full',false) FROM context.users;
    SELECT context.add_record('document','ana','Plan'), context.add_record('document','ana','Trip');
    INSERT INTO context.record_chunks(version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
      SELECT id,record_id,'compatible/v1/3/upgrade',0,0,0,0,5,ARRAY[0.25,-1,2]::real[] FROM context.record_versions WHERE title='Plan'
      UNION ALL
      SELECT id,record_id,'compatible/v1/2/upgrade',0,0,0,0,5,ARRAY[-0.5,3]::real[] FROM context.record_versions WHERE title='Trip'";

/// Change something without the triggers that log it.
async fn silently(db: &TestDatabase, sql: &'static str) -> Result<()> {
    let mut tx = db.admin.begin().await?;
    tx.execute("SET LOCAL session_replication_role = replica")
        .await?;
    tx.execute(sql).await?;
    tx.commit().await?;
    Ok(())
}

// Before, the words of a text were in its row.
#[tokio::test]
async fn an_upgrade_moves_the_words_of_a_long_text_to_parts() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_one_row = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270101000001),
            dry_run: false,
            yes: true,
        };
        // How many parts have the first word, and how many the last one.
        let found = "SELECT count(*), count(*) FILTER (WHERE terms @@ 'open'), count(*) FILTER (WHERE terms @@ 'lighthous')
                     FROM context.record_words";
        let mom = db.create_user("mom").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        tx.execute(
            "SELECT context.add_record('document', 'mom', 'Diary',
               'Opening ' || repeat('quiet garden path ', 5000) || 'lighthouse')",
        )
        .await?;
        tx.commit().await?;
        let before: (i64, i64, i64) = sqlx::query_as(found).fetch_one(&owner).await?;
        assert!(before.0 > 3 && (before.1, before.2) == (1, 1), "{before:?}");

        cmd_revert(&owner, &to_one_row).await?;
        migrate(&owner).await?;
        let after: (i64, i64, i64) = sqlx::query_as(found).fetch_one(&owner).await?;
        assert_eq!(after, before);
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, every file had its own copy: in the database, in a local folder or in an encrypted store.
#[tokio::test]
async fn files_with_the_same_contents_share_them_after_an_upgrade() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_separate_copies = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20261228000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_separate_copies).await?;
        owner
            .execute(
                "INSERT INTO context.users(username) VALUES ('ana');
                 INSERT INTO context.documents(space,title) VALUES ('ana','Trip'), ('ana','Copy');
                 CREATE TEMP TABLE old AS SELECT * FROM (VALUES
                   ('Trip', 'old.pdf', NULL, 'store:main/v1/1', 4, repeat('a',64), 3),
                   ('Copy', 'new.pdf', NULL, 'store:main/v1/2', 4, repeat('a',64), 2),
                   ('Trip', 'local.pdf', NULL, 'blob:sha256/' || repeat('a',64), 4, '', 1),
                   ('Trip', 'paper.pdf', 'text'::bytea, 'paperless:doc/1', NULL, encode(sha256('text'),'hex'), 1),
                   ('Copy', 'paper.pdf', NULL, 'store:main/v1/3', 4, encode(sha256('text'),'hex'), 1),
                   ('Trip', 'link.pdf', NULL, 'paperless:doc/2', NULL, 'd41d8cd9', 1)
                 ) v(title, filename, data, uri, size, checksum, age);
                 INSERT INTO vault.files
                   (document_id,filename,mime_type,data,external_uri,external_size_bytes,checksum,created_at)
                 SELECT d.id,filename,'application/pdf',data,uri,size,checksum,now()-age*interval '1 day'
                 FROM old JOIN context.documents d USING (title)",
            )
            .await?;
        migrate(&owner).await?;

        type File = (String, String, Option<String>, Option<i64>, Option<String>, Option<Vec<u8>>);
        let files: Vec<File> = sqlx::query_as(
            "SELECT d.title, f.title, v.external_uri, v.size_bytes, b.uri, b.data
             FROM context.records f JOIN context.record_versions v ON v.record_id = f.id
             JOIN context.record_links l ON l.to_id = f.id AND l.relation = 'attachment'
             JOIN context.records d ON d.id = l.from_id LEFT JOIN context.blobs b ON b.sha256 = v.checksum
             ORDER BY d.title, f.title",
        )
        .fetch_all(&owner)
        .await?;
        let expected = [
            ("Copy", "new.pdf", None, Some(4), Some("store:main/v1/2"), None),
            ("Copy", "paper.pdf", None, Some(4), None, Some("text")),
            ("Trip", "link.pdf", Some("paperless:doc/2"), None, None, None),
            ("Trip", "local.pdf", None, Some(4), Some("store:main/v1/2"), None),
            ("Trip", "old.pdf", None, Some(4), Some("store:main/v1/2"), None),
            ("Trip", "paper.pdf", Some("paperless:doc/1"), Some(4), None, Some("text")),
        ]
        .map(|(title, name, link, size, uri, data)| -> File {
            (
                title.into(),
                name.into(),
                link.map(Into::into),
                size,
                uri.map(Into::into),
                data.map(|text: &str| text.as_bytes().to_vec()),
            )
        });
        assert_eq!(files, expected);

        // One address cannot serve two files of a document in the old tables.
        let error = cmd_revert(&owner, &to_separate_copies)
            .await
            .err()
            .context("reverted shared contents")?;
        assert!(format!("{error:#}").contains("same contents twice"), "{error:#}");
        // Without an entry in the log, because the old tables cannot hold what people change after the upgrade.
        silently(db, "UPDATE context.records SET archived_at = now() WHERE title = 'old.pdf'").await?;
        cmd_revert(&owner, &to_separate_copies).await?;
        let kept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM vault.files
             WHERE data = 'text' OR external_uri IN ('store:main/v1/2', 'paperless:doc/2')",
        )
        .fetch_one(&owner)
        .await?;
        assert_eq!(kept, 6);
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, a missing email was an empty text and a folder without a position had zeros.
#[tokio::test]
async fn missing_emails_and_mail_positions_have_no_value_after_an_upgrade() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_text = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20261230000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_text).await?;
        owner
            .execute(
                "INSERT INTO context.users(username) VALUES ('alice');
                 INSERT INTO mcp.user_identities(issuer,subject,user_id,email)
                 SELECT 'https://id.example.com', s, id, e FROM context.users,
                   (VALUES ('a', ''), ('b', 'Alice@example.com')) v(s,e);
                 INSERT INTO ingest.sources(owner_user_id,aad_owner,name,kind,config,credentials_enc,credentials_nonce)
                 SELECT id,'alice','Mail','imap','{}','\\x01',decode(repeat('00',12),'hex') FROM context.users;
                 INSERT INTO ingest.imap_cursors(source_id,folder,uidvalidity,last_uid)
                 SELECT id, f, v, u FROM ingest.sources, (VALUES ('INBOX', 5, 12), ('Sent', 0, 0)) c(f,v,u)",
            )
            .await?;
        let values = "SELECT (SELECT string_agg(coalesce(email, 'none'), ',' ORDER BY subject)
                              FROM mcp.user_identities) || ' ' ||
                             (SELECT string_agg(coalesce(uidvalidity::text, 'none') || '/'
                                || coalesce(last_uid::text, 'none'), ',' ORDER BY folder)
                              FROM ingest.imap_cursors)";
        // The login of this source is no real one, so stop before the logins are encrypted.
        MIGRATOR.run_to(20270101000001, &owner).await?;
        let after: String = sqlx::query_scalar(values).fetch_one(&owner).await?;
        assert_eq!(after, "none,Alice@example.com 5/12,none/none");
        MIGRATOR.undo(&owner, 20261230000001).await?;
        let before: String = sqlx::query_scalar(values).fetch_one(&owner).await?;
        assert_eq!(before, ",Alice@example.com 5/12,0/0");
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, the columns were those of a mailbox. A lost place would import all mail again.
#[tokio::test]
async fn an_upgrade_keeps_the_places_of_the_mailboxes() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_columns = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270104000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_columns).await?;
        owner
            .execute(
                "INSERT INTO context.users(username) VALUES ('alice');
                 INSERT INTO ingest.sources(owner_user_id,name,kind,config,login)
                 SELECT id,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex') FROM context.users;
                 INSERT INTO ingest.imap_cursors(source_id,folder,uidvalidity,last_uid,updated_at)
                 SELECT id, f, v, u, '2026-12-01Z'
                 FROM ingest.sources, (VALUES ('INBOX', 4294967295, 12), ('Sent', NULL, NULL)) c(f,v,u)",
            )
            .await?;
        let columns = "SELECT string_agg(concat_ws(' ', folder, uidvalidity, last_uid, updated_at AT TIME ZONE 'UTC'),
                         ', ' ORDER BY folder) FROM ingest.imap_cursors";
        let before: String = sqlx::query_scalar(columns).fetch_one(&owner).await?;
        migrate(&owner).await?;
        let places: String = sqlx::query_scalar(
            "SELECT string_agg(part || ' ' || place, ', ' ORDER BY part) FROM ingest.sync_places",
        )
        .fetch_one(&owner)
        .await?;
        assert_eq!(
            places,
            r#"INBOX {"last_uid": 12, "uidvalidity": 4294967295}, Sent {"last_uid": null, "uidvalidity": null}"#
        );
        cmd_revert(&owner, &to_columns).await?;
        let after: String = sqlx::query_scalar(columns).fetch_one(&owner).await?;
        assert_eq!(after, before);
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, only the texts said which mails a conversation has, and nothing which files came with a mail.
#[tokio::test]
async fn an_upgrade_remembers_the_mails_of_the_imports() -> Result<()> {
    const BEFORE: i64 = 20270108000001;
    isolated(async |db| {
        db.prepare().await?;
        myctx_schema::revert(PgConnection::connect(&db.owner_url).await?, BEFORE).await?;
        let (sealed_key, opened, main_key) = new_data_key()?;
        let key = opened.key;
        let name = |n: u128| RecordUuid::from_non_nil(Uuid::from_u128(n));
        let mail = |n: u8| format!("email:{}:{}", "a".repeat(32), n.to_string().repeat(24));
        let list = |mails: &[u8]| {
            let mails: Vec<_> = mails.iter().map(|n| format!("`{}`", mail(*n))).collect();
            format!("Email thread\n\n- **Message-Keys:** {}\n\n---\n\nHello", mails.join(", "))
        };
        let from = |sender: &str| {
            format!("Email from {sender}\n\n- **From:** {sender}\n- **Date:** 2026-12-20T09:00:00+00:00\n\n---\n\nHello")
        };
        // The ID and the import key of each record, and its texts from the first version to the current one.
        let thread = |n: u8| format!("thread:{}:{}", "a".repeat(32), n.to_string().repeat(24));
        let paperless = format!("paperless:{}:7", "a".repeat(32));
        let records = [
            // Somebody shortened the list later, and then took it away.
            (1, thread(1), false, vec![list(&[1, 2]), list(&[1]), "A note".to_owned()]),
            (2, thread(2), true, vec![list(&[3])]),
            (3, thread(3), false, vec![list(&[4, 5])]),
            (4, thread(4), false, vec!["A note".to_owned()]),
            // Somebody wrote another sender later.
            (5, mail(6), false, vec![from("Lee"), from("Harvey")]),
            (6, mail(7), true, vec![from("Dad")]),
            (7, paperless.clone(), false, vec!["Lease".to_owned()]),
            // The mail had no sender, and somebody wrote one later.
            (8, mail(8), false, vec![from("Lee").replace("- **From:** Lee\n", ""), from("Harvey")]),
        ];
        db.admin
            .execute("INSERT INTO context.users (username) VALUES ('alice')")
            .await?;
        for (n, import, sensitive, texts) in &records {
            sqlx::query(
                "INSERT INTO context.records (id, kind, space, title, external_key, sensitive)
                 VALUES ($1, 'document', 'alice', 'Imported', $2, $3)",
            )
            .bind(name(*n)?.as_uuid())
            .bind(import)
            .bind(sensitive)
            .execute(&db.admin)
            .await?;
            for (version, text) in (1i32..).zip(texts) {
                let sealed = sensitive
                    .then(|| key.seal_text(name(*n)?, &text.parse()?).map_err(anyhow::Error::from))
                    .transpose()?;
                sqlx::query(
                    "INSERT INTO context.record_versions (record_id, kind, version, title, body, sealed, tags, created_at, replaced_at)
                     VALUES ($1, 'document', $2, 'Imported', $3, $4, '{}', timestamptz '2026-12-01Z' + $2 * interval '1 day',
                       CASE WHEN $5 THEN now() END)",
                )
                .bind(name(*n)?.as_uuid())
                .bind(version)
                .bind(if *sensitive { "" } else { text })
                .bind(sealed.map(SealedValue::into_inner))
                .bind(usize::try_from(version)? < texts.len())
                .execute(&db.admin)
                .await?;
            }
        }
        // Two files came with imports, and a person added one later.
        db.admin
            .execute(
                "INSERT INTO context.record_texts (record_id, body, sealed)
                 SELECT record_id, body, sealed FROM context.record_versions WHERE replaced_at IS NULL;
                 UPDATE context.records SET deleted_at = now(), purge_at = now() + interval '30 days'
                 WHERE id = '00000000-0000-0000-0000-000000000003';
                 INSERT INTO context.records (id, kind, space, title, created_at)
                 SELECT ('00000000-0000-0000-0000-00000000001' || n)::uuid, 'file', 'alice', 'File', at
                 FROM (VALUES (1, timestamptz '2026-12-03Z'), (7, '2026-12-02Z'), (9, '2026-12-05Z')) f (n, at);
                 INSERT INTO context.record_links (from_id, to_id, relation)
                 SELECT ('00000000-0000-0000-0000-00000000000' || d)::uuid, ('00000000-0000-0000-0000-00000000001' || f)::uuid, 'attachment'
                 FROM (VALUES (1, 1), (7, 7), (1, 9)) l (d, f)",
            )
            .await?;

        // Without the key nobody can read which mails the sensitive conversation has.
        let error = myctx_schema::migrate(PgConnection::connect(&db.owner_url).await?, &Secrets::default())
            .await
            .err()
            .context("the upgrade must fail")?;
        assert!(format!("{error:#}").contains("MYCTX_MAIN_KEY"), "{error:#}");
        let started: bool =
            sqlx::query_scalar("SELECT to_regclass('context.record_imports') IS NOT NULL")
                .fetch_one(&db.admin)
                .await?;
        assert!(!started, "changed something before it refused");

        let secrets = Secrets {
            data_key: Some(sealed_key.open(&main_key)?.key),
            ..Secrets::default()
        };
        myctx_schema::migrate(PgConnection::connect(&db.owner_url).await?, &secrets).await?;
        let found = sqlx::query_as::<_, (Uuid, String, Option<String>, Option<Vec<u8>>, bool)>(
            "SELECT record_id, external_key::text, sender::text, sealed::bytea, sent_at IS NOT DISTINCT FROM '2026-12-20 09:00Z'
             FROM context.record_imports ORDER BY record_id, external_key COLLATE \"C\"",
        )
        .fetch_all(&db.admin)
        .await?;
        let found = found
            .into_iter()
            .map(|(record, import, sender, sealed, dated)| {
                let sealed = sealed.map(|sealed| {
                    let id = RecordUuid::from_non_nil(record)?;
                    let text = key.open_text(id, &SealedValue::try_new(sealed)?)?;
                    anyhow::Ok(format!("sealed {}", text.as_ref().expose()))
                });
                let sender = sender.or(sealed.transpose()?).unwrap_or_default();
                Ok((record.as_u128(), import, sender, dated))
            })
            .collect::<Result<Vec<_>>>()?;
        let expected = [
            (1, mail(1), "", false),
            (1, mail(2), "", false),
            (1, thread(1), "", false),
            (2, mail(3), "", false),
            (2, thread(2), "", false),
            (3, mail(4), "", false),
            (3, mail(5), "", false),
            (3, thread(3), "", false),
            (4, thread(4), "", false),
            (5, mail(6), "Lee", true),
            (6, mail(7), "sealed Dad", true),
            (7, paperless.clone(), "", false),
            (8, mail(8), "", true),
            (0x11, mail(1), "", false),
            (0x11, mail(2), "", false),
            (0x17, paperless, "", false),
        ];
        let expected = expected.map(|(record, import, sender, dated)| (record, import, sender.to_owned(), dated));
        assert_eq!(found, expected);

        // The version before needs the lists in the texts.
        let back = async || myctx_schema::revert(PgConnection::connect(&db.owner_url).await?, BEFORE).await;
        let error = back().await.err().context("the lists are gone")?;
        assert!(format!("{error:#}").contains("Restore the backup"), "{error:#}");
        silently(
            db,
            "UPDATE context.record_texts t SET sealed = NULL, body =
               (SELECT 'Email thread' || chr(10) || '- **Message-Keys:** ' || string_agg(i.external_key, ', ') FROM context.record_imports i WHERE i.record_id = t.record_id)",
        )
        .await?;
        back().await
    })
    .await
}

// Before, one row held all fields of a document, and each save copied all of them.
const FIELDS: &str = "
    CREATE FUNCTION pg_temp.v(value text) RETURNS text LANGUAGE sql AS
      $$SELECT 'v1:0123456789abcdef:' || value$$;
    INSERT INTO context.users(username) VALUES ('ana'), ('ben');
    INSERT INTO context.documents(space,title) VALUES ('ana','Home');
    -- ana sets a pin and a code, changes the pin, removes the code, adds it again, and changes the
    -- pin once more. The unchanged code has other text in version 2, as after encrypt-secrets.
    INSERT INTO vault.secret_versions(document_id,version,space,data,changed_fields,changed_at,changed_by)
      SELECT d.id, s.version, 'ana', s.data, s.changed, timestamptz '2026-01-01' + s.version * interval '1 day', u.id
      FROM context.documents d, context.users u, (VALUES
        (1, jsonb_build_object('pin',pg_temp.v('a'),'code',pg_temp.v('b')), ARRAY['code','pin']),
        (2, jsonb_build_object('pin',pg_temp.v('c'),'code',pg_temp.v('bb')), ARRAY['pin']),
        (3, jsonb_build_object('pin',pg_temp.v('c')), ARRAY['code']),
        (4, jsonb_build_object('pin',pg_temp.v('c'),'code',pg_temp.v('d')), ARRAY['code']),
        (5, jsonb_build_object('pin',pg_temp.v('e'),'code',pg_temp.v('dd')), ARRAY['pin'])
      ) s(version,data,changed) WHERE u.username = 'ana';
    INSERT INTO vault.secrets(document_id,data,updated_by,updated_at,version,key_versions)
      SELECT document_id,data,changed_by,changed_at,version,'{\"pin\":5,\"code\":4}'
      FROM vault.secret_versions WHERE version = 5;
    INSERT INTO context.document_members(document_id,user_id,role,from_secret_version,added_at)
      SELECT d.id,u.id,'read',3,'2026-01-03 12:00' FROM context.documents d, context.users u WHERE u.username = 'ben';
    INSERT INTO vault.agents(user_id,agent_id,default_name)
      SELECT id,repeat('a',64),'Helper' FROM context.users WHERE username = 'ana';
    -- The first is for the current code, the second for a pin that is gone.
    INSERT INTO vault.secret_approvals(user_id,document_id,agent_id,binding,key_name,secret_version,decision,reported_name)
      SELECT u.id,d.id,repeat('a',64),'token',a.name,a.version,a.decision,NULL
      FROM context.users u, context.documents d,
        (VALUES ('code',4,'always'),('pin',2,'always'),('pin',5,'once')) a(name,version,decision)
      WHERE u.username = 'ana'";

#[tokio::test]
async fn each_version_of_a_secret_field_becomes_a_row() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_old_tables = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20261230000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_old_tables).await?;
        sqlx::raw_sql(FIELDS).execute(&owner).await?;

        // Old versions kept readable values. Only they can encrypt them.
        let mut plain = owner.begin().await?;
        plain
            .execute(
                "ALTER TABLE vault.secret_versions DROP CONSTRAINT secret_versions_encrypted;
                 UPDATE vault.secret_versions SET data = '{\"pin\":\"1234\",\"code\":\"5\"}' WHERE version = 1",
            )
            .await?;
        let up = myctx_schema::up_migrations()
            .find(|migration| migration.version == 20261231000006)
            .context("migration")?;
        let refused = plain.execute(up.sql.clone()).await;
        assert!(refused.is_err_and(|error| error.to_string().contains("encrypt-secrets")));
        plain.rollback().await?;

        // An administrator can have deleted the fields of a document. Then none may come back, and
        // people who got access after that must not see them. The log has the time, but it can be missing.
        for (logged, expected) in [
            (true, "code 01-04, code 02-01, pin 02-01"),
            (false, "code 01-04, code 01-05, pin 01-06"),
        ] {
            let mut deleted = owner.begin().await?;
            deleted.execute("DELETE FROM vault.secrets").await?;
            sqlx::query(
                "INSERT INTO context.audit_log(changed_at,table_name,action,document_id,space)
                 SELECT '2026-02-01', 'vault.secrets', 'DELETE', id, 'ana' FROM context.documents WHERE $1",
            )
            .bind(logged)
            .execute(&mut *deleted)
            .await?;
            deleted.execute(up.sql.clone()).await?;
            let kept: (i64, String) = sqlx::query_as(
                "SELECT (SELECT count(*) FROM vault.field_versions),
                   string_agg(concat_ws(' ', name, to_char(archived_at,'MM-DD')), ', ' ORDER BY name, archived_at)
                 FROM vault.entries",
            )
            .fetch_one(&mut *deleted)
            .await?;
            assert_eq!(kept, (5, expected.to_owned()));
            deleted.rollback().await?;
        }

        // The next migration turns fields into documents, so stop before it.
        let one_row_each = 20261231000006;
        myctx_schema::MIGRATOR.run_to(one_row_each, &owner).await?;
        let rows = "SELECT concat_ws(' ', e.name, v.revision, split_part(v.value,':',3),
                      CASE WHEN v.replaced_at IS NOT NULL THEN 'replaced' WHEN e.archived_at IS NULL THEN 'current'
                        ELSE 'removed' END,
                      to_char(v.created_at,'DD'), to_char(coalesce(v.replaced_at,e.archived_at),'DD'))
                    FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id
                    ORDER BY e.name, v.created_at";
        let entries: Vec<String> = sqlx::query_scalar(rows).fetch_all(&owner).await?;
        let expected = [
            "code 1 b removed 02 04",
            "code 1 dd current 05",
            "pin 1 a replaced 02 03",
            "pin 2 c replaced 03 06",
            "pin 3 e current 06",
        ];
        assert_eq!(entries, expected);
        let approved = "SELECT a.decision || ' ' || e.name FROM vault.secret_approvals a
                        JOIN vault.field_versions v ON v.id = a.field_id AND v.replaced_at IS NULL
                        JOIN vault.entries e ON e.id = v.entry_id AND e.archived_at IS NULL";
        let approvals: Vec<String> = sqlx::query_scalar(approved).fetch_all(&owner).await?;
        assert_eq!(approvals, ["always code"]);

        cmd_revert(&owner, &to_old_tables).await?;
        let versions: Vec<String> = sqlx::query_scalar(
            "SELECT concat_ws(' ', version, changed_fields, data->>'code', data->>'pin')
             FROM vault.secret_versions ORDER BY version",
        )
        .fetch_all(&owner)
        .await?;
        let v = "v1:0123456789abcdef:";
        assert_eq!(
            versions,
            [
                format!("1 {{code,pin}} {v}b {v}a"),
                format!("2 {{pin}} {v}b {v}c"),
                format!("3 {{code}} {v}c"),
                format!("4 {{code}} {v}dd {v}c"),
                format!("5 {{pin}} {v}dd {v}e"),
            ]
        );
        let kept: bool = sqlx::query_scalar(
            "SELECT s.version = 5 AND s.key_versions = '{\"pin\":5,\"code\":4}'
                AND a.key_name = 'code' AND a.secret_version = 4 AND m.from_secret_version = 3
             FROM vault.secrets s, vault.secret_approvals a, context.document_members m
             JOIN context.users u ON u.id = m.user_id WHERE u.username = 'ben'",
        )
        .fetch_one(&owner)
        .await?;
        assert!(kept, "the revert lost an approval or the start of access");

        myctx_schema::MIGRATOR.run_to(one_row_each, &owner).await?;
        let again: Vec<String> = sqlx::query_scalar(rows).fetch_all(&owner).await?;
        assert_eq!(again, expected);

        // One save can remove a field and add another with its name.
        owner
            .execute(
                "UPDATE vault.entries SET archived_at = now() WHERE name = 'code' AND archived_at IS NULL;
                 WITH added AS (
                   INSERT INTO vault.entries(document_id,kind,name,is_secret) SELECT id,'field','code',true FROM context.documents
                   RETURNING id)
                 INSERT INTO vault.field_versions(entry_id,revision,value) SELECT id,1,'v1:0123456789abcdef:new' FROM added",
            )
            .await?;
        cmd_revert(&owner, &to_old_tables).await?;
        let codes: Vec<String> = sqlx::query_scalar(
            "SELECT concat_ws(' ', version, split_part(data->>'code', ':', 3))
             FROM vault.secret_versions WHERE version > 4 ORDER BY version",
        )
        .fetch_all(&owner)
        .await?;
        assert_eq!(codes, ["5 dd", "6 new"]);
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, each version of a file was a row that also had its document, protection and place in the series.
#[tokio::test]
async fn files_keep_their_ids_and_versions_after_an_upgrade() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_one_table = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20261230000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_one_table).await?;
        sqlx::raw_sql(
            "INSERT INTO context.users(username) VALUES ('ana');
             INSERT INTO context.documents(space,title) VALUES ('ana','Trip');
             INSERT INTO vault.blobs(sha256,size_bytes,data) VALUES
               (encode(sha256('one'),'hex'),3,'one'), (encode(sha256('two'),'hex'),3,'two');
             -- A secret file with three versions, a removed one with two, one file and one link.
             INSERT INTO vault.files(id,document_id,filename,mime_type,checksum,size_bytes,is_secret,external_uri,
                                     attachment_id,revision,superseded,archived_at)
             SELECT ('00000000-0000-7000-8000-00000000000'||n)::uuid, d.id, name, 'text/plain',
                    CASE WHEN contents IS NULL THEN '' ELSE encode(sha256(contents::bytea),'hex') END, length(contents), secret, link,
                    ('00000000-0000-7000-8000-00000000000'||first)::uuid, revision, old,
                    timestamptz '2026-01-01' + ended * interval '1 day'
             FROM context.documents d, (VALUES
               (1, 'a.txt', 'one', true, NULL, NULL::int, 1, true, 1),
               (2, 'b.txt', 'two', true, NULL, 1, 2, true, 2),
               (3, 'a.txt', 'one', true, NULL, 1, 3, false, NULL),
               (4, 'gone-1.txt', 'one', false, NULL, NULL, 1, true, 3),
               (5, 'gone-2.txt', 'two', false, NULL, 4, 2, false, 4),
               (6, 'plain.txt', 'one', false, NULL, NULL, 1, false, NULL),
               (7, 'link.txt', NULL, false, 'paperless:doc/7', NULL, 1, false, NULL)
             ) f(n,name,contents,secret,link,first,revision,old,ended);
             INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
               SELECT id,checksum,1,1,'page' FROM vault.files WHERE filename = 'plain.txt';
             INSERT INTO mcp.file_links(digest,owner_id,kind,target_id,payload,issued_at,expires_at)
               SELECT sha256(k::bytea),u.id,k,d.id,'{}',now(),now()+interval '5 minutes'
               FROM context.users u, context.documents d, unnest(ARRAY['download','upload']) k;
             INSERT INTO vault.agents(user_id,agent_id,default_name)
               SELECT id,repeat('a',64),'Helper' FROM context.users;
             INSERT INTO vault.secret_approvals(user_id,document_id,agent_id,binding,file_id,decision,reported_name)
               SELECT u.id,f.document_id,repeat('a',64),'token',f.id,'always',NULL
               FROM context.users u, vault.files f WHERE f.revision = 3",
        )
        .execute(&owner)
        .await?;
        let before = "SELECT string_agg(to_jsonb(f)::text, E'\\n' ORDER BY f.id) FROM vault.files f";
        let old: String = sqlx::query_scalar(before).fetch_one(&owner).await?;

        // The next migration encrypts the sensitive ones, and then nothing can go back.
        MIGRATOR.run_to(20270101000001, &owner).await?;
        let files: Vec<String> = sqlx::query_scalar(
            "SELECT concat_ws(' ', right(v.id::text,1), right(r.id::text,1), v.version, v.title,
                      CASE WHEN r.sensitive THEN 'sensitive' END, coalesce(v.external_uri, v.size_bytes::text),
                      'replaced ' || to_char(v.replaced_at,'DD'), 'archived ' || to_char(r.archived_at,'DD'))
             FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
             WHERE r.kind = 'file' ORDER BY v.id",
        )
        .fetch_all(&owner)
        .await?;
        assert_eq!(
            files,
            [
                "1 1 1 a.txt sensitive 3 replaced 02",
                "2 1 2 b.txt sensitive 3 replaced 03",
                "3 1 3 a.txt sensitive 3",
                "4 4 1 gone-1.txt 3 replaced 04 archived 05",
                "5 4 2 gone-2.txt 3 archived 05",
                "6 6 1 plain.txt 3",
                "7 7 1 link.txt paperless:doc/7",
            ]
        );
        let linked: bool = sqlx::query_scalar(
            "SELECT right(g.record_id::text,1) = '1' AND g.level = 'read' AND right(p.version_id::text,1) = '6'
             FROM context.record_grants g, context.record_pages p",
        )
        .fetch_one(&owner)
        .await?;
        assert!(linked, "an approval or page text lost its file");
        let links: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp.file_links")
            .fetch_one(&owner)
            .await?;
        assert_eq!(links, 0, "the new program cannot read the links of the old one");

        MIGRATOR.undo(&owner, 20261230000001).await?;
        let back: String = sqlx::query_scalar(before).fetch_one(&owner).await?;
        assert_eq!(back, old);
        let linked: bool = sqlx::query_scalar(
            "SELECT right(a.file_id::text,1) = '3' AND a.decision = 'always' AND right(p.file_id::text,1) = '6'
             FROM vault.secret_approvals a, vault.file_pages p",
        )
        .fetch_one(&owner)
        .await?;
        assert!(linked, "the revert lost an approval or page text");
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, only new contents made a version of a file, and a file did not count as a record.
#[tokio::test]
async fn the_present_state_of_each_file_becomes_a_version() -> Result<()> {
    const BEFORE: i64 = 20270104000001;
    const AFTER: i64 = 20270105000003;
    const FILES: &str = "SELECT string_agg(concat_ws(' ', r.title, t.body, r.tags, r.revision), E'\\n' ORDER BY r.id)
        FROM context.records r JOIN context.record_texts t ON t.record_id = r.id";
    // Who pays for which files and how much, and what the server counts.
    const QUOTA: &str = "SELECT string_agg(concat_ws(' ', coalesce(u.username, 'server'), q.resource, q.used), ', '
            ORDER BY u.username, q.resource::text) || '; ' || (SELECT count(*) FROM context.quota_objects)
        FROM context.quota_usage q LEFT JOIN context.users u ON u.id = q.user_id WHERE q.used > 0";
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(BEFORE),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_before).await?;
        // same.txt never changed, tags.txt got other tags, and new.txt was changed after its second version, which has
        // the same contents as its first one. Nobody knows who added same.txt, and dad added tags.txt with contents of mom.
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('mom'), ('dad');
             INSERT INTO context.blobs (sha256, size_bytes, data) VALUES (encode(sha256('one'), 'hex'), 3, 'one');
             INSERT INTO context.records (id, kind, space, title, tags, ends_on, revision, created_by, updated_by, updated_at)
               SELECT ('00000000-0000-7000-8000-00000000000' || n)::uuid, 'file', 'mom', title, tags::text[], ends::timestamptz, 2,
                 (ARRAY[NULL, d.id, m.id])[n], m.id, '2026-05-01'
               FROM (VALUES (1, 'same.txt', '{}', NULL), (2, 'tags.txt', '{red}', '2028-01-01'), (3, 'new.txt', '{red}', NULL)) x (n, title, tags, ends),
                 context.users m, context.users d WHERE m.username = 'mom' AND d.username = 'dad';
             INSERT INTO context.record_texts (record_id, body) SELECT id, 'text' FROM context.records;
             INSERT INTO context.record_versions (record_id, kind, version, title, body, mime_type, checksum, size_bytes, created_by, created_at, replaced_at)
               SELECT r.id, 'file', v, CASE WHEN r.title = 'new.txt' THEN 'old.txt' ELSE r.title END, 'text', 'text/plain', encode(sha256('one'), 'hex'), 3,
                 u.id, '2026-01-01'::timestamptz + v * interval '1 month', CASE WHEN v = 1 AND r.title = 'new.txt' THEN '2026-03-01'::timestamptz END
               FROM context.records r, generate_series(1, 2) v, context.users u
               WHERE (v = 1 OR r.title = 'new.txt') AND u.username = CASE v WHEN 1 THEN 'mom' ELSE 'dad' END;
             INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
               SELECT id, record_id, 1, 1, 'page' FROM context.record_versions WHERE version = 2;
             INSERT INTO context.record_chunks (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
               SELECT id, record_id, 'compatible/v1/2/m', 0, 0, 0, 0, 4, ARRAY[1, 0]::real[] FROM context.record_versions WHERE version = 2;
             INSERT INTO context.audit_log (table_name, action, record_id, space, changed_by, change_reason, changed_at, changed_fields)
               SELECT 'context.records', 'UPDATE', r.id, 'mom', d.id, reason, day::timestamptz, fields::text[]
               FROM context.records r, context.users d, (VALUES ('2026-03-02', 'Clearer', '{title}'), ('2026-04-01', 'Sorted', '{tags}'),
                 ('2026-04-02', 'Moved', '{space}')) l (day, reason, fields)
               WHERE r.title = 'new.txt' AND d.username = 'dad';
             INSERT INTO context.quota_objects SELECT 'file_bytes', id, created_by FROM context.record_versions;
             INSERT INTO context.quota_usage (user_id, resource, used)
               SELECT id, 'file_bytes', CASE username WHEN 'mom' THEN 9 ELSE 3 END FROM context.users UNION ALL VALUES (NULL::uuid, 'file_bytes', 12)",
        )
        .execute(&owner)
        .await?;
        let text = async |query: &'static str| -> Result<String> {
            Ok(sqlx::query_scalar(query).fetch_one(&owner).await?)
        };
        let (files, quota) = (text(FILES).await?, text(QUOTA).await?);
        assert_eq!(quota, "dad file_bytes 3, mom file_bytes 9, server file_bytes 12; 4");

        MIGRATOR.run_to(AFTER, &owner).await?;
        assert_eq!(text(FILES).await?, files);
        let versions = text(
            "SELECT string_agg(concat_ws(' ', v.version, v.title, coalesce(v.tags::text, 'unknown'), v.ends_on::date, u.username, v.change_reason,
                 to_char(v.created_at, 'MM-DD'), 'until ' || to_char(v.replaced_at, 'MM-DD')), E'\n' ORDER BY v.record_id, v.version)
             FROM context.record_versions v JOIN context.users u ON u.id = v.created_by",
        );
        assert_eq!(
            versions.await?,
            "1 same.txt {} mom 02-01\n\
             1 tags.txt {red} 2028-01-01 mom 02-01\n\
             1 old.txt unknown mom 02-01 until 03-01\n\
             2 old.txt unknown dad 03-01 until 03-02\n\
             3 new.txt {red} dad Sorted 04-01"
        );
        let moved = text(
            "SELECT concat((SELECT version FROM context.record_versions JOIN context.record_pages ON version_id = id),
                 (SELECT version FROM context.record_versions JOIN context.record_chunks ON version_id = id))",
        );
        assert_eq!(moved.await?, "33", "the page text and the vectors belong to the newest version");
        // Each file counts with 'text' and its title, for the person who added it. The contents of new.txt count once.
        assert_eq!(
            text(QUOTA).await?,
            "dad content_bytes 12, dad documents 1, mom content_bytes 23, mom documents 2, mom file_bytes 9, \
             server content_bytes 35, server documents 3, server file_bytes 9; 6"
        );

        // The server stopped before it noted that this upload is finished. The file had the same contents before.
        owner
            .execute(
                "INSERT INTO mcp.blob_uploads (user_id, actor, store_name, store_id, blob_id, s3_key, s3_upload_id, chunks_per_part, gen_id,
                   gen_commitment, encrypted_dek, filename, reason, total_size_bytes, part_size_bytes, total_parts, status, expires_at,
                   published_version_id, details, next_part_number, computed_sha256, resolved_mime_type)
                 SELECT created_by, 'console', 'store', uuidv7(), uuidv7(), 'k', 'u', 5, 1, repeat('a', 64), decode(repeat('00', 72), 'hex'),
                   'new.txt', 'test', 3, 5242880, 1, 'object_committed', now(), id, '{\"tags\": [\"a\"]}', 2, checksum, mime_type
                 FROM context.record_versions WHERE version = 3",
            )
            .await?;

        // Going back keeps the versions. Each one counts again, for the person who made it.
        MIGRATOR.undo(&owner, BEFORE).await?;
        assert_eq!(text("SELECT status::text FROM mcp.blob_uploads").await?, "published");
        assert_eq!(text(FILES).await?, files);
        assert_eq!(text(QUOTA).await?, "dad file_bytes 6, mom file_bytes 9, server file_bytes 15; 5");
        MIGRATOR.run_to(AFTER, &owner).await?;
        assert_eq!(
            text("SELECT count(*)::text FROM context.record_versions").await?,
            "5",
            "the present state is saved already"
        );

        // The old tables cannot keep the tags of an earlier version.
        owner
            .execute("UPDATE context.record_versions SET tags = '{a}' WHERE version = 1 AND replaced_at IS NOT NULL")
            .await?;
        let refused = undo_once(&db.owner_url, BEFORE).await;
        let kept = text("SELECT count(tags)::text FROM context.record_versions").await?;
        assert!(refused.is_err() && kept == "4", "{refused:?}, {kept}");
        owner.close().await;
        Ok(())
    })
    .await
}

/// Undo migrations on a connection of its own, because sqlx keeps its lock on the connection after an error.
async fn undo_once(owner_url: &str, target: i64) -> Result<()> {
    let mut conn = PgConnection::connect(owner_url).await?;
    let undone = MIGRATOR.undo(&mut conn, target).await;
    conn.close().await?;
    undone?;
    Ok(())
}

// Before, an archived file stayed hidden from people who got access later.
#[tokio::test]
async fn an_archived_sensitive_file_opens_for_nobody_new_after_an_upgrade() -> Result<()> {
    const BEFORE: i64 = 20270107000001;
    const AFTER: i64 = 20270107000002;
    const SHARED: &str = "SELECT string_agg(concat_ws(' ', r.title, r.space, (
            SELECT string_agg(l.circle, ',' ORDER BY l.circle) FROM context.record_circles l WHERE l.record_id = r.id)), ', ' ORDER BY r.title)
        FROM context.records r";
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(BEFORE),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_before).await?;
        // Everything in home was archived in May. Lee joined home in June, and dad was there before. Lee was in trip
        // before too. Nobody is in the circle old, because it is archived.
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('mom'), ('dad'), ('lee');
             INSERT INTO context.circles (name, archived_at)
               VALUES ('home', NULL), ('trip', NULL), ('work', NULL), ('old', '2026-06-02');
             INSERT INTO context.circle_members (circle, user_id, role, joined_at)
               SELECT circle, u.id, role, joined::timestamptz FROM (VALUES
                 ('home', 'mom', 'owner', '2026-01-01'), ('home', 'dad', 'write', '2026-01-01'), ('home', 'lee', 'read', '2026-06-01'),
                 ('trip', 'mom', 'owner', '2026-01-01'), ('trip', 'lee', 'read', '2026-01-01'),
                 ('work', 'mom', 'owner', '2026-01-01'), ('work', 'dad', 'write', '2026-01-01'),
                 ('old', 'mom', 'owner', '2026-01-01'), ('old', 'lee', 'read', '2026-06-01')
               ) m (circle, name, role, joined) JOIN context.users u ON u.username = m.name;
             INSERT INTO context.records (kind, sensitive, space, title, archived_at, deleted_at, purge_at, created_by, updated_by)
               SELECT kind, title <> 'ordinary', circles[1], title, archived::timestamptz, deleted::timestamptz, deleted::timestamptz, u.id, u.id
               FROM (VALUES
                 ('file', '{home}'::text[], 'only home', '2026-05-01', NULL),
                 ('file', '{home,old,work}', 'also work', '2026-05-01', NULL),
                 ('file', '{home,trip}', 'also trip', '2026-05-01', NULL),
                 ('file', '{home}', 'also directly', '2026-05-01', NULL),
                 ('file', '{home}', 'archived later', '2026-07-01', NULL),
                 ('file', '{home}', 'in use', NULL, NULL),
                 ('file', '{home}', 'in the trash', '2026-05-01', '2099-01-01'),
                 ('file', '{old}', 'old circle', '2026-05-01', NULL),
                 ('file', '{home}', 'ordinary', '2026-05-01', NULL),
                 ('document', '{home}', 'document', '2026-05-01', NULL)
               ) f (kind, circles, title, archived, deleted), context.users u WHERE u.username = 'mom';
             INSERT INTO context.record_circles (record_id, circle, added_at)
               SELECT r.id, c.circle, '2026-01-01'::timestamptz FROM context.records r JOIN (VALUES
                 ('also work', 'work'), ('also work', 'old'), ('also trip', 'trip'), ('old circle', 'old')) c (title, circle) USING (title)
               UNION ALL SELECT id, 'home', '2026-01-01'::timestamptz FROM context.records WHERE space = 'home';
             INSERT INTO context.record_members (record_id, user_id, role)
               SELECT r.id, u.id, CASE u.username WHEN 'mom' THEN 'owner' ELSE 'read' END FROM context.records r, context.users u
               WHERE u.username = 'mom' OR u.username = 'lee' AND r.title = 'also directly';
             INSERT INTO context.agents (user_id, agent_id, default_name)
               SELECT id, repeat('a', 64), 'Helper' FROM context.users WHERE username = 'mom';
             INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records, denied_at)
               SELECT user_id, agent_id, access_revision, action::jsonb, '{}', denied::timestamptz
               FROM context.agents, (VALUES
                 ('{\"do\":\"restore\",\"ids\":[]}', NULL), ('{\"do\":\"restore\",\"ids\":[]}', '2026-07-01'),
                 ('{\"do\":\"list_sign_ins\"}', '2026-07-01')) q (action, denied)",
        )
        .execute(&owner)
        .await?;
        let text = async |query: &'static str| -> Result<String> {
            Ok(sqlx::query_scalar(query).fetch_one(&owner).await?)
        };

        MIGRATOR.run_to(AFTER, &owner).await?;
        assert_eq!(
            text(SHARED).await?,
            "also directly home home, also trip home home,trip, also work work old,work, archived later home home, document home home, \
             in the trash home home, in use home home, old circle old old, only home mom, ordinary home home"
        );
        // The server cannot read a request to restore something any more, also a denied one.
        assert_eq!(
            text("SELECT string_agg(action ->> 'do', ', ') FROM context.action_requests").await?,
            "list_sign_ins"
        );
        // What the history says.
        let log = "SELECT string_agg(concat_ws(' ', r.title, a.table_name, a.action, a.space, a.revision, a.old_data ->> 'circle', a.new_data ->> 'space'),
                     ', ' ORDER BY r.title, a.id) FROM context.audit_log a JOIN context.records r ON r.id = a.record_id";
        assert_eq!(
            text(log).await?,
            "also work context.record_circles DELETE home home, also work context.records UPDATE work 2 work, \
             only home context.record_circles DELETE home home, only home context.records UPDATE mom 2 mom"
        );

        // The old version would hide them again, but nobody knows any more who had them.
        let refused = undo_once(&db.owner_url, BEFORE).await;
        assert!(refused.is_err(), "{refused:?}");
        owner
            .execute("DELETE FROM context.audit_log WHERE change_reason LIKE 'Upgrade: %'")
            .await?;
        MIGRATOR.undo(&owner, BEFORE).await?;

        migrate(&owner).await?;
        // Who can open them now. The rules come with the last migration.
        let access = "SELECT string_agg(r.title || ' ' || u.username || ' ' || context._account_record_access(r.id, u.id), ', '
                        ORDER BY r.title, u.username)
                      FROM context.records r, context.users u WHERE r.title IN ('also directly', 'also work', 'only home')";
        assert_eq!(
            text(access).await?,
            "also directly dad 2, also directly lee 1, also directly mom 3, also work dad 2, also work lee 0, also work mom 3, \
             only home dad 0, only home lee 0, only home mom 3"
        );
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, another document could take the key of one that was archived or moved, and the old row stayed.
#[tokio::test]
async fn an_old_row_of_a_key_does_not_block_it_after_an_upgrade() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270107000002),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_before).await?;
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('mom'), ('dad');
             CREATE TEMP TABLE seeds ON COMMIT DROP AS SELECT * FROM (VALUES
               -- The document in use has the key, also if the other one changed later or is in the trash.
               ('taken old', 'mom', 'taken', false, '2026-05-01', false), ('taken now', 'mom', 'taken', true, '2026-01-01', false),
               ('taken deleted', 'mom', 'taken', false, '2026-06-01', true),
               -- Nobody took it, so the one that changed last keeps it.
               ('left first', 'mom', 'left', false, '2026-01-01', false), ('left last', 'mom', 'left', false, '2026-05-01', false),
               ('left deleted', 'mom', 'left', false, '2026-06-01', true),
               -- A document in the trash takes nothing from one that is not.
               ('back moved', 'mom', 'back', false, '2026-01-01', false), ('back deleted', 'mom', 'back', true, '2026-05-01', true),
               -- Everybody has their own keys.
               ('of dad', 'dad', 'taken', false, '2026-01-01', false)
             ) s (title, person, key, current, changed, deleted);
             INSERT INTO context.records (kind, space, title, updated_at, deleted_at, purge_at)
               SELECT 'document', person, title, changed::timestamptz, CASE WHEN deleted THEN now() END,
                 CASE WHEN deleted THEN now() + interval '1 day' END FROM seeds;
             INSERT INTO context.record_members (record_id, user_id, role)
               SELECT r.id, u.id, 'owner' FROM context.records r JOIN context.users u ON u.username = r.space;
             INSERT INTO context.record_keys (record_id, user_id, space, key, current)
               SELECT r.id, u.id, 'mom', s.key, s.current
               FROM seeds s JOIN context.records r USING (title) JOIN context.users u ON u.username = s.person",
        )
        .execute(&owner)
        .await?;

        migrate(&owner).await?;
        // It comes back without the key, because another document has it now.
        // Mom finds nothing in the trash by its title, so the owner of the database looks up the ID.
        let (mom, deleted): (uuid::Uuid, uuid::Uuid) = sqlx::query_as(
            "SELECT u.id, r.id FROM context.users u, context.records r WHERE u.username = 'mom' AND r.title = 'back deleted'",
        )
        .fetch_one(&owner)
        .await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        sqlx::query("SELECT context.restore_from_trash($1)")
            .bind(deleted)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let kept: Vec<String> = sqlx::query_scalar(
            "SELECT r.title::text FROM context.record_keys k JOIN context.records r ON r.id = k.record_id ORDER BY 1",
        )
        .fetch_all(&owner)
        .await?;
        assert_eq!(kept, ["back moved", "left last", "of dad", "taken now"]);
        owner.close().await;
        Ok(())
    })
    .await
}

// Before, an assistant had one level for documents and one for files.
#[tokio::test]
async fn an_assistant_never_gets_more_with_one_level() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_two_levels = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270104000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_two_levels).await?;
        // One assistant for each pair of levels. The requests name both levels, one or none, as null or not at all.
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('alice');
             INSERT INTO context.agents (user_id, agent_id, default_name, access_revision, documents_level, files_level)
               SELECT u.id, encode(sha256((d || f)::bytea), 'hex'), d || ' ' || f, 3, d, f
               FROM context.users u, unnest('{find,read,edit}'::text[]) d, unnest('{find,read,edit}'::text[]) f;
             INSERT INTO context.action_requests (id, user_id, agent_id, access_revision, action, records)
               SELECT ('00000000-0000-7000-8000-00000000000' || w.id)::uuid, a.user_id, a.agent_id, 3,
                 jsonb_build_object('do', 'set_assistant_access', 'assistant', a.agent_id, 'limits', w.limits::jsonb), '{}'
               FROM (VALUES
                 (1, 'edit edit', '{\"documents\":\"read\",\"files\":null,\"circles\":[\"family\"]}'),
                 (2, 'edit edit', '{\"files\":\"edit\"}'),
                 (3, 'edit find', '{\"documents\":\"edit\",\"files\":null}'),
                 (4, 'edit find', '{\"files\":\"read\"}'),
                 (5, 'edit find', '{\"documents\":null,\"files\":null,\"selected\":true}'),
                 (6, 'read edit', '{\"files\":\"edit\"}'),
                 (7, 'find find', '{\"documents\":\"read\",\"files\":\"edit\"}'),
                 (8, 'find find', '{\"selected\":false}')
               ) w (id, name, limits) JOIN context.agents a ON a.default_name = w.name;
             INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records)
               SELECT user_id, agent_id, 3, '{\"do\":\"list_sign_ins\"}', '{}' FROM context.agents WHERE default_name = 'edit edit';
             INSERT INTO context.records (id, kind, space, title) VALUES ('00000000-0000-7000-8000-000000000001', 'document', 'alice', 'Bank');
             INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at)
               SELECT user_id, agent_id, '00000000-0000-7000-8000-000000000001', 'edit', 'edit', now()
               FROM context.agents WHERE default_name = 'find edit'",
        )
        .execute(&owner)
        .await?;

        MIGRATOR.run_to(20270105000002, &owner).await?;
        let levels = "SELECT string_agg(default_name || ': ' || level, ', ' ORDER BY default_name) FROM context.agents";
        let lower = "edit edit: edit, edit find: find, edit read: read, find edit: find, find find: find, \
                     find read: find, read edit: read, read find: find, read read: read";
        let after: String = sqlx::query_scalar(levels).fetch_one(&owner).await?;
        assert_eq!(after, lower);
        // Each request by its ID. A level that it does not name stays as it is, so the lower one of that counts.
        let asked = "SELECT right(id::text, 1) || ' ' || (action -> 'limits')::text FROM context.action_requests
                     WHERE action ->> 'do' = 'set_assistant_access' ORDER BY 1";
        let one_level = [
            r#"1 {"level": "read", "circles": ["family"]}"#,
            r#"2 {"level": "edit"}"#,
            r#"3 {"level": "find"}"#,
            r#"4 {"level": "read"}"#,
            r#"5 {"level": null, "selected": true}"#,
            r#"6 {"level": "read"}"#,
            r#"7 {"level": "read"}"#,
            r#"8 {"level": null, "selected": false}"#,
        ];
        let requests: Vec<String> = sqlx::query_scalar(asked).fetch_all(&owner).await?;
        assert_eq!(requests, one_level);
        // The requests and approvals still count. Only the next migration ends them.
        let open = "SELECT (SELECT count(*) FROM context.action_requests q JOIN context.agents a USING (user_id, agent_id, access_revision)),
                           (SELECT count(*) FROM context.record_grants WHERE level = 'edit')";
        let kept: (i64, i64) = sqlx::query_as(open).fetch_one(&owner).await?;
        assert_eq!(kept, (9, 1));

        cmd_revert(&owner, &to_two_levels).await?;
        let both = "SELECT string_agg(default_name || ': ' || documents_level || ' ' || files_level, ', ' ORDER BY default_name)
                    FROM context.agents";
        let back: String = sqlx::query_scalar(both).fetch_one(&owner).await?;
        assert_eq!(
            back,
            "edit edit: edit edit, edit find: find find, edit read: read read, find edit: find find, find find: find find, \
             find read: find find, read edit: read read, read find: find find, read read: read read"
        );
        let requests: Vec<String> = sqlx::query_scalar(asked).fetch_all(&owner).await?;
        assert_eq!(
            requests,
            [
                r#"1 {"files": "read", "circles": ["family"], "documents": "read"}"#,
                r#"2 {"files": "edit", "documents": "edit"}"#,
                r#"3 {"files": "find", "documents": "find"}"#,
                r#"4 {"files": "read", "documents": "read"}"#,
                r#"5 {"files": null, "selected": true, "documents": null}"#,
                r#"6 {"files": "read", "documents": "read"}"#,
                r#"7 {"files": "read", "documents": "read"}"#,
                r#"8 {"files": null, "selected": false, "documents": null}"#,
            ]
        );

        MIGRATOR.run_to(20270105000002, &owner).await?;
        let again: String = sqlx::query_scalar(levels).fetch_one(&owner).await?;
        assert_eq!(again, lower);
        let requests: Vec<String> = sqlx::query_scalar(asked).fetch_all(&owner).await?;
        assert_eq!(requests, one_level);
        let kept: (i64, i64) = sqlx::query_as(open).fetch_one(&owner).await?;
        assert_eq!(kept, (9, 1));

        // A denial stays.
        sqlx::raw_sql(
            "UPDATE context.action_requests SET denied_at = now(), answer_until = now() + interval '1 day'
               WHERE action ->> 'do' = 'list_sign_ins';
             INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, denied_at)
               SELECT user_id, agent_id, '00000000-0000-7000-8000-000000000001', 'edit', now()
               FROM context.agents WHERE default_name = 'find edit'",
        )
        .execute(&owner)
        .await?;
        migrate(&owner).await?;
        let denied = "SELECT (SELECT count(*) FROM context.action_requests), count(*) FILTER (WHERE denied_at IS NOT NULL)
                      FROM context.record_grants HAVING count(*) = 1";
        let left: (i64, i64) = sqlx::query_as(denied).fetch_one(&owner).await?;
        assert_eq!(left, (1, 1));
        owner.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn the_older_server_gets_no_request_for_connected_accounts_or_passwords() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('alice');
             INSERT INTO context.agents (user_id, agent_id, default_name)
               SELECT id, repeat('a', 64), 'Laptop' FROM context.users;
             INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records)
               SELECT user_id, agent_id, 0, jsonb_build_object('do', 'set_assistant_access', 'assistant', agent_id, 'limits', l::jsonb), '{}'
               FROM context.agents, (VALUES ('{\"level\":\"read\"}'), ('{\"level\":\"edit\",\"use_connected_accounts\":true}'), ('{\"use_connected_accounts\":false}'),
                 ('{\"use_passwords\":true}')) v (l)",
        )
        .execute(&owner)
        .await?;
        for (to, left) in [(20270111000001, 3), (20270109000001, 1)] {
            let before = RevertArgs {
                database_url: None,
                steps: None,
                to: Some(to),
                dry_run: false,
                yes: true,
            };
            cmd_revert(&owner, &before).await?;
            let requests: Vec<String> =
                sqlx::query_scalar("SELECT action ->> 'limits' FROM context.action_requests")
                    .fetch_all(&owner)
                    .await?;
            assert_eq!(requests.len(), left, "{requests:?}");
            assert!(requests.iter().any(|limits| limits == r#"{"level": "read"}"#));
            assert!(!requests.iter().any(|limits| limits.contains("use_passwords")));
        }
        owner.close().await;
        Ok(())
    })
    .await
}

// The older server knows one request to the phone for each connected account, and it is for the list.
#[tokio::test]
async fn the_older_server_gets_no_request_for_a_secret() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let requests = "SELECT string_agg(action ->> 'do', ',') FROM context.action_requests";
        let sign_ins = "SELECT count(*) FROM ingest.password_sign_ins";
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('alice');
             INSERT INTO context.agents (user_id, agent_id, default_name)
               SELECT id, repeat('a', 64), 'Laptop' FROM context.users;
             INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
               SELECT id, 'Vault', 'bitwarden', '{}', decode('02' || repeat('00', 48), 'hex') FROM context.users;
             INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records)
               SELECT user_id, agent_id, 0, jsonb_build_object('do', d), '{}'
               FROM context.agents, unnest(ARRAY['leave', 'show_password', 'show_password']) d;
             INSERT INTO ingest.password_sign_ins (connected_account_id, request_id, sign_in, ends_at)
               SELECT p.id, r.id, p.login, now() + interval '15 minutes' FROM ingest.connected_accounts p,
                 (SELECT id FROM context.action_requests WHERE action ->> 'do' = 'show_password' UNION ALL SELECT NULL) r",
        )
        .execute(&owner)
        .await?;
        let before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270113000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &before).await?;
        let left: String = sqlx::query_scalar(requests).fetch_one(&owner).await?;
        assert_eq!(left, "leave");
        let left: i64 = sqlx::query_scalar(sign_ins).fetch_one(&owner).await?;
        assert_eq!(left, 1);
        owner.close().await;
        // The request for the list is still there after the next upgrade.
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let left: i64 = sqlx::query_scalar(sign_ins).fetch_one(&owner).await?;
        assert_eq!(left, 1);
        owner.close().await;
        Ok(())
    })
    .await
}

// Connected accounts were called plugins. What a person or an assistant started before the upgrade goes on after it.
#[tokio::test]
async fn new_names_for_connected_accounts_keep_every_row() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to = async |version| {
            let args = RevertArgs {
                database_url: None,
                steps: None,
                to: Some(version),
                dry_run: false,
                yes: true,
            };
            cmd_revert(&owner, &args).await
        };
        to(20270116000001).await?;
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('alice');
             INSERT INTO context.agents (user_id, agent_id, default_name, use_connected_accounts)
               SELECT id, repeat('a', 64), 'Laptop', true FROM context.users;
             INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
               SELECT id, 'Vault', 'bitwarden', '{}', decode('02' || repeat('00', 48), 'hex') FROM context.users;
             INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records)
               SELECT a.user_id, a.agent_id, 0, asked.action, '{}' FROM context.agents a, ingest.connected_accounts c,
                 LATERAL (VALUES ('{\"do\": \"set_assistant_access\", \"limits\": {\"use_connected_accounts\": true}}'::jsonb), (jsonb_build_object(
                   'do', 'show_password', 'connected_account_id', c.id, 'item_id', '1', 'key', 'totp'))) asked (action);
             INSERT INTO ingest.password_sign_ins (connected_account_id, request_id, sign_in, ends_at)
               SELECT c.id, r.id, c.login, now() + interval '15 minutes'
               FROM ingest.connected_accounts c, context.action_requests r WHERE r.action ? 'item_id';
             INSERT INTO ingest.password_lists (connected_account_id, list) SELECT id, login FROM ingest.connected_accounts;
             INSERT INTO mcp.setup_drafts (digest, owner_id, payload, issued_at, expires_at)
               SELECT sha256(convert_to(draft.payload::text, 'utf8')), c.owner_user_id, draft.payload, now(), now() + interval '10 minutes'
               FROM ingest.connected_accounts c, LATERAL (VALUES ('{\"name\": \"New\"}'::jsonb),
                 (jsonb_build_object('name', 'Vault', 'connected_account_id', c.id))) draft (payload)",
        )
        .execute(&owner)
        .await?;
        // A later upgrade replaces the switch, so the last check leaves out who has it and who asks for it.
        let switch = "UNION ALL SELECT to_jsonb(t) FROM context.agents t UNION ALL SELECT to_jsonb(t) FROM context.action_requests t";
        let rows = async |owner: &PgPool, name: &str, switch: &str| -> Result<String> {
            let all = format!(
                "SELECT string_agg(r::text, chr(10) ORDER BY r) FROM (
                   SELECT replace(replace(r::text, '{name}_id', 'ID'), 'use_{name}s', 'USE')::jsonb FROM (
                     SELECT to_jsonb(t) - 'assistant_access' FROM ingest.{name}s t UNION ALL SELECT to_jsonb(t) FROM ingest.password_lists t
                     UNION ALL SELECT to_jsonb(t) FROM ingest.password_sign_ins t UNION ALL SELECT to_jsonb(t) FROM mcp.setup_drafts t
                     {switch}) AS t (r)) AS t (r)"
            );
            Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(all)).fetch_one(owner).await?)
        };
        let before = rows(&owner, "connected_account", switch).await?;
        assert_eq!(before.lines().count(), 8);
        let others = rows(&owner, "connected_account", "").await?;
        assert_eq!(others.lines().count(), 5);
        to(20270114000001).await?;
        assert_eq!(rows(&owner, "plugin", switch).await?, before);
        owner.close().await;
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        assert_eq!(rows(&owner, "connected_account", "").await?, others);
        owner.close().await;
        Ok(())
    })
    .await
}

// Each account got a setting instead of the two switches. No assistant gets more than it had, in both directions.
#[tokio::test]
async fn the_switches_become_a_setting_of_each_account() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270116000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &before).await?;
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('alice');
             INSERT INTO context.agents (user_id, agent_id, default_name, use_connected_accounts, use_passwords, selected_only)
               SELECT id, repeat(a, 64), a, mail, passwords, selected FROM context.users, (VALUES
                 ('a', true, false, false), ('b', false, true, false), ('c', false, false, true), ('d', true, true, false)
               ) x (a, mail, passwords, selected);
             INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id)
               SELECT id, repeat('e', 64), 'https://id.example', 'someone', 'external-as' FROM context.users;
             INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
               SELECT id, kind, kind, '{}', decode('02' || repeat('00', 48), 'hex')
               FROM context.users, unnest(ARRAY['imap', 'paperless', 'bitwarden']) kind;
             INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records)
               SELECT user_id, agent_id, 0, jsonb_build_object('do', 'set_assistant_access', 'limits', l::jsonb), '{}'
               FROM context.agents, (VALUES ('{\"level\":\"read\"}'), ('{\"level\":\"read\",\"use_passwords\":true}'),
                 ('{\"use_connected_accounts\":true}')) v (l) WHERE default_name = 'a';
             INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records, denied_at, done_at)
               SELECT user_id, agent_id, 0, '{\"do\":\"set_assistant_access\",\"limits\":{\"use_passwords\":true}}', '{}',
                 CASE WHEN denied THEN now() END, CASE WHEN NOT denied THEN now() END
               FROM context.agents, (VALUES (true), (false)) v (denied) WHERE default_name = 'b'",
        )
        .execute(&owner)
        .await?;
        owner.close().await;
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let text = async |query: &'static str| -> Result<String> {
            Ok(sqlx::query_scalar(query).fetch_one(&owner).await?)
        };
        let accounts = "SELECT string_agg(kind || ' ' || assistant_access, ', ' ORDER BY kind) FROM ingest.connected_accounts";
        assert_eq!(
            text(accounts).await?,
            "bitwarden ask, imap allow, paperless allow"
        );
        let own = "SELECT string_agg(left(o.agent_id, 1) || ' ' || c.kind || ' ' || o.access, ', ' ORDER BY o.agent_id, c.kind)
                   FROM context.agent_accounts o JOIN ingest.connected_accounts c ON c.id = o.connected_account_id";
        assert_eq!(
            text(own).await?,
            "a bitwarden ask, a imap allow, a paperless allow, b bitwarden allow, b imap ask, b paperless ask, \
             c bitwarden ask, c imap ask, c paperless ask, d bitwarden allow, d imap allow, d paperless allow"
        );
        let requests = "SELECT string_agg(concat_ws(' ', action ->> 'limits', CASE WHEN denied_at IS NOT NULL THEN 'denied' END,
                          CASE WHEN done_at IS NOT NULL THEN 'done' END), ', ' ORDER BY agent_id, denied_at) FROM context.action_requests";
        assert_eq!(
            text(requests).await?,
            r#"{"level": "read"}, {} denied, {} done"#
        );
        // The older server opens all accounts of a kind or none, so one account with Ask closes them all.
        sqlx::raw_sql(
            "UPDATE context.agent_accounts SET access = 'ask' WHERE agent_id = repeat('d', 64)
             AND connected_account_id = (SELECT id FROM ingest.connected_accounts WHERE kind = 'paperless');
             -- Without a setting of its own, the one of the account counts.
             DELETE FROM context.agent_accounts WHERE agent_id = repeat('b', 64);
             UPDATE ingest.connected_accounts SET assistant_access = 'deny' WHERE kind = 'bitwarden'",
        )
        .execute(&owner)
        .await?;
        cmd_revert(&owner, &before).await?;
        let switches = "SELECT string_agg(concat_ws(' ', left(agent_id, 1), CASE WHEN use_connected_accounts THEN 'mail' END,
                          CASE WHEN use_passwords THEN 'passwords' END), ', ' ORDER BY agent_id) FROM context.agents";
        assert_eq!(text(switches).await?, "a mail, b mail, c, d passwords, e");
        owner.close().await;
        Ok(())
    })
    .await
}

// The new server cannot read these requests. What the person denied stays denied.
#[tokio::test]
async fn requests_of_the_old_rules_end() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270106000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &before).await?;
        sqlx::raw_sql(
            "INSERT INTO context.users (username) VALUES ('alice');
             INSERT INTO context.agents (user_id, agent_id, default_name)
               SELECT id, repeat('a', 64), 'Laptop' FROM context.users;
             INSERT INTO context.action_requests (id, user_id, agent_id, access_revision, action, records, denied_at, done_at)
               SELECT ('00000000-0000-4000-8000-00000000000' || r.n)::uuid, a.user_id, a.agent_id, 0, r.action::jsonb, '{}',
                 CASE r.state WHEN 'denied' THEN now() END, CASE r.state WHEN 'done' THEN now() END
               FROM context.agents a, (VALUES
                 (1, 'open', '{\"do\":\"unshare\",\"with\":{\"circle\":\"family\"}}'), (2, 'open', '{\"do\":\"list_reads\"}'),
                 (3, 'open', '{\"do\":\"set_member_role\",\"role\":\"write\"}'), (4, 'open', '{\"do\":\"share\"}'),
                 (5, 'denied', '{\"do\":\"unshare\",\"with\":{\"circle\":\"family\"}}'), (6, 'denied', '{\"do\":\"share\"}'),
                 (7, 'done', '{\"do\":\"restore_version\"}')) r (n, state, action)",
        )
        .execute(&owner)
        .await?;
        let left = async || -> Result<String> {
            Ok(sqlx::query_scalar(
                "SELECT string_agg(right(id::text, 1) || CASE WHEN denied_at IS NOT NULL THEN ' denied' WHEN done_at IS NOT NULL THEN ' done'
                   ELSE ' open' END, ', ' ORDER BY id) FROM context.action_requests",
            )
            .fetch_one(&owner)
            .await?)
        };
        MIGRATOR.run_to(20270107000004, &owner).await?;
        assert_eq!(left().await?, "5 denied, 6 denied, 7 done");
        // Only the older server knows the old form of `unshare`, and not the new one.
        sqlx::raw_sql(
            "INSERT INTO context.action_requests (id, user_id, agent_id, access_revision, action, records, denied_at)
               SELECT ('00000000-0000-4000-8000-00000000000' || r.n)::uuid, a.user_id, a.agent_id, 0, r.action::jsonb, '{}', now()
               FROM context.agents a, (VALUES (8, '{\"do\":\"unshare\",\"circle\":\"family\"}'), (9, '{\"do\":\"delete\"}'), (0, '{\"do\":\"join_ownership\"}')) r (n, action)",
        )
        .execute(&owner)
        .await?;
        MIGRATOR.undo(&owner, 20270106000001).await?;
        assert_eq!(left().await?, "5 denied, 6 denied, 7 done");
        owner.close().await;
        Ok(())
    })
    .await
}

// Nobody can say which assistant made an older change. An older server keeps the entries of the new one.
#[tokio::test]
async fn older_entries_name_no_assistant() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let change = "SELECT set_config('myctx.agent_id', repeat('a', 64), true);
            INSERT INTO context.audit_log (table_name, action, record_id, space) VALUES ('context.records', 'UPDATE', uuidv7(), 'mom')";
        let named = async || -> Result<Vec<i32>> {
            Ok(sqlx::query_scalar(
                "SELECT num_nonnulls(agent_id, call_id, call_action, allowed) FROM context.audit_log ORDER BY id",
            )
            .fetch_all(&owner)
            .await?)
        };
        owner.execute(change).await?;
        assert_eq!(named().await?, [4]);
        let before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270108000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &before).await?;
        owner.execute(change).await?;
        migrate(&owner).await?;
        assert_eq!(named().await?, [0, 0]);
        owner.close().await;
        Ok(())
    })
    .await
}

// The server reads names with the strict types, so an old one with a hidden character would stop a whole list.
#[tokio::test]
async fn names_show_what_they_hid_after_an_upgrade() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270113000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &before).await?;
        let flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        let old = format!("a\u{202E}b {flag}\u{E0041} \u{2764}\u{FE0F}\u{FE0F} in\u{AD}voice s\u{FE0F}");
        sqlx::query("INSERT INTO context.users(username, display_name) VALUES ('alice', $1)")
            .bind(&old)
            .execute(&owner)
            .await?;
        sqlx::query(
            "WITH r AS (
               INSERT INTO context.records(kind, space, title, prefix, tags)
               VALUES ('document', 'alice', $1, $1, ARRAY['plain', $1]) RETURNING *
             ), t AS (INSERT INTO context.record_texts(record_id, body) SELECT id, $1 FROM r)
             INSERT INTO context.record_versions(record_id, kind, version, title, body, tags, replaced_at)
             SELECT id, kind, n, title, $1, tags, CASE n WHEN 1 THEN now() END FROM r, generate_series(1, 2) n",
        )
        .bind(&old)
        .execute(&owner)
        .await?;
        sqlx::query(
            "INSERT INTO context.records(kind, space, title, prefix)
             VALUES ('document', 'alice', 'Folder', U&'Travel/\\200B')",
        )
        .execute(&owner)
        .await?;
        sqlx::query(
            "INSERT INTO mcp.user_identities(issuer, subject, user_id, email)
             SELECT 'https://id.example', U&'alice\\200B', id, U&'alice\\200B@example.com' FROM context.users",
        )
        .execute(&owner)
        .await?;
        migrate(&owner).await?;

        // An empty part goes with its noise, and a sign-in still belongs to the same person.
        let (folder, subject, email): (String, String, String) = sqlx::query_as(
            "SELECT r.prefix::text, i.subject::text, i.email::text
             FROM context.records r, mcp.user_identities i WHERE r.title = 'Folder'",
        )
        .fetch_one(&owner)
        .await?;
        assert_eq!(folder, "Travel");
        assert_eq!(subject, "alice\u{200B}");
        assert_eq!(email, "alice\u{200B}@example.com");
        let marked = mark_hidden(&old);
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT unnest(ARRAY[r.title, r.prefix, r.tags[2], v.title, v.tags[2], u.display_name])
             FROM context.records r JOIN context.record_versions v ON v.record_id = r.id AND v.version = 2, context.users u",
        )
        .fetch_all(&owner)
        .await?;
        assert_eq!(names, vec![marked; 6]);
        let kept: Vec<String> = sqlx::query_scalar(
            "SELECT unnest(ARRAY[t.body, v.title, v.body, v.tags[2]])
             FROM context.record_texts t JOIN context.record_versions v USING (record_id) WHERE v.version = 1",
        )
        .fetch_all(&owner)
        .await?;
        assert_eq!(kept, vec![old; 4]);
        owner.close().await;
        Ok(())
    })
    .await
}

// An existing deployment can install pgvector after its last upgrade.
#[tokio::test]
async fn embeddings_move_to_pgvector() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        owner.execute(EMBEDDINGS).await?;
        let check = async |storage: &str| -> Result<()> {
            let preserved: bool = sqlx::query_scalar(
                "SELECT array_agg(embedding::real[]::text ORDER BY model) = ARRAY[ARRAY[-0.5,3]::real[]::text, ARRAY[0.25,-1,2]::real[]::text]
                   AND bool_and(pg_typeof(embedding)=to_regtype($1))
                 FROM context.record_chunks",
            )
            .bind(storage)
            .fetch_one(&owner)
            .await?;
            assert!(preserved, "expected both embeddings as {storage}");
            Ok(())
        };
        check("real[]").await?;
        db.admin.execute("CREATE EXTENSION vector").await?;
        migrate(&owner).await?;
        check("public.vector").await?;
        // The next version loads its rules on the converted tables.
        owner.execute(OTHER_RULES).await?;
        migrate(&owner).await?;
        check("public.vector").await?;
        owner.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_installation_from_before_the_baseline_keeps_its_data() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        db.create_user("ana").await?;
        let key = "SELECT encode(key_bytes, 'hex') FROM mcp.approval_binding_key";
        let before: String = sqlx::query_scalar(key).fetch_one(&owner).await?;
        // The old versions have the tables of the baseline.
        let to_baseline = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20261227000001),
            dry_run: false,
            yes: true,
        };
        cmd_revert(&owner, &to_baseline).await?;
        owner.execute("COMMENT ON SCHEMA context IS NULL").await?;
        // The last version before the baseline, then an older one whose tables differ.
        for (version, supported) in [
            (20261225000001_i64, false),
            (20261226000003, true),
            (20261226000004, true),
        ] {
            sqlx::query("UPDATE public._sqlx_migrations SET version = $1, checksum = 'old'")
                .bind(version)
                .execute(&owner)
                .await?;
            let upgraded = migrate(&owner).await;
            if supported {
                upgraded?;
                check_version(&owner).await?;
                let analyzed: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT FROM pg_stats WHERE tablename = 'users' AND attname = 'username')",
                )
                .fetch_one(&owner)
                .await?;
                assert!(analyzed, "the upgrade left no statistics for the planner");
                cmd_revert(&owner, &to_baseline).await?;
            } else {
                let error = upgraded.err().context("upgraded tables it does not know")?;
                assert!(format!("{error:#}").contains("CHANGELOG.md"), "{error:#}");
                let kept: i64 = sqlx::query_scalar("SELECT version FROM public._sqlx_migrations")
                    .fetch_one(&owner)
                    .await?;
                assert_eq!(kept, version);
            }
        }
        let users: i64 = sqlx::query_scalar("SELECT count(*) FROM context.users")
            .fetch_one(&owner)
            .await?;
        assert_eq!(users, 1);
        let after: String = sqlx::query_scalar(key).fetch_one(&owner).await?;
        assert_eq!(after, before, "the key that signs approvals changed");
        owner.close().await;
        Ok(())
    })
    .await
}

/// Load the SQL files of a folder in one transaction.
async fn load(conn: &mut PgConnection, folder: &str) -> Result<()> {
    let mut files =
        std::fs::read_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(folder))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
    files.retain(|path| path.extension().is_some_and(|ext| ext == "sql"));
    files.sort();
    let mut tx = conn.begin().await?;
    for file in files {
        let sql = std::fs::read_to_string(&file)?;
        tx.execute(sqlx::AssertSqlSafe(sql))
            .await
            .with_context(|| format!("loading {}", file.display()))?;
    }
    tx.commit().await?;
    Ok(())
}

// crates/myctx-schema/sql/tables/ is what people read. The migrations are what an installation runs.
#[tokio::test]
async fn migrations_build_the_tables_that_the_files_show() -> Result<()> {
    for pgvector in [false, true] {
        isolated(async |migrated| {
            if pgvector {
                migrated.admin.execute("CREATE EXTENSION vector").await?;
            }
            migrated.prepare().await?;
            let actual = describe(&migrated.admin).await?;
            migrated
                .with_sibling(async |declared| {
                    if pgvector {
                        declared.admin.execute("CREATE EXTENSION vector").await?;
                    }
                    let mut conn = PgConnection::connect(&declared.owner_url).await?;
                    load(&mut conn, "../myctx-schema/sql/tables").await?;
                    load(&mut conn, "../myctx-schema/sql/rules").await?;
                    conn.execute("SELECT context.enable_native_embeddings()")
                        .await?;
                    let expected = describe(&declared.admin).await?;
                    // `off` while loading, because functions name others that come later.
                    conn.execute(
                        "SET search_path = pg_catalog;
                         DO $$ DECLARE f regprocedure; BEGIN
                           FOR f IN SELECT oid FROM pg_proc WHERE pronamespace::regnamespace::text
                             IN ('context', 'mcp', 'ingest') LOOP
                             EXECUTE pg_get_functiondef(f);
                           END LOOP;
                         END $$",
                    )
                    .await
                    .context("a function does not compile")?;
                    let missing = |from: &[(String, String)], other: &[(String, String)]| {
                        from.iter()
                            .filter(|row| !other.contains(row))
                            .map(|(item, definition)| format!("  {item}: {definition}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    anyhow::ensure!(
                        actual == expected,
                        "crates/myctx-schema/sql/tables/ and crates/myctx-schema/sql/migrations/ differ (pgvector: {pgvector}).\nOnly in tables/:\n{}\nOnly in migrations/:\n{}",
                        missing(&expected, &actual),
                        missing(&actual, &expected)
                    );
                    Ok(())
                })
                .await
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_entry_about_missing_contents_stops_the_way_back() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect_owner(db).await?;
        let to_before = RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20270116000001),
            dry_run: false,
            yes: true,
        };
        sqlx::raw_sql(
            "INSERT INTO context.audit_log (table_name, action, record_id, space)
             VALUES ('context.records', 'MISSING', uuidv7(), 'mom')",
        )
        .execute(&owner)
        .await?;
        let error = cmd_revert(&owner, &to_before)
            .await
            .err()
            .context("reverted an entry that the old version cannot keep")?;
        assert!(
            format!("{error:#}").contains("contents of files are missing"),
            "{error:#}"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM context.audit_log")
                .fetch_one(&owner)
                .await?,
            1
        );
        owner.close().await;
        Ok(())
    })
    .await
}
