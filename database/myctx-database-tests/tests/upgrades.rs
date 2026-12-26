use anyhow::{Context, Result};
use myctx::admin_cli::database::{
    RevertArgs, SearchLanguagesArgs, cmd_migrate, cmd_revert, cmd_search_languages, connect,
};
use myctx_database::check_version;
use myctx_database_tests::{describe, exclusive, isolated};
use sqlx::{Connection, Executor, PgConnection, PgPool};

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
        db.admin.execute(myctx_database::SETUP_SQL).await?;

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
                .execute(myctx_database::SETUP_SQL)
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
        conn.execute(myctx_database::SETUP_SQL).await?;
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
        conn.execute(myctx_database::SETUP_SQL).await?;
        conn.execute("RESET ROLE; DROP OWNED BY provider; DROP ROLE provider")
            .await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn migrator_and_revert() -> Result<()> {
    exclusive(async |db| {
        let ctx_pool = connect(&db.owner_url).await?;
        let error = cmd_migrate(&ctx_pool)
            .await
            .err()
            .context("loaded the rules without the roles")?;
        assert!(format!("{error:#}").contains("Create the roles first"));

        db.admin.execute(myctx_database::SETUP_SQL).await?;
        // setup.sql revokes these too, but an upgrade through `db bootstrap` does not run it again.
        db.admin
            .execute(sqlx::AssertSqlSafe(format!(
                "GRANT CONNECT, TEMPORARY ON DATABASE {} TO PUBLIC",
                db.name
            )))
            .await?;
        cmd_migrate(&ctx_pool).await?;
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
                 GRANT USAGE ON SCHEMA vault TO myctx_vault;
                 GRANT SELECT, INSERT ON vault.files TO myctx_vault;
                 GRANT EXECUTE ON FUNCTION vault.forget_agent(text) TO myctx_vault;
                 COMMENT ON SCHEMA context IS 'other rules'",
            )
            .await?;
        cmd_migrate(&ctx_pool).await?;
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
        let owner = connect(&db.owner_url).await?;
        let expected = policies(&owner).await?;
        owner
            .execute(
                "CREATE FUNCTION context.obsolete() RETURNS int LANGUAGE sql AS 'SELECT 1';
                 GRANT EXECUTE ON FUNCTION context.obsolete() TO myctx_user;
                 CREATE POLICY obsolete ON context.documents USING (true);
                 GRANT DELETE ON context.documents TO myctx_user",
            )
            .await?;
        owner.execute(OTHER_RULES).await?;

        // Something outside the application uses a rule, so it cannot be removed.
        owner
            .execute("CREATE VIEW public.report AS SELECT * FROM context.catalog")
            .await?;
        let error = cmd_migrate(&owner)
            .await
            .err()
            .context("removed a view that something else uses")?;
        assert!(
            format!("{error:#}").contains("other objects depend on them"),
            "{error:#}"
        );
        assert_eq!(policies(&owner).await?, expected + 1);
        owner.execute("DROP VIEW public.report").await?;

        cmd_migrate(&owner).await?;
        check_version(&owner).await?;
        assert_eq!(policies(&owner).await?, expected);
        let left: bool = sqlx::query_scalar(
            "SELECT to_regproc('context.obsolete') IS NOT NULL
               OR has_table_privilege('myctx_user', 'context.documents', 'DELETE')",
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
    INSERT INTO context.documents(space,title) VALUES ('ana','Plan');
    INSERT INTO vault.blobs(sha256,size_bytes,data) VALUES (encode(sha256('text'),'hex'),4,'text');
    INSERT INTO vault.files(document_id,filename,mime_type,checksum)
      SELECT id,'plan.txt','text/plain',encode(sha256('text'),'hex') FROM context.documents;
    INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
      SELECT id,'compatible/v1/3/upgrade',0,0,5,ARRAY[0.25,-1,2]::real[] FROM context.documents;
    INSERT INTO context.target_embeddings
      (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
      SELECT document_id,'compatible/v1/2/upgrade',id,filename,0,0,0,0,0,ARRAY[-0.5,3]::real[] FROM vault.files";

// Before, every file had its own copy: in the database, in a local folder or in an encrypted store.
#[tokio::test]
async fn files_with_the_same_contents_share_them_after_an_upgrade() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let owner = connect(&db.owner_url).await?;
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
        cmd_migrate(&owner).await?;

        type File = (String, String, Option<String>, Option<i64>, Option<String>, Option<Vec<u8>>);
        let files: Vec<File> = sqlx::query_as(
            "SELECT d.title, f.filename, f.external_uri, f.size_bytes, b.uri, b.data
             FROM vault.files f JOIN context.documents d ON d.id = f.document_id
             LEFT JOIN vault.blobs b ON b.sha256 = f.blob_sha256
             ORDER BY d.title, f.filename",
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
        owner
            .execute("UPDATE vault.files SET archived_at = now() WHERE filename = 'old.pdf'")
            .await?;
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
        let owner = connect(&db.owner_url).await?;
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
        cmd_migrate(&owner).await?;
        let after: String = sqlx::query_scalar(values).fetch_one(&owner).await?;
        assert_eq!(after, "none,Alice@example.com 5/12,none/none");
        cmd_revert(&owner, &to_text).await?;
        let before: String = sqlx::query_scalar(values).fetch_one(&owner).await?;
        assert_eq!(before, ",Alice@example.com 5/12,0/0");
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
        let owner = connect(&db.owner_url).await?;
        owner.execute(EMBEDDINGS).await?;
        let check = async |storage: &str| -> Result<()> {
            let preserved: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                   SELECT FROM context.document_embeddings d JOIN context.target_embeddings t USING (document_id)
                   WHERE pg_typeof(d.embedding)=to_regtype($1) AND pg_typeof(t.embedding)=to_regtype($1)
                     AND d.embedding::real[]=ARRAY[0.25,-1,2]::real[]
                     AND t.embedding::real[]=ARRAY[-0.5,3]::real[]
                 )",
            )
            .bind(storage)
            .fetch_one(&owner)
            .await?;
            assert!(preserved, "expected both embeddings as {storage}");
            Ok(())
        };
        check("real[]").await?;
        db.admin.execute("CREATE EXTENSION vector").await?;
        cmd_migrate(&owner).await?;
        check("public.vector").await?;
        // The next version loads its rules on the converted tables.
        owner.execute(OTHER_RULES).await?;
        cmd_migrate(&owner).await?;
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
        let owner = connect(&db.owner_url).await?;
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
            let upgraded = cmd_migrate(&owner).await;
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

// database/sql/tables/ is what people read. The migrations are what an installation runs.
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
                    load(&mut conn, "../sql/tables").await?;
                    load(&mut conn, "../sql/rules").await?;
                    conn.execute("SELECT context.enable_native_embeddings()")
                        .await?;
                    let expected = describe(&declared.admin).await?;
                    // `off` while loading, because functions name others that come later.
                    conn.execute(
                        "SET search_path = pg_catalog;
                         DO $$ DECLARE f regprocedure; BEGIN
                           FOR f IN SELECT oid FROM pg_proc WHERE pronamespace::regnamespace::text
                             IN ('context', 'vault', 'mcp', 'ingest') LOOP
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
                        "database/sql/tables/ and database/sql/migrations/ differ (pgvector: {pgvector}).\nOnly in tables/:\n{}\nOnly in migrations/:\n{}",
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
