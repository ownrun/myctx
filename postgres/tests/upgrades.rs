use anyhow::{Context, Result};
use myctx::audit::list_user_auth_audit_log;
use myctx::validated::UserId;
use myctx::{RevertArgs, SearchLanguagesArgs, cmd_migrate, cmd_revert, cmd_search_languages};
use myctx_postgres_tests::exclusive;
use sqlx::Executor;
use uuid::Uuid;

#[tokio::test]
async fn migrator_and_revert() -> Result<()> {
    exclusive(async |db| {
        // Exercise migration before role bootstrap, as in the CLI lifecycle test.
        let eph_admin = &db.admin;
        let ctx_url = &db.owner_url;
        let ctx_pool = myctx::connect(ctx_url).await?;
        cmd_migrate(&ctx_pool).await?;
        // roles.sql revokes this too, but an upgrade through `db bootstrap` does not run it again.
        let temporary: bool = sqlx::query_scalar(
            "SELECT has_database_privilege('public', current_database(), 'TEMP')",
        )
        .fetch_one(eph_admin)
        .await?;
        assert!(!temporary, "the migration left TEMPORARY to PUBLIC");

        eph_admin.execute(myctx::ROLES_SQL).await?;
        cmd_migrate(&ctx_pool).await?;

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

        // Preview the latest migration.
        cmd_revert(
            &ctx_pool,
            &RevertArgs {
                database_url: None,
                steps: Some(1),
                to: None,
                dry_run: true,
                yes: false,
            },
        )
        .await?;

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

        // A failed revert may leave the migrator session lock held. Start
        // the next CLI invocation with a fresh pool, just like the binary.
        ctx_pool.close().await;
        let ctx_pool = myctx::connect(ctx_url).await?;
        verify_approval_migration(&ctx_pool).await?;
        verify_document_rename(&ctx_pool, eph_admin).await?;
        verify_native_embeddings(&ctx_pool, eph_admin).await?;
        verify_page_words(&ctx_pool).await?;
        verify_document_keys(&ctx_pool).await?;
        verify_document_dates(&ctx_pool).await?;
        verify_domain_text_constraints(&ctx_pool).await?;
        ctx_pool.close().await;
        Ok(())
    })
    .await
}

// Use separate transactions so a real Console denial is distinguishable
// from the old migration's automatic cleanup of transient approvals.
async fn verify_approval_migration(pool: &sqlx::PgPool) -> Result<()> {
    let before_agents = RevertArgs {
        database_url: None,
        steps: None,
        to: Some(20261218000008),
        dry_run: false,
        yes: true,
    };
    cmd_migrate(pool).await?;
    cmd_revert(pool, &before_agents).await?;
    let uid: Uuid = sqlx::query_scalar(
        "INSERT INTO context.users(username) VALUES ('migration_test') RETURNING id",
    )
    .fetch_one(pool)
    .await?;
    let user = UserId::from_non_nil(uid)?;
    pool.execute(
        r#"DO $$
        DECLARE
          doc uuid;
          request jsonb;
          key text;
        BEGIN
          PERFORM set_config('myctx.user_id',context.resolve_user_id('migration_test')::text,true);
          SET LOCAL myctx.scopes = 'console:full';
          SET LOCAL myctx.secret_client = '{"issuer":"test","subject":"demo","client_id":"app","binding":"fixture"}';
          INSERT INTO context.items(space,title) VALUES ('migration_test','Example') RETURNING id INTO doc;
          INSERT INTO vault.secrets(item_id,data) VALUES (doc,'{"deny":1,"once":2,"pending":3}');
          FOREACH key IN ARRAY ARRAY['deny','once','pending'] LOOP
            SET LOCAL myctx.scopes = 'vault:read';
            request := vault.request_secret_key(doc,key,NULL);
            SET LOCAL myctx.scopes = 'console:full';
            IF key <> 'pending' AND NOT vault.decide_secret_request((request->>'review_id')::uuid,key) THEN
              RAISE EXCEPTION 'failed to create approval fixture';
            END IF;
          END LOOP;
        END $$"#,
    ).await?;
    cmd_migrate(pool).await?;
    let events = list_user_auth_audit_log(pool, user, 20).await?;
    assert_eq!(
        events
            .iter()
            .filter(|e| e.action == "secret.invalidate" && e.actor == "system")
            .count(),
        2
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.action == "secret.deny" && e.actor == "console")
            .count(),
        1
    );
    let duplicates: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_constraint
         WHERE conrelid = 'vault.secret_approvals'::regclass AND contype = 'c'
         GROUP BY pg_get_constraintdef(oid) HAVING count(*) > 1)",
    )
    .fetch_one(pool)
    .await?;
    assert!(!duplicates);

    // Rollback must record cleanup itself as a system action. It must
    // also remove the old version check before the next upgrade.
    pool.execute(
        r#"DO $$
        BEGIN
          PERFORM set_config('myctx.user_id',context.resolve_user_id('migration_test')::text,true);
          SET LOCAL myctx.scopes = 'vault:read';
          SET LOCAL myctx.caller = 'background';
          SET LOCAL myctx.secret_client = '{"issuer":"test","subject":"demo","client_id":"app","binding":"fixture"}';
          PERFORM vault.request_secret_key(id,'pending',NULL) FROM context.documents WHERE space = 'migration_test';
        END $$"#,
    ).await?;
    cmd_revert(pool, &before_agents).await?;
    let last: (String, String) = sqlx::query_as(
        "SELECT action,actor FROM mcp.auth_audit_log WHERE user_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(uid)
    .fetch_one(pool)
    .await?;
    assert_eq!(last, ("secret.invalidate".into(), "system".into()));
    let residue: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_constraint
         WHERE conrelid = 'vault.secret_approvals'::regclass AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%secret_version%')",
    )
    .fetch_one(pool)
    .await?;
    assert!(!residue);
    Ok(())
}

// Exercise both spellings against the version where each is valid. The
// pre-rename schema must still serve changes made after the upgrade.
async fn verify_document_rename(pool: &sqlx::PgPool, admin: &sqlx::PgPool) -> Result<()> {
    let before_rename = RevertArgs {
        database_url: None,
        steps: None,
        to: Some(20261220000022),
        dry_run: false,
        yes: true,
    };
    cmd_migrate(pool).await?;
    cmd_revert(pool, &before_rename).await?;
    let permissions = rename_permissions(pool).await?;
    pool.execute("INSERT INTO context.users(username) VALUES ('rename_test'),('rename_reader')")
        .await?;
    let mut tx = pool.begin().await?;
    tx.execute(RENAME_IDENTITY).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.items(space,title,body) VALUES ('rename_test','Before','item_id') RETURNING id"
    ).fetch_one(&mut *tx).await?;
    sqlx::query(r#"INSERT INTO vault.secrets(item_id,data) VALUES ($1,'{"item_id":"kept"}')"#)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let file: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files(item_id,filename,mime_type,data) VALUES ($1,'item.txt','text/plain','text') RETURNING id"
    ).bind(id).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO context.item_embeddings VALUES ($1,'compatible/v1/2/test',0,0,7,ARRAY[1,0]::real[])")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // Explicit sharing creates audit rows that automatic owner grants skip.
    tx.execute(r#"DO $$
    DECLARE
      doc uuid := (SELECT id FROM context.items WHERE space='rename_test');
      other uuid;
      aid text;
      pending jsonb;
    BEGIN
      INSERT INTO context.items(space,title) VALUES ('rename_test','Unselected') RETURNING id INTO other;
      INSERT INTO context.item_members(item_id,user_id,role)
        VALUES (doc,context.resolve_user_id('rename_reader'),'read');
      INSERT INTO context.circles(name) VALUES ('rename_circle');
      INSERT INTO context.item_circles(item_id,circle,access) VALUES (doc,'rename_circle','read');
      INSERT INTO context.item_links(from_id,to_id,relation) VALUES (doc,other,'related_to');

      SET LOCAL myctx.scopes = 'context:read';
      SELECT id INTO STRICT aid FROM context.observe_agent(
        current_setting('myctx.secret_client')::jsonb - 'binding', extract(epoch FROM now())::bigint+600);
      SET LOCAL myctx.scopes = 'console:full';
      IF NOT vault.set_agent_access(aid,0,true,true,ARRAY[doc],'{}') THEN
        RAISE EXCEPTION 'could not select the document';
      END IF;
      SET LOCAL myctx.scopes = 'context:read';
      PERFORM set_config('myctx.agent_id',aid,true);
      pending := vault.request_secret_key(doc,'item_id',NULL);
      SET LOCAL myctx.agent_id = '';
      SET LOCAL myctx.scopes = 'console:full';
      IF vault.decide_secret_request((pending->>'review_id')::uuid,'always') IS NOT TRUE THEN
        RAISE EXCEPTION 'could not approve the test field';
      END IF;
    END $$"#).await?;
    tx.commit().await?;

    cmd_migrate(pool).await?;
    verify_renamed_access(admin, id, "document").await?;
    let mut tx = pool.begin().await?;
    tx.execute(RENAME_IDENTITY).await?;
    let preserved: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.document_versions v
         JOIN vault.files f USING (document_id)
         JOIN vault.secrets s USING (document_id)
         JOIN context.document_embeddings e USING (document_id)
         JOIN context.document_members m USING (document_id)
         JOIN vault.field_terms n USING (document_id)
         JOIN context.title_terms t USING (document_id)
         WHERE v.document_id=$1 AND v.version=1 AND v.body='item_id' AND v.title='Before'
           AND n.name='item_id' AND (t.terms||n.terms) @@ 'before & item & id'::tsquery
           AND f.id=$2 AND f.filename='item.txt' AND s.data->>'item_id'='kept'
           AND m.user_id=context.acting_user_id() AND m.role='owner' AND e.model='compatible/v1/2/test')",
    )
    .bind(id)
    .bind(file)
    .fetch_one(&mut *tx)
    .await?;
    assert!(preserved);
    sqlx::query("UPDATE context.documents SET title='After' WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    cmd_revert(pool, &before_rename).await?;
    assert_eq!(rename_permissions(pool).await?, permissions);
    verify_renamed_access(admin, id, "item").await?;
    let history: Vec<String> = sqlx::query_scalar(
        "SELECT title FROM context.item_versions WHERE item_id=$1 ORDER BY version",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    assert_eq!(history, ["Before", "After"]);
    cmd_migrate(pool).await?;
    pool.execute("SELECT context.grant_static_roles()").await?;
    verify_renamed_access(admin, id, "document").await?;
    let history: Vec<String> = sqlx::query_scalar(
        "SELECT title FROM context.document_versions WHERE document_id=$1 ORDER BY version",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    assert_eq!(history, ["Before", "After"]);
    Ok(())
}

// An existing deployment can install pgvector after all migrations have
// run. Reuse the renamed document and attachment to check both stores.
async fn verify_native_embeddings(pool: &sqlx::PgPool, admin: &sqlx::PgPool) -> Result<()> {
    pool.execute(
        "INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
         SELECT document_id,'compatible/v1/3/upgrade',0,0,5,ARRAY[0.25,-1,2]::real[]
         FROM vault.files WHERE filename='item.txt';
         INSERT INTO context.target_embeddings
           (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
         SELECT document_id,'compatible/v1/2/upgrade',id,filename,0,0,0,0,0,ARRAY[-0.5,3]::real[]
         FROM vault.files WHERE filename='item.txt'",
    )
    .await?;
    let check = async |storage: &str| -> Result<()> {
        let preserved: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT FROM context.document_embeddings d JOIN context.target_embeddings t USING (document_id)
               WHERE d.model='compatible/v1/3/upgrade' AND t.model='compatible/v1/2/upgrade'
                 AND pg_typeof(d.embedding)=to_regtype($1) AND pg_typeof(t.embedding)=to_regtype($1)
                 AND d.embedding::real[]=ARRAY[0.25,-1,2]::real[]
                 AND t.embedding::real[]=ARRAY[-0.5,3]::real[]
             )",
        )
        .bind(storage)
        .fetch_one(pool)
        .await?;
        assert!(preserved, "expected both embeddings as {storage}");
        Ok(())
    };
    check("real[]").await?;
    admin.execute("CREATE EXTENSION vector").await?;
    cmd_migrate(pool).await?;
    check("public.vector").await?;
    cmd_revert(
        pool,
        &RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20261220000025),
            dry_run: false,
            yes: true,
        },
    )
    .await?;
    check("real[]").await?;
    cmd_migrate(pool).await?;
    check("public.vector").await?;
    Ok(())
}

// Pages stored before the upgrade must stay searchable and keep their embeddings.
async fn verify_page_words(pool: &sqlx::PgPool) -> Result<()> {
    pool.execute(
        "INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
         SELECT id,checksum,1,1,'Annual rental agreement' FROM vault.files WHERE filename='item.txt'
         UNION ALL SELECT id,checksum,1,2,repeat('filler ',4000) FROM vault.files WHERE filename='item.txt';
         INSERT INTO context.target_embeddings
           (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
         SELECT document_id,'compatible/v1/2/page',id,filename,1,1,0,0,6,ARRAY[-0.5,3]::real[]
         FROM vault.files WHERE filename='item.txt'",
    )
    .await?;
    cmd_revert(
        pool,
        &RevertArgs {
            database_url: None,
            steps: None,
            to: Some(20261223000002),
            dry_run: false,
            yes: true,
        },
    )
    .await?;
    cmd_migrate(pool).await?;
    let preserved: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM vault.file_pages p JOIN context.target_embeddings t USING (file_id,page_no)
         WHERE p.terms @@ context.page_query('agreement rental') AND t.model='compatible/v1/2/page')
         AND (SELECT cardinality(sections)>1 FROM vault.file_pages WHERE page_no=2)",
    )
    .fetch_one(pool)
    .await?;
    assert!(preserved, "upgrade lost page words, sections or embeddings");
    Ok(())
}

// Each key goes to the user who set it. The documents keep their versions and history.
async fn verify_document_keys(pool: &sqlx::PgPool) -> Result<()> {
    let before_keys = RevertArgs {
        database_url: None,
        steps: None,
        to: Some(20261224000003),
        dry_run: false,
        yes: true,
    };
    cmd_revert(pool, &before_keys).await?;
    pool.execute("INSERT INTO context.users(username) VALUES ('keys_mom'),('keys_dad')")
        .await?;
    // The owner role skips the guard, as if dad had planted the key before the guard existed.
    pool.execute(
        r#"DO $$
        DECLARE
          mom uuid := context.resolve_user_id('keys_mom');
          source text := repeat('0123456789abcdef', 2);
          doc uuid;
        BEGIN
          PERFORM set_config('myctx.scopes', 'console:full', true);
          PERFORM set_config('myctx.user_id', mom::text, true);
          INSERT INTO context.documents(space,title,external_key) VALUES ('keys_mom','Planted','own') RETURNING id INTO doc;
          PERFORM set_config('myctx.user_id', context.resolve_user_id('keys_dad')::text, true);
          UPDATE context.documents SET external_key = 'journal' WHERE id = doc;
          PERFORM set_config('myctx.user_id', mom::text, true);
          UPDATE context.documents SET title = 'Planted and edited' WHERE id = doc;
          INSERT INTO context.documents(space,title,external_key,archived_at) VALUES ('keys_mom','Old taxes','taxes',now());
          INSERT INTO context.documents(space,title,external_key) VALUES
            ('keys_mom','Taxes','taxes'),
            ('keys_mom','Detached','trip:detached:01234567'),
            ('keys_mom','Mail','email:' || source || ':1');
          PERFORM set_config('myctx.user_id', '', true);
          INSERT INTO context.documents(space,title,external_key,created_by) VALUES ('keys_mom','By operator','ops','context');
        END $$"#,
    )
    .await?;
    // The record of a merge into mom is newer than her own, and lee went through two merges.
    pool.execute(
        r#"INSERT INTO context.audit_log(table_name,action,space,changed_by,changed_fields,new_data)
           VALUES ('context.users','UPDATE','keys_mom','context','{merged_into_user_id}','{"into_user_id":"x"}');
           INSERT INTO context.users(username) VALUES ('keys_lee'),('keys_lee2'),('keys_lee3');
           DO $$ BEGIN
             PERFORM set_config('myctx.scopes', 'console:full', true);
             PERFORM set_config('myctx.user_id', context.resolve_user_id('keys_mom')::text, true);
             INSERT INTO context.documents(space,title,external_key) VALUES ('keys_mom','After merge','later');
             PERFORM set_config('myctx.user_id', context.resolve_user_id('keys_lee')::text, true);
             INSERT INTO context.documents(space,title,external_key) VALUES ('keys_lee','Twice merged','chain');
             PERFORM set_config('myctx.user_id', '', true);
           END $$;
           UPDATE context.users SET enabled = false, merged_into_user_id = context.resolve_user_id('keys_lee2')
           WHERE username = 'keys_lee';
           UPDATE context.users SET enabled = false, merged_into_user_id = context.resolve_user_id('keys_lee3')
           WHERE username = 'keys_lee2'"#,
    )
    .await?;
    // Someone else takes the old username before the upgrade.
    pool.execute("UPDATE context.users SET username = 'keys_mum' WHERE username = 'keys_mom'")
        .await?;
    pool.execute("INSERT INTO context.users(username) VALUES ('keys_mom')")
        .await?;

    let versions = "SELECT array_agg((id, version, updated_at)::text ORDER BY id)
         FROM context.documents WHERE space = 'keys_mum'";
    let before: Vec<String> = sqlx::query_scalar(versions).fetch_one(pool).await?;
    let keys = "SELECT concat_ws(' ', u.username, k.space, k.key, d.title, k.current)
         FROM context.document_keys k
         JOIN context.users u ON u.id = k.user_id
         JOIN context.documents d ON d.id = k.document_id
         WHERE k.space LIKE 'keys\\_%' ORDER BY 1";
    let imports = "SELECT title || ' ' || split_part(external_key, ':', 1)
         FROM context.documents WHERE space = 'keys_mum' AND external_key IS NOT NULL ORDER BY 1";
    let expected = [
        "keys_dad keys_mum journal Planted and edited t",
        "keys_lee3 keys_lee chain Twice merged t",
        "keys_mum keys_mum later After merge t",
        "keys_mum keys_mum taxes Old taxes f",
        "keys_mum keys_mum taxes Taxes t",
    ];
    cmd_migrate(pool).await?;
    let moved: Vec<String> = sqlx::query_scalar(keys).fetch_all(pool).await?;
    assert_eq!(moved, expected);
    let kept: Vec<String> = sqlx::query_scalar(imports).fetch_all(pool).await?;
    assert_eq!(kept, ["Mail email"]);

    // Going back must not plant dad's key in mom's space again, nor revive a key that ended.
    pool.execute(
        "WITH d AS (INSERT INTO context.documents(space,title,archived_at)
                    VALUES ('keys_dad','Returned',now()) RETURNING id)
         INSERT INTO context.document_keys(document_id,user_id,space,key,current)
         SELECT id, context.resolve_user_id('keys_dad'), 'keys_dad', 'ended', false FROM d",
    )
    .await?;
    cmd_revert(pool, &before_keys).await?;
    let revived: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.documents WHERE external_key = 'ended')",
    )
    .fetch_one(pool)
    .await?;
    assert!(!revived, "the downgrade revived a key that had ended");
    let restored: Vec<String> = sqlx::query_scalar(imports).fetch_all(pool).await?;
    assert_eq!(
        restored,
        [
            "After merge later",
            "Mail email",
            "Old taxes taxes",
            "Taxes taxes"
        ]
    );
    cmd_migrate(pool).await?;
    let moved: Vec<String> = sqlx::query_scalar(keys).fetch_all(pool).await?;
    assert_eq!(moved, expected[2..]);
    let after: Vec<String> = sqlx::query_scalar(versions).fetch_one(pool).await?;
    assert_eq!(before, after, "the migration changed document versions");
    Ok(())
}

const RENAME_IDENTITY: &str = r#"SELECT
    set_config('myctx.user_id',context.resolve_user_id('rename_test')::text,true),
    set_config('myctx.scopes','console:full',true),
    set_config('myctx.secret_client','{"client_id":"rename","issuer":"test","subject":"demo","binding":"fixture"}',true)"#;

// "Never" becomes NULL in the document and its history, and new ones are refused.
async fn verify_document_dates(pool: &sqlx::PgPool) -> Result<()> {
    let before_dates = RevertArgs {
        database_url: None,
        steps: None,
        to: Some(20261224000007),
        dry_run: false,
        yes: true,
    };
    cmd_revert(pool, &before_dates).await?;
    pool.execute(
        "INSERT INTO context.users(username) VALUES ('dates_mom');
         INSERT INTO context.documents(space,title,starts_on,ends_on) VALUES
           ('dates_mom','Never','-infinity','9999-12-31'),
           ('dates_mom','Forever','2026-01-05','infinity'),
           ('dates_mom','Passport','2026-01-05','2036-01-05')",
    )
    .await?;
    cmd_migrate(pool).await?;
    let kept = "SELECT array_agg(concat_ws(' ', title, starts_on IS NOT NULL, ends_on IS NOT NULL, version) ORDER BY title) FROM ";
    let expected = ["Forever t f 1", "Never f f 1", "Passport t t 1"];
    let documents: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{kept} context.documents WHERE space = 'dates_mom'"
    )))
    .fetch_one(pool)
    .await?;
    assert_eq!(documents, expected);
    let versions: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{kept} context.document_versions WHERE space = 'dates_mom'"
    )))
    .fetch_one(pool)
    .await?;
    assert_eq!(versions, expected);
    let refused = pool
        .execute("UPDATE context.documents SET ends_on = '9999-12-31' WHERE space = 'dates_mom'")
        .await
        .err()
        .context("a date outside the range was stored")?;
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23514")
    );
    // The last date that the server can read.
    pool.execute(
        "UPDATE context.documents SET ends_on = '9999-12-30 22:00:00+00' WHERE space = 'dates_mom'",
    )
    .await?;
    let last: Option<jiff_sqlx::Timestamp> =
        sqlx::query_scalar("SELECT max(ends_on) FROM context.documents WHERE space = 'dates_mom'")
            .fetch_one(pool)
            .await?;
    assert_eq!(
        last.map(|ts| ts.to_jiff().as_second()),
        Some(jiff::Timestamp::MAX.as_second())
    );
    Ok(())
}

// Legacy out-of-spec text rows are normalized without bumping document versions,
// and new violations are refused after the upgrade.
async fn verify_domain_text_constraints(pool: &sqlx::PgPool) -> Result<()> {
    let before = RevertArgs {
        database_url: None,
        steps: None,
        to: Some(20261226000001),
        dry_run: false,
        yes: true,
    };
    cmd_revert(pool, &before).await?;
    pool.execute(
        "INSERT INTO context.users(username) VALUES ('dom_mom');
         INSERT INTO ingest.sources(owner_user_id,aad_owner,name,kind,config,credentials_enc,credentials_nonce)
         VALUES (context.resolve_user_id('dom_mom'),context.resolve_user_id('dom_mom')::text,'Mail','imap','{}','\\x01','012345678901');
         ALTER TABLE context.documents DISABLE TRIGGER USER;
         INSERT INTO context.documents(space,title,tags,external_key,created_by,updated_by) VALUES
           (repeat('d',64), E'  Legacy\\nTitle  ', ARRAY['Café','  TAG  ',E'bad\\ttag',repeat('x',70),''],
            'email:' || repeat('a',32) || ':' || repeat('k',180) || E'\\n', 'dom_mom', 'dom_mom'),
           ('dom_mom', E'\\x01\\t\\n', (SELECT array_agg('t' || g) FROM generate_series(1,55) g), NULL, 'dom_mom', 'dom_mom');
         ALTER TABLE context.documents ENABLE TRIGGER USER;
         INSERT INTO context.document_keys(document_id,user_id,space,key,current)
         SELECT id, context.resolve_user_id('dom_mom'), 'dom_mom', E'user\\nkey-' || repeat('u',210), true
         FROM context.documents WHERE space = 'dom_mom';
         ALTER TABLE vault.files DISABLE TRIGGER USER;
         INSERT INTO vault.files(document_id,filename,mime_type,external_uri,checksum,created_by)
         SELECT id, E'  bad\\nfile.pdf  ', 'application/pdf', 'blob:sha256/' || repeat('b',64), repeat('b',64), 'dom_mom'
         FROM context.documents WHERE space = 'dom_mom';
         ALTER TABLE vault.files ENABLE TRIGGER USER;
         INSERT INTO mcp.blob_uploads(
           user_id,actor,document_id,store_name,store_id,blob_id,s3_key,upload_mode,encryption_mode,
           chunks_per_part,gen_id,gen_commitment,encrypted_dek,filename,total_size_bytes,
           part_size_bytes,total_parts,expires_at
         )
         SELECT context.resolve_user_id('dom_mom'),'test',id,'primary',uuidv7(),uuidv7(),'blobs/dom',
           'proxied','encrypted',5,1,repeat('c',64),decode(repeat('00',72),'hex'),E'  up\\tload.pdf  ',
           1024,5242880,1,now()+interval '1 hour'
         FROM context.documents WHERE space = 'dom_mom';
         INSERT INTO ingest.imap_cursors(source_id,folder,uidvalidity,last_uid)
         SELECT id, ' INBOX ', 1, 5 FROM ingest.sources WHERE owner_user_id = context.resolve_user_id('dom_mom')
         UNION ALL
         SELECT id, 'INBOX', 1, 10 FROM ingest.sources WHERE owner_user_id = context.resolve_user_id('dom_mom');",
    )
    .await?;
    cmd_migrate(pool).await?;

    let (space_len, title, tag_count, ext_len, version): (i32, String, i32, i32, i32) =
        sqlx::query_as(
            "SELECT char_length(space), title, cardinality(tags), char_length(external_key), version
             FROM context.documents WHERE space = repeat('d', 63)",
        )
        .fetch_one(pool)
        .await?;
    assert_eq!(space_len, 63);
    assert_eq!(title, "Legacy Title");
    assert_eq!(tag_count, 4);
    assert_eq!(ext_len, 200);
    assert_eq!(version, 1);

    let (fallback_title, capped_tags): (String, i32) = sqlx::query_as(
        "SELECT title, cardinality(tags) FROM context.documents WHERE space = 'dom_mom'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(fallback_title, "Untitled");
    assert_eq!(capped_tags, 50);

    let cleaned_key: String = sqlx::query_scalar(
        "SELECT key FROM context.document_keys WHERE user_id = context.resolve_user_id('dom_mom')",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(cleaned_key.chars().count(), 200);
    assert!(cleaned_key.starts_with("user key-"));

    let cleaned_file: String = sqlx::query_scalar(
        "SELECT f.filename FROM vault.files f JOIN context.documents d ON d.id = f.document_id WHERE d.space = 'dom_mom'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(cleaned_file, "bad file.pdf");

    let cleaned_upload: String = sqlx::query_scalar(
        "SELECT filename FROM mcp.blob_uploads WHERE user_id = context.resolve_user_id('dom_mom')",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(cleaned_upload, "up load.pdf");

    let cursor_uid: i64 = sqlx::query_scalar(
        "SELECT last_uid FROM ingest.imap_cursors c JOIN ingest.sources s ON s.id = c.source_id
         WHERE s.owner_user_id = context.resolve_user_id('dom_mom') AND c.folder = 'INBOX'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(cursor_uid, 10);
    Ok(())
}

// Compare stable names and predicates because recreated functions get different OIDs.
async fn rename_permissions(pool: &sqlx::PgPool) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT to_jsonb(p)::text FROM pg_policies p WHERE schemaname IN ('context','vault')
         UNION ALL
         SELECT jsonb_build_array(oid::regprocedure::text,proacl)::text FROM pg_proc
         WHERE pronamespace::regnamespace::text IN ('context','vault')
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await?)
}

// Exercise both schemas through the same runtime role. The owner bypasses RLS.
async fn verify_renamed_access(admin: &sqlx::PgPool, id: Uuid, noun: &str) -> Result<()> {
    let mut tx = admin.begin().await?;
    tx.execute(RENAME_IDENTITY).await?;
    tx.execute("SET LOCAL ROLE myctx_vault").await?;
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT table_name FROM context.audit_log
         WHERE table_name LIKE 'context.item%' OR table_name LIKE 'context.document%'",
    )
    .fetch_all(&mut *tx)
    .await?;
    ["s", "_members", "_circles", "_links"]
        .into_iter()
        .for_each(|suffix| {
            assert!(
                events.contains(&format!("context.{noun}{suffix}")),
                "{events:?}"
            );
        });
    tx.execute("SET LOCAL myctx.scopes = 'context:read'")
        .await?;
    tx.execute(
        "SELECT set_config('myctx.agent_id',id,true) FROM context.observe_agent(
        current_setting('myctx.secret_client')::jsonb - 'binding',extract(epoch FROM now())::bigint+600)",
    )
    .await?;
    let selected: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM context.search(NULL,'rename_test')")
            .fetch_all(&mut *tx)
            .await?;
    assert_eq!(selected, [id]);
    let status: String =
        sqlx::query_scalar("SELECT vault.request_secret_key($1,'item_id',NULL)->>'status'")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    assert_eq!(status, "approved");
    tx.rollback().await?;
    Ok(())
}
