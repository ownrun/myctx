use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::{StatusCode, header};
use myctx::audit::list_user_auth_audit_log;
use myctx::oauth::hash_token;
use myctx::sources::store::create_source_with_limit;
use myctx::sources::{
    EndpointBinding, ImapCredentials, ImapSourceConfig, ImapTlsMode, PaperlessCredentials,
    PaperlessEndpointBinding, SourceAuditActor, SourceAuditMeta, SourceCipher, SourceConfig,
    SyncMode,
};
use myctx::validated::UserId;
use myctx::{
    MergePersonalDocumentsPolicy, OwnershipTransferCircleArgs, OwnershipTransferDocumentArgs,
    RevertArgs, SearchLanguagesArgs, UsersAddArgs, UsersInviteArgs, UsersLinkArgs, UsersMergeArgs,
    UsersUnlinkArgs, UsersUpdateArgs, add_user, cmd_migrate, cmd_revert, cmd_search_languages,
    create_user_invite, disable_user, enable_user, link_user_identity, list_user_identities,
    list_users, merge_users, ownership_inspect, ownership_orphans, ownership_transfer_circle,
    ownership_transfer_document, revoke_user_sessions, unlink_user_identity, update_user,
};
use serde_json::json;
use sqlx::Executor;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::harness::{
    E2eEnv, ROLE_BOOTSTRAP_LOCK, ROLES_SQL, drop_ephemeral_db, ensure_context_role,
    extract_set_cookie_pair, header_str, json_arr, json_str, json_uuid, pgvector_enabled,
    replace_db_and_creds, test_admin_url,
};

pub async fn run_migrator_and_revert_e2e() -> Result<()> {
    let Some(admin_url) = test_admin_url("e2e_migrator_and_revert")? else {
        return Ok(());
    };

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let suffix = Uuid::now_v7().simple().to_string();
    let db_name = format!("myctx_mig_{suffix}");
    let maint_url = replace_db_and_creds(&admin_url, None, None, "postgres")?;
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&maint_url)
        .await?;

    ensure_context_role(&admin_pool).await?;
    admin_pool
        .execute(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {db_name} OWNER context"
        )))
        .await?;

    let res: Result<()> = async {
        // Exact CI order: extensions -> `myctx migrate` BEFORE `roles.sql`!
        let eph_admin_url = replace_db_and_creds(&admin_url, None, None, &db_name)?;
        let eph_admin = PgPoolOptions::new()
            .max_connections(2)
            .connect(&eph_admin_url)
            .await?;
        eph_admin
            .execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
            .await?;
        eph_admin
            .execute("CREATE EXTENSION IF NOT EXISTS unaccent")
            .await?;

        let ctx_url = replace_db_and_creds(&admin_url, Some("context"), Some("context"), &db_name)?;
        let ctx_pool = myctx::connect(&ctx_url).await?;
        cmd_migrate(&ctx_pool).await?;

        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            eph_admin.execute(ROLES_SQL).await?;
        }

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
        let ctx_pool = myctx::connect(&ctx_url).await?;
        verify_approval_migration(&ctx_pool).await?;
        verify_document_rename(&ctx_pool, &eph_admin).await?;
        if pgvector_enabled("native embedding migrations")? {
            verify_native_embeddings(&ctx_pool, &eph_admin).await?;
        }
        eph_admin.close().await;
        ctx_pool.close().await;
        Ok(())
    }
    .await;

    drop_ephemeral_db(&admin_pool, &db_name).await;
    admin_pool.close().await;
    res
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
         WHERE v.document_id=$1 AND v.version=1 AND v.body='item_id' AND v.title='Before'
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

const RENAME_IDENTITY: &str = r#"SELECT
    set_config('myctx.user_id',context.resolve_user_id('rename_test')::text,true),
    set_config('myctx.scopes','console:full',true),
    set_config('myctx.secret_client','{"client_id":"rename","issuer":"test","subject":"demo","binding":"fixture"}',true)"#;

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
    for suffix in ["s", "_members", "_circles", "_links"] {
        assert!(
            events.contains(&format!("context.{noun}{suffix}")),
            "{events:?}"
        );
    }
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

pub async fn run_cli_users_merge_ownership_and_astra_e2e(env: &E2eEnv) -> Result<()> {
    let ctx_pool = myctx::connect(&env.context_url).await?;
    let iss1 = env.rauthy.issuer_url();
    let iss2 = "https://second-idp.example.test";

    // Removed `/api/admin/users` route must return 404.
    assert_eq!(
        env.get("/api/admin/users").await?.status(),
        StatusCode::NOT_FOUND
    );

    // 1. Add users, link/unlink identities, create invite, update display_name, list users.
    let src_uid = add_user(
        &ctx_pool,
        &UsersAddArgs {
            username: "dave_old".to_string(),
            display_name: "Dave Old".to_string(),
            oidc_issuer: Some(iss1.clone()),
            oidc_sub: Some("sub-dave-old".to_string()),
        },
    )
    .await?;
    let dst_uid = add_user(
        &ctx_pool,
        &UsersAddArgs {
            username: "dave".to_string(),
            display_name: "Dave".to_string(),
            oidc_issuer: None,
            oidc_sub: None,
        },
    )
    .await?;
    let peer_uid = add_user(
        &ctx_pool,
        &UsersAddArgs {
            username: "erin".to_string(),
            display_name: "Erin".to_string(),
            oidc_issuer: Some(iss2.to_string()),
            oidc_sub: Some("sub-erin".to_string()),
        },
    )
    .await?;

    link_user_identity(
        &ctx_pool,
        &UsersLinkArgs {
            user: "dave".to_string(),
            issuer: iss2.to_string(),
            sub: "sub-dave-p2".to_string(),
            email: "dave@example.com".to_string(),
            email_verified: true,
        },
    )
    .await?;
    let (_, _, dave_ids) = list_user_identities(&ctx_pool, &dst_uid.to_string()).await?;
    assert_eq!(dave_ids.len(), 1);

    let inv = create_user_invite(
        &ctx_pool,
        &UsersInviteArgs {
            user: "erin".to_string(),
            provider: Some(iss2.to_string()),
            email: Some("erin@example.com".to_string()),
            circles: vec![],
            ttl_hours: 72,
            public_base_url: Some(env.base_url.clone()),
        },
    )
    .await?;
    assert!(
        inv.invite_url
            .starts_with(&format!("{}/invite/", env.base_url))
    );

    update_user(
        &ctx_pool,
        &UsersUpdateArgs {
            user: "dave".to_string(),
            rename: None,
            display_name: Some("Dave Primary".to_string()),
        },
    )
    .await?;
    let listed = list_users(&ctx_pool).await?;
    assert!(
        listed
            .iter()
            .any(|u| u.username == "dave" && u.display_name == "Dave Primary")
    );

    // 2. Seed circle, documents, colliding external_key, and encrypted IMAP source on `dave_old`.
    let mut tx = ctx_pool.begin().await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('myctx.user_id', $1, true),
                pg_catalog.set_config('myctx.scopes', 'console:full', true),
                pg_catalog.set_config('myctx.actor', 'e2e', true)",
    )
    .bind(src_uid.to_string())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO context.circles (name, description, created_by) VALUES ('shared_circle', 'Test', 'dave_old')",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.circle_members (circle, user_id, role, invited_by)
         VALUES ('shared_circle', $1, 'read', 'dave_old')",
    )
    .bind(dst_uid.as_uuid())
    .execute(&mut *tx)
    .await?;

    let src_document_id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents (space, title, body, external_key, created_by, updated_by)
         VALUES ('dave_old', 'Src Note', 'body', 'ext:dup', 'dave_old', 'dave_old')
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    let shared_document_id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents (space, title, body, created_by, updated_by)
         VALUES ('shared_circle', 'Circle Doc', 'body', 'dave_old', 'dave_old')
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.document_members (document_id, user_id, role, from_version, from_secret_version, added_by)
         VALUES ($1, $2, 'read', 2, 2, 'dave_old')",
    )
    .bind(shared_document_id)
    .bind(dst_uid.as_uuid())
    .execute(&mut *tx)
    .await?;

    let dst_dup_id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents (space, title, body, external_key, created_by, updated_by)
         VALUES ('dave', 'Dst Dup', 'body', 'ext:dup', 'dave', 'dave')
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let raw_key = [7u8; 32];
    let cipher = SourceCipher::new(&raw_key)?;
    let src_id = Uuid::now_v7();
    let imap_cfg = ImapSourceConfig {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec!["INBOX".to_string()],
        default_tags: vec!["email".to_string()],
        sender_rules: vec![],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval_secs: 300,
        sync_mode: SyncMode::Manual,
    };
    let creds = ImapCredentials {
        username: "dave@example.com".to_string(),
        password: "app-password-secret".to_string(),
    };
    let aad_owner = src_uid.to_string();
    let enc = cipher.encrypt_for_endpoint(
        &EndpointBinding {
            owner_role: &aad_owner,
            source_id: src_id,
            host: &imap_cfg.host,
            port: imap_cfg.port,
            tls_mode: imap_cfg.tls_mode,
        },
        &creds,
    )?;
    create_source_with_limit(
        &ctx_pool,
        src_id,
        src_uid,
        "dave_old",
        5,
        "Personal IMAP",
        &SourceConfig::Imap(imap_cfg),
        &enc,
        true,
        SourceAuditMeta {
            actor: SourceAuditActor::Cli,
            auth_key_id: None,
            session_jti: None,
            enc_key_id: Some(cipher.key_id()),
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // 3. [M-5] Active-only session count on `disable_user`: seed 1 active + 1 already-expired unrevoked session!
    let dummy_csrf = hash_token("e2e-dummy-csrf");
    sqlx::query(
        "INSERT INTO mcp.web_sessions (id, token_hash, user_id, identity_issuer, identity_subject, csrf_secret, user_agent, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at, eligibility_checked_at)
         VALUES ($1, $2, $3, $4, 'sub-dave-old', $7, 'e2e', now(), now(), now() + interval '1 hour', now() + interval '1 day', now()),
                ($5, $6, $3, $4, 'sub-dave-old', $7, 'e2e', now() - interval '2 days', now() - interval '2 days', now() - interval '1 hour', now() - interval '1 hour', now() - interval '2 days')",
    )
    .bind(Uuid::now_v7())
    .bind(hash_token("dave-old-active-disable").as_slice())
    .bind(src_uid.as_uuid())
    .bind(&iss1)
    .bind(Uuid::now_v7())
    .bind(hash_token("dave-old-expired-disable").as_slice())
    .bind(dummy_csrf.as_slice())
    .execute(&ctx_pool)
    .await?;

    let disable_res = disable_user(&ctx_pool, "dave_old").await?;
    assert_eq!(
        disable_res, 1,
        "[M-5] disable_user must count only active non-expired sessions"
    );
    let unrevoked_after_disable: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM mcp.web_sessions WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(src_uid.as_uuid())
    .fetch_one(&ctx_pool)
    .await?;
    assert_eq!(
        unrevoked_after_disable, 0,
        "disable_user must still mark expired unrevoked rows revoked"
    );

    // 4. Ownership orphans & transfer + [M-2] single trigger audit row & idempotent no-op!
    let orphans = ownership_orphans(&ctx_pool).await?;
    assert!(orphans.circles.iter().any(|c| c.circle == "shared_circle"));
    assert!(
        orphans
            .documents
            .iter()
            .any(|i| i.document_id == shared_document_id)
    );

    let inspected = ownership_inspect(&ctx_pool, "dave_old").await?;
    assert_eq!(inspected.owned_circles, vec!["shared_circle".to_string()]);
    assert!(!inspected.personal_documents.is_empty());

    let circle_audit_before: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.circle_members'",
    )
    .fetch_one(&ctx_pool)
    .await?;
    let tc = ownership_transfer_circle(
        &ctx_pool,
        &OwnershipTransferCircleArgs {
            circle: "shared_circle".to_string(),
            to: peer_uid.to_string(),
            dry_run: false,
        },
    )
    .await?;
    assert_eq!(tc.new_role, "owner");
    let circle_audit_after_1: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.circle_members'",
    )
    .fetch_one(&ctx_pool)
    .await?;
    assert_eq!(
        circle_audit_after_1 - circle_audit_before,
        1,
        "[M-2] ownership transfer-circle must emit exactly 1 trigger audit row (no duplicate)"
    );
    // Repeating transfer when already owner is a clean no-op with 0 new audit rows.
    let tc_noop = ownership_transfer_circle(
        &ctx_pool,
        &OwnershipTransferCircleArgs {
            circle: "shared_circle".to_string(),
            to: peer_uid.to_string(),
            dry_run: false,
        },
    )
    .await?;
    assert_eq!(tc_noop.previous_role.as_deref(), Some("owner"));
    let circle_audit_after_2: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.circle_members'",
    )
    .fetch_one(&ctx_pool)
    .await?;
    assert_eq!(
        circle_audit_after_2, circle_audit_after_1,
        "[M-2] idempotent ownership transfer-circle must emit 0 new audit rows"
    );

    let document_audit_before: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.document_members' AND document_id = $1",
    )
    .bind(shared_document_id)
    .fetch_one(&ctx_pool)
    .await?;
    let ti = ownership_transfer_document(
        &ctx_pool,
        &OwnershipTransferDocumentArgs {
            document_id: shared_document_id,
            to: "erin".to_string(),
            dry_run: false,
        },
    )
    .await?;
    assert_eq!(ti.new_role, "owner");
    let document_audit_after_1: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.document_members' AND document_id = $1",
    )
    .bind(shared_document_id)
    .fetch_one(&ctx_pool)
    .await?;
    assert_eq!(
        document_audit_after_1 - document_audit_before,
        1,
        "[M-2] ownership transfer-document must emit exactly 1 trigger audit row (no duplicate)"
    );
    let ti_noop = ownership_transfer_document(
        &ctx_pool,
        &OwnershipTransferDocumentArgs {
            document_id: shared_document_id,
            to: "erin".to_string(),
            dry_run: false,
        },
    )
    .await?;
    assert_eq!(ti_noop.previous_role.as_deref(), Some("owner"));
    let document_audit_after_2: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.document_members' AND document_id = $1",
    )
    .bind(shared_document_id)
    .fetch_one(&ctx_pool)
    .await?;
    assert_eq!(
        document_audit_after_2, document_audit_after_1,
        "[M-2] idempotent ownership transfer-document must emit 0 new audit rows"
    );

    let orphans_after = ownership_orphans(&ctx_pool).await?;
    assert!(
        !orphans_after
            .circles
            .iter()
            .any(|c| c.circle == "shared_circle")
    );
    assert!(
        !orphans_after
            .documents
            .iter()
            .any(|i| i.document_id == shared_document_id)
    );

    // Re-enable `dave_old` and verify [M-5] on `revoke_user_sessions`.
    enable_user(&ctx_pool, "dave_old").await?;
    sqlx::query(
        "INSERT INTO mcp.web_sessions (id, token_hash, user_id, identity_issuer, identity_subject, csrf_secret, user_agent, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at, eligibility_checked_at)
         VALUES ($1, $2, $3, $4, 'sub-dave-old', $7, 'e2e', now(), now(), now() + interval '1 hour', now() + interval '1 day', now()),
                ($5, $6, $3, $4, 'sub-dave-old', $7, 'e2e', now() - interval '2 days', now() - interval '2 days', now() - interval '1 hour', now() - interval '1 hour', now() - interval '2 days')",
    )
    .bind(Uuid::now_v7())
    .bind(hash_token("dave-old-active-revoke").as_slice())
    .bind(src_uid.as_uuid())
    .bind(&iss1)
    .bind(Uuid::now_v7())
    .bind(hash_token("dave-old-expired-revoke").as_slice())
    .bind(dummy_csrf.as_slice())
    .execute(&ctx_pool)
    .await?;
    let rev_res = revoke_user_sessions(&ctx_pool, Some("dave_old")).await?;
    assert_eq!(rev_res.web_sessions_revoked, 1);

    // 5. `users merge`: preflight aborts on `external_key` collision!
    let collision_res = merge_users(
        &ctx_pool,
        &UsersMergeArgs {
            from: "dave_old".to_string(),
            into: "dave".to_string(),
            personal_documents: MergePersonalDocumentsPolicy::Move,
            dry_run: false,
        },
        Some(&cipher),
    )
    .await;
    assert!(
        collision_res.is_err(),
        "expected external_key collision abort"
    );

    // Archive colliding dst document so merge can proceed.
    sqlx::query("UPDATE context.documents SET archived_at = now() WHERE id = $1")
        .bind(dst_dup_id)
        .execute(&ctx_pool)
        .await?;

    // [M-1] Seed 1 active session + 1 expired session + 1 pending invite + 1 expired invite on `dave_old`
    // and verify `merge --dry-run` reports exact live counts WITHOUT mutating DB!
    sqlx::query(
        "INSERT INTO mcp.web_sessions (id, token_hash, user_id, identity_issuer, identity_subject, csrf_secret, user_agent, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at, eligibility_checked_at)
         VALUES ($1, $2, $3, $4, 'sub-dave-old', $7, 'e2e', now(), now(), now() + interval '1 hour', now() + interval '1 day', now()),
                ($5, $6, $3, $4, 'sub-dave-old', $7, 'e2e', now() - interval '2 days', now() - interval '2 days', now() - interval '1 hour', now() - interval '1 hour', now() - interval '2 days')",
    )
    .bind(Uuid::now_v7())
    .bind(hash_token("dave-old-merge-active-sess").as_slice())
    .bind(src_uid.as_uuid())
    .bind(&iss1)
    .bind(Uuid::now_v7())
    .bind(hash_token("dave-old-merge-expired-sess").as_slice())
    .bind(dummy_csrf.as_slice())
    .execute(&ctx_pool)
    .await?;
    sqlx::query(
        "INSERT INTO mcp.user_invites (token_hash, user_id, created_by, expires_at)
         VALUES ($1, $2, 'context', now() + interval '1 hour'),
                ($3, $2, 'context', now() - interval '1 hour')",
    )
    .bind(hash_token("dave-old-merge-pending-inv").as_slice())
    .bind(src_uid.as_uuid())
    .bind(hash_token("dave-old-merge-expired-inv").as_slice())
    .execute(&ctx_pool)
    .await?;

    let dry = merge_users(
        &ctx_pool,
        &UsersMergeArgs {
            from: "dave_old".to_string(),
            into: "dave".to_string(),
            personal_documents: MergePersonalDocumentsPolicy::Move,
            dry_run: true,
        },
        Some(&cipher),
    )
    .await?;
    assert!(dry.dry_run);
    assert_eq!(dry.sources_verified_decryptable, 1);
    assert_eq!(dry.identities_reparented, 1);
    assert_eq!(
        dry.web_sessions_revoked, 1,
        "[M-1] merge --dry-run must report actual active web sessions count"
    );
    assert_eq!(
        dry.invites_revoked, 1,
        "[M-1] merge --dry-run must report actual pending invites count"
    );

    // Real merge succeeds, upgrades roles, preserves AAD decryptability, reparents identities, and retires `dave_old`!
    let merged = merge_users(
        &ctx_pool,
        &UsersMergeArgs {
            from: "dave_old".to_string(),
            into: "dave".to_string(),
            personal_documents: MergePersonalDocumentsPolicy::Move,
            dry_run: false,
        },
        Some(&cipher),
    )
    .await?;
    assert!(!merged.dry_run);
    assert_eq!(merged.sources_reassigned, 1);
    assert_eq!(merged.sources_verified_decryptable, 1);
    assert_eq!(merged.identities_reparented, 1);
    assert_eq!(merged.web_sessions_revoked, 1);
    assert_eq!(merged.invites_revoked, 1);

    let moved_space: String =
        sqlx::query_scalar("SELECT space FROM context.documents WHERE id = $1")
            .bind(src_document_id)
            .fetch_one(&ctx_pool)
            .await?;
    assert_eq!(moved_space, "dave");

    let circle_still_linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM context.document_circles WHERE document_id = $1 AND circle = 'shared_circle')",
    )
    .bind(shared_document_id)
    .fetch_one(&ctx_pool)
    .await?;
    assert!(circle_still_linked);

    let (_, _, post_ids) = list_user_identities(&ctx_pool, "dave").await?;
    assert_eq!(post_ids.len(), 2);
    assert!(enable_user(&ctx_pool, "dave_old").await.is_err());

    // Unlink one identity via CLI.
    unlink_user_identity(
        &ctx_pool,
        &UsersUnlinkArgs {
            user: "dave".to_string(),
            issuer: iss2.to_string(),
            sub: "sub-dave-p2".to_string(),
        },
    )
    .await?;

    ctx_pool.close().await;
    Ok(())
}

pub async fn run_user_rename_e2e(env: &E2eEnv) -> Result<()> {
    let ctx_pool = myctx::connect(&env.context_url).await?;
    let alice = env.alice_web().await?;
    let alice_jwt = env.alice_jwt()?;

    // 1. Seed a personal document for Alice
    let created = env
        .tool_ok(
            &alice_jwt,
            "save_document",
            json!({
                "space": env.alice_space,
                "title": "Alice Pre-Rename Note",
                "body": "Must survive username rename cleanly.",
                "tags": ["rename-e2e"],
                "reason": "Seed document before rename"
            }),
        )
        .await?;
    let document_id = json_str(&created, "id")?.to_string();

    // 2. Create 1 UUID-AAD source via Console API + 2 legacy-username-AAD sources (IMAP + Paperless)
    let new_src_json = alice
        .post_json(
            "/api/sources",
            json!({
                "name": "UUID AAD Mail",
                "host": "imap.gmail.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "app-password-uuid-1234",
                "folders": ["INBOX"],
                "default_tags": ["email"],
                "sender_rules_text": "",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 50,
                "poll_interval_secs": 300,
                "enabled": true,
                "sync_mode": "auto"
            }),
            StatusCode::CREATED,
        )
        .await?;
    let uuid_source_id = json_uuid(&new_src_json["source"], "id")?;

    let cipher = SourceCipher::new(
        &*env
            .config
            .secrets
            .parse_sources_key()?
            .context("missing sources key")?,
    )?;

    let legacy_source_id = Uuid::now_v7();
    let legacy_enc = cipher.encrypt_for_endpoint(
        &EndpointBinding {
            owner_role: &env.alice_role,
            source_id: legacy_source_id,
            host: "imap.legacy.example.com",
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
        },
        &ImapCredentials {
            username: "alice-legacy@example.com".to_string(),
            password: "app-password-legacy-5678".to_string(),
        },
    )?;
    sqlx::query(
        "INSERT INTO ingest.sources
           (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         VALUES ($1, $2, $3, 'Legacy AAD Mail', 'imap', $4, $5, $6, 2)",
    )
    .bind(legacy_source_id)
    .bind(env.alice_id.as_uuid())
    .bind(&env.alice_role)
    .bind(json!({
        "host": "imap.legacy.example.com",
        "port": 993,
        "tls_mode": "implicit",
        "folders": ["INBOX"],
        "default_tags": ["email"],
        "sender_rules": [],
        "only_matching_rules": false,
        "save_attachments": true,
        "max_initial_messages": 50,
        "poll_interval_secs": 300,
        "sync_mode": "manual"
    }))
    .bind(legacy_enc.ciphertext.as_slice())
    .bind(legacy_enc.nonce.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let legacy_pl_id = Uuid::now_v7();
    let legacy_pl_enc = cipher.encrypt_paperless_for_endpoint(
        &PaperlessEndpointBinding {
            owner_role: &env.alice_role,
            source_id: legacy_pl_id,
            base_url: "https://paperless.legacy.example.com",
        },
        &PaperlessCredentials {
            api_token: "legacy-paperless-secret-token-xyz".to_string(),
        },
    )?;
    sqlx::query(
        "INSERT INTO ingest.sources
           (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         VALUES ($1, $2, $3, 'Legacy Paperless', 'paperless', $4, $5, $6, 2)",
    )
    .bind(legacy_pl_id)
    .bind(env.alice_id.as_uuid())
    .bind(&env.alice_role)
    .bind(json!({
        "base_url": "https://paperless.legacy.example.com",
        "default_tags": ["paperless"],
        "include_tags": [],
        "save_pdf": true,
        "sync_mode": "manual"
    }))
    .bind(legacy_pl_enc.ciphertext.as_slice())
    .bind(legacy_pl_enc.nonce.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    // 3. Mint pre-rename download & upload capability links
    let pre_rename_file_bytes = b"%PDF-1.4\n%Pre-rename capability bytes\n%%EOF\n";
    let uploaded_pre = env
        .tool_ok(
            &alice_jwt,
            "upload_file",
            json!({
                "document_id": document_id,
                "filename": "pre-rename.pdf",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(pre_rename_file_bytes),
                "description": "Uploaded before rename",
                "reason": "Seed pre-rename file"
            }),
        )
        .await?;
    let pre_file_id = json_str(&uploaded_pre, "id")?.to_string();
    let got_pre_file = env
        .tool_ok(&alice_jwt, "get_file", json!({ "file_id": pre_file_id }))
        .await?;
    let pre_download_url = json_str(&got_pre_file, "download_url")?.to_string();

    let pre_upload_link = env
        .tool_ok(
            &alice_jwt,
            "create_upload_link",
            json!({
                "document_id": document_id,
                "description": "Uploaded via pre-rename link",
                "reason": "Mint upload cap before rename"
            }),
        )
        .await?;
    let pre_raw_upload_url = json_str(&pre_upload_link, "raw_upload_url")?.to_string();

    // 4. Rename Alice via CLI `update_user`
    let alice_renamed = format!("{}_new", env.alice_role);
    update_user(
        &ctx_pool,
        &UsersUpdateArgs {
            user: env.alice_id.to_string(),
            rename: Some(alice_renamed.clone()),
            display_name: None,
        },
    )
    .await?;

    // 5. Pre-rename BFF Web Session remains valid and decrypts ALL 3 sources!
    let alice_me_after = alice.get_json("/api/me").await?;
    assert_eq!(alice_me_after["authenticated"], true);
    assert_eq!(alice_me_after["user_id"], env.alice_id.to_string());
    assert_eq!(alice_me_after["user"], alice_renamed);
    assert_eq!(alice_me_after["target_space"], alice_renamed);
    let sources = json_arr(&alice_me_after, "sources")?;
    assert_eq!(sources.len(), 3);
    assert_eq!(
        sources
            .iter()
            .find(|s| s["id"] == uuid_source_id.to_string())
            .context("missing UUID AAD source after rename")?["username"],
        "alice@gmail.com"
    );
    assert_eq!(
        sources
            .iter()
            .find(|s| s["id"] == legacy_source_id.to_string())
            .context("missing legacy AAD source after rename")?["username"],
        "alice-legacy@example.com"
    );
    assert!(
        sources
            .iter()
            .any(|s| s["id"] == legacy_pl_id.to_string() && s["kind"] == "paperless"),
        "legacy Paperless source must remain visible after rename"
    );

    // 5b. Pre-rename file capability URLs work after rename!
    let dl_post = env
        .http
        .post(&pre_download_url)
        .header(header::ORIGIN, &env.base_url)
        .send()
        .await?;
    assert_eq!(dl_post.status(), StatusCode::SEE_OTHER);
    let raw_dl_loc = header_str(&dl_post, &header::LOCATION)?.to_string();
    let dl_cookie = extract_set_cookie_pair(&dl_post, "lc_dl")?;
    let dl_after = env
        .http
        .get(env.url(&raw_dl_loc))
        .header(header::COOKIE, &dl_cookie)
        .send()
        .await?;
    assert_eq!(dl_after.status(), StatusCode::OK);
    assert_eq!(dl_after.bytes().await?.as_ref(), pre_rename_file_bytes);

    let up_after = env
        .http
        .put(&pre_raw_upload_url)
        .header(header::CONTENT_TYPE, "application/pdf")
        .header("x-filename", "after-rename.pdf")
        .body(b"%PDF-1.4\n%Uploaded after rename\n%%EOF\n".as_slice())
        .send()
        .await?;
    assert_eq!(up_after.status(), StatusCode::CREATED);

    // 6. Existing pre-rename external-AS MCP JWT remains valid immediately with renamed space & circles!
    let orient_after = env.tool_ok(&alice_jwt, "orient", json!({})).await?;
    assert_eq!(orient_after["db_user"], alice_renamed);
    let allowed_spaces: Vec<&str> = json_arr(&orient_after, "allowed_spaces")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(allowed_spaces.contains(&alice_renamed.as_str()));
    assert!(!allowed_spaces.contains(&env.alice_role.as_str()));
    assert!(allowed_spaces.contains(&"family"));

    ctx_pool.close().await;
    Ok(())
}
