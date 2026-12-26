use anyhow::Result;
use myctx::db::TxContext;
use myctx::oauth::hash_token;
use myctx::sources::store::{SourceChange, SourceOwner, create_source_with_limit};
use myctx::sources::{
    EndpointBinding, ImapCredentials, ImapSourceConfig, ImapTlsMode, SourceAuditActor,
    SourceAuditMeta, SourceCipher, SourceConfig, SyncMode,
};
use myctx::{
    MergePersonalDocumentsPolicy, OwnershipTransferCircleArgs, OwnershipTransferDocumentArgs,
    UsersAddArgs, UsersInviteArgs, UsersLinkArgs, UsersMergeArgs, UsersUnlinkArgs, UsersUpdateArgs,
    add_user, create_user_invite, disable_user, enable_user, link_user_identity,
    list_user_identities, list_users, merge_users, ownership_inspect, ownership_orphans,
    ownership_transfer_circle, ownership_transfer_document, revoke_user_sessions,
    unlink_user_identity, update_user,
};
use myctx_test_support::fixtures::TestServer;
use myctx_types::{EffectiveScopes, UserId};
use uuid::Uuid;

fn console_ctx(env: &TestServer, user: UserId) -> TxContext {
    TxContext::read_write(
        user,
        EffectiveScopes::console_full(),
        "test".into(),
        None,
        env.pools.default_statement_timeout(),
    )
}

pub async fn users_and_ownership(env: &TestServer) -> Result<()> {
    let ctx_pool = myctx::connect(&env.context_url).await?;
    let iss1 = env.rauthy.issuer_url();
    let iss2 = "https://second-idp.example.test";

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

    // Only `dave_old` is in this circle.
    sqlx::query(
        "INSERT INTO context.circles (name, description, created_by) VALUES ('old_circle', 'Test', 'dave_old')",
    )
    .execute(&mut *tx)
    .await?;

    let src_document_id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents (space, title, body, external_key, created_by, updated_by)
         VALUES ('dave_old', 'Src Note', 'body', 'email:' || repeat('0123456789abcdef', 2) || ':1', 'dave_old', 'dave_old')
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
         VALUES ('dave', 'Dst Dup', 'body', 'email:' || repeat('0123456789abcdef', 2) || ':1', 'dave', 'dave')
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    // Both use the key `plan` in their own space, and only `dave_old` uses `taxes`.
    let seed_keys = |document: Uuid, user: UserId, space: &'static str, key: &'static str| {
        sqlx::query(
            "INSERT INTO context.document_keys (document_id, user_id, space, key)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(document)
        .bind(user.as_uuid())
        .bind(space)
        .bind(key)
    };
    let mut src_keyed = Vec::new();
    for key in ["plan", "taxes"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO context.documents (space, title, created_by, updated_by)
             VALUES ('dave_old', $1, 'dave_old', 'dave_old') RETURNING id",
        )
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
        seed_keys(id, src_uid, "dave_old", key)
            .execute(&mut *tx)
            .await?;
        src_keyed.push(id);
    }
    // An archived document of `dave` must not cost `dave_old` the active one.
    let mut dst_keyed = Vec::new();
    for (key, archived) in [("plan", false), ("taxes", true)] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO context.documents (space, title, archived_at, created_by, updated_by)
             VALUES ('dave', $1, CASE WHEN $2 THEN now() END, 'dave', 'dave') RETURNING id",
        )
        .bind(key)
        .bind(archived)
        .fetch_one(&mut *tx)
        .await?;
        seed_keys(id, dst_uid, "dave", key)
            .execute(&mut *tx)
            .await?;
        dst_keyed.push(id);
    }
    // `dave_old` also used `trip` on a document of `dave` that is now archived, and both keyed one
    // document of `dave_old`.
    let mut also_keyed = Vec::new();
    for (space, key, archived) in [
        ("dave", "trip", true),
        ("dave_old", "trip", false),
        ("dave_old", "both", false),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO context.documents (space, title, archived_at, created_by, updated_by)
             VALUES ($1, $2, CASE WHEN $3 THEN now() END, $1, $1) RETURNING id",
        )
        .bind(space)
        .bind(key)
        .bind(archived)
        .fetch_one(&mut *tx)
        .await?;
        seed_keys(id, src_uid, space, key).execute(&mut *tx).await?;
        also_keyed.push(id);
    }
    seed_keys(also_keyed[2], dst_uid, "dave_old", "both")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let raw_key = [7u8; 32];
    let cipher = SourceCipher::new(&raw_key)?;
    let src_id = myctx_types::SourceUuid::now_v7();
    let imap_cfg = ImapSourceConfig {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![myctx_types::ImapFolder::try_new("INBOX")?],
        default_tags: vec!["email".to_string()],
        sender_rules: vec![],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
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
    let dave_old = myctx_types::Username::try_new("dave_old")?;
    create_source_with_limit(
        &env.pools,
        &console_ctx(env, src_uid),
        src_id,
        SourceOwner {
            id: src_uid,
            username: &dave_old,
        },
        5,
        SourceChange {
            name: myctx_types::SourceName::try_new("Personal IMAP")?,
            config: SourceConfig::Imap(imap_cfg),
            credentials: enc,
            enabled: true,
        },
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
    assert_eq!(inspected.owned_circles, ["old_circle", "shared_circle"]);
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

    let started = async |user: UserId| -> Result<(jiff_sqlx::Timestamp, jiff_sqlx::Timestamp)> {
        Ok(sqlx::query_as(
            "SELECT added_at, joined_at FROM context.document_members d
             JOIN context.circle_members c ON c.user_id = d.user_id AND c.circle = 'old_circle'
             WHERE d.document_id = $1 AND d.user_id = $2",
        )
        .bind(src_document_id)
        .bind(user.as_uuid())
        .fetch_one(&ctx_pool)
        .await?)
    };
    let history_start = started(src_uid).await?;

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
    assert_eq!(
        started(dst_uid).await?,
        history_start,
        "the merged account must keep the access dates, or older versions disappear"
    );

    let moved_space: String =
        sqlx::query_scalar("SELECT space FROM context.documents WHERE id = $1")
            .bind(src_document_id)
            .fetch_one(&ctx_pool)
            .await?;
    assert_eq!(moved_space, "dave");
    let keys: Vec<(String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT space || ' ' || key, document_id, user_id FROM context.document_keys
         WHERE current ORDER BY 1",
    )
    .fetch_all(&ctx_pool)
    .await?;
    assert_eq!(
        keys,
        [
            ("dave both".to_string(), also_keyed[2], dst_uid.as_uuid()),
            ("dave plan".to_string(), dst_keyed[0], dst_uid.as_uuid()),
            ("dave taxes".to_string(), src_keyed[1], dst_uid.as_uuid()),
            ("dave trip".to_string(), also_keyed[1], dst_uid.as_uuid()),
        ],
        "`dave` keeps `plan` and gets the keys of `dave_old` on active documents"
    );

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
