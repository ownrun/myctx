use anyhow::{Context as _, Result};
use myctx_admin::auth::{
    UsersInviteArgs, UsersLinkArgs, UsersUnlinkArgs, create_user_invite, link_user_identity,
    list_user_identities, revoke_user_sessions, unlink_user_identity,
};
use myctx_admin::database::connect;
use myctx_admin::ownership::{
    OrphansReport, OwnershipTransferCircleArgs, OwnershipTransferDocumentArgs, ownership_inspect,
    ownership_orphans, ownership_transfer_circle, ownership_transfer_document,
};
use myctx_admin::users::{
    MergePersonalDocumentsPolicy, UsersAddArgs, UsersMergeArgs, UsersUpdateArgs, add_user,
    disable_user, enable_user, list_users, merge_users, update_user,
};
use myctx_connector_host::accounts::{
    ConnectedAccountChange, create_connected_account_with_limit, list_user_connected_accounts,
    open_login, update_connected_account_tx,
};
use myctx_connector_host::{ConnectedAccountError, Connections, Login, LoginChange};
use myctx_database::connected_accounts::audit::{
    ConnectedAccountAuditActor, ConnectedAccountAuditMeta, ConnectedAccountOwner,
};
use myctx_database::{Caller, Database, ServiceError, TokenHash};
use myctx_test_database::begin_role_tx;
use myctx_test_server::fixtures::TestServer;
use myctx_test_server::mocks::mock_connectors;
use myctx_types::{AccountAccess, AclRole, ConnectorKind, EffectiveScopes, RecordKind, UserId};
use sqlx::PgConnection;
use uuid::Uuid;

#[expect(clippy::disallowed_methods, reason = "a caller of the test")]
fn console_caller(user: UserId) -> Caller {
    Caller::new(user, EffectiveScopes::console_full(), "test")
}

const ARCHIVE: &str = "UPDATE context.records SET archived_at = now() WHERE id = $1";

/// Add a document or file as this person.
async fn add(
    tx: &mut PgConnection,
    user: UserId,
    kind: &str,
    space: &str,
    title: &str,
    import_key: Option<&str>,
) -> Result<Uuid> {
    sqlx::query("SELECT pg_catalog.set_config('myctx.user_id', $1, true)")
        .bind(user.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(sqlx::query_scalar(
        "SELECT context.add_record($1, $2, $3, p_key => $4, p_mime => m.mime,
                                   p_uri => CASE WHEN m.mime IS NOT NULL THEN 'paperless:doc/1' END)
         FROM (VALUES (CASE WHEN $1 = 'file' THEN 'application/pdf' END)) m (mime)",
    )
    .bind(kind)
    .bind(space)
    .bind(title)
    .bind(import_key)
    .fetch_one(&mut *tx)
    .await?)
}

pub async fn users_and_ownership(env: &TestServer) -> Result<()> {
    let ctx_pool = connect(&env.context_url).await?;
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
            .as_ref()
            .expose()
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

    // 2. Seed circle, documents, colliding external_key, and encrypted IMAP connected account on `dave_old`.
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
        "INSERT INTO context.circles (name, description, created_by) VALUES ('shared_circle', 'Test', context.resolve_user_id('dave_old'))",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.circle_members (circle, user_id, role, invited_by)
         VALUES ('shared_circle', $1, 'read', context.resolve_user_id('dave_old'))",
    )
    .bind(dst_uid.as_uuid())
    .execute(&mut *tx)
    .await?;

    // Only `dave_old` is in this circle.
    sqlx::query(
        "INSERT INTO context.circles (name, description, created_by) VALUES ('old_circle', 'Test', context.resolve_user_id('dave_old'))",
    )
    .execute(&mut *tx)
    .await?;

    let import_key = "email:0123456789abcdef0123456789abcdef:1";
    let src_document_id = add(
        &mut tx,
        src_uid,
        "document",
        "dave_old",
        "Src Note",
        Some(import_key),
    )
    .await?;
    let src_file_id = add(&mut tx, src_uid, "file", "dave_old", "scan.pdf", None).await?;
    let src_deleted_id = add(&mut tx, src_uid, "file", "dave_old", "deleted.pdf", None).await?;
    sqlx::query("SELECT context.move_to_trash($1, 1, 30)")
        .bind(src_deleted_id)
        .execute(&mut *tx)
        .await?;
    let shared_document_id = add(
        &mut tx,
        src_uid,
        "document",
        "shared_circle",
        "Circle Doc",
        None,
    )
    .await?;
    let shared_file_id = add(
        &mut tx,
        src_uid,
        "file",
        "shared_circle",
        "circle.pdf",
        None,
    )
    .await?;
    let deleted_circle_id = add(
        &mut tx,
        src_uid,
        "document",
        "shared_circle",
        "Deleted",
        None,
    )
    .await?;
    sqlx::query("SELECT context.move_to_trash($1, 1, 30)")
        .bind(deleted_circle_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO context.record_members (record_id, user_id, role, added_by)
         VALUES ($1, $2, 'read', context.resolve_user_id('dave_old'))",
    )
    .bind(shared_document_id)
    .bind(dst_uid.as_uuid())
    .execute(&mut *tx)
    .await?;

    let dst_dup_id = add(
        &mut tx,
        dst_uid,
        "document",
        "dave",
        "Dst Dup",
        Some(import_key),
    )
    .await?;
    // Both use the key `plan` in their own space, and only `dave_old` uses `taxes`.
    let seed_keys = |document: Uuid, user: UserId, space: &'static str, key: &'static str| {
        sqlx::query(
            "INSERT INTO context.record_keys (record_id, user_id, space, key)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(document)
        .bind(user.as_uuid())
        .bind(space)
        .bind(key)
    };
    let mut src_keyed = Vec::new();
    for key in ["plan", "taxes", "lease", "boat"] {
        let id = add(&mut tx, src_uid, "document", "dave_old", key, None).await?;
        seed_keys(id, src_uid, "dave_old", key)
            .execute(&mut *tx)
            .await?;
        src_keyed.push(id);
    }
    // `dave` keeps a key of an archived document, but not of one in the trash.
    let mut dst_keyed = Vec::new();
    for (key, end) in [
        ("plan", None),
        ("taxes", Some(ARCHIVE)),
        ("lease", Some("SELECT context.move_to_trash($1, 1, 30)")),
        ("boat", Some("SELECT context.move_to_trash($1, 1, 30)")),
    ] {
        let id = add(&mut tx, dst_uid, "document", "dave", key, None).await?;
        seed_keys(id, dst_uid, "dave", key)
            .execute(&mut *tx)
            .await?;
        if let Some(end) = end {
            sqlx::query(end).bind(id).execute(&mut *tx).await?;
        }
        dst_keyed.push(id);
    }
    // This one had left the space before.
    sqlx::query("UPDATE context.record_keys SET current = false WHERE record_id = $1")
        .bind(dst_keyed[3])
        .execute(&mut *tx)
        .await?;
    // `dave_old` also used `trip` on a document of `dave` that is now archived, and both keyed one
    // document of `dave_old`.
    let mut also_keyed = Vec::new();
    for (space, key, archived) in [
        ("dave", "trip", true),
        ("dave_old", "trip", false),
        ("dave_old", "both", false),
    ] {
        let owner = if space == "dave" { dst_uid } else { src_uid };
        let id = add(&mut tx, owner, "document", space, key, None).await?;
        seed_keys(id, src_uid, space, key).execute(&mut *tx).await?;
        if archived {
            sqlx::query(ARCHIVE).bind(id).execute(&mut *tx).await?;
        }
        also_keyed.push(id);
    }
    seed_keys(also_keyed[2], dst_uid, "dave_old", "both")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let connections = Connections::new(
        Database::new(
            env.pools.clone(),
            env.keys.clone(),
            env.config.server.trash_days,
        ),
        env.pools.clone(),
        env.keys.clone(),
        mock_connectors(),
    );
    let settings = connections
        .check_settings(
            ConnectorKind::Imap,
            serde_json::json!({ "host": "imap.example.com", "sync_mode": "manual" }),
        )
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let dave_old = myctx_types::Username::try_new("dave_old")?;
    let caller = console_caller(src_uid);
    let owner = ConnectedAccountOwner {
        id: src_uid,
        username: &dave_old,
    };
    let audit = ConnectedAccountAuditMeta {
        actor: ConnectedAccountAuditActor::Cli,
        auth_key_id: None,
        session_jti: None,
        enc_key_id: None,
    };
    let with_password = |password: &str| {
        anyhow::Ok(ConnectedAccountChange {
            name: myctx_types::ConnectedAccountName::try_new("Personal IMAP")?,
            kind: ConnectorKind::Imap,
            settings: settings.clone(),
            login: LoginChange::New(Login::of(&serde_json::json!({
                "username": "dave@example.com",
                "password": password,
            }))?),
            enabled: true,
            assistant_access: None,
        })
    };
    let refused = |result: Result<(), ConnectedAccountError>| {
        assert!(
            matches!(&result, Err(ConnectedAccountError::Invalid(text)) if !text.contains("secret")),
            "{result:?}"
        );
    };
    // A mail server would read the second line as a command.
    let wrong = "app-password\nsecret";
    let change = with_password(wrong)?;
    let created =
        create_connected_account_with_limit(&connections, &caller, owner, 5, change, audit).await;
    refused(created.map(|_| ()));
    let change = with_password("app-password-secret")?;
    let (connected_account, _) =
        create_connected_account_with_limit(&connections, &caller, owner, 5, change, audit).await?;
    let change = with_password("app-password-secret")?;
    let same_name =
        create_connected_account_with_limit(&connections, &caller, owner, 5, change, audit).await;
    assert!(
        matches!(&same_name, Err(ConnectedAccountError::Database(ServiceError::Conflict(text))) if text.contains("\"Personal IMAP\" already exists")),
        "{same_name:?}"
    );
    let change = with_password(wrong)?;
    let updated = update_connected_account_tx(
        &connections,
        &caller,
        owner,
        connected_account.id,
        change,
        audit,
    )
    .await;
    refused(updated.map(|_| ()));

    // 3. [M-5] Active-only session count on `disable_user`: seed 1 active + 1 already-expired unrevoked session!
    let dummy_csrf = [7_u8; 32];
    sqlx::query(
        "INSERT INTO mcp.web_sessions (id, token_hash, user_id, identity_issuer, identity_subject, csrf_secret, user_agent, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at, eligibility_checked_at)
         VALUES ($1, $2, $3, $4, 'sub-dave-old', $7, 'e2e', now(), now(), now() + interval '1 hour', now() + interval '1 day', now()),
                ($5, $6, $3, $4, 'sub-dave-old', $7, 'e2e', now() - interval '2 days', now() - interval '2 days', now() - interval '1 hour', now() - interval '1 hour', now() - interval '2 days')",
    )
    .bind(Uuid::now_v7())
    .bind(TokenHash::of("dave-old-active-disable").to_bytes())
    .bind(src_uid.as_uuid())
    .bind(&iss1)
    .bind(Uuid::now_v7())
    .bind(TokenHash::of("dave-old-expired-disable").to_bytes())
    .bind(dummy_csrf.as_slice())
    .execute(&ctx_pool)
    .await?;

    sqlx::query(
        "INSERT INTO mcp.user_invites (token_hash, user_id, expires_at)
         VALUES ($1, $3, now() + interval '1 hour'), ($2, $3, now() - interval '1 hour')",
    )
    .bind(TokenHash::of("dave-old-open-invite").to_bytes())
    .bind(TokenHash::of("dave-old-expired-invite").to_bytes())
    .bind(src_uid.as_uuid())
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

    // An invite that had already expired is not revoked, and not logged as one that was open.
    let revoked: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT token_hash FROM mcp.user_invites WHERE user_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(src_uid.as_uuid())
    .fetch_all(&ctx_pool)
    .await?;
    let logged: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT i.token_hash FROM context.audit_log l
         JOIN mcp.user_invites i ON i.id::text = l.old_data ->> 'invite_id'
         WHERE l.change_reason = 'Revoked when user disabled' AND i.user_id = $1",
    )
    .bind(src_uid.as_uuid())
    .fetch_all(&ctx_pool)
    .await?;
    let open = [TokenHash::of("dave-old-open-invite").to_bytes().to_vec()];
    assert_eq!(
        (revoked.as_slice(), logged.as_slice()),
        (&open[..], &open[..])
    );

    // 4. Ownership orphans & transfer + [M-2] single trigger audit row & idempotent no-op!
    let orphans = ownership_orphans(&ctx_pool).await?;
    assert!(orphans.circles.iter().any(|c| c.circle == "shared_circle"));
    let lost = |report: &OrphansReport| {
        let mut found: Vec<_> = report
            .documents
            .iter()
            .filter(|i| i.space == "shared_circle")
            .map(|i| (i.kind, i.title.clone()))
            .collect();
        found.sort_by_key(|(kind, _)| kind.as_str());
        found
    };
    // What is in the trash needs no new owner.
    assert_eq!(
        lost(&orphans),
        [
            (RecordKind::Document, "Circle Doc".to_owned()),
            (RecordKind::File, "circle.pdf".to_owned()),
        ]
    );

    let inspected = ownership_inspect(&ctx_pool, "dave_old").await?;
    assert_eq!(inspected.owned_circles, ["old_circle", "shared_circle"]);
    let personal: Vec<_> = inspected
        .personal_documents
        .iter()
        .filter(|i| i.kind == RecordKind::File)
        .map(|i| i.id)
        .collect();
    assert_eq!(personal, [src_file_id]);
    let shared: Vec<_> = inspected
        .owned_shared_documents
        .iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(shared.len(), 2);
    assert!(shared.contains(&shared_document_id) && shared.contains(&shared_file_id));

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
    assert_eq!(tc.new_role, AclRole::Owner);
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
    assert_eq!(tc_noop.previous_role, Some(AclRole::Owner));
    let shown = serde_json::to_value(&tc_noop)?;
    assert_eq!(
        (&shown["previous_role"], &shown["new_role"]),
        (&"owner".into(), &"owner".into())
    );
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
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.record_members' AND record_id = $1",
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
    assert_eq!(ti.new_role, AclRole::Owner);
    let document_audit_after_1: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.record_members' AND record_id = $1",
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
    assert_eq!(ti_noop.previous_role, Some(AclRole::Owner));
    let document_audit_after_2: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log WHERE table_name = 'context.record_members' AND record_id = $1",
    )
    .bind(shared_document_id)
    .fetch_one(&ctx_pool)
    .await?;
    assert_eq!(
        document_audit_after_2, document_audit_after_1,
        "[M-2] idempotent ownership transfer-document must emit 0 new audit rows"
    );

    // A file goes to a new owner the same way. Nothing in the trash does.
    let transfer = |document_id| OwnershipTransferDocumentArgs {
        document_id,
        to: "erin".to_string(),
        dry_run: false,
    };
    let file = ownership_transfer_document(&ctx_pool, &transfer(shared_file_id)).await?;
    assert_eq!(
        (file.resource_kind, file.new_role),
        ("file", AclRole::Owner)
    );
    let refused = ownership_transfer_document(&ctx_pool, &transfer(deleted_circle_id)).await;
    assert!(refused.is_err_and(|e| e.to_string().contains("in the trash")));

    let orphans_after = ownership_orphans(&ctx_pool).await?;
    assert!(
        !orphans_after
            .circles
            .iter()
            .any(|c| c.circle == "shared_circle")
    );
    assert!(lost(&orphans_after).is_empty());

    // Re-enable `dave_old` and verify [M-5] on `revoke_user_sessions`.
    enable_user(&ctx_pool, "dave_old").await?;
    sqlx::query(
        "INSERT INTO mcp.web_sessions (id, token_hash, user_id, identity_issuer, identity_subject, csrf_secret, user_agent, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at, eligibility_checked_at)
         VALUES ($1, $2, $3, $4, 'sub-dave-old', $7, 'e2e', now(), now(), now() + interval '1 hour', now() + interval '1 day', now()),
                ($5, $6, $3, $4, 'sub-dave-old', $7, 'e2e', now() - interval '2 days', now() - interval '2 days', now() - interval '1 hour', now() - interval '1 hour', now() - interval '2 days')",
    )
    .bind(Uuid::now_v7())
    .bind(TokenHash::of("dave-old-active-revoke").to_bytes())
    .bind(src_uid.as_uuid())
    .bind(&iss1)
    .bind(Uuid::now_v7())
    .bind(TokenHash::of("dave-old-expired-revoke").to_bytes())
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
        env.config.server.database_key.as_deref(),
        &mock_connectors(),
    )
    .await;
    assert!(
        collision_res.is_err(),
        "expected external_key collision abort"
    );

    // The trash gives the import key free, so the merge can proceed.
    let mut tx = begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", dst_uid).await?;
    sqlx::query("SELECT context.move_to_trash($1, 1, 30)")
        .bind(dst_dup_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    // An assistant of `dave_old` may read a file. The approval must not outlive the account.
    let mut tx = ctx_pool.begin().await?;
    let approved = "a".repeat(64);
    sqlx::query(
        "INSERT INTO context.agents (user_id, agent_id, default_name) VALUES ($1, $2, 'Helper')",
    )
    .bind(src_uid.as_uuid())
    .bind(&approved)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at) VALUES ($1, $2, $3, 'read', 'read', now())",
    )
    .bind(src_uid.as_uuid())
    .bind(&approved)
    .bind(src_file_id)
    .execute(&mut *tx)
    .await?;
    // The others are known by their sign-in. One is limited in every way, and `dave` uses its name already. The other one
    // cannot be identified. The sign-in of `other` was moved to `dave` before, who limited it. That of `back` was at
    // `dave` once, who limited it too. `dave` limits new assistants, so that counts for `open`.
    sqlx::query(
        "INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id, default_name, last_seen, selected_only, level, custom_name, denials)
         SELECT u, context.secret_agent_id(u, jsonb_build_object('issuer', i, 'subject', s, 'client_id', c)), i, s, c, n, now(), l, v,
           CASE WHEN c IN ('limited', 'other') AND l THEN 'Mine' END, CASE WHEN c = 'limited' THEN array_fill(now(), ARRAY[5]) ELSE '{}' END
         FROM (VALUES ($1, $3, 'sub-dave-old', 'limited', 'Claude', true, 'read'), ($1, $3, 'sub-dave-old', 'external-as', NULL, true, 'find'),
           ($1, $4, 'sub-dave-p2', 'other', 'Before', false, 'edit'), ($2, $4, 'sub-dave-p2', 'other', 'Claude', true, 'find'),
           ($1, $3, 'sub-dave-old', 'open', 'Open', false, 'edit'),
           ($1, $3, 'sub-dave-old', 'back', 'Back', false, 'read'), ($2, $3, 'sub-dave-old', 'back', 'Back', true, 'find')) x (u, i, s, c, n, l, v)",
    )
    .bind(src_uid.as_uuid())
    .bind(dst_uid.as_uuid())
    .bind(&iss1)
    .bind(iss2)
    .execute(&mut *tx)
    .await?;
    for limit in [
        "INSERT INTO context.agent_records SELECT user_id, agent_id, $2 FROM context.agents WHERE user_id = $1 AND client_id = 'limited'",
        "INSERT INTO context.agent_circles SELECT user_id, agent_id, 'old_circle' FROM context.agents
         WHERE user_id = $1 AND client_id = 'limited' AND $2::uuid IS NOT NULL",
        "INSERT INTO context.agent_accounts SELECT g.user_id, g.agent_id, c.id, 'deny' FROM context.agents g
         JOIN ingest.connected_accounts c ON c.owner_user_id = g.user_id
         WHERE g.user_id = $1 AND g.client_id = 'limited' AND $2::uuid IS NOT NULL",
        "INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at)
         SELECT user_id, agent_id, $2, 'read', 'read', now() FROM context.agents WHERE user_id = $1 AND client_id = 'limited'",
        "INSERT INTO context.agent_accounts SELECT g.user_id, g.agent_id, c.id, 'allow' FROM context.agents g
         JOIN ingest.connected_accounts c ON c.owner_user_id = g.user_id
         WHERE g.user_id = $1 AND g.client_id = 'open' AND $2::uuid IS NOT NULL",
        "INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login, assistant_access)
         SELECT u.id, 'Own', c.kind, c.config, c.login, 'allow' FROM ingest.connected_accounts c, context.users u
         WHERE c.owner_user_id = $1 AND u.username = 'dave' AND $2::uuid IS NOT NULL",
        "UPDATE context.users SET limit_new_agents = true WHERE username = 'dave' AND $1::uuid IS NOT NULL AND $2::uuid IS NOT NULL",
        // Outside of what `dave` selected for it. The approval ends, and the no to edit it stays.
        "INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, level, granted_at)
         SELECT g.user_id, g.agent_id, $2, 'read', 'read', now() FROM context.agents g JOIN context.users u ON u.id = g.user_id
         WHERE u.username = 'dave' AND g.client_id = 'back' AND $1::uuid IS NOT NULL",
        "INSERT INTO context.record_grants (user_id, agent_id, record_id, asked, denied_at)
         SELECT g.user_id, g.agent_id, $2, 'edit', now() FROM context.agents g JOIN context.users u ON u.id = g.user_id
         WHERE u.username = 'dave' AND g.client_id = 'back' AND $1::uuid IS NOT NULL",
    ] {
        let added = sqlx::query(limit)
            .bind(src_uid.as_uuid())
            .bind(src_file_id)
            .execute(&mut *tx)
            .await?;
        assert_eq!(added.rows_affected(), 1, "{limit}");
    }
    tx.commit().await?;

    // [M-1] Seed 1 active session + 1 expired session + 1 pending invite + 1 expired invite on `dave_old`
    // and verify `merge --dry-run` reports exact live counts WITHOUT mutating DB!
    sqlx::query(
        "INSERT INTO mcp.web_sessions (id, token_hash, user_id, identity_issuer, identity_subject, csrf_secret, user_agent, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at, eligibility_checked_at)
         VALUES ($1, $2, $3, $4, 'sub-dave-old', $7, 'e2e', now(), now(), now() + interval '1 hour', now() + interval '1 day', now()),
                ($5, $6, $3, $4, 'sub-dave-old', $7, 'e2e', now() - interval '2 days', now() - interval '2 days', now() - interval '1 hour', now() - interval '1 hour', now() - interval '2 days')",
    )
    .bind(Uuid::now_v7())
    .bind(TokenHash::of("dave-old-merge-active-sess").to_bytes())
    .bind(src_uid.as_uuid())
    .bind(&iss1)
    .bind(Uuid::now_v7())
    .bind(TokenHash::of("dave-old-merge-expired-sess").to_bytes())
    .bind(dummy_csrf.as_slice())
    .execute(&ctx_pool)
    .await?;
    sqlx::query(
        "INSERT INTO mcp.user_invites (token_hash, user_id, expires_at)
         VALUES ($1, $2, now() + interval '1 hour'),
                ($3, $2, now() - interval '1 hour')",
    )
    .bind(TokenHash::of("dave-old-merge-pending-inv").to_bytes())
    .bind(src_uid.as_uuid())
    .bind(TokenHash::of("dave-old-merge-expired-inv").to_bytes())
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
        env.config.server.database_key.as_deref(),
        &mock_connectors(),
    )
    .await?;
    assert!(dry.dry_run);
    assert_eq!(dry.connected_accounts_reassigned, 1);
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
            "SELECT added_at, joined_at FROM context.record_members d
             JOIN context.circle_members c ON c.user_id = d.user_id AND c.circle = 'old_circle'
             WHERE d.record_id = $1 AND d.user_id = $2",
        )
        .bind(src_document_id)
        .bind(user.as_uuid())
        .fetch_one(&ctx_pool)
        .await?)
    };
    let history_start = started(src_uid).await?;

    // A sign-in can have a later date than its account. The merge must keep it.
    sqlx::query(
        "UPDATE mcp.user_identities SET tokens_valid_after = '2100-01-01Z' WHERE subject = 'sub-dave-old'",
    )
    .execute(&ctx_pool)
    .await?;
    sqlx::query("UPDATE context.users SET tokens_valid_after = '2020-01-01Z' WHERE id = $1")
        .bind(src_uid.as_uuid())
        .execute(&ctx_pool)
        .await?;

    // Real merge succeeds, upgrades roles, preserves AAD decryptability, reparents identities, and retires `dave_old`!
    let merged = merge_users(
        &ctx_pool,
        &UsersMergeArgs {
            from: "dave_old".to_string(),
            into: "dave".to_string(),
            personal_documents: MergePersonalDocumentsPolicy::Move,
            dry_run: false,
        },
        env.config.server.database_key.as_deref(),
        &mock_connectors(),
    )
    .await?;
    assert!(!merged.dry_run);
    let revoked: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT token_hash FROM mcp.user_invites
         WHERE token_hash IN ($1, $2) AND revoked_at IS NOT NULL",
    )
    .bind(TokenHash::of("dave-old-merge-pending-inv").to_bytes())
    .bind(TokenHash::of("dave-old-merge-expired-inv").to_bytes())
    .fetch_all(&ctx_pool)
    .await?;
    assert_eq!(
        revoked,
        [TokenHash::of("dave-old-merge-pending-inv")
            .to_bytes()
            .to_vec()]
    );
    assert_eq!(merged.invites_revoked, 1);
    assert_eq!(merged.connected_accounts_reassigned, 1);
    let moved = list_user_connected_accounts(&connections, &console_caller(dst_uid))
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let moved = moved
        .iter()
        .find(|account| account.id == connected_account.id)
        .context("the moved account")?;
    // The assistants of `dave` may not use it before the person allows it.
    assert_eq!(moved.assistant_access, AccountAccess::Ask);
    let moved_name = moved.name.clone();
    let login: serde_json::Value = open_login(moved, &env.keys)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .read()?;
    assert_eq!(login["password"], "app-password-secret");
    assert_eq!(merged.identities_reparented, 1);
    assert_eq!(merged.web_sessions_revoked, 1);
    assert_eq!(merged.invites_revoked, 1);
    let cutoffs: Vec<(String, Option<bool>)> = sqlx::query_as(
        "SELECT subject, tokens_valid_after = '2100-01-01Z' FROM mcp.user_identities
         WHERE user_id = $1 ORDER BY 1",
    )
    .bind(dst_uid.as_uuid())
    .fetch_all(&ctx_pool)
    .await?;
    assert_eq!(
        cutoffs,
        [
            ("sub-dave-old".to_string(), Some(true)),
            ("sub-dave-p2".to_string(), None),
        ],
        "the later date moves along and the other sign-in keeps its own"
    );
    assert_eq!(
        started(dst_uid).await?,
        history_start,
        "the merged account must keep the access dates, or older versions disappear"
    );

    let approvals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM context.record_grants g WHERE user_id = $1 AND NOT context.grant_ended(g)",
    )
    .bind(src_uid.as_uuid())
    .fetch_one(&ctx_pool)
    .await?;
    assert_eq!(approvals, 0);

    // The assistants keep their limits, under the ID that they have with the new account.
    let assistants: Vec<String> = sqlx::query_scalar(
        "SELECT concat_ws(' ', client_id, default_name, level, CASE WHEN selected_only THEN 'selected' END,
           (SELECT string_agg(r.record_id::text, ',') FROM context.agent_records r WHERE (r.user_id, r.agent_id) = (g.user_id, g.agent_id)),
           (SELECT string_agg(c.circle, ',') FROM context.agent_circles c WHERE (c.user_id, c.agent_id) = (g.user_id, g.agent_id)),
           (SELECT string_agg(c.name || '=' || a.access, ',' ORDER BY c.name = 'Own', c.name) FROM context.agent_accounts a
             JOIN ingest.connected_accounts c ON c.id = a.connected_account_id WHERE (a.user_id, a.agent_id) = (g.user_id, g.agent_id)),
           custom_name, CASE WHEN context.agent_paused_until(g) IS NOT NULL THEN 'paused' END,
           (SELECT string_agg(CASE WHEN p.denied_at IS NULL THEN 'approved' ELSE 'denied' END, ',')
             FROM context.record_grants p WHERE (p.user_id, p.agent_id) = (g.user_id, g.agent_id)),
           (SELECT string_agg(l.action, ',') FROM mcp.auth_audit_log l
             WHERE l.user_id = g.user_id AND l.details ->> 'agent_id' = g.agent_id))
         FROM context.agents g WHERE user_id = $1 AND agent_id = context.secret_agent_id(user_id,
           jsonb_build_object('issuer', issuer, 'subject', subject, 'client_id', client_id)) ORDER BY client_id",
    )
    .bind(dst_uid.as_uuid())
    .fetch_all(&ctx_pool)
    .await?;
    assert_eq!(
        assistants,
        [
            "back Back find selected Own=ask denied approval.end".to_string(),
            "external-as find selected".to_string(),
            format!(
                "limited Claude 2 read selected {src_file_id} old_circle {moved_name}=deny,Own=ask paused"
            ),
            format!("open Open edit selected {moved_name}=allow,Own=ask"),
            "other Claude find selected Mine".to_string(),
        ]
    );
    // A rename takes documents, files and the trash along, like the merge.
    for name in ["dave", "david", "dave"] {
        update_user(
            &ctx_pool,
            &UsersUpdateArgs {
                user: dst_uid.to_string(),
                rename: Some(name.to_string()),
                display_name: None,
            },
        )
        .await?;
        let spaces: Vec<String> =
            sqlx::query_scalar("SELECT space FROM context.records WHERE id = ANY($1)")
                .bind([src_document_id, src_file_id, src_deleted_id, dst_dup_id])
                .fetch_all(&ctx_pool)
                .await?;
        assert_eq!(spaces, [name; 4]);
    }
    // `dave` owns the file now and can restore the other one. The old account sees neither.
    let mut tx = begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", dst_uid).await?;
    let mut trash: Vec<Uuid> = sqlx::query_scalar("SELECT record_id FROM context.my_trash()")
        .fetch_all(&mut *tx)
        .await?;
    trash.sort();
    let mut expected = vec![
        src_deleted_id,
        deleted_circle_id,
        dst_dup_id,
        dst_keyed[2],
        dst_keyed[3],
    ];
    expected.sort();
    assert_eq!(trash, expected);
    sqlx::query("SELECT context.restore_from_trash($1)")
        .bind(src_deleted_id)
        .execute(&mut *tx)
        .await?;
    let access =
        "SELECT array_agg(context.my_record_access(id)::integer) FROM unnest($1::uuid[]) id";
    let files = [src_file_id, src_deleted_id];
    let levels: Vec<i32> = sqlx::query_scalar(access)
        .bind(files)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(levels, [3, 3]);
    tx.commit().await?;
    let mut tx = begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", src_uid).await?;
    let levels: Vec<i32> = sqlx::query_scalar(access)
        .bind(files)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(levels, [0, 0]);
    tx.rollback().await?;
    let keys: Vec<(String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT space || ' ' || key, record_id, user_id FROM context.record_keys
         WHERE current ORDER BY 1",
    )
    .fetch_all(&ctx_pool)
    .await?;
    assert_eq!(
        keys,
        [
            ("dave boat".to_string(), src_keyed[3], dst_uid.as_uuid()),
            ("dave both".to_string(), also_keyed[2], dst_uid.as_uuid()),
            ("dave lease".to_string(), src_keyed[2], dst_uid.as_uuid()),
            ("dave plan".to_string(), dst_keyed[0], dst_uid.as_uuid()),
            ("dave taxes".to_string(), dst_keyed[1], dst_uid.as_uuid()),
            ("dave trip".to_string(), also_keyed[1], dst_uid.as_uuid()),
        ],
        "`dave` keeps `plan` and `taxes`, and gets the other keys of `dave_old`"
    );
    let given_up: i64 =
        sqlx::query_scalar("SELECT count(*) FROM context.record_keys WHERE record_id = ANY($1)")
            .bind(&dst_keyed[2..])
            .fetch_one(&ctx_pool)
            .await?;
    assert_eq!(given_up, 0, "what is in the trash keeps no key");

    let circle_still_linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM context.record_circles WHERE record_id = $1 AND circle = 'shared_circle')",
    )
    .bind(shared_document_id)
    .fetch_one(&ctx_pool)
    .await?;
    assert!(circle_still_linked);

    let (_, _, post_ids) = list_user_identities(&ctx_pool, "dave").await?;
    assert_eq!(post_ids.len(), 2);
    // Its sign-ins and its things belong to `dave` now, and nothing may go to it any more.
    let to_circle = OwnershipTransferCircleArgs {
        circle: "shared_circle".to_owned(),
        to: "dave_old".to_owned(),
        dry_run: false,
    };
    let to_document = OwnershipTransferDocumentArgs {
        document_id: shared_document_id,
        to: "dave_old".to_owned(),
        dry_run: false,
    };
    let invite = UsersInviteArgs {
        user: "dave_old".to_owned(),
        provider: None,
        email: None,
        circles: vec![],
        ttl_hours: 72,
        public_base_url: Some(env.base_url.clone()),
    };
    let link = UsersLinkArgs {
        user: "dave_old".to_owned(),
        issuer: iss2.to_owned(),
        sub: "sub-dave-old-again".to_owned(),
        email: String::new(),
        email_verified: false,
    };
    let refused = [
        enable_user(&ctx_pool, "dave_old").await.err(),
        disable_user(&ctx_pool, "dave_old").await.err(),
        revoke_user_sessions(&ctx_pool, Some("dave_old"))
            .await
            .err(),
        create_user_invite(&ctx_pool, &invite).await.err(),
        link_user_identity(&ctx_pool, &link).await.err(),
        ownership_transfer_circle(&ctx_pool, &to_circle).await.err(),
        ownership_transfer_document(&ctx_pool, &to_document)
            .await
            .err(),
    ]
    .map(|err| err.map(|err| err.to_string()).unwrap_or_default());
    assert!(
        refused
            .iter()
            .all(|message| message.contains(&format!("merged into {dst_uid}"))),
        "{refused:?}"
    );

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

    // An invite made while the account is being disabled must not survive.
    let mut disabling = ctx_pool.begin().await?;
    sqlx::query("UPDATE context.users SET enabled = FALSE WHERE id = $1")
        .bind(dst_uid.as_uuid())
        .execute(&mut *disabling)
        .await?;
    let invite_args = UsersInviteArgs {
        user: "dave".to_string(),
        provider: None,
        email: None,
        circles: vec![],
        ttl_hours: 72,
        public_base_url: Some(env.base_url.clone()),
    };
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *disabling)
        .await?;
    let disable_when_the_invite_waits = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(blocker)
        .fetch_one(&ctx_pool)
        .await?
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // It counts the open invites next, so no other command may add one before it ends.
        let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(7103)")
            .fetch_one(&ctx_pool)
            .await?;
        assert!(!free);
        anyhow::Ok(disabling.commit().await?)
    };
    let (invite, committed) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::join!(
            create_user_invite(&ctx_pool, &invite_args),
            disable_when_the_invite_waits
        )
    })
    .await
    .context("the invite did not wait for the change of the account")?;
    committed?;
    let message = invite.err().map(|err| err.to_string()).unwrap_or_default();
    assert!(message.contains("disabled user"), "{message:?}");

    ctx_pool.close().await;
    Ok(())
}
