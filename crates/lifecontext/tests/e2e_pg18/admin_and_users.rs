use std::io::Write as _;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::body::{Body, to_bytes};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::{StatusCode, header};
use lifecontext::files::LocalFsBlobStore;
use lifecontext::oauth::hash_token;
use lifecontext::sources::{
    EndpointBinding, ImapCredentials, ImapTlsMode, PaperlessCredentials, PaperlessEndpointBinding,
    SourceCipher, SourcesState,
};
use lifecontext::types::BlobStore;
use lifecontext::validated::UserId;
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::Executor;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;
use uuid::Uuid;

use super::harness::{
    E2eEnv, ROLE_BOOTSTRAP_LOCK, ROLES_SQL, TEST_OIDC_ISSUER, drop_ephemeral_db,
    ensure_context_role, extract_html_input_value, extract_location_url, extract_query_params,
    extract_set_cookie_pair, header_str, json_arr, json_str, json_uuid, replace_db_and_creds,
    test_admin_url,
};
use super::mocks::ed25519_pkcs8_pem;

pub(crate) async fn run_bootstrap_admin_and_migrator_e2e() -> Result<()> {
    let Some(admin_url) = test_admin_url("e2e_bootstrap_admin") else {
        return Ok(());
    };

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let suffix = &Uuid::now_v7().simple().to_string()[22..];
    let db_name = format!("lifecontext_boot_{suffix}");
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
        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            eph_admin.execute(ROLES_SQL).await?;
        }
        eph_admin.close().await;

        let ctx_url = replace_db_and_creds(&admin_url, Some("context"), Some("context"), &db_name)?;
        let ctx_pool = lifecontext::connect(&ctx_url).await?;
        lifecontext::cmd_migrate(&ctx_pool).await?;

        // Upgraded-DB guard
        sqlx::query(
            "INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
             VALUES ('legacy_existing', 'Legacy User', TRUE, FALSE, TRUE)",
        )
        .execute(&ctx_pool)
        .await?;

        let bootstrap_args = |username: &str,
                              display_name: &str,
                              public_base_url: Option<&str>,
                              force_invite: bool| {
            lifecontext::BootstrapArgs {
                database_url: None,
                username: username.to_string(),
                display_name: display_name.to_string(),
                vault: true,
                ttl_minutes: 15,
                public_base_url: public_base_url.map(str::to_string),
                force_invite,
            }
        };

        let upgrade_err = lifecontext::bootstrap_admin(
            &ctx_pool,
            &bootstrap_args("legacy_existing", "Legacy User", None, false),
        )
        .await
        .err()
        .context("expected bootstrap to fail cleanly for existing non-admin user")?;
        assert!(
            upgrade_err
                .to_string()
                .contains("users update legacy_existing --admin true"),
            "unexpected upgrade bootstrap error: {upgrade_err}"
        );

        // Happy-path Day-1 admin bootstrap
        let inv1 = lifecontext::bootstrap_admin(
            &ctx_pool,
            &bootstrap_args("founder", "Founder Admin", None, false),
        )
        .await?;
        assert!(inv1.invite_url.starts_with("/invite/"));

        // Second bootstrap without `--force-invite` MUST fail
        assert!(
            lifecontext::bootstrap_admin(&ctx_pool, &bootstrap_args("founder", "", None, false))
                .await
                .is_err()
        );

        // `--force-invite` succeeds while founder has 0 linked identities
        let inv2 = lifecontext::bootstrap_admin(
            &ctx_pool,
            &bootstrap_args("founder", "", Some("https://ctx.example.com"), true),
        )
        .await?;
        assert!(
            inv2.invite_url
                .starts_with("https://ctx.example.com/invite/")
        );

        // Redeem invite -> founder now has 1 linked identity, so `--force-invite` MUST fail
        let h2 = hash_token(&inv2.token);
        let redeemed: (String, String, bool, bool) = sqlx::query_as(
            "SELECT username, display_name, can_access_vault, is_admin
             FROM mcp.redeem_invite($1, $2, 'sub-founder', 'founder@example.com')",
        )
        .bind(h2.as_slice())
        .bind(TEST_OIDC_ISSUER)
        .fetch_one(&ctx_pool)
        .await?;
        assert_eq!(redeemed.0, "founder");
        assert!(redeemed.2);
        assert!(redeemed.3);

        assert!(
            lifecontext::bootstrap_admin(&ctx_pool, &bootstrap_args("founder", "", None, true))
                .await
                .is_err(),
            "--force-invite must refuse once admin already has a linked identity"
        );

        ctx_pool.close().await;
        Ok(())
    }
    .await;

    drop_ephemeral_db(&admin_pool, &db_name).await;
    admin_pool.close().await;
    res
}

pub(crate) async fn run_flow_16_sql_users_and_cli(env: &E2eEnv) -> Result<()> {
    let alice_jwt = env.alice_jwt()?;
    let bob_jwt = env.bob_jwt()?;
    let kid_jwt = env.kid_jwt()?;

    let context_pool = lifecontext::connect(&env.context_url).await?;
    let proxy_pool = lifecontext::connect(&env.proxy_url).await?;

    // 1. Offline owner CLI helpers MUST reject `lifecontext_mcp` proxy connections
    assert!(
        lifecontext::list_users(&proxy_pool).await.is_err(),
        "users CLI must refuse to run as lifecontext_mcp"
    );
    assert!(
        lifecontext::revoke_user_sessions(&proxy_pool, Some(&env.bob_role))
            .await
            .is_err(),
        "revoke_user_sessions owner helper must refuse lifecontext_mcp"
    );
    proxy_pool.close().await;

    // 2. `users list` returns the 3 seeded users with identity counts
    let listed = lifecontext::list_users(&context_pool).await?;
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|u| u.identity_count == 1));

    // 3. `bootstrap` refuses when an enabled admin (`alice`) already exists
    assert!(
        lifecontext::bootstrap_admin(
            &context_pool,
            &lifecontext::BootstrapArgs {
                database_url: None,
                username: "second_admin".to_string(),
                display_name: "Second".to_string(),
                vault: true,
                ttl_minutes: 15,
                public_base_url: Some("https://ctx.example.com".to_string()),
                force_invite: false,
            },
        )
        .await
        .is_err(),
        "bootstrap_admin must refuse when an enabled admin already exists"
    );

    // 4. Last-admin protection in CLI `users update` and `users disable`
    assert!(
        lifecontext::update_user(
            &context_pool,
            &lifecontext::UsersUpdateArgs {
                username: env.alice_role.clone(),
                rename: None,
                display_name: None,
                vault: None,
                admin: Some(false),
            },
        )
        .await
        .is_err(),
        "cannot demote the last enabled admin via CLI"
    );
    assert!(
        lifecontext::disable_user(&context_pool, &env.alice_role)
            .await
            .is_err(),
        "cannot disable the last enabled admin via CLI"
    );

    // 5. `users add` + `users invite` + `mcp.redeem_invite` + `bind_legacy_issuer`
    let guest_user = format!("guest_{}", &Uuid::now_v7().simple().to_string()[24..]);
    lifecontext::add_user(
        &context_pool,
        &lifecontext::UsersAddArgs {
            username: guest_user.clone(),
            display_name: "Guest User".to_string(),
            vault: false,
            admin: false,
            oidc_issuer: None,
            oidc_sub: None,
        },
    )
    .await?;

    let inv = lifecontext::create_user_invite(
        &context_pool,
        &lifecontext::UsersInviteArgs {
            username: guest_user.clone(),
            circles: vec!["family".to_string()],
            ttl_hours: 24,
            public_base_url: Some("https://ctx.example.com".to_string()),
        },
    )
    .await?;
    assert!(
        inv.invite_url
            .starts_with("https://ctx.example.com/invite/"),
        "unexpected invite URL format: {}",
        inv.invite_url
    );

    let inv_hash = hash_token(&inv.token);
    let redeemed: (Uuid, String, String, bool, bool) = sqlx::query_as(
        "SELECT user_id, username, display_name, can_access_vault, is_admin
         FROM mcp.redeem_invite($1, $2, 'rauthy-sub-guest', 'guest@example.com')",
    )
    .bind(inv_hash.as_slice())
    .bind(TEST_OIDC_ISSUER)
    .fetch_one(env.pools.main_pool())
    .await?;
    let guest_user_id = UserId::from_non_nil(redeemed.0)?;
    assert_eq!(guest_user_id, inv.user_id);
    assert_eq!(redeemed.1, guest_user);
    assert_eq!(redeemed.2, "Guest User");
    assert!(!redeemed.3);
    assert!(!redeemed.4);

    assert!(
        sqlx::query("SELECT * FROM mcp.redeem_invite($1, $2, 'rauthy-sub-guest-2', '')")
            .bind(inv_hash.as_slice())
            .bind(TEST_OIDC_ISSUER)
            .fetch_one(env.pools.main_pool())
            .await
            .is_err(),
        "redeemed invite must not be reusable"
    );

    sqlx::query(
        "INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
         VALUES ('__legacy__', 'legacy-sub-guest', $1, '')",
    )
    .bind(guest_user_id.as_uuid())
    .execute(&context_pool)
    .await?;
    assert_eq!(env.pools.bind_legacy_issuer(TEST_OIDC_ISSUER).await?, 1);
    assert_eq!(env.pools.bind_legacy_issuer(TEST_OIDC_ISSUER).await?, 0);

    // 6. Dynamic vault capability isolation via CLI `users update`
    assert_eq!(
        env.tool_ok(&kid_jwt, "orient", json!({})).await?["can_access_vault"],
        false
    );
    for expected_vault in [true, false] {
        lifecontext::update_user(
            &context_pool,
            &lifecontext::UsersUpdateArgs {
                username: env.kid_role.clone(),
                rename: None,
                display_name: None,
                vault: Some(expected_vault),
                admin: None,
            },
        )
        .await?;
        assert_eq!(
            env.tool_ok(&kid_jwt, "orient", json!({})).await?["can_access_vault"],
            expected_vault
        );
    }

    // 7. `tokens_valid_after` persistent session invalidation via `revoke_user_sessions`
    let bob_web = env.web_client(env.web_cookie(env.bob_id, "rauthy-sub-bob")?, "");
    assert_eq!(bob_web.get_json("/api/me").await?["authenticated"], true);

    let bob_rt = "e2e-flow16-bob-refresh-token-value-1234567890";
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-bob', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days')",
    )
    .bind(hash_token(bob_rt).as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.bob_id.as_uuid())
    .execute(&context_pool)
    .await?;

    let rev = lifecontext::revoke_user_sessions(&context_pool, Some(&env.bob_role)).await?;
    assert_eq!(rev.users_updated, 1);
    assert!(rev.refresh_tokens_revoked >= 1);

    assert_eq!(
        env.mcp_raw(
            &bob_jwt,
            "tools/call",
            json!({ "name": "orient", "arguments": {} }),
        )
        .await?
        .status(),
        StatusCode::UNAUTHORIZED,
        "existing Bearer JWT must be invalidated immediately by tokens_valid_after"
    );
    assert_eq!(
        bob_web.get_json("/api/me").await?["authenticated"],
        false,
        "existing web session cookie must be invalidated immediately by tokens_valid_after"
    );
    assert_eq!(
        env.post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", bob_rt),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?
        .status(),
        StatusCode::BAD_REQUEST
    );

    // Same-second re-revocation MUST invalidate a fresh token minted with `clamped_iat`
    let bob_cutoff_1 = env
        .pools
        .lookup_user_by_username(&env.bob_role)
        .await?
        .and_then(|u| u.tokens_valid_after);
    let (bob_web_tok_2, _) = env.oauth.mint_web_session_token_with_cutoff(
        env.bob_id,
        TEST_OIDC_ISSUER,
        "rauthy-sub-bob",
        bob_cutoff_1,
    )?;
    let bob_web_2 = env.web_client(format!("lc_session={bob_web_tok_2}"), "");
    assert_eq!(
        bob_web_2.get_json("/api/me").await?["authenticated"],
        true,
        "clamped_iat session minted after revoke #1 must be accepted"
    );

    let _ = lifecontext::revoke_user_sessions(&context_pool, Some(&env.bob_role)).await?;
    assert_eq!(
        bob_web_2.get_json("/api/me").await?["authenticated"],
        false,
        "same-second re-revocation must invalidate clamped_iat session token"
    );

    // Alice's sessions remain unaffected
    assert_eq!(
        env.tool_ok(&alice_jwt, "orient", json!({})).await?["db_user"],
        env.alice_role
    );

    // Disable & re-enable guest user
    let _ = lifecontext::disable_user(&context_pool, &guest_user).await?;
    assert!(!env.pools.is_user_enabled(&guest_user).await?);
    lifecontext::enable_user(&context_pool, &guest_user).await?;
    assert!(env.pools.is_user_enabled(&guest_user).await?);

    context_pool.close().await;
    Ok(())
}

pub(crate) async fn run_console_admin_e2e(env: &E2eEnv) -> Result<()> {
    // 1. Signed-out /api/me exposes oidc_display_name
    let signed_out_me = env.get_json("/api/me").await?;
    assert_eq!(signed_out_me["authenticated"], false);
    assert_eq!(signed_out_me["oidc_display_name"], "SSO");

    // 2. Signed-in /api/me and /api/auth fields for admin Alice and non-admin Bob
    let (alice, alice_me) = env.web_session(env.alice_id, "rauthy-sub-alice").await?;
    assert_eq!(alice_me["user"], env.alice_role);
    assert_eq!(alice_me["display_name"], "Alice");
    assert_eq!(alice_me["is_admin"], true);
    assert_eq!(alice_me["can_access_vault"], true);
    assert_eq!(alice_me["admin_ui_enabled"], true);
    assert_eq!(alice_me["oidc_display_name"], "SSO");

    let alice_auth = alice.get_json("/api/auth").await?;
    assert_eq!(alice_auth["oidc_subject"], "rauthy-sub-alice");
    assert_eq!(alice_auth["oidc_issuer"], TEST_OIDC_ISSUER);

    let (bob, bob_me) = env.web_session(env.bob_id, "rauthy-sub-bob").await?;
    assert_eq!(bob_me["is_admin"], false);
    assert_eq!(bob_me["can_access_vault"], true);
    assert_eq!(bob_me["admin_ui_enabled"], true);

    // 3. Non-admin (Bob) gets 403 admin_access_required on EVERY /api/admin/* endpoint
    let fake_invite_id = Uuid::now_v7();
    for (method, path, body) in [
        (Method::GET, "/api/admin/users".to_string(), None),
        (
            Method::POST,
            "/api/admin/users".to_string(),
            Some(json!({ "username": "unauth_user" })),
        ),
        (
            Method::PATCH,
            format!("/api/admin/users/{}", env.bob_role),
            Some(json!({ "display_name": "Hacked" })),
        ),
        (
            Method::POST,
            format!("/api/admin/users/{}/revoke-sessions", env.bob_role),
            Some(json!({})),
        ),
        (
            Method::POST,
            format!("/api/admin/users/{}/invites", env.bob_role),
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/admin/invites".to_string(),
            Some(json!({ "username": env.bob_role })),
        ),
        (
            Method::DELETE,
            format!("/api/admin/invites/{fake_invite_id}"),
            None,
        ),
        (
            Method::DELETE,
            format!("/api/admin/users/{}/identities", env.bob_role),
            Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": "rauthy-sub-bob" })),
        ),
    ] {
        bob.expect_err(
            method,
            &path,
            body,
            StatusCode::FORBIDDEN,
            "admin_access_required",
        )
        .await?;
    }

    // 4. CSRF guard on admin mutation
    assert_eq!(
        env.sources_api(
            Method::POST,
            "/api/admin/users",
            Some(&alice.cookie),
            Some("wrong-csrf"),
            Some(json!({ "username": "csrf_blocked" })),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );

    // 5. Admin GET /api/admin/users returns seeded users + owned_circles and NEVER leaks token_hash
    let list_text = alice
        .get_status("/api/admin/users", StatusCode::OK)
        .await?
        .text()
        .await?;
    assert!(
        !list_text.contains("token_hash"),
        "GET /api/admin/users must never expose token_hash"
    );
    let list_json: Value = serde_json::from_str(&list_text)?;
    assert_eq!(list_json["owned_circles"], json!(["family"]));
    assert!(
        json_arr(&list_json, "users")?
            .iter()
            .any(|u| u["username"] == env.alice_role && u["is_admin"] == true)
    );

    // 6. Admin POST /api/admin/users creates `charlie` + one-time invite with starter circle `family`
    let charlie_username = format!("charlie_{}", &Uuid::now_v7().simple().to_string()[24..]);
    let created_json = alice
        .post_json(
            "/api/admin/users",
            json!({
                "username": charlie_username,
                "display_name": "Charlie Guest",
                "can_access_vault": false,
                "is_admin": false,
                "create_invite": true,
                "starter_circles": ["family"],
                "ttl_hours": 24
            }),
            StatusCode::CREATED,
        )
        .await?;
    let charlie_user_id = UserId::parse(json_str(&created_json["user"], "user_id")?)?;
    assert_eq!(created_json["user"]["username"], charlie_username);
    assert_eq!(created_json["user"]["display_name"], "Charlie Guest");
    assert_eq!(created_json["user"]["can_access_vault"], false);
    assert_eq!(created_json["user"]["is_admin"], false);
    assert_eq!(created_json["user"]["enabled"], true);
    assert_eq!(json_arr(&created_json["user"], "active_invites")?.len(), 1);
    let charlie_invite_url = json_str(&created_json["invite"], "invite_url")?.to_string();
    assert!(
        charlie_invite_url.starts_with(&env.url("/invite/")),
        "unexpected invite_url: {charlie_invite_url}"
    );

    // 7. Starter circle ownership boundary (Iron Admin Rule 4)
    bob.post_status(
        "/api/circles",
        json!({ "name": "bob_only", "description": "Bob private circle" }),
        StatusCode::CREATED,
    )
    .await?;
    alice
        .expect_err(
            Method::POST,
            &format!("/api/admin/users/{charlie_username}/invites"),
            Some(json!({ "starter_circles": ["bob_only"], "ttl_hours": 1 })),
            StatusCode::FORBIDDEN,
            "owner_access_required",
        )
        .await?;

    // 8. Create extra invite, revoke, verify 404 on GET and second DELETE
    let extra_inv_json = alice
        .post_json(
            "/api/admin/invites",
            json!({ "username": charlie_username, "ttl_hours": 1 }),
            StatusCode::CREATED,
        )
        .await?;
    let extra_inv_id = json_str(&extra_inv_json["invite"], "id")?.to_string();
    let extra_inv_url = json_str(&extra_inv_json["invite"], "invite_url")?.to_string();

    assert_eq!(
        alice
            .delete_json(
                &format!("/api/admin/invites/{extra_inv_id}"),
                None,
                StatusCode::OK,
            )
            .await?["revoked"],
        true
    );
    assert_eq!(
        env.http.get(&extra_inv_url).send().await?.status(),
        StatusCode::NOT_FOUND
    );
    alice
        .delete_status(
            &format!("/api/admin/invites/{extra_inv_id}"),
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;

    // 9. Redeem Charlie's first invite through full /invite/<tok> -> /invite/accept -> /oauth/callback
    let charlie_raw_tok = charlie_invite_url
        .rsplit('/')
        .next()
        .context("token segment")?
        .to_string();
    let get_inv = env.http.get(&charlie_invite_url).send().await?;
    assert_eq!(get_inv.status(), StatusCode::OK);
    let inv_csrf_cookie = extract_set_cookie_pair(&get_inv, "lc_invite_csrf")?;
    let inv_csrf_val = extract_html_input_value(&get_inv.text().await?, "invite_csrf")?;

    let charlie_sub = format!("oidc-sub-{charlie_username}");
    env.rauthy
        .set_identity(&charlie_sub, "charlie@example.com", false)
        .await;
    let accept_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &charlie_raw_tok)
        .append_pair("invite_csrf", &inv_csrf_val)
        .finish();
    let accept_resp = env
        .http
        .post(env.url("/invite/accept"))
        .header(header::COOKIE, &inv_csrf_cookie)
        .header(header::ORIGIN, &env.base_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_body)
        .send()
        .await?;
    assert_eq!(accept_resp.status(), StatusCode::SEE_OTHER);
    let web_login_cookie = extract_set_cookie_pair(&accept_resp, "lc_web_login")?;
    let qp = extract_query_params(&extract_location_url(&accept_resp)?);
    *env.rauthy.captured_nonce.lock().await = qp["nonce"].clone();

    let cb = env
        .http
        .get(env.url(&format!(
            "/oauth/callback?code=charlie-invite-code&state={}",
            qp["state"]
        )))
        .header(header::COOKIE, &web_login_cookie)
        .send()
        .await?;
    assert_eq!(cb.status(), StatusCode::SEE_OTHER);
    let charlie = env.web_client(extract_set_cookie_pair(&cb, "lc_session")?, "");

    let charlie_me_before = charlie.get_json("/api/me").await?;
    assert_eq!(charlie_me_before["authenticated"], true);
    assert_eq!(charlie_me_before["user"], charlie_username);
    assert_eq!(charlie_me_before["can_access_vault"], false);

    // 10. Instant can_access_vault toggle + display_name update
    let toggled_json = alice
        .patch_json(
            &format!("/api/admin/users/{charlie_username}"),
            json!({ "can_access_vault": true, "display_name": "Charlie Vault" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(toggled_json["user"]["can_access_vault"], true);
    assert_eq!(toggled_json["user"]["display_name"], "Charlie Vault");

    let charlie_me_after = charlie.get_json("/api/me").await?;
    assert_eq!(charlie_me_after["can_access_vault"], true);
    assert_eq!(charlie_me_after["display_name"], "Charlie Vault");

    // 11. Iron Admin Rules
    alice
        .expect_err(
            Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_role),
            Some(json!({ "is_admin": false })),
            StatusCode::CONFLICT,
            "last_admin_protected",
        )
        .await?;
    alice
        .expect_err(
            Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_role),
            Some(json!({ "enabled": false })),
            StatusCode::CONFLICT,
            "last_admin_protected",
        )
        .await?;

    // Promote Bob to co-admin -> Bob CANNOT demote/disable/unlink Alice
    alice
        .patch_status(
            &format!("/api/admin/users/{}", env.bob_role),
            json!({ "is_admin": true }),
            StatusCode::OK,
        )
        .await?;

    bob.expect_err(
        Method::PATCH,
        &format!("/api/admin/users/{}", env.alice_role),
        Some(json!({ "is_admin": false })),
        StatusCode::FORBIDDEN,
        "cannot_modify_co_admin",
    )
    .await?;
    bob.expect_err(
        Method::PATCH,
        &format!("/api/admin/users/{}", env.alice_role),
        Some(json!({ "enabled": false })),
        StatusCode::FORBIDDEN,
        "cannot_modify_co_admin",
    )
    .await?;
    bob.expect_err(
        Method::DELETE,
        &format!("/api/admin/users/{}/identities", env.alice_role),
        Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": "rauthy-sub-alice" })),
        StatusCode::FORBIDDEN,
        "cannot_modify_co_admin",
    )
    .await?;

    // Valid self-demotion by Bob
    assert_eq!(
        bob.patch_json(
            &format!("/api/admin/users/{}", env.bob_role),
            json!({ "is_admin": false }),
            StatusCode::OK,
        )
        .await?["user"]["is_admin"],
        false
    );
    bob.get_status("/api/admin/users", StatusCode::FORBIDDEN)
        .await?;

    // 12. Admin revoke-sessions invalidates Charlie's active MCP JWT + web session + refresh tokens
    let charlie_jwt = env.mint_jwt(charlie_user_id, &charlie_sub)?;
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days')",
    )
    .bind(hash_token("charlie-admin-revoke-rt").as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(&charlie_sub)
    .bind(charlie_user_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    env.tool_ok(&charlie_jwt, "orient", json!({})).await?;

    let revoke_body = alice
        .post_json(
            &format!("/api/admin/users/{charlie_username}/revoke-sessions"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(revoke_body["revoked_refresh_tokens"], 1);
    assert!(
        revoke_body["tokens_valid_after"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    assert_eq!(
        charlie.get_json("/api/me").await?["authenticated"],
        false,
        "revoke-sessions must immediately invalidate active web session"
    );
    assert_eq!(
        env.mcp_raw(
            &charlie_jwt,
            "tools/call",
            json!({ "name": "orient", "arguments": {} }),
        )
        .await?
        .status(),
        StatusCode::UNAUTHORIZED,
        "revoke-sessions must immediately invalidate active MCP Bearer JWT"
    );

    // 13. Disable & re-enable Charlie
    assert_eq!(
        alice
            .patch_json(
                &format!("/api/admin/users/{charlie_username}"),
                json!({ "enabled": false }),
                StatusCode::OK,
            )
            .await?["user"]["enabled"],
        false
    );
    alice
        .expect_err(
            Method::POST,
            &format!("/api/admin/users/{charlie_username}/invites"),
            Some(json!({})),
            StatusCode::FORBIDDEN,
            "user_disabled",
        )
        .await?;
    assert_eq!(
        alice
            .patch_json(
                &format!("/api/admin/users/{charlie_username}"),
                json!({ "enabled": true }),
                StatusCode::OK,
            )
            .await?["user"]["enabled"],
        true
    );

    // 14. Unlink Charlie's OIDC identity
    let unlink_path = format!("/api/admin/users/{charlie_username}/identities");
    assert_eq!(
        alice
            .delete_json(
                &unlink_path,
                Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": charlie_sub })),
                StatusCode::OK,
            )
            .await?["unlinked"],
        true
    );
    alice
        .delete_status(
            &unlink_path,
            Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": charlie_sub })),
            StatusCode::NOT_FOUND,
        )
        .await?;

    // 15. [admin] web_ui_enabled = false escape hatch
    let mut disabled_admin_cfg = (*env.config).clone();
    disabled_admin_cfg.admin.web_ui_enabled = false;
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(env.blob_dir.clone())?);
    let disabled_admin_cfg = Arc::new(disabled_admin_cfg);
    let disabled_sem = Arc::new(tokio::sync::Semaphore::new(4));
    let disabled_admin_app = lifecontext_console::router(Arc::new(SourcesState {
        config: disabled_admin_cfg.clone(),
        pools: env.pools.clone(),
        oauth: env.oauth.clone(),
        sync: None,
        drafts: None,
        blobs,
        transfer_semaphore: disabled_sem.clone(),
        multipart: Arc::new(lifecontext::files::MultipartUploadService::new(
            disabled_admin_cfg,
            env.pools.clone(),
            None,
            disabled_sem,
        )),
    }));

    let disabled_me = disabled_admin_app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/me")
                .header(header::COOKIE, &alice.cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(disabled_me.status(), StatusCode::OK);
    let disabled_me_json: Value =
        serde_json::from_slice(&to_bytes(disabled_me.into_body(), 16384).await?)?;
    assert_eq!(disabled_me_json["is_admin"], true);
    assert_eq!(disabled_me_json["admin_ui_enabled"], false);

    let disabled_users = disabled_admin_app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/admin/users")
                .header(header::COOKIE, &alice.cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(disabled_users.status(), StatusCode::NOT_FOUND);

    Ok(())
}

pub(crate) async fn run_user_rename_e2e(env: &E2eEnv) -> Result<()> {
    // 1. Mint active MCP JWTs & Web Session BEFORE rename
    let alice_jwt = env.alice_jwt()?;
    let bob_jwt = env.bob_jwt()?;
    let (alice, alice_me_before) = env.web_session(env.alice_id, "rauthy-sub-alice").await?;
    assert_eq!(alice_me_before["user_id"], env.alice_id.to_string());
    assert_eq!(alice_me_before["user"], env.alice_role);

    // 2. Alice creates personal item with vault secret and shares with Bob
    let created_item = env
        .tool_ok(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_role,
                "title": "Alice Personal Passport",
                "body": "Personal document that must follow Alice's renamed personal space.",
                "tags": ["passport"],
                "reason": "Seed personal item before rename"
            }),
        )
        .await?;
    let item_id = json_str(&created_item, "id")?.to_string();

    env.tool_ok(
        &alice_jwt,
        "set_secret",
        json!({
            "id": item_id,
            "secret": { "passport_number": "PASS-RENAME-998877" },
            "reason": "Attach secret before rename"
        }),
    )
    .await?;
    env.tool_ok(
        &alice_jwt,
        "manage_item_access",
        json!({
            "id": item_id,
            "action": "add_member",
            "member": env.bob_role,
            "role": "read",
            "confirm_share_secret": true,
            "reason": "Share item with Bob before rename"
        }),
    )
    .await?;

    // 3. Create UUID-aad_owner IMAP, legacy IMAP, legacy Paperless, pre-rename refresh token, and file caps
    let new_src_json = alice
        .post_json(
            "/api/sources",
            json!({
                "name": "UUID AAD Mail",
                "host": "imap.example.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "super-secret-app-pw",
                "folders": ["INBOX"],
                "default_tags": ["email"],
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

    let pre_rename_rt = "e2e-rename-refresh-token-value-0123456789abcdef";
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-alice', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days')",
    )
    .bind(hash_token(pre_rename_rt).as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.alice_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let pre_rename_file_bytes = b"%PDF-1.4\n%Pre-rename capability bytes\n%%EOF\n";
    let uploaded_pre = env
        .tool_ok(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": item_id,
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
                "item_id": item_id,
                "description": "Uploaded via pre-rename link",
                "reason": "Mint upload cap before rename"
            }),
        )
        .await?;
    let pre_raw_upload_url = json_str(&pre_upload_link, "raw_upload_url")?.to_string();

    let alice_auth_before = alice.get_json("/api/auth").await?;
    assert!(
        !json_arr(&alice_auth_before, "audit_log")?.is_empty(),
        "Alice must have >=1 ingest.audit_log row before rename"
    );

    // 4. Rename Alice via PATCH /api/admin/users/{user_id}
    let alice_renamed = format!("{}_new", env.alice_role);
    let rename_json = alice
        .patch_json(
            &format!("/api/admin/users/{}", env.alice_id),
            json!({ "new_username": alice_renamed, "reason": "E2E user rename test" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(rename_json["user"]["user_id"], env.alice_id.to_string());
    assert_eq!(rename_json["user"]["username"], alice_renamed);

    // 5. Pre-rename Web Session remains valid, preserves audit_log, decrypts ALL 3 sources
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

    let alice_auth_after = alice.get_json("/api/auth").await?;
    assert_eq!(alice_auth_after["user"], alice_renamed);
    assert!(
        !json_arr(&alice_auth_after, "audit_log")?.is_empty(),
        "renamed user must retain pre-rename ingest.audit_log history via owner_user_id"
    );

    // 5b. Pre-rename OAuth refresh token rotates cleanly after rename
    let rt_rotate_resp = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", pre_rename_rt),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(rt_rotate_resp.status(), StatusCode::OK);
    let rt_rotate_json: Value = rt_rotate_resp.json().await?;
    let rotated_jwt = json_str(&rt_rotate_json, "access_token")?;
    assert_eq!(
        env.tool_ok(rotated_jwt, "orient", json!({})).await?["db_user"],
        alice_renamed
    );

    // 5c. Pre-rename file capability URLs work after rename
    let dl_post = env
        .http
        .post(&pre_download_url)
        .header(header::ORIGIN, &env.base_url)
        .send()
        .await?;
    assert_eq!(
        dl_post.status(),
        StatusCode::SEE_OTHER,
        "pre-rename POST /f/<tok> must succeed after user rename"
    );
    let raw_dl_loc = header_str(&dl_post, &header::LOCATION)?.to_string();
    let dl_cookie = extract_set_cookie_pair(&dl_post, "lc_dl")?;
    let dl_after = env
        .http
        .get(env.url(&raw_dl_loc))
        .header(header::COOKIE, &dl_cookie)
        .send()
        .await?;
    assert_eq!(
        dl_after.status(),
        StatusCode::OK,
        "pre-rename GET /f/<tok>/raw download capability must succeed after user rename"
    );
    assert_eq!(dl_after.bytes().await?.as_ref(), pre_rename_file_bytes);

    let up_after = env
        .http
        .put(&pre_raw_upload_url)
        .header(header::CONTENT_TYPE, "application/pdf")
        .header("x-filename", "after-rename.pdf")
        .body(b"%PDF-1.4\n%Uploaded after rename\n%%EOF\n".as_slice())
        .send()
        .await?;
    assert_eq!(
        up_after.status(),
        StatusCode::CREATED,
        "pre-rename /u/<tok>/raw upload capability must succeed after user rename"
    );

    // 6. Existing pre-rename MCP JWT remains valid immediately
    let orient_after = env.tool_ok(&alice_jwt, "orient", json!({})).await?;
    assert_eq!(orient_after["db_user"], alice_renamed);
    let allowed_spaces: Vec<&str> = json_arr(&orient_after, "allowed_spaces")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(allowed_spaces.contains(&alice_renamed.as_str()));
    assert!(!allowed_spaces.contains(&env.alice_role.as_str()));
    assert!(allowed_spaces.contains(&"family"));

    let family_circle = json_arr(&orient_after, "circles")?
        .iter()
        .find(|c| c["name"] == "family")
        .context("family circle missing after rename")?;
    assert!(
        json_arr(family_circle, "members")?
            .iter()
            .any(|m| m["member"] == alice_renamed && m["role"] == "owner"),
        "circle_members must reflect renamed username via user_directory"
    );

    let item_after = env
        .tool_ok(&alice_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert_eq!(
        item_after["space"], alice_renamed,
        "personal context.items.space must auto-sync on user rename"
    );
    assert!(
        json_arr(&item_after, "members")?
            .iter()
            .any(|m| m["member"] == alice_renamed && m["role"] == "owner"),
        "item_members must reflect renamed owner via user_directory"
    );

    let sec_after = env
        .tool_ok(
            &alice_jwt,
            "get_secret",
            json!({ "id": item_id, "reason": "Verify secret after rename" }),
        )
        .await?;
    assert_eq!(sec_after["secret"]["passport_number"], "PASS-RENAME-998877");

    // 7. Updating BOTH legacy IMAP and legacy Paperless sources preserves `aad_owner` verbatim
    let updated_legacy_json = alice
        .put_json(
            &format!("/api/sources/{legacy_source_id}"),
            json!({
                "name": "Legacy AAD Mail Renamed",
                "host": "imap.legacy.example.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice-legacy@example.com",
                "folders": ["INBOX", "Archive"],
                "default_tags": ["email"],
                "sync_mode": "manual"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        updated_legacy_json["source"]["username"],
        "alice-legacy@example.com"
    );
    let stored_aad_owner: String =
        sqlx::query_scalar("SELECT aad_owner FROM ingest.sources WHERE id = $1")
            .bind(legacy_source_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        stored_aad_owner, env.alice_role,
        "updating a legacy IMAP source must preserve its original aad_owner verbatim"
    );

    alice
        .put_status(
            &format!("/api/sources/{legacy_pl_id}"),
            json!({
                "kind": "paperless",
                "name": "Legacy Paperless Updated",
                "base_url": "https://paperless.legacy.example.com",
                "default_tags": ["paperless", "updated"],
                "include_tags": ["taxes"],
                "save_pdf": true,
                "sync_mode": "manual"
            }),
            StatusCode::OK,
        )
        .await?;
    let stored_pl_aad_owner: String =
        sqlx::query_scalar("SELECT aad_owner FROM ingest.sources WHERE id = $1")
            .bind(legacy_pl_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        stored_pl_aad_owner, env.alice_role,
        "updating a legacy Paperless source must preserve its original aad_owner verbatim"
    );

    // 7b. Post-rename sync lands in renamed personal space
    let sync_after_json = alice
        .post_json(
            &format!("/api/sources/{uuid_source_id}/sync"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(sync_after_json["outcome"]["owner_role"], alice_renamed);
    assert!(
        sync_after_json["outcome"]["imported_items"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "post-rename sync must import >=1 email"
    );
    let synced_items = env
        .tool_ok(
            &alice_jwt,
            "search_items",
            json!({ "space": alice_renamed, "tags": ["email"] }),
        )
        .await?;
    assert!(
        !json_arr(&synced_items, "items")?.is_empty(),
        "post-rename SourceSyncEngine import must land in renamed personal space `{alice_renamed}`"
    );

    // 8. Username reuse isolation
    let reused_json = alice
        .post_json(
            "/api/admin/users",
            json!({
                "username": env.alice_role,
                "display_name": "Reused Alice",
                "can_access_vault": true,
                "is_admin": false
            }),
            StatusCode::CREATED,
        )
        .await?;
    let reused_user_id = UserId::parse(json_str(&reused_json["user"], "user_id")?)?;
    assert_ne!(reused_user_id, env.alice_id);
    sqlx::query(
        "INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
         VALUES ($1, 'sub-reused-alice', $2, 'reused@example.com')",
    )
    .bind(TEST_OIDC_ISSUER)
    .bind(reused_user_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let reused_jwt = env.mint_jwt(reused_user_id, "sub-reused-alice")?;
    let reused_web = env.web_client(env.web_cookie(reused_user_id, "sub-reused-alice")?, "");

    assert_eq!(
        json_arr(
            &env.tool_ok(&reused_jwt, "search_items", json!({})).await?,
            "items"
        )?
        .len(),
        0,
        "reused username must see 0 items from original user"
    );
    assert_eq!(
        json_arr(&reused_web.get_json("/api/me").await?, "sources")?.len(),
        0
    );
    assert_eq!(
        json_arr(&reused_web.get_json("/api/auth").await?, "audit_log")?.len(),
        0,
        "reused username must see 0 ingest.audit_log rows from original user"
    );

    let reused_ctx_audit_cnt: i64 = {
        let mut tx = env.begin_vault_tx(reused_user_id).await?;
        let cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint
             FROM context.audit_log
             WHERE item_id = $1::uuid
                OR (new_data->>'user_id') = $2
                OR (old_data->>'user_id') = $2",
        )
        .bind(&item_id)
        .bind(env.alice_id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        cnt
    };
    assert_eq!(
        reused_ctx_audit_cnt, 0,
        "reused username must see 0 context.audit_log rows from original user"
    );

    // 9. HTTP Admin API rename guards
    for collision in [alice_renamed.as_str(), "family"] {
        alice
            .expect_err(
                Method::PATCH,
                &format!("/api/admin/users/{}", env.bob_id),
                Some(json!({ "new_username": collision })),
                StatusCode::CONFLICT,
                "external_key_conflict",
            )
            .await?;
    }

    // Seed Bob vaulted personal item, promote non-vault Kid to admin, test co-admin block + non-vault rename
    let bob_priv_item = env
        .tool_ok(
            &bob_jwt,
            "save_item",
            json!({
                "space": env.bob_role,
                "title": "Bob Vaulted Personal Doc",
                "body": "Owned by Bob with a vault secret.",
                "tags": ["vault-test"],
                "reason": "Seed vaulted doc for non-vault admin rename test"
            }),
        )
        .await?;
    let bob_item_id = json_str(&bob_priv_item, "id")?.to_string();
    env.tool_ok(
        &bob_jwt,
        "set_secret",
        json!({
            "id": bob_item_id,
            "secret": { "pin": "4321" },
            "reason": "Attach secret to Bob personal item"
        }),
    )
    .await?;

    alice
        .patch_status(
            &format!("/api/admin/users/{}", env.kid_id),
            json!({ "is_admin": true }),
            StatusCode::OK,
        )
        .await?;
    let (kid, kid_me) = env.web_session(env.kid_id, "rauthy-sub-kid").await?;
    assert_eq!(kid_me["is_admin"], true);
    assert_eq!(kid_me["can_access_vault"], false);

    kid.expect_err(
        Method::PATCH,
        &format!("/api/admin/users/{}", env.alice_id),
        Some(json!({ "new_username": format!("{}_hijack", env.alice_role) })),
        StatusCode::FORBIDDEN,
        "cannot_modify_co_admin",
    )
    .await?;

    let bob_http_renamed = format!("{}_http", env.bob_role);
    kid.patch_status(
        &format!("/api/admin/users/{}", env.bob_id),
        json!({ "new_username": bob_http_renamed }),
        StatusCode::OK,
    )
    .await?;
    let bob_priv_after = env
        .tool_ok(&bob_jwt, "get_item", json!({ "id": bob_item_id }))
        .await?;
    assert_eq!(
        bob_priv_after["space"], bob_http_renamed,
        "non-vault admin rename must auto-sync vaulted personal item space without tripping vault guard"
    );

    // 10. CLI `users update --rename` renames Bob again while preserving JWT & item ACL
    let context_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&env.context_url)
        .await?;
    let bob_renamed = format!("{}_new", env.bob_role);
    lifecontext::update_user(
        &context_pool,
        &lifecontext::UsersUpdateArgs {
            username: bob_http_renamed,
            rename: Some(bob_renamed.clone()),
            display_name: None,
            vault: None,
            admin: None,
        },
    )
    .await?;
    context_pool.close().await;

    let bob_item_after = env
        .tool_ok(&bob_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(
        json_arr(&bob_item_after, "members")?
            .iter()
            .any(|m| m["member"] == bob_renamed && m["role"] == "read"),
        "item_members must show Bob's renamed username"
    );

    Ok(())
}

async fn run_cli(
    args: Vec<String>,
    envs: Vec<(String, String)>,
    stdin_bytes: Option<&'static [u8]>,
) -> Result<Output> {
    let cli_bin = env!("CARGO_BIN_EXE_lifecontext").to_string();
    tokio::task::spawn_blocking(move || -> Result<Output> {
        let mut cmd = Command::new(&cli_bin);
        cmd.args(&args);
        for (k, v) in &envs {
            cmd.env(k, v);
        }
        if let Some(input) = stdin_bytes {
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(input)?;
            }
            Ok(child.wait_with_output()?)
        } else {
            Ok(cmd.output()?)
        }
    })
    .await?
}

pub(crate) async fn run_uuid_admin_disabled_and_cli_e2e(env: &E2eEnv) -> Result<()> {
    let alice_jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;

    // 1. `POST /api/admin/invites` matrix: user_id, username, both (400), neither (400)
    let inv_by_uid_json = alice
        .post_json(
            "/api/admin/invites",
            json!({ "user_id": env.bob_id.to_string(), "ttl_hours": 1 }),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(inv_by_uid_json["invite"]["user_id"], env.bob_id.to_string());
    assert_eq!(inv_by_uid_json["invite"]["username"], env.bob_role);

    alice
        .post_status(
            "/api/admin/invites",
            json!({ "username": env.bob_role, "ttl_hours": 1 }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            "/api/admin/invites",
            json!({ "user_id": env.bob_id.to_string(), "username": env.bob_role }),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    alice
        .post_status(
            "/api/admin/invites",
            json!({ "ttl_hours": 1 }),
            StatusCode::BAD_REQUEST,
        )
        .await?;

    // 2. UUID path targets on `/api/admin/users/{user_id}/...`
    alice
        .post_status(
            &format!("/api/admin/users/{}/invites", env.bob_id),
            json!({ "ttl_hours": 1 }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &format!("/api/admin/users/{}/revoke-sessions", env.bob_id),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    alice
        .delete_status(
            &format!("/api/admin/users/{}/identities", env.bob_id),
            Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": "rauthy-sub-bob" })),
            StatusCode::OK,
        )
        .await?;

    // 3. MCP & Console removing a disabled user
    let mut temp_users = Vec::new();
    for idx in 1..=2 {
        let uname = format!(
            "disabled_cleanup_{idx}_{}",
            &Uuid::now_v7().simple().to_string()[24..]
        );
        let body = alice
            .post_json(
                "/api/admin/users",
                json!({ "username": uname }),
                StatusCode::CREATED,
            )
            .await?;
        let uid = UserId::parse(json_str(&body["user"], "user_id")?)?;
        temp_users.push((uid, uname));
    }

    let item_saved = env
        .tool_ok(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Disabled Member Cleanup Item",
                "body": "Testing removal of disabled members.",
                "tags": ["cleanup"],
                "reason": "Seed item for disabled member cleanup"
            }),
        )
        .await?;
    let item_id = json_str(&item_saved, "id")?.to_string();

    for (uid, uname) in &temp_users {
        env.tool_ok(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "invite",
                "circle": "family",
                "member": uname,
                "role": "read",
                "reason": "Add temp member before disable"
            }),
        )
        .await?;
        env.tool_ok(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": item_id,
                "action": "add_member",
                "member": uname,
                "role": "read",
                "reason": "Share item before disable"
            }),
        )
        .await?;
        alice
            .patch_status(
                &format!("/api/admin/users/{uid}"),
                json!({ "enabled": false }),
                StatusCode::OK,
            )
            .await?;
    }

    // (a) MCP remove succeeds on disabled user #1; re-add blocked
    let (_, ref mcp_temp) = temp_users[0];
    env.tool_ok(
        &alice_jwt,
        "manage_circle",
        json!({
            "action": "remove",
            "circle": "family",
            "member": mcp_temp,
            "reason": "Remove disabled member via MCP"
        }),
    )
    .await?;
    env.tool_err(
        &alice_jwt,
        "manage_circle",
        json!({
            "action": "invite",
            "circle": "family",
            "member": mcp_temp,
            "role": "read",
            "reason": "Re-invite disabled member must fail"
        }),
        "INVALID_INPUT",
    )
    .await?;
    env.tool_ok(
        &alice_jwt,
        "manage_item_access",
        json!({
            "id": item_id,
            "action": "remove_member",
            "member": mcp_temp,
            "reason": "Remove disabled item member via MCP"
        }),
    )
    .await?;
    env.tool_err(
        &alice_jwt,
        "manage_item_access",
        json!({
            "id": item_id,
            "action": "add_member",
            "member": mcp_temp,
            "role": "read",
            "reason": "Re-add disabled item member must fail"
        }),
        "INVALID_INPUT",
    )
    .await?;

    // (b) Console HTTP remove succeeds on disabled user #2; re-add returns 400
    let (_, ref ui_temp) = temp_users[1];
    alice
        .delete_status(
            &format!("/api/circles/family/members/{ui_temp}"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await?;
    alice
        .post_status(
            "/api/circles/family/members",
            json!({ "member": ui_temp, "role": "read" }),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    alice
        .delete_status(
            &format!("/api/content/items/{item_id}/members/{ui_temp}"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await?;
    alice
        .post_status(
            &format!("/api/content/items/{item_id}/members"),
            json!({ "member": ui_temp, "role": "read" }),
            StatusCode::BAD_REQUEST,
        )
        .await?;

    // 4. Real `lifecontext` CLI binary subcommands with `--user <uuid>`
    let cfg_dir = std::env::temp_dir().join(format!("lc-cli-uuid-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&cfg_dir)?;
    let cfg_path = cfg_dir.join("config.toml");
    let key_path = cfg_dir.join("oauth_ed25519.pem");
    let cli_key = ed25519_dalek::SigningKey::from_bytes(&[88u8; 32]);
    std::fs::write(&key_path, ed25519_pkcs8_pem(&cli_key))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let sources_key_hex = "42".repeat(32);
    let cli_toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "{base_url}"

[auth]
allowed_origins = ["{base_url}"]

[auth.oidc]
issuer = "{TEST_OIDC_ISSUER}"
client_id = "lifecontext-mcp"

[files]
blob_dir = "{blob_dir}"

[sources]
enabled = true
"#,
        base_url = env.base_url,
        blob_dir = env.blob_dir.display(),
    );
    std::fs::write(&cfg_path, cli_toml)?;
    let cfg_str = cfg_path.to_string_lossy().into_owned();
    let key_str = key_path.to_string_lossy().into_owned();

    // (a) `upsert-source --user <bob_uuid> --password-stdin --no-test`
    let upsert_out = run_cli(
        vec![
            "upsert-source",
            "--user",
            &env.bob_id.to_string(),
            "--name",
            "CLI UUID Mail",
            "--host",
            "imap.example.com",
            "--username",
            "bob-cli@example.com",
            "--password-stdin",
            "--no-test",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        vec![
            ("LIFECONTEXT_CONFIG".into(), cfg_str.clone()),
            ("LIFECONTEXT_DB_URL".into(), env.proxy_url.clone()),
            ("LIFECONTEXT_OAUTH_SIGNING_KEY_FILE".into(), key_str.clone()),
            ("LIFECONTEXT_SOURCES_KEY".into(), sources_key_hex.clone()),
        ],
        Some(b"cli-uuid-imap-password\n"),
    )
    .await?;
    assert!(
        upsert_out.status.success(),
        "CLI upsert-source --user <uuid> failed: {}",
        String::from_utf8_lossy(&upsert_out.stderr)
    );
    let upsert_json: Value = serde_json::from_slice(&upsert_out.stdout)?;
    assert_eq!(upsert_json["owner_user_id"], env.bob_id.to_string());
    assert_eq!(upsert_json["owner_role"], env.bob_role);
    assert_eq!(upsert_json["created"], true);

    // (b) `revoke --user <bob_uuid>` (proxy and owner)
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-bob', $4, 'claude-lifecontext', 'lifecontext', now() + interval '7 days')",
    )
    .bind(hash_token("cli-uuid-revoke-rt").as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.bob_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let revoke_proxy_out = run_cli(
        vec!["revoke".into(), "--user".into(), env.bob_id.to_string()],
        vec![
            ("LIFECONTEXT_CONFIG".into(), cfg_str.clone()),
            ("LIFECONTEXT_DB_URL".into(), env.proxy_url.clone()),
        ],
        None,
    )
    .await?;
    assert!(
        revoke_proxy_out.status.success(),
        "CLI revoke --user <uuid> (proxy) failed: {}",
        String::from_utf8_lossy(&revoke_proxy_out.stderr)
    );
    let active_bob_rts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM mcp.refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(env.bob_id.as_uuid())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(active_bob_rts, 0);

    let revoke_owner_out = run_cli(
        vec!["revoke".into(), "--user".into(), env.bob_id.to_string()],
        vec![
            ("LIFECONTEXT_MCP_CONFIG".into(), cfg_str.clone()),
            ("LIFECONTEXT_DB_URL".into(), env.context_url.clone()),
        ],
        None,
    )
    .await?;
    assert!(
        revoke_owner_out.status.success(),
        "CLI revoke --user <uuid> (owner) failed: {}",
        String::from_utf8_lossy(&revoke_owner_out.stderr)
    );

    // (c) `sync-sources --user <kid_uuid>`
    let sync_uuid_out = run_cli(
        vec![
            "sync-sources".into(),
            "--user".into(),
            env.kid_id.to_string(),
        ],
        vec![
            ("LIFECONTEXT_CONFIG".into(), cfg_str),
            ("LIFECONTEXT_DB_URL".into(), env.proxy_url.clone()),
            ("LIFECONTEXT_OAUTH_SIGNING_KEY_FILE".into(), key_str),
            ("LIFECONTEXT_SOURCES_KEY".into(), sources_key_hex),
        ],
        None,
    )
    .await?;
    assert!(
        sync_uuid_out.status.success(),
        "CLI sync-sources --user <uuid> failed: {}",
        String::from_utf8_lossy(&sync_uuid_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&sync_uuid_out.stdout).contains("No enabled email sources found")
    );

    let _ = std::fs::remove_dir_all(&cfg_dir);
    Ok(())
}
