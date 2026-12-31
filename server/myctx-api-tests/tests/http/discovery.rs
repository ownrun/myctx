use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_api_tests::with_server;
use myctx_database::auth::users::{
    find_enabled_user, find_enabled_user_by_name, list_enabled_users,
};
use myctx_server::boot_self_check;
use myctx_test_server::fixtures::header_str;
use serde_json::json;
use sqlx::Executor as _;

#[tokio::test]
async fn disabling_user_revokes_existing_token() -> Result<()> {
    with_server(async |env| {
        let bob_jwt = env.bob_jwt()?;
        env.tool_ok(&bob_jwt, "orient", json!({})).await?;
        sqlx::query("UPDATE context.users SET enabled = FALSE WHERE username = $1")
            .bind(&env.bob_role)
            .execute(&env.ephemeral_admin_pool)
            .await?;
        let bob_disabled_resp = env
            .mcp_raw(
                &bob_jwt,
                "tools/call",
                json!({ "name": "orient", "arguments": {} }),
            )
            .await?;
        assert_eq!(
            bob_disabled_resp.status(),
            StatusCode::FORBIDDEN,
            "valid JWT must be rejected with 403 immediately after disabling user in context.users"
        );

        Ok(())
    })
    .await
}

#[tokio::test]
async fn only_enabled_accounts_are_found() -> Result<()> {
    with_server(async |env| {
        let pools = &env.pools;
        let mut bob = find_enabled_user(pools, env.bob_id)
            .await?
            .context("an enabled account is found")?;
        assert_eq!(bob.username.as_str(), env.bob_role);
        assert_eq!(bob.tokens_valid_after, None, "never signed out everywhere");

        sqlx::query(
            "UPDATE context.users SET tokens_valid_after = '2026-12-01T09:00:00Z' WHERE id = $1",
        )
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
        bob.tokens_valid_after = Some("2026-12-01T09:00:00Z".parse()?);
        assert_eq!(
            find_enabled_user(pools, env.bob_id).await?,
            Some(bob.clone())
        );
        assert_eq!(
            find_enabled_user_by_name(pools, &bob.username).await?,
            Some(bob.clone())
        );
        assert!(list_enabled_users(pools).await?.contains(&bob));

        sqlx::query("UPDATE context.users SET enabled = FALSE WHERE id = $1")
            .bind(env.bob_id.as_uuid())
            .execute(&env.ephemeral_admin_pool)
            .await?;
        assert_eq!(find_enabled_user(pools, env.bob_id).await?, None);
        assert_eq!(find_enabled_user_by_name(pools, &bob.username).await?, None);
        assert!(
            list_enabled_users(pools)
                .await?
                .iter()
                .all(|user| user.user_id != env.bob_id)
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn health_and_readiness() -> Result<()> {
    with_server(async |env| {
        let enabled_users = boot_self_check(&env.pools)
            .await
            .context("Flow 1: boot_self_check failed")?;
        assert_eq!(
            enabled_users.len(),
            3,
            "expected 3 enabled users in mcp.users_ro"
        );

        // The audit log only grows, so a startup check that reads it would one day time out.
        let mut lock = env.ephemeral_admin_pool.begin().await?;
        sqlx::query("LOCK TABLE context.audit_log IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await?;
        boot_self_check(&env.pools)
            .await
            .context("the startup check read context.audit_log")?;
        lock.rollback().await?;

        let hz_json = env.get_json("/healthz").await?;
        assert_eq!(hz_json["status"], "ok");

        let rz_json = env.get_json("/readyz").await?;
        assert_eq!(rz_json["status"], "ready");
        assert_eq!(rz_json["db"], "ok");
        assert_eq!(rz_json["blob_store"], "ok");

        Ok(())
    })
    .await
}

#[tokio::test]
async fn startup_refuses_wrong_rights() -> Result<()> {
    with_server(async |env| {
        env.ephemeral_admin_pool
            .execute("GRANT DELETE ON context.records TO myctx_user")
            .await?;
        let error = boot_self_check(&env.pools)
            .await
            .err()
            .context("started with wrong rights")?;
        assert!(
            format!("{error:#}").contains("on context.records instead of"),
            "{error:#}"
        );

        // The rights are fine here, but a rule lets everyone in.
        env.ephemeral_admin_pool
            .execute(
                "REVOKE DELETE ON context.records FROM myctx_user;
                 CREATE OR REPLACE FUNCTION context.has_scope(p_required text) RETURNS boolean
                 LANGUAGE sql STABLE AS 'SELECT true'",
            )
            .await?;
        let error = boot_self_check(&env.pools)
            .await
            .err()
            .context("started with an open rule")?;
        assert!(
            format!("{error:#}").contains("can read the scope context:read"),
            "{error:#}"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn readiness_rejects_proxy_headers() -> Result<()> {
    with_server(async |env| {
        for (hdr_name, hdr_val) in [
            ("X-Forwarded-For", "203.0.113.1"),
            ("X-Forwarded-Proto", "https"),
            ("Forwarded", "for=203.0.113.1;proto=https"),
        ] {
            let proxied = env
                .http
                .get(env.url("/readyz"))
                .header(hdr_name, hdr_val)
                .send()
                .await?;
            assert_eq!(
                proxied.status(),
                StatusCode::NOT_FOUND,
                "/readyz must return 404 when {hdr_name} is set"
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn protected_resource_metadata() -> Result<()> {
    with_server(async |env| {
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let prm = env.get_json(path).await?;
            assert_eq!(prm["resource"], env.config.server.mcp_resource_uri());
            assert_eq!(
                prm["authorization_servers"],
                json!([env.rauthy.issuer_url()])
            );
            assert_eq!(prm["bearer_methods_supported"], json!(["header"]));
        }

        Ok(())
    })
    .await
}

#[tokio::test]
async fn legacy_routes_are_absent() -> Result<()> {
    with_server(async |env| {
        for path in [
            "/.well-known/oauth-authorization-server",
            "/oauth/authorize",
            "/oauth/register",
            "/api/admin/users",
        ] {
            assert_eq!(
                env.get(path).await?.status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn bearer_challenge_and_audience() -> Result<()> {
    with_server(async |env| {
        let unauth = env
            .http
            .post(env.url("/mcp"))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let www_auth = header_str(&unauth, &header::WWW_AUTHENTICATE)?;
        assert!(
            www_auth.contains("resource_metadata=")
                && www_auth.contains("/.well-known/oauth-protected-resource/mcp"),
            "expected RFC 9728 resource_metadata in WWW-Authenticate, got {www_auth}"
        );
        assert!(
            www_auth.contains(r#"scope="context:read""#),
            "expected initial scope=\"context:read\" in WWW-Authenticate, got {www_auth}"
        );

        // 4. Wrong-audience external-AS JWT must be rejected with 401.
        let wrong_aud_jwt = env.rauthy.sign_access_token(
            "https://other-service.example/mcp",
            "rauthy-sub-alice",
            "context:read",
        )?;
        let wrong_aud_resp = env
            .mcp_raw(
                &wrong_aud_jwt,
                "tools/call",
                json!({ "name": "orient", "arguments": {} }),
            )
            .await?;
        assert_eq!(wrong_aud_resp.status(), StatusCode::UNAUTHORIZED);

        Ok(())
    })
    .await
}
