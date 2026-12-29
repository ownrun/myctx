use std::sync::Arc;

use axum::http::{StatusCode, header};
use myctx_auth::options::ProviderOptions;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_plugins::sync::PluginSyncEngine;
use myctx_types::ProviderRegistrationMode;
use uuid::Uuid;

use super::*;
use crate::http::*;
use crate::test_support::*;

#[tokio::test]
async fn email_routes_return_404_when_plugins_disabled_and_401_when_signed_out()
-> anyhow::Result<()> {
    use axum::body::Body;
    use tower::ServiceExt as _;

    let mut state = test_state()?;

    let plugin_id = Uuid::now_v7();
    let paths = [
        "/api/plugins/feed".to_string(),
        format!("/api/plugins/{plugin_id}/emails/search"),
        format!("/api/plugins/{plugin_id}/emails/preview"),
        format!("/api/plugins/{plugin_id}/emails/import"),
        format!("/api/plugins/{plugin_id}/emails/import-thread"),
        format!("/api/plugins/{plugin_id}/emails/dismiss"),
        format!("/api/plugins/{plugin_id}/emails/undismiss"),
        format!("/api/plugins/{plugin_id}/paperless/preview"),
        format!("/api/plugins/{plugin_id}/paperless/import"),
        format!("/api/plugins/{plugin_id}/paperless/dismiss"),
        format!("/api/plugins/{plugin_id}/paperless/undismiss"),
    ];

    // 1. Disabled plugins -> fail-fast 404 before auth or body parsing
    let disabled_app = router(Arc::new(state.clone()));
    for path in &paths {
        let resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "disabled plugins must return 404 for {path}"
        );
    }

    // 2. Enabled plugins, unauthenticated -> fail-fast 401 before body parsing
    state.plugins = Some(plugins_handle(&state)?);
    let enabled_app = router(Arc::new(state));
    for path in &paths {
        let resp = enabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated request must return 401 for {path}"
        );
    }
    Ok(())
}

fn plugins_handle(state: &ConsoleState) -> anyhow::Result<myctx_plugins::PluginsHandle> {
    Ok(myctx_plugins::PluginsHandle {
        sync: Arc::new(PluginSyncEngine::new(
            test_sync_options(),
            lazy_pools(TEST_DB_URL)?,
            state.blobs.clone(),
            crate::test_support::test_plugins(),
        )),
    })
}

/// `401` shows that the endpoint needs a session. The matched path shows that it is not another one with a value in
/// its path, and the fallback that it is not another method of this path.
#[tokio::test]
async fn serves_every_endpoint_of_the_console_only_with_a_session() -> anyhow::Result<()> {
    use axum::body::Body;
    use axum::extract::MatchedPath;
    use axum::http::{Method, Request};
    use axum::middleware::{Next, from_fn};
    use myctx_console_api::{endpoint, endpoints};
    use tower::ServiceExt as _;

    let mut state = test_state()?;
    state.plugins = Some(plugins_handle(&state)?);
    let app = router(Arc::new(state))
        .method_not_allowed_fallback(|| async { StatusCode::METHOD_NOT_ALLOWED })
        .layer(from_fn(|request: Request<Body>, next: Next| async move {
            let matched = request.extensions().get::<MatchedPath>().cloned();
            let mut response = next.run(request).await;
            response.extensions_mut().insert(matched);
            response
        }));
    let without_session = [
        endpoints::GET_ME.address(),
        endpoints::LIST_AUTH_PROVIDERS.address(),
        endpoints::LOG_OUT.address(),
    ];
    for address in endpoints::ALL {
        let method = match address.method {
            endpoint::Method::Get => Method::GET,
            endpoint::Method::Post => Method::POST,
            endpoint::Method::Put => Method::PUT,
            endpoint::Method::Patch => Method::PATCH,
            endpoint::Method::Delete => Method::DELETE,
        };
        let request = Request::builder()
            .method(method)
            .uri(address.path.replace(['{', '}'], ""))
            .header(header::ORIGIN, "https://ctx.example.com")
            .body(Body::empty())?;
        let expected = if without_session.contains(address) {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        };
        let response = app.clone().oneshot(request).await?;
        assert_eq!(response.status(), expected, "{address:?}");
        let matched = response.extensions().get::<Option<MatchedPath>>();
        assert_eq!(
            matched.and_then(Option::as_ref).map(MatchedPath::as_str),
            Some(address.path),
            "{address:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn write_routes_require_auth_and_error_details_serialize() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    let app = router(Arc::new(test_state()?));
    let document_id = Uuid::now_v7();
    let upload_id = Uuid::now_v7();

    for (method, path) in [
        (
            axum::http::Method::POST,
            "/api/content/files/multipart/init".to_string(),
        ),
        (
            axum::http::Method::PUT,
            format!("/api/content/files/multipart/{upload_id}/parts/1"),
        ),
        (
            axum::http::Method::GET,
            format!("/api/content/files/multipart/{upload_id}/status"),
        ),
        (
            axum::http::Method::POST,
            format!("/api/content/files/multipart/{upload_id}/complete"),
        ),
        (
            axum::http::Method::DELETE,
            format!("/api/content/files/multipart/{upload_id}"),
        ),
        (
            axum::http::Method::POST,
            "/api/content/records/delete".to_string(),
        ),
        (
            axum::http::Method::PUT,
            "/api/content/records/sensitive".to_string(),
        ),
        (
            axum::http::Method::PUT,
            "/api/content/records/space".to_string(),
        ),
        (
            axum::http::Method::POST,
            format!("/api/content/records/{document_id}/links"),
        ),
        (
            axum::http::Method::DELETE,
            format!("/api/content/records/{document_id}/links"),
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method.clone())
                    .uri(&path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated {method} {path} must return 401"
        );
    }

    // Verify `app_error_response` preserves `details` (e.g. `sensitive: true`) on 409 confirmation errors.
    let confirm_resp = app_error_response(ServiceError::tool_with_details(
        ErrorCode::SensitiveShareConfirmationRequired,
        "Confirm sharing.",
        serde_json::json!({
            "document_id": document_id,
            "space": "family",
            "sensitive": true,
        }),
    ));
    assert_eq!(confirm_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        confirm_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let bytes = to_bytes(confirm_resp.into_body(), 4096).await?;
    let json: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(json["code"], "sensitive_share_confirmation_required");
    assert_eq!(
        json["error"]["code"],
        "sensitive_share_confirmation_required"
    );
    assert_eq!(json["error"]["details"]["sensitive"], true);

    // Verify `VersionConflict` maps to 409 `version_conflict` without stray `details`.
    let conflict_resp = app_error_response(ServiceError::tool(
        ErrorCode::VersionConflict,
        "The document was modified concurrently; refresh and try again.",
    ));
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    let c_bytes = to_bytes(conflict_resp.into_body(), 4096).await?;
    let c_json: serde_json::Value = serde_json::from_slice(&c_bytes)?;
    assert_eq!(c_json["code"], "version_conflict");
    assert!(c_json["error"].get("details").is_none());

    Ok(())
}

#[tokio::test]
async fn removed_admin_and_broker_routes_return_404_and_auth_routes_require_session()
-> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    let mut state = test_state()?;
    Arc::make_mut(&mut state.options).providers[0].display_name = "Pocket ID".to_string();
    let app = router(Arc::new(state));

    let sample_id = Uuid::now_v7();
    let removed_endpoints = [
        (axum::http::Method::GET, "/api/admin/users".to_string()),
        (axum::http::Method::POST, "/api/admin/users".to_string()),
        (
            axum::http::Method::PATCH,
            "/api/admin/users/bob".to_string(),
        ),
        (
            axum::http::Method::POST,
            "/api/admin/users/bob/revoke-sessions".to_string(),
        ),
        (
            axum::http::Method::POST,
            "/api/admin/users/bob/invites".to_string(),
        ),
        (axum::http::Method::POST, "/api/admin/invites".to_string()),
        (
            axum::http::Method::DELETE,
            format!("/api/admin/invites/{sample_id}"),
        ),
        (
            axum::http::Method::DELETE,
            "/api/admin/users/bob/identities".to_string(),
        ),
        (
            axum::http::Method::POST,
            "/api/auth/sessions/revoke-all".to_string(),
        ),
        (
            axum::http::Method::POST,
            format!("/api/auth/sessions/{sample_id}/revoke"),
        ),
    ];

    for (method, path) in &removed_endpoints {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "removed route must return 404 for {method} {path}"
        );
    }

    let protected_auth_endpoints = [
        (axum::http::Method::GET, "/api/auth".to_string()),
        (axum::http::Method::POST, "/api/auth/logout-all".to_string()),
        (axum::http::Method::GET, "/api/auth/sessions".to_string()),
        (
            axum::http::Method::DELETE,
            format!("/api/auth/sessions/{sample_id}"),
        ),
        (axum::http::Method::GET, "/api/auth/identities".to_string()),
        (
            axum::http::Method::POST,
            "/api/auth/identities/link".to_string(),
        ),
        (
            axum::http::Method::DELETE,
            "/api/auth/identities/abc".to_string(),
        ),
        (axum::http::Method::GET, "/api/auth/activity".to_string()),
    ];

    for (method, path) in &protected_auth_endpoints {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated {method} {path} must return 401"
        );
    }

    // Signed-out /api/me exposes oidc_display_name without removed admin/vault fields.
    let me_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/me")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_bytes = to_bytes(me_resp.into_body(), 4096).await?;
    let me_json: serde_json::Value = serde_json::from_slice(&me_bytes)?;
    assert_eq!(me_json["authenticated"], false);
    assert_eq!(me_json["oidc_display_name"], "Pocket ID");
    assert!(me_json.get("is_admin").is_none());
    assert!(me_json.get("can_access_vault").is_none());
    assert!(me_json.get("admin_ui_enabled").is_none());

    // POST /api/auth/logout and /api/logout work cleanly when signed out (same-origin) and return logout_url: null.
    for path in ["/api/auth/logout", "/api/logout"] {
        let logout_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(path)
                    .header(header::ORIGIN, "https://ctx.example.com")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(logout_resp.status(), StatusCode::OK);
        let body = to_bytes(logout_resp.into_body(), 4096).await?;
        let json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(json, serde_json::json!({ "ok": true, "logout_url": null }));
    }

    Ok(())
}

#[tokio::test]
async fn api_auth_providers_and_login_multi_provider_chooser_and_validation() -> anyhow::Result<()>
{
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    let providers = vec![
        ProviderOptions {
            registration: ProviderRegistrationMode::Group,
            allowed_groups: vec!["myctx".to_owned()],
            ..test_provider("rauthy", "https://auth.example.com/auth/v1")?
        },
        ProviderOptions {
            display_name: "Pocket ID".to_owned(),
            ..test_provider("pocketid", "https://id.example.com")?
        },
    ];
    let app = router(Arc::new(test_state_with(
        test_oauth_options("https://ctx.example.com", providers),
        "postgres://myctx_mcp:pw@127.0.0.1/context",
    )?));

    // 1. Unauthenticated GET /api/auth/providers returns ordered providers without leaking issuer/client_id/allowlists.
    let prov_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/auth/providers")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(prov_resp.status(), StatusCode::OK);
    assert_eq!(
        prov_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let prov_bytes = to_bytes(prov_resp.into_body(), 16_384).await?;
    let prov_json: serde_json::Value = serde_json::from_slice(&prov_bytes)?;
    assert_eq!(
        prov_json,
        serde_json::json!({
            "providers": [
                { "id": "rauthy", "display_name": "Rauthy", "registration": "group" },
                { "id": "pocketid", "display_name": "Pocket ID", "registration": "invite_only" }
            ]
        })
    );

    // 2. GET /login without ?provider= renders HTML chooser preserving ?return_to= and strict headers.
    let chooser_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/login?return_to=%2F%3Ftab%3Dplugins")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(chooser_resp.status(), StatusCode::OK);
    assert_eq!(
        chooser_resp
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let chooser_html =
        String::from_utf8(to_bytes(chooser_resp.into_body(), 32_768).await?.to_vec())?;
    assert!(chooser_html.contains("Continue with Rauthy"));
    assert!(chooser_html.contains("Continue with Pocket ID"));
    assert!(chooser_html.contains("/login?provider=rauthy&amp;return_to=%2F%3Ftab%3Dplugins"));
    assert!(chooser_html.contains("/login?provider=pocketid&amp;return_to=%2F%3Ftab%3Dplugins"));

    // 3. GET /login?provider=nonexistent returns HTTP 400.
    let bad_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/login?provider=nonexistent")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // 4. GET /api/me remains compatible when signed out.
    let me_resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/me")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(me_resp.into_body(), 16_384).await?)?;
    assert_eq!(me_json["authenticated"], false);
    assert_eq!(me_json["oidc_display_name"], "Rauthy");

    Ok(())
}

#[tokio::test]
async fn patch_document_requires_session_before_reading_body() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    let state = Arc::new(test_state()?);

    // 1. Unauthenticated PATCH /api/content/records/{id} fails fast with 401 + no-store + JSON envelope
    //    even with a >64 KiB body (pre-body session middleware).
    let app = router(state.clone());
    let document_id = Uuid::now_v7();
    let large_body = format!(
        r#"{{"expected_revision":1,"body":"{}"}}"#,
        "a".repeat(80 * 1024)
    );
    let unauth_resp = app
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/records/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(large_body))?,
        )
        .await?;
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    assert_no_store_headers(unauth_resp.headers());
    let unauth_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(unauth_resp.into_body(), 4096).await?)?;
    assert!(unauth_json["error"]["message"].as_str().is_some());

    Ok(())
}

#[tokio::test]
async fn text_previews_use_the_transfer_router() -> anyhow::Result<()> {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    let state = Arc::new(test_state()?);
    let uri = format!("/api/content/files/{}/text", Uuid::now_v7());
    let transfers = transfers::router(&state).with_state(state.clone());
    let metadata = access::router()
        .merge(search::router())
        .merge(records::router(state.options.max_save_request_bytes))
        .with_state(state);
    for (app, status) in [
        (transfers, StatusCode::UNAUTHORIZED),
        (metadata, StatusCode::NOT_FOUND),
    ] {
        let resp = app.oneshot(Request::get(&uri).body(Body::empty())?).await?;
        assert_eq!(resp.status(), status);
    }
    Ok(())
}

/// The database never answers, so only the limit for requests can end the check of the session.
#[tokio::test]
async fn requests_for_files_end_after_their_own_time() -> anyhow::Result<()> {
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    let database = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let oauth = test_oauth_options(
        "https://ctx.example.com",
        vec![test_provider("rauthy", "https://id.example.com")?],
    );
    let url = format!("postgres://myctx_mcp:pw@{}/context", database.local_addr()?);
    let mut state = test_state_with(oauth, &url)?;
    Arc::make_mut(&mut state.options).file_request_timeout = Duration::from_millis(100);
    let app = router(Arc::new(state));

    let request = |method: &str, uri: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, "__Host-lc_session=lc_ws_test")
            .body(Body::empty())
    };
    let id = Uuid::now_v7();
    for (method, uri) in [
        ("GET", format!("/api/content/files/{id}/text")),
        ("POST", "/api/content/files/multipart/init".to_owned()),
    ] {
        let response = app.clone().oneshot(request(method, uri)?);
        let response = tokio::time::timeout(Duration::from_secs(5), response).await??;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    }
    // Other requests have a time of their own.
    let other = app.oneshot(request("GET", format!("/api/content/records/{id}"))?);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), other)
            .await
            .is_err()
    );
    Ok(())
}
