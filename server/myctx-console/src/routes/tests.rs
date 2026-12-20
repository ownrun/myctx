use std::sync::Arc;

use axum::http::{StatusCode, header};
use myctx_core::config::Config;
use myctx_core::error::AppError;
use myctx_core::error::McpErrorCode;
use myctx_sources::draft::SourceDraftStore;
use myctx_sources::sync::SourceSyncEngine;
use uuid::Uuid;

use super::*;
use crate::http::*;
use crate::test_support::*;

#[tokio::test]
async fn email_routes_return_404_when_sources_disabled_and_401_when_signed_out()
-> anyhow::Result<()> {
    use axum::body::Body;
    use myctx_sources::crypto::SourceCipher;

    use tower::ServiceExt as _;

    let mut state = test_state(test_config()?)?;

    let source_id = Uuid::now_v7();
    let paths = [
        "/api/sources/feed".to_string(),
        format!("/api/sources/{source_id}/emails/search"),
        format!("/api/sources/{source_id}/emails/preview"),
        format!("/api/sources/{source_id}/emails/import"),
        format!("/api/sources/{source_id}/emails/import-thread"),
        format!("/api/sources/{source_id}/emails/dismiss"),
        format!("/api/sources/{source_id}/emails/undismiss"),
        format!("/api/sources/{source_id}/paperless/preview"),
        format!("/api/sources/{source_id}/paperless/import"),
        format!("/api/sources/{source_id}/paperless/dismiss"),
        format!("/api/sources/{source_id}/paperless/undismiss"),
    ];

    // 1. Disabled sources -> fail-fast 404 before auth or body parsing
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
            "disabled sources must return 404 for {path}"
        );
    }

    // 2. Enabled sources, unauthenticated -> fail-fast 401 before body parsing
    let cipher = Arc::new(SourceCipher::new(&[0x42u8; 32])?);
    state.sources = Some(myctx_sources::SourcesHandle {
        sync: Arc::new(SourceSyncEngine::new(
            state.config.clone(),
            state.pools.clone(),
            state.blobs.clone(),
            cipher,
        )),
        drafts: Arc::new(SourceDraftStore::new()),
    });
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

#[tokio::test]
async fn secret_and_space_routes_require_auth_and_error_details_serialize() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};

    use tower::ServiceExt as _;

    let app = router(Arc::new(test_state(test_config()?)?));
    let document_id = Uuid::now_v7();
    let upload_id = Uuid::now_v7();

    for (method, path) in [
        (
            axum::http::Method::POST,
            format!("/api/content/documents/{document_id}/files/multipart/init"),
        ),
        (
            axum::http::Method::PUT,
            format!("/api/content/documents/{document_id}/files/multipart/{upload_id}/parts/1"),
        ),
        (
            axum::http::Method::GET,
            format!("/api/content/documents/{document_id}/files/multipart/{upload_id}/status"),
        ),
        (
            axum::http::Method::POST,
            format!("/api/content/documents/{document_id}/files/multipart/{upload_id}/complete"),
        ),
        (
            axum::http::Method::DELETE,
            format!("/api/content/documents/{document_id}/files/multipart/{upload_id}"),
        ),
        (
            axum::http::Method::GET,
            format!("/api/content/documents/{document_id}/secret/versions"),
        ),
        (
            axum::http::Method::PUT,
            format!("/api/content/documents/{document_id}/secret"),
        ),
        (
            axum::http::Method::PUT,
            format!("/api/content/documents/{document_id}/space"),
        ),
        (
            axum::http::Method::POST,
            format!("/api/content/documents/{document_id}/links"),
        ),
        (
            axum::http::Method::DELETE,
            format!("/api/content/documents/{document_id}/links"),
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

    // Verify `app_error_response` preserves `details` (e.g. `has_secret: true`) on 409 confirmation errors.
    let confirm_resp = app_error_response(AppError::tool_with_details(
        McpErrorCode::SecretShareConfirmationRequired,
        "Confirm sharing secret.",
        serde_json::json!({
            "document_id": document_id,
            "space": "family",
            "has_secret": true,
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
    assert_eq!(json["code"], "secret_share_confirmation_required");
    assert_eq!(json["error"]["code"], "secret_share_confirmation_required");
    assert_eq!(json["error"]["details"]["has_secret"], true);

    // Verify `VersionConflict` maps to 409 `version_conflict` without stray `details`.
    let conflict_resp = app_error_response(AppError::tool(
        McpErrorCode::VersionConflict,
        "Secret was modified concurrently; refresh and try again.",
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

    let mut cfg = test_config()?;
    cfg.auth.providers[0].display_name = "Pocket ID".to_string();
    let app = router(Arc::new(test_state(cfg)?));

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

    // Signed-out /api/me exposes oidc_display_name and allow_secrets without removed admin/vault fields.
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
    assert_eq!(me_json["allow_secrets"], false);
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

    let toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[[auth.providers]]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "rauthy-client"
registration = "group"
allowed_groups = ["myctx"]

[[auth.providers]]
id = "pocketid"
display_name = "Pocket ID"
issuer = "https://id.example.com"
client_id = "pocket-client"
registration = "invite_only"

[auth.external_as]
provider = "rauthy"

[files]
blob_dir = "/tmp/myctx-console-multi-test"
"#;
    let secrets = myctx_core::config::RuntimeSecrets::empty_for_db_url(
        "postgres://myctx_mcp:pw@127.0.0.1/context",
    );
    let app = router(Arc::new(test_state(Config::from_toml_and_secrets(
        toml, secrets,
    )?)?));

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
                .uri("/login?return_to=%2F%3Ftab%3Dsources")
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
    assert!(chooser_html.contains("/login?provider=rauthy&amp;return_to=%2F%3Ftab%3Dsources"));
    assert!(chooser_html.contains("/login?provider=pocketid&amp;return_to=%2F%3Ftab%3Dsources"));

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
    assert_eq!(me_json["allow_secrets"], false);
    assert_eq!(me_json["oidc_display_name"], "Rauthy");

    Ok(())
}

#[tokio::test]
async fn patch_document_requires_session_before_reading_body() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};

    use tower::ServiceExt as _;

    let state = Arc::new(test_state(test_config()?)?);

    // 1. Unauthenticated PATCH /api/content/documents/{id} fails fast with 401 + no-store + JSON envelope
    //    even with a >64 KiB body (pre-body session middleware).
    let app = router(state.clone());
    let document_id = Uuid::now_v7();
    let large_body = format!(
        r#"{{"expected_version":1,"body":"{}"}}"#,
        "a".repeat(80 * 1024)
    );
    let unauth_resp = app
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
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

    let state = Arc::new(test_state(test_config()?)?);
    let uri = format!("/api/content/files/{}/text", Uuid::now_v7());
    let transfers = content::transfers(&state).with_state(state.clone());
    let metadata =
        content::router(state.config.server.mcp_max_request_body_bytes).with_state(state);
    for (app, status) in [
        (transfers, StatusCode::UNAUTHORIZED),
        (metadata, StatusCode::NOT_FOUND),
    ] {
        let resp = app.oneshot(Request::get(&uri).body(Body::empty())?).await?;
        assert_eq!(resp.status(), status);
    }
    Ok(())
}
