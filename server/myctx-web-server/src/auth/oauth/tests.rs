use std::sync::Arc;

use anyhow::Context as _;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::get;
use axum::{Json, Router};
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use super::*;
use crate::test_support::{
    TEST_DB_URL, lazy_pools, test_oauth_options, test_options, test_provider,
};

const PUBLIC_BASE_URL: &str = "http://localhost:8090";

fn scopes(names: &str) -> Vec<String> {
    names.split(' ').map(str::to_owned).collect()
}

#[tokio::test]
async fn the_provider_for_assistants_must_be_configured() -> anyhow::Result<()> {
    let provider = test_provider("rauthy", "https://id.example.com")?;
    let mut options = test_oauth_options(PUBLIC_BASE_URL, vec![provider]);
    options.external_as.provider_id = myctx_types::OidcProviderId::try_new("another")?;
    assert!(OAuthState::new(options, lazy_pools(TEST_DB_URL)?).is_err());
    Ok(())
}

#[tokio::test]
async fn prm_advertises_external_as_and_removed_broker_routes_404() -> anyhow::Result<()> {
    for (suffix, valid) in [("", true), ("/", true), ("/wrong", false), ("//", false)] {
        check_protected_resource_metadata(suffix, valid).await?;
    }
    Ok(())
}

async fn check_protected_resource_metadata(suffix: &str, valid: bool) -> anyhow::Result<()> {
    let base = "http://localhost:8085/auth/v1";
    let issuer = format!("{base}{suffix}");
    let discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "jwks_uri": format!("{base}/certs")
    });
    let idp = Router::new().route(
        "/auth/v1/.well-known/openid-configuration",
        get(move || async move { Json(discovery) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, idp).await });
    let mut provider = test_provider("rauthy", base)?;
    provider.client.internal_url = Some(format!("http://{addr}").parse()?);
    let options = test_oauth_options(PUBLIC_BASE_URL, vec![provider]);
    let mut http_options = test_options(&options);
    http_options.external_as.scopes_supported =
        scopes("openid context:read context:write vault:read vault:write offline_access");
    http_options.external_as.required_scopes = scopes("context:read context:write");
    let state = Arc::new(OAuthState::new(options, lazy_pools(TEST_DB_URL)?)?);
    // Prime discovery as the server does at startup. Both metadata URLs must work
    // from the same validated document even if the provider goes offline.
    let discovered = state.discover_all_oidc_providers().await;
    server.abort();
    assert!(
        discovered
            .iter()
            .all(|(_, _, answer)| answer.is_ok() == valid)
    );
    assert_eq!(discovered.len(), 1);
    let app = router(SignInState {
        options: Arc::new(http_options.clone()),
        oauth: state.clone(),
    });

    // Initial 401 WWW-Authenticate requests required_scopes (NOT vault:*!).
    assert_eq!(
        www_authenticate_header(&http_options),
        r#"Bearer realm="myctx", resource_metadata="http://localhost:8090/.well-known/oauth-protected-resource/mcp", scope="context:read context:write""#
    );

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty())?)
            .await?;
        if !valid {
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "path={path}"
            );
            continue;
        }
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .context("Cache-Control")?,
            "no-store"
        );
        let v: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16_384).await?)?;
        assert_eq!(v["resource"], "http://localhost:8090/mcp");
        assert_eq!(v["authorization_servers"], serde_json::json!([issuer]));
        assert_eq!(
            v["scopes_supported"],
            serde_json::json!([
                "openid",
                "context:read",
                "context:write",
                "vault:read",
                "vault:write",
                "offline_access"
            ])
        );
        assert_eq!(v["bearer_methods_supported"], serde_json::json!(["header"]));
    }

    // Removed built-in AS routes and disabled BCL route MUST return 404.
    for (method, path) in [
        (Method::GET, "/.well-known/oauth-authorization-server"),
        (Method::GET, "/oauth/authorize"),
        (Method::POST, "/oauth/consent"),
        (Method::POST, "/oauth/token"),
        (Method::POST, "/oauth/revoke"),
        (Method::POST, "/oauth/register"),
        (Method::POST, "/oauth/backchannel-logout/rauthy"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {method} {path}"
        );
    }

    // /oauth/callback remains mounted.
    let cb = app
        .oneshot(
            Request::builder()
                .uri("/oauth/callback")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(cb.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn slow_anonymous_mcp_body_is_dropped() -> anyhow::Result<()> {
    let body = Body::from_stream(futures_util::stream::pending::<std::io::Result<bytes::Bytes>>());
    let started = tokio::time::Instant::now();
    assert!(public_mcp_request(Request::new(body)).await.is_none());
    assert_eq!(started.elapsed(), PUBLIC_MCP_BODY_TIMEOUT);
    Ok(())
}

#[test]
fn no_text_shows_the_tokens_of_an_invite() {
    let form = InviteAcceptForm {
        token: Some("secret".into()),
        csrf: Some("secret".into()),
        provider: None,
    };
    let text = format!("{form:?}");
    assert!(!text.contains("secret"), "{text}");
}
