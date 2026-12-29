//! Settings that are not the defaults reach the routes that use them.
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use http::{Method, StatusCode, header};
use jiff::{SignedDuration, Timestamp};
use myctx_api_tests::app_with;
use myctx_test_support::fixtures::{TestServer, json_str};
use serde_json::{Value, json};

const MAX_SAVE_BYTES: usize = 3_000;

pub fn app(env: &TestServer) -> Result<Router> {
    let mut config = (*env.config).clone();
    config.server.trash_days = 3;
    config.server.mcp_max_request_body_bytes = MAX_SAVE_BYTES;
    config.auth.sessions.fresh_auth_ttl = Duration::from_mins(4);
    config.sources.default_poll_interval = Duration::from_mins(7);
    config.sources.max_initial_messages = 40;
    app_with(env, Arc::new(config))
}

pub async fn run(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let time =
        |value: &Value, key: &str| -> Result<Timestamp> { Ok(json_str(value, key)?.parse()?) };

    let me = alice.get_json("/api/me").await?;
    let defaults = json!({ "max_initial_messages": 40, "poll_interval_secs": 420 });
    assert_eq!(me["defaults"], defaults);

    let auth = alice.get_json("/api/auth").await?;
    assert_eq!(auth["mcp_url"], env.url("/mcp"));
    assert_eq!(
        time(&auth, "fresh_auth_until")?.duration_since(time(&auth, "authenticated_at")?),
        SignedDuration::from_mins(4)
    );

    // A request that saves a document has the limit of the settings.
    let id = env
        .add_document(env.alice_id, &env.alice_space, "Boiler", false)
        .await?;
    let path = format!("/api/content/records/{id}");
    let change = json!({ "expected_revision": 1, "body": "Serviced in May" }).to_string();
    for (bytes, expected) in [
        (MAX_SAVE_BYTES + 1, StatusCode::PAYLOAD_TOO_LARGE),
        (MAX_SAVE_BYTES, StatusCode::OK),
    ] {
        let response = env
            .http
            .patch(env.url(&path))
            .header(header::ORIGIN, &env.base_url)
            .header(header::COOKIE, &alice.cookie)
            .header("x-csrf-token", &alice.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(format!("{change:bytes$}"))
            .send()
            .await?;
        assert_eq!(response.status(), expected);
    }

    // The trash keeps an earlier version and the whole document for three days.
    for deleted in [
        format!("{path}/versions/1/delete"),
        format!("{path}/delete"),
    ] {
        let revision = alice.get_json(&path).await?["revision"].clone();
        let deleted = alice
            .req_json(
                Method::POST,
                &deleted,
                Some(json!({ "expected_revision": revision })),
                StatusCode::OK,
            )
            .await?;
        let left = time(&deleted, "purge_at")?.duration_since(Timestamp::now());
        let days = SignedDuration::from_hours(3 * 24);
        assert!(
            left <= days && left > days - SignedDuration::from_mins(5),
            "{left:?}"
        );
    }
    Ok(())
}
