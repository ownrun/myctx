//! Settings that are not the defaults reach the routes that use them.
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use http::{Method, StatusCode, header};
use jiff::{SignedDuration, Timestamp};
use myctx_api_tests::app_with;
use myctx_config::{FreshAuthTtl, InitialMessages, PollInterval};
use myctx_test_server::fixtures::{TestServer, json_str};
use serde_json::{Value, json};

const MAX_SAVE_BYTES: usize = 3_000;

pub fn app(env: &TestServer) -> Result<Router> {
    let mut config = (*env.config).clone();
    config.server.trash_days = 3;
    config.server.mcp_max_request_body_bytes = MAX_SAVE_BYTES;
    config.auth.sessions.fresh_auth_ttl = FreshAuthTtl::try_new(Duration::from_mins(4))?;
    config.connectors.default_poll_interval = PollInterval::try_new(Duration::from_mins(7))?;
    config.connectors.max_initial_messages = InitialMessages::try_new(40)?;
    app_with(env, Arc::new(config))
}

pub async fn run(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let time =
        |value: &Value, key: &str| -> Result<Timestamp> { Ok(json_str(value, key)?.parse()?) };

    let me = alice.get_json("/api/me").await?;
    let defaults = json!({ "max_initial_messages": 40, "poll_interval_secs": 420 });
    assert_eq!(me["defaults"], defaults);
    assert_eq!(me["trash_days"], 3);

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
    let change = json!({ "expected_revision": 1, "text": "Serviced in May" }).to_string();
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
    let version = format!("{path}/versions/1/delete");
    for whole_record in [false, true] {
        let revision = alice.get_json(&path).await?["revision"].clone();
        let (delete, seen) = if whole_record {
            (
                "/api/content/records/delete",
                json!({ "ids": [id], "expected_revisions": { id.to_string(): revision } }),
            )
        } else {
            (version.as_str(), json!({ "expected_revision": revision }))
        };
        let deleted = alice.change(Method::POST, delete, seen).await?;
        // The clock of the database, because it can differ from the one of the test.
        let in_three_days: bool = sqlx::query_scalar(
            "SELECT $1::timestamptz - interval '3 days'
                    BETWEEN clock_timestamp() - interval '5 minutes' AND clock_timestamp()",
        )
        .bind(json_str(&deleted, "purge_at")?)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        assert!(in_three_days, "{deleted}");
    }
    Ok(())
}
