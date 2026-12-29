//! Settings that are not the defaults reach the routes that use them.
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Method, StatusCode, header};
use jiff::{SignedDuration, Timestamp};
use myctx_access::Access;
use myctx_api_tests::app_with;
use myctx_auth::SignIns;
use myctx_plugins::Connections;
use myctx_records::Records;
use myctx_requests::Requests;
use myctx_routes::ConsoleState;
use myctx_routes::options::HttpOptions;
use myctx_search::Search;
use myctx_server::options::http_options;
use myctx_test_support::fixtures::{TestServer, WebClient, build_multipart_body, json_str};
use myctx_test_support::mocks::mock_plugins;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const MAX_SAVE_BYTES: usize = 3_000;

pub fn app(env: &TestServer) -> Result<Router> {
    let mut config = (*env.config).clone();
    config.server.trash_days = 3;
    config.server.mcp_max_request_body_bytes = MAX_SAVE_BYTES;
    config.auth.sessions.fresh_auth_ttl = Duration::from_mins(4);
    config.plugins.default_poll_interval = Duration::from_mins(7);
    config.plugins.max_initial_messages = 40;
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
        let deleted = alice
            .req_json(Method::POST, delete, Some(seen), StatusCode::OK)
            .await?;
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
    uploads_need_a_store_that_accepts_files(env, &alice).await
}

async fn uploads_need_a_store_that_accepts_files(
    env: &TestServer,
    person: &WebClient<'_>,
) -> Result<()> {
    for (accepts_files, expected) in [(false, StatusCode::FORBIDDEN), (true, StatusCode::CREATED)] {
        let app = myctx_routes::router(Arc::new(ConsoleState {
            options: Arc::new(HttpOptions {
                accepts_files,
                ..http_options(&env.config)
            }),
            access: Access::new(env.pools.clone()),
            records: Records::new(env.pools.clone()),
            requests: Requests::new(env.pools.clone(), env.config.server.trash_days),
            search: Search::new(Arc::default(), env.pools.clone()),
            sign_ins: SignIns::new(env.pools.clone()),
            connections: Connections::new(env.pools.clone(), mock_plugins()),
            oauth: env.oauth.clone(),
            plugins: None,
            blobs: env.blobs.clone(),
            transfers: env.files.transfers.clone(),
        }));
        let form = build_multipart_body(
            "settings",
            &[],
            Some(("file", "note.txt", "text/plain", b"Boiler")),
        );
        let request = http::Request::post("/api/content/files")
            .header(header::ORIGIN, &env.base_url)
            .header(header::COOKIE, &person.cookie)
            .header("x-csrf-token", &person.csrf)
            .header(
                header::CONTENT_TYPE,
                "multipart/form-data; boundary=settings",
            )
            .body(Body::from(form))?;
        let response = app.oneshot(request).await?;
        let status = response.status();
        let answer = to_bytes(response.into_body(), 64 * 1024).await?;
        let answer = String::from_utf8_lossy(&answer);
        assert_eq!(status, expected, "{answer}");
        assert_eq!(answer.contains("read-only"), !accepts_files, "{answer}");
    }
    Ok(())
}
