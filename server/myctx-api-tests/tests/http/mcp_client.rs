use anyhow::{Context, Result};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use myctx_api_tests::with_server;
use myctx_test_support::fixtures::json_str;
use rmcp::model::{
    CacheScope, CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation,
    ProtocolVersion,
};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ClientLifecycleMode, ClientServiceExt as _};
use rstest::rstest;
use serde_json::{Value, json};

#[rstest]
#[case::initialize(ProtocolVersion::V_2025_11_25, ClientLifecycleMode::Initialize, None)]
#[case::discover(
    ProtocolVersion::V_2026_07_28,
    ClientLifecycleMode::Discover { preferred_versions: vec![ProtocolVersion::V_2026_07_28] },
    Some(CacheScope::Public)
)]
#[tokio::test]
async fn rmcp_client_saves_and_reads_a_document(
    #[case] version: ProtocolVersion,
    #[case] lifecycle: ClientLifecycleMode,
    #[case] cache_scope: Option<CacheScope>,
) -> Result<()> {
    with_server(async |env| {
        let transport = StreamableHttpClientTransport::with_client(
            env.http.clone(),
            StreamableHttpClientTransportConfig::with_uri(env.url("/mcp"))
                .auth_header(env.alice_jwt()?),
        );
        let client = ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("test-client", "1.0.0"),
        )
        .with_protocol_version(version.clone())
        .serve_with_lifecycle(transport, lifecycle)
        .await?;
        let server = client.peer_info().context("no negotiated server info")?;
        assert_eq!(server.protocol_version, version);

        let listed = client.list_tools(None).await?;
        assert!(listed.tools.iter().any(|tool| tool.name == "save_document"));
        // Only 2026-07-28 results carry cache hints, so this shows the version the server applied.
        assert_eq!(listed.cache_scope, cache_scope);

        let call = async |name: &'static str, arguments: Value| -> Result<Value> {
            let arguments = serde_json::from_value(arguments)?;
            let result = client
                .call_tool(CallToolRequestParams::new(name).with_arguments(arguments))
                .await?;
            anyhow::ensure!(result.is_error != Some(true), "{name} failed: {result:?}");
            Ok(result.into_typed()?)
        };
        let body = "Lee keeps the spare key in the blue box.";
        let saved = call(
            "save_document",
            json!({"space": env.alice_space, "title": "Spare key", "body": body, "reason": "client test"}),
        )
        .await?;
        let read = call("get_document", json!({"id": json_str(&saved, "id")?})).await?;
        assert_eq!(read["body"], body);

        client.cancel().await?;
        Ok(())
    })
    .await
}

#[rstest]
// rmcp allows localhost by default, so only the configured host list rejects it.
#[case::wrong_host(Some((header::HOST, "localhost")), 0, StatusCode::FORBIDDEN)]
#[case::foreign_origin(
    Some((header::ORIGIN, "https://other.example.com")),
    0,
    StatusCode::FORBIDDEN
)]
#[case::body_over_limit(None, 1, StatusCode::PAYLOAD_TOO_LARGE)]
#[tokio::test]
async fn mcp_rejects_untrusted_or_oversized_requests(
    #[case] replaced_header: Option<(HeaderName, &'static str)>,
    #[case] extra_bytes: usize,
    #[case] rejected: StatusCode,
) -> Result<()> {
    with_server(async |env| {
        let jwt = env.alice_jwt()?;
        let list_tools = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
        // Header checks answer before the body is read, so a large upload could fail mid-send.
        let padding = if extra_bytes > 0 {
            env.config.server.mcp_max_request_body_bytes - list_tools.len()
        } else {
            0
        };
        let send = async |replaced: HeaderMap, padding: usize| -> Result<StatusCode> {
            let response = env
                .http
                .post(env.url("/mcp"))
                .bearer_auth(&jwt)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::HOST, env.config.server.public_host()?)
                .header(header::ORIGIN, &env.base_url)
                .headers(replaced)
                .body(format!("{list_tools}{}", " ".repeat(padding)))
                .send()
                .await?;
            Ok(response.status())
        };

        assert_eq!(send(HeaderMap::new(), padding).await?, StatusCode::OK);
        let replaced = replaced_header
            .map(|(name, value)| (name, HeaderValue::from_static(value)))
            .into_iter()
            .collect();
        assert_eq!(send(replaced, padding + extra_bytes).await?, rejected);
        Ok(())
    })
    .await
}
