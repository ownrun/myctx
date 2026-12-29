use std::collections::HashMap;
use std::sync::Arc;

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::{StatusCode, header};
use myctx::blobs_cli::render_keys_init_snippet;
use myctx::doctor::check_blob_stores;
use myctx::server::{ServerComponents, build_app};
use myctx_admin::blobs::{VerifyBlobsOptions, run_verify_blobs_encrypted};
use myctx_blobs::MockS3Server;
use myctx_blobs::maintenance::{
    RecoverBlobOfflineOptions, run_keys_init_encrypted, run_keys_rewrap_encrypted,
    run_recover_blob_offline,
};
use myctx_blobs::test_helpers::TestTempDir;
use myctx_blobs::{BlobStore, EncryptedStore, S3EncryptedBlobStore, StoreRegistry};
use myctx_config::{Config, S3Credentials, StoreSecrets};
use myctx_files::FilesState;
use myctx_http::oauth::oauth_options;
use myctx_keyfiles::ParsedIdentities;
use myctx_oauth::OAuthState;
use myctx_test_support::fixtures::{
    FULL_MCP_SCOPES, TEST_OIDC_ISSUER, TestServer, build_multipart_body,
    default_test_runtime_secrets, mint_web_cookie,
};
use myctx_types::{BlobRef, StoreName};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use uuid::Uuid;

/// Live PG 18.7 + `MockS3Server` E2E test for RFC 0006 Phase 1:
/// - `keys init` bootstrap (uploads `keys/gen-1.age` with `If-None-Match: *`, rejects overwrite)
/// - `StoreRegistry` permanent coexistence (`local` + `myb2` S3, `default_store = "myb2"`) and remote-only startup
/// - Single-shot `PutObject` (MCP `upload_file` + `POST /u/{tok}`) AND multi-part encrypted upload
///   (`PUT /u/{tok}/raw`, 10.5 MiB with `upload_cutoff_bytes = 2 MiB`, `multipart_chunks_per_part = 5` -> R2 equal non-final parts)
/// - `context.record_versions` persists `store:myb2/v1/<uuidv7>` & exact `external_size_bytes`;
///   Console `GET /api/content/records/{id}` hides both `blob:sha256/*` and `store:*`
/// - Full `GET`, interior `Range 206`, full-span `206` (`bytes=0-`), Console `?inline=1`, and zero-call `HEAD`
///   (`mock_s3.request_count()` delta == 0) on BOTH `/f/raw` AND Console `/api/content/files/{id}`
/// - Permanent coexistence: downloading pre-existing `blob:sha256/...` + new `store:myb2/v1/...` from same document
/// - `keys rewrap` PQ rotation (`id1` -> `id2`) with `If-Match` CAS; reopening with ONLY `id2` works & `id1` fails
/// - `verify-blobs` passes intact, fails on 1-byte tamper, and streaming full `GET` aborts short of `Content-Length`
/// - Standalone offline `recover-blob` decrypts raw S3 ciphertext + `gen-1.age` + offline recovery key with zero DB/S3
/// - `doctor` check `[3]` passes on valid store and warns on unlisted `gen-99.age`
#[expect(
    clippy::disallowed_methods,
    reason = "the test expects this role to be rejected"
)]
pub async fn s3_files(env: &TestServer) -> Result<()> {
    let mock_s3 = MockS3Server::start("myctx-api-blobs").await?;
    let store_name = StoreName::parse_strict("myb2")?;

    // Generate 3 distinct hybrid PQ age identities: server id1, server id2 (rotated), and offline recovery key.
    let id1 = age::pq::Identity::generate();
    let id2 = age::pq::Identity::generate();
    let recovery_id = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let pub2 = id2.to_public().to_string();
    let pub_recovery = recovery_id.to_public().to_string();
    let id1_raw = SecretString::from(id1.to_string().expose_secret().to_string());
    let id2_raw = SecretString::from(id2.to_string().expose_secret().to_string());
    let recovery_raw = recovery_id.to_string().expose_secret().to_string();

    let access_key = "AKIAE2EPHASE1KEY";
    let secret_key = "e2e-phase1-super-secret-s3-key";

    // ------------------------------------------------------------------------
    // 1. `keys init` in bootstrap mode (uploads `prod/keys/gen-1.age` with If-None-Match: *)
    // ------------------------------------------------------------------------
    let bootstrap_toml = format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{endpoint}"
region = "us-east-1"
bucket = "{bucket}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}", "{pub_recovery}"]
"#,
        endpoint = mock_s3.endpoint(),
        bucket = mock_s3.bucket(),
    );
    let bootstrap_bundle = Config::from_toml_for_encrypted_keys_init_with_env(
        &bootstrap_toml,
        &store_name,
        |var| match var {
            "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some(access_key.to_string()),
            "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some(secret_key.to_string()),
            _ => None,
        },
        |_p| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;

    let parsed_id1 = ParsedIdentities::parse(id1.to_string().expose_secret(), false)?;
    let init_outcome = run_keys_init_encrypted(&bootstrap_bundle, Some(&parsed_id1), false).await?;
    assert_eq!(init_outcome.gen_id, 1);
    assert_eq!(init_outcome.min_next_gen, 2);
    assert_eq!(init_outcome.object_key, "prod/keys/gen-1.age");
    assert!(init_outcome.roundtrip_verified);
    assert_eq!(init_outcome.commitment.as_str().len(), 64);
    let snippet = render_keys_init_snippet(
        &init_outcome,
        &bootstrap_bundle.target.encryption().recipients,
    );
    assert!(snippet.contains(&format!("store_id = \"{}\"", init_outcome.store_id)));
    assert!(snippet.contains("active_gen = 1"));
    assert!(snippet.contains("min_next_gen = 2"));
    assert!(snippet.contains(init_outcome.commitment.as_str()));

    // Second `keys init` MUST fail closed via `If-None-Match: *` (refusing overwrite of `gen-1.age`).
    assert!(
        run_keys_init_encrypted(&bootstrap_bundle, Some(&parsed_id1), false)
            .await
            .is_err(),
        "second keys init must fail via If-None-Match: *"
    );

    // ------------------------------------------------------------------------
    // 2. Seed a pre-existing local `blob:sha256/...` file on a document (for permanent coexistence)
    // ------------------------------------------------------------------------
    let alice_jwt_local = env.alice_jwt()?;
    let (is_err, created_document, _) = env
        .call_tool(
            &alice_jwt_local,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "S3 Phase 1 Coexistence Dossier",
                "body": "Holds both legacy local blob and encrypted S3 LCB2 blobs.",
                "tags": ["s3", "coexistence"],
                "reason": "e2e s3 phase1 setup"
            }),
        )
        .await?;
    assert!(!is_err, "save_record failed: {created_document}");
    let document_id_str = created_document["id"]
        .as_str()
        .context("missing document id")?
        .to_string();
    let _ = Uuid::parse_str(&document_id_str)?;

    let local_payload = b"%PDF-1.4\nLegacy local blob coexistence test payload!\n%%EOF\n";
    let (is_err, local_up, _) = env
        .call_tool(
            &alice_jwt_local,
            "upload_file",
            json!({
                "document_id": document_id_str,
                "filename": "legacy-local.pdf",
                "description": "Pre-existing local blob",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(local_payload),
                "reason": "seed legacy local blob"
            }),
        )
        .await?;
    assert!(!is_err, "local upload_file failed: {local_up}");
    let local_file_id = Uuid::parse_str(local_up["id"].as_str().context("missing local file id")?)?;
    let local_uri: String =
        sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.record_id = $1")
            .bind(local_file_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert!(
        local_uri.starts_with("blob:sha256/"),
        "expected legacy local URI, got {local_uri}"
    );

    // ------------------------------------------------------------------------
    // 3. Verify remote-only S3 config starts with ZERO local `blob_dir`
    // ------------------------------------------------------------------------
    let build_s3_secrets = |id_secret: &SecretString| {
        let mut store_secrets = HashMap::new();
        store_secrets.insert(
            store_name.clone(),
            StoreSecrets {
                s3: Some(S3Credentials {
                    access_key_id: SecretString::from(access_key.to_string()),
                    access_key_id_path: None,
                    secret_access_key: SecretString::from(secret_key.to_string()),
                    secret_access_key_path: None,
                    session_token: None,
                    session_token_path: None,
                }),
                identities: Some(id_secret.clone()),
                identities_path: None,
            },
        );
        let mut secrets = default_test_runtime_secrets(env.proxy_url.clone(), HashMap::new());
        secrets.store_secrets = store_secrets;
        secrets
    };

    let remote_only_toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "http://127.0.0.1:18091"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "{TEST_OIDC_ISSUER}"
internal_url = "http://{rauthy_addr}"
forward_public_host = true
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
required_scopes = ["context:read"]

[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{endpoint}"
region = "us-east-1"
bucket = "{bucket}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = ["{pub1}", "{pub_recovery}"]
"#,
        rauthy_addr = env.rauthy.addr,
        endpoint = mock_s3.endpoint(),
        bucket = mock_s3.bucket(),
        store_id = init_outcome.store_id,
        commitment = init_outcome.commitment,
    );
    let remote_only_cfg =
        Config::from_toml_and_secrets(&remote_only_toml, build_s3_secrets(&id1_raw))?;
    remote_only_cfg.verify_runtime_prereqs()?;
    let remote_only_reg = StoreRegistry::open_from_config(&remote_only_cfg).await?;
    assert!(remote_only_reg.local_store().is_none());
    assert!(remote_only_reg.s3_store(&store_name).is_some());

    // ------------------------------------------------------------------------
    // 4. Start live Axum server with `StoreRegistry` (`local` + `myb2`, `default_store = "myb2"`)
    // ------------------------------------------------------------------------
    let s3_listener = TcpListener::bind("127.0.0.1:0").await?;
    let s3_addr = s3_listener.local_addr()?;
    let s3_base_url = format!("http://{s3_addr}");

    let make_dual_store_toml = |recipients_toml: &str| {
        format!(
            r#"
[server]
bind_addr = "{s3_addr}"
public_base_url = "{s3_base_url}"
db_max_connections = 8
db_file_pool_connections = 2

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "{TEST_OIDC_ISSUER}"
internal_url = "http://{rauthy_addr}"
forward_public_host = true
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
required_scopes = ["context:read"]

[files]
default_store = "myb2"
max_blob_bytes = 20971520
max_direct_upload_bytes = 1048576
upload_cutoff_bytes = 2097152
multipart_chunks_per_part = 5
max_proxied_chunks_per_part = 16
download_ttl = "15m"
upload_ttl = "10m"
max_inline_image_bytes = 1572864
max_concurrent_transfers = 4
allow_inline_images = true

[files.stores.local]
type = "local"
blob_dir = "{blob_dir}"

[files.stores.myb2]
type = "s3"
endpoint = "{endpoint}"
region = "us-east-1"
bucket = "{bucket}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = [{recipients_toml}]
"#,
            rauthy_addr = env.rauthy.addr,
            blob_dir = env.blob_dir.display(),
            endpoint = mock_s3.endpoint(),
            bucket = mock_s3.bucket(),
            store_id = init_outcome.store_id,
            commitment = init_outcome.commitment,
        )
    };

    let dual_toml_v1 = make_dual_store_toml(&format!("\"{pub1}\", \"{pub_recovery}\""));
    let mut s3_config_mut =
        Config::from_toml_and_secrets(&dual_toml_v1, build_s3_secrets(&id1_raw))?;
    s3_config_mut.verify_runtime_prereqs()?;
    let registry = Arc::new(StoreRegistry::open_from_config(&s3_config_mut).await?);
    assert!(
        s3_config_mut
            .secrets
            .store_identities(&store_name)
            .is_some()
    );
    s3_config_mut.secrets.drop_private_keys();
    assert!(
        s3_config_mut
            .secrets
            .store_identities(&store_name)
            .is_none(),
        "raw age private identities must be dropped from RuntimeSecrets after boot"
    );
    let s3_config = Arc::new(s3_config_mut);
    let blobs: Arc<dyn BlobStore> = registry.clone();
    let s3_oauth = Arc::new(OAuthState::new(
        oauth_options(&s3_config),
        env.pools.clone(),
    )?);
    let s3_files = Arc::new(FilesState::with_registry(
        s3_config.clone(),
        env.pools.clone(),
        registry.clone(),
    ));
    let s3_app = build_app(ServerComponents {
        config: s3_config.clone(),
        pools: env.pools.clone(),
        oauth: s3_oauth.clone(),
        files: s3_files,
        blobs,
        sources: None,
    })?;
    let s3_server_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(s3_listener, s3_app).await {
            tracing::error!("mock server failed: {err}");
        }
    });

    let alice_jwt = env.rauthy.sign_access_token(
        &format!("{s3_base_url}/mcp"),
        "rauthy-sub-alice",
        FULL_MCP_SCOPES,
    )?;
    let alice_cookie = mint_web_cookie(
        &env.pools,
        env.alice_id,
        TEST_OIDC_ISSUER,
        "rauthy-sub-alice",
    )
    .await?;

    let mcp_call_s3 = |name: &'static str, args: Value| {
        let http = env.http.clone();
        let url = format!("{s3_base_url}/mcp");
        let jwt = alice_jwt.clone();
        async move {
            let resp = http
                .post(&url)
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(header::CONTENT_TYPE, "application/json")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .send()
                .await?;
            assert_eq!(resp.status(), StatusCode::OK);
            let rpc: Value = resp.json().await?;
            let result = rpc["result"].clone();
            let is_err = result["isError"].as_bool().unwrap_or(false);
            let text = result["content"][0]["text"]
                .as_str()
                .context("missing MCP text block")?;
            let payload: Value = serde_json::from_str(text)?;
            Ok::<(bool, Value, Value), anyhow::Error>((is_err, payload, result))
        }
    };

    // Check `/readyz` returns 200 OK
    let ready_resp = env.http.get(format!("{s3_base_url}/readyz")).send().await?;
    assert_eq!(ready_resp.status(), StatusCode::OK);

    // ------------------------------------------------------------------------
    // 5. Upload small file (MCP `upload_file`, PNG -> single-shot PutObject),
    //    small PDF (`POST /u/{tok}` multipart form -> single-shot PutObject),
    //    and large 10.5 MiB PDF (`PUT /u/{tok}/raw` -> R2-compliant streaming multipart upload!)
    // ------------------------------------------------------------------------
    // Minimal valid 1x1 PNG (67 bytes)
    let small_png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let (is_err, png_up, _) = mcp_call_s3(
        "upload_file",
        json!({
            "document_id": document_id_str,
            "filename": "tiny-s3.png",
            "description": "Small PNG via MCP upload_file",
            "mime_type": "image/png",
            "content_base64": B64_STD.encode(&small_png),
            "reason": "e2e small s3 png"
        }),
    )
    .await?;
    assert!(!is_err, "MCP upload_file to S3 failed: {png_up}");
    let png_file_id = Uuid::parse_str(png_up["id"].as_str().context("missing png file id")?)?;
    assert_eq!(png_up["size_bytes"], small_png.len() as u64);

    // Verify MCP `get_file(inline_image: true)` decrypts the S3 PNG cleanly!
    let (is_err, png_gf, png_raw_result) = mcp_call_s3(
        "get_file",
        json!({
            "id": png_file_id.to_string(),
            "inline_image": true
        }),
    )
    .await?;
    assert!(!is_err, "get_file(inline_image) failed: {png_gf}");
    let content_blocks = png_raw_result["content"]
        .as_array()
        .context("missing content array")?;
    assert!(
        content_blocks
            .iter()
            .any(|b| b["type"] == "image" && b["mimeType"] == "image/png"),
        "expected inline decrypted PNG image block from S3, got: {png_raw_result}"
    );

    // Upload small PDF via `POST /u/{tok}` multipart form
    let (is_err, form_cap, _) = mcp_call_s3(
        "create_upload_link",
        json!({
            "document_id": document_id_str,
            "description": "Small PDF via browser form POST /u/{tok}",
            "reason": "e2e s3 form upload"
        }),
    )
    .await?;
    assert!(!is_err);
    let form_upload_url = form_cap["upload_url"]
        .as_str()
        .context("missing upload_url")?
        .to_string();
    let small_pdf = b"%PDF-1.4\nSmall S3 single-shot PDF payload!\n%%EOF\n".to_vec();
    let boundary = "----myctxS3Phase1Boundary";
    let mp_body = build_multipart_body(
        boundary,
        &[],
        Some(("file", "small-form.pdf", "application/pdf", &small_pdf)),
    );
    let form_resp = env
        .http
        .post(&form_upload_url)
        .header(header::ORIGIN, &s3_base_url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp_body)
        .send()
        .await?;
    assert_eq!(form_resp.status(), StatusCode::OK);

    // Upload 10.5 MiB PDF via `PUT /u/{tok}/raw`:
    // With `upload_cutoff_bytes = 2 MiB` and `multipart_chunks_per_part = 5` (5 MiB/part),
    // 10.5 MiB splits into 2 strictly equal non-final parts (5_243_080 B each) + 1 final part,
    // exercising S3 streaming multipart upload & MockS3Server's strict R2 part-size enforcement!
    let (is_err, raw_cap, _) = mcp_call_s3(
        "create_upload_link",
        json!({
            "document_id": document_id_str,
            "description": "10.5 MiB multipart encrypted PDF",
            "reason": "e2e s3 multipart raw upload"
        }),
    )
    .await?;
    assert!(!is_err);
    let raw_upload_url = raw_cap["raw_upload_url"]
        .as_str()
        .context("missing raw_upload_url")?
        .to_string();
    let large_len: usize = 10 * 1_048_576 + 524_288; // 10.5 MiB
    let mut large_pdf = vec![0u8; large_len];
    large_pdf.iter_mut().enumerate().for_each(|(i, b)| {
        *b = ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8;
    });
    large_pdf[..9].copy_from_slice(b"%PDF-1.4\n");
    large_pdf[large_len - 6..].copy_from_slice(b"\n%%EOF");

    let raw_put_resp = env
        .http
        .put(&raw_upload_url)
        .header("x-filename", "large-multipart.pdf")
        .header("x-description", "10.5 MiB multipart PDF")
        .header(header::CONTENT_TYPE, "application/pdf")
        .body(large_pdf.clone())
        .send()
        .await?;
    assert_eq!(
        raw_put_resp.status(),
        StatusCode::CREATED,
        "10.5 MiB multipart PUT /u/{{tok}}/raw failed"
    );
    let raw_put_json: Value = raw_put_resp.json().await?;
    let large_file_id = Uuid::parse_str(
        raw_put_json["file_id"]
            .as_str()
            .context("missing large file_id")?,
    )?;
    assert_eq!(raw_put_json["size_bytes"], large_len as u64);
    assert_eq!(
        mock_s3.active_multipart_uploads(),
        0,
        "all multipart uploads must be completed/cleaned up"
    );

    // ------------------------------------------------------------------------
    // 6. Verify `context.record_versions` persistence & Console JSON URI hiding
    // ------------------------------------------------------------------------
    let large_row = sqlx::query(
        "SELECT b.uri, f.size_bytes, f.checksum
         FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum
         WHERE f.record_id = $1",
    )
    .bind(large_file_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    let large_uri: String = large_row.get("uri");
    let large_ext_size: Option<i64> = large_row.get("size_bytes");
    let large_checksum: String = large_row.get("checksum");
    assert_eq!(large_ext_size, Some(large_len as i64));
    let large_blob_id = match BlobRef::parse(&large_uri) {
        Some(BlobRef::StoreV1 { store, blob_id }) if store.as_str() == "myb2" => blob_id,
        other => anyhow::bail!("expected store:myb2/v1/<uuidv7>, got {large_uri:?} ({other:?})"),
    };

    // Console `GET /api/content/records/{id}` MUST return exact `size_bytes` with 0 S3 calls
    // AND hide BOTH `blob:sha256/*` and `store:myb2/v1/*` (`external_uri == null`)!
    let reqs_before_list = mock_s3.request_count();
    let console_document_resp = env
        .http
        .get(format!(
            "{s3_base_url}/api/content/records/{document_id_str}"
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(console_document_resp.status(), StatusCode::OK);
    assert_eq!(
        mock_s3.request_count(),
        reqs_before_list,
        "Console GET /api/content/records/{{id}} must make 0 S3 calls to list files"
    );
    let console_document_json: Value = console_document_resp.json().await?;
    let console_files = console_document_json["files"]
        .as_array()
        .context("missing files array in Console document detail")?;
    assert_eq!(console_files.len(), 4);
    console_files.iter().for_each(|f| {
        assert!(
            f["external_uri"].is_null(),
            "Console JSON must hide both blob:sha256/* and store:* URIs, got: {f}"
        );
        assert_eq!(f["downloadable"], true);
        assert!(f["size_bytes"].as_u64().is_some());
    });

    // ------------------------------------------------------------------------
    // 7. Downloads on `/f/raw` AND Console `/api/content/files/{id}`:
    //    - Zero-call `HEAD` (ignoring `Range` per RFC 9110 Section 14.2 -> 200 OK)
    //    - Full `GET`, interior `Range 206` across chunk boundary, full-span `206` (`bytes=0-`)
    //    - Console `?inline=1` magic-byte verification
    //    - Permanent coexistence: pre-existing `blob:sha256/...` + new `store:myb2/v1/...`
    // ------------------------------------------------------------------------
    let program_auth = |fid: Uuid| async move {
        let (is_err, gf, _) = mcp_call_s3("get_file", json!({ "id": fid.to_string() })).await?;
        assert!(!is_err, "get_file failed: {gf}");
        gf["raw_download_header"]
            .as_str()
            .and_then(|header| header.strip_prefix("Authorization: "))
            .map(str::to_owned)
            .context("missing raw_download_header")
    };
    let raw_url = format!("{s3_base_url}/f/raw");
    let large_auth = program_auth(large_file_id).await?;

    // (a) Zero-call `HEAD` on `/f/raw` (even with `Range: bytes=0-15` -> 200 OK per RFC 9110 Section 14.2!)
    let s3_before_head_f = mock_s3.request_count();
    let head_f = env
        .http
        .head(&raw_url)
        .header(header::AUTHORIZATION, &large_auth)
        .header(header::RANGE, "bytes=0-15")
        .send()
        .await?;
    assert_eq!(head_f.status(), StatusCode::OK);
    assert_eq!(
        head_f
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(large_len.to_string().as_str())
    );
    assert_eq!(
        head_f
            .headers()
            .get(header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert_eq!(
        mock_s3.request_count(),
        s3_before_head_f,
        "HEAD /f/raw must make ZERO S3 calls"
    );

    // (b) Zero-call `HEAD` on Console `/api/content/files/{id}` (with `?inline=1` + `Range` -> 200 OK, conservative attachment, 0 S3 calls!)
    let console_large_url = format!("{s3_base_url}/api/content/files/{large_file_id}");
    let s3_before_head_c = mock_s3.request_count();
    let head_c = env
        .http
        .head(format!("{console_large_url}?inline=1"))
        .header(header::COOKIE, &alice_cookie)
        .header(header::RANGE, "bytes=0-15")
        .send()
        .await?;
    assert_eq!(head_c.status(), StatusCode::OK);
    assert_eq!(
        head_c
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(large_len.to_string().as_str())
    );
    assert!(
        head_c
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|cd| cd.starts_with("attachment;")),
        "Console HEAD must use conservative attachment disposition"
    );
    assert_eq!(
        mock_s3.request_count(),
        s3_before_head_c,
        "HEAD /api/content/files/{{id}} must make ZERO S3 calls"
    );

    // (c) Full `GET` on `/f/raw` & Console `/api/content/files/{id}?inline=1`
    let get_f = env
        .http
        .get(&raw_url)
        .header(header::AUTHORIZATION, &large_auth)
        .send()
        .await?;
    assert_eq!(get_f.status(), StatusCode::OK);
    assert_eq!(get_f.bytes().await?.as_ref(), large_pdf.as_slice());

    let get_c_inline = env
        .http
        .get(format!("{console_large_url}?inline=1"))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(get_c_inline.status(), StatusCode::OK);
    assert_eq!(
        get_c_inline
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/pdf")
    );
    assert!(
        get_c_inline
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|cd| cd.starts_with("inline;"))
    );
    let inline_etag = get_c_inline
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .context("missing ETag on Console inline file GET")?
        .to_string();
    assert_eq!(
        get_c_inline
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-cache")
    );
    assert_eq!(
        get_c_inline
            .headers()
            .get(header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some("Cookie")
    );
    assert_eq!(get_c_inline.bytes().await?.as_ref(), large_pdf.as_slice());

    // Revalidating with matching If-None-Match MUST return 304 Not Modified with ZERO S3 calls!
    let s3_before_304 = mock_s3.request_count();
    let get_c_304 = env
        .http
        .get(format!("{console_large_url}?inline=1"))
        .header(header::COOKIE, &alice_cookie)
        .header(header::IF_NONE_MATCH, &inline_etag)
        .send()
        .await?;
    assert_eq!(get_c_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        get_c_304
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(inline_etag.as_str())
    );
    assert_eq!(
        mock_s3.request_count(),
        s3_before_304,
        "304 Not Modified on Console /api/content/files/{{id}} must make ZERO S3 calls"
    );

    // Unauthenticated request with valid If-None-Match MUST still fail with 401 (never 304).
    let unauth_304 = env
        .http
        .get(format!("{console_large_url}?inline=1"))
        .header(header::IF_NONE_MATCH, &inline_etag)
        .send()
        .await?;
    assert_eq!(unauth_304.status(), StatusCode::UNAUTHORIZED);

    // (d) Interior `Range 206` crossing 1 MiB chunk boundary (`bytes=1048570-1048590`, 21 bytes)
    let r_start = 1_048_570usize;
    let r_end = 1_048_590usize;
    let expected_cr = format!("bytes {r_start}-{r_end}/{large_len}");
    for (label, url, name, value) in [
        (
            "/f/raw",
            raw_url.as_str(),
            header::AUTHORIZATION,
            large_auth.as_str(),
        ),
        (
            "Console /api/content/files/{id}",
            console_large_url.as_str(),
            header::COOKIE,
            alice_cookie.as_str(),
        ),
    ] {
        let resp = env
            .http
            .get(url)
            .header(name, value)
            .header(header::RANGE, format!("bytes={r_start}-{r_end}"))
            .send()
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::PARTIAL_CONTENT,
            "{label} interior Range must be 206"
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some(expected_cr.as_str())
        );
        assert_eq!(resp.bytes().await?.as_ref(), &large_pdf[r_start..=r_end]);
    }

    // (e) Full-span `206` (`bytes=0-`) on BOTH `/f/raw` AND Console `/api/content/files/{id}`
    let full_cr = format!("bytes 0-{}/{large_len}", large_len - 1);
    for (label, url, name, value) in [
        (
            "/f/raw",
            raw_url.as_str(),
            header::AUTHORIZATION,
            large_auth.as_str(),
        ),
        (
            "Console /api/content/files/{id}",
            console_large_url.as_str(),
            header::COOKIE,
            alice_cookie.as_str(),
        ),
    ] {
        let resp = env
            .http
            .get(url)
            .header(name, value)
            .header(header::RANGE, "bytes=0-")
            .send()
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::PARTIAL_CONTENT,
            "{label} full-span Range must be 206"
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some(full_cr.as_str())
        );
        assert_eq!(resp.bytes().await?.as_ref(), large_pdf.as_slice());
    }

    // (f) Permanent coexistence: download pre-existing `blob:sha256/...` local file from SAME S3-default server!
    let local_auth = program_auth(local_file_id).await?;
    let local_dl_resp = env
        .http
        .get(&raw_url)
        .header(header::AUTHORIZATION, &local_auth)
        .send()
        .await?;
    assert_eq!(local_dl_resp.status(), StatusCode::OK);
    assert_eq!(
        local_dl_resp.bytes().await?.as_ref(),
        local_payload.as_slice()
    );

    let local_console_resp = env
        .http
        .get(format!("{s3_base_url}/api/content/files/{local_file_id}"))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(local_console_resp.status(), StatusCode::OK);
    assert_eq!(
        local_console_resp.bytes().await?.as_ref(),
        local_payload.as_slice()
    );

    // ------------------------------------------------------------------------
    // 8. `keys rewrap` (Playbook A: hold BOTH `id1` + `id2` during rotation; verify round-trip + `If-Match` CAS)
    // ------------------------------------------------------------------------
    let dual_toml_v2 = make_dual_store_toml(&format!("\"{pub2}\", \"{pub_recovery}\""));
    let both_ids = format!(
        "{}\n{}\n",
        id1.to_string().expose_secret(),
        id2.to_string().expose_secret()
    );
    let rewrap_bundle = Config::from_toml_for_encrypted_cli_with_env(
        &dual_toml_v2,
        &store_name,
        true,
        |var| match var {
            "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some(access_key.to_string()),
            "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some(secret_key.to_string()),
            "MYCTX_STORE_MYB2_IDENTITIES" => Some(both_ids.clone()),
            _ => None,
        },
        |_p| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let rewrap_out = run_keys_rewrap_encrypted(&rewrap_bundle, None, None, None, false).await?;
    assert_eq!(rewrap_out.rewrapped.len(), 1);
    assert_eq!(rewrap_out.rewrapped[0].gen_id, 1);
    assert_ne!(
        rewrap_out.rewrapped[0].old_etag,
        rewrap_out.rewrapped[0].new_etag
    );

    // Reopen `S3EncryptedBlobStore` with ONLY `id2` -> reads existing blobs seamlessly!
    let s3_cfg_v2 = Config::from_toml_and_secrets(&dual_toml_v2, build_s3_secrets(&id2_raw))?;
    let s3_store_v2 = S3EncryptedBlobStore::open(
        store_name.clone(),
        s3_cfg_v2
            .files
            .s3_store(&store_name)
            .context("missing myb2 s3 store")?
            .clone(),
        &s3_cfg_v2.files,
        s3_cfg_v2
            .secrets
            .s3_credentials(&store_name)
            .context("missing myb2 creds")?,
        &id2_raw,
    )
    .await?;
    let mut reopened_stream = s3_store_v2
        .open_verified_full(
            &BlobRef::StoreV1 {
                store: store_name.clone(),
                blob_id: large_blob_id,
            },
            Some(large_len as u64),
            Some(&large_checksum),
        )
        .await?;
    let mut reopened_bytes = Vec::with_capacity(large_len);
    reopened_stream
        .reader
        .read_to_end(&mut reopened_bytes)
        .await?;
    assert_eq!(reopened_bytes, large_pdf);

    // Reopening with ONLY retired `id1` MUST fail closed!
    assert!(
        S3EncryptedBlobStore::open(
            store_name.clone(),
            s3_cfg_v2
                .files
                .s3_store(&store_name)
                .context("missing myb2 s3 store")?
                .clone(),
            &s3_cfg_v2.files,
            s3_cfg_v2
                .secrets
                .s3_credentials(&store_name)
                .context("missing myb2 creds")?,
            &id1_raw,
        )
        .await
        .is_err(),
        "reopening with retired id1 after keys rewrap must fail closed"
    );

    // ------------------------------------------------------------------------
    // 9. `verify-blobs` (intact + forbid-gen + RLS owner guard + 1-byte tamper + streaming abort)
    // ------------------------------------------------------------------------
    let owner_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&env.context_url)
        .await?;
    let enc_store_v2 = EncryptedStore::S3(Arc::new(s3_store_v2.clone()));
    let verify_ok =
        run_verify_blobs_encrypted(&enc_store_v2, &owner_pool, VerifyBlobsOptions::default())
            .await?;
    assert_eq!(verify_ok.checked, 3);
    assert_eq!(verify_ok.verified, 3);
    assert_eq!(verify_ok.failed, 0);

    // `--forbid-gen 1` fails on all 3 gen-1 blobs
    let verify_forbid = run_verify_blobs_encrypted(
        &enc_store_v2,
        &owner_pool,
        VerifyBlobsOptions {
            sample: None,
            headers_only: true,
            forbid_gen: Some(1),
        },
    )
    .await?;
    assert_eq!(verify_forbid.failed, 3);

    // RLS safety guard: non-`context` role MUST be rejected!
    assert!(
        run_verify_blobs_encrypted(
            &enc_store_v2,
            env.pools.main_pool(),
            VerifyBlobsOptions::default()
        )
        .await
        .is_err(),
        "verify-blobs must reject non-context DB role"
    );

    // Flip 1 ciphertext byte in the 10.5 MiB S3 object -> `verify-blobs` FAILS and
    // streaming full `GET` aborts strictly short of `Content-Length`!
    let large_s3_key = s3_store_v2.store_config().blob_object_key(large_blob_id);
    assert!(mock_s3.mutate_object_bytes(&large_s3_key, false, |bytes| {
        // Flip a ciphertext byte inside the final record so earlier records may have streamed
        // while the final record AEAD/SHA-256 check aborts strictly short of Content-Length!
        let idx = bytes.len() - 200;
        bytes[idx] ^= 0x01;
    }));

    let verify_tampered =
        run_verify_blobs_encrypted(&enc_store_v2, &owner_pool, VerifyBlobsOptions::default())
            .await?;
    assert_eq!(verify_tampered.checked, 3);
    assert_eq!(verify_tampered.verified, 2);
    assert_eq!(verify_tampered.failed, 1);

    let tampered_get = env
        .http
        .get(&raw_url)
        .header(header::AUTHORIZATION, &large_auth)
        .send()
        .await?;
    if tampered_get.status() == StatusCode::OK {
        let body_res = tampered_get.bytes().await;
        match body_res {
            Err(_) => {
                // Stream aborted mid-transfer before Content-Length: expected!
            }
            Ok(bytes) => {
                assert!(
                    bytes.len() < large_len,
                    "tampered streaming GET must abort strictly short of Content-Length ({} < {large_len})",
                    bytes.len()
                );
            }
        }
    } else {
        assert_eq!(tampered_get.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // Restore flipped byte so blob is intact again for offline recovery test
    assert!(mock_s3.mutate_object_bytes(&large_s3_key, false, |bytes| {
        let idx = bytes.len() - 200;
        bytes[idx] ^= 0x01;
    }));

    // A damaged copy of the PNG stops its file. A new upload of the same bytes repairs that file
    // too: it goes to a new address, and both files use it.
    let png_uri = || {
        sqlx::query_scalar::<_, String>(
            "SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.record_id = $1",
        )
        .bind(png_file_id)
        .fetch_one(&owner_pool)
    };
    let damaged_uri = png_uri().await?;
    let Some(BlobRef::StoreV1 { blob_id, .. }) = BlobRef::parse(&damaged_uri) else {
        anyhow::bail!("expected an encrypted store, got {damaged_uri}")
    };
    let damaged_key = s3_store_v2.store_config().blob_object_key(blob_id);
    assert!(mock_s3.mutate_object_bytes(&damaged_key, false, |bytes| {
        let idx = bytes.len() - 200;
        bytes[idx] ^= 0x01;
    }));
    let png_auth = program_auth(png_file_id).await?;
    let open_png = async || {
        let response = env
            .http
            .get(&raw_url)
            .header(header::AUTHORIZATION, &png_auth)
            .send()
            .await?;
        response.error_for_status()?.bytes().await
    };
    assert!(open_png().await.is_err());
    let (is_err, again, _) = mcp_call_s3(
        "upload_file",
        json!({
            "document_id": document_id_str,
            "filename": "same bytes.png",
            "mime_type": "image/png",
            "content_base64": B64_STD.encode(&small_png),
            "reason": "test"
        }),
    )
    .await?;
    assert!(!is_err, "{again}");
    assert_ne!(png_uri().await?, damaged_uri);
    assert_eq!(open_png().await?.as_ref(), small_png);
    owner_pool.close().await;

    // ------------------------------------------------------------------------
    // 10. Standalone offline `recover-blob` (zero PG, zero S3, zero mcp.toml)
    // ------------------------------------------------------------------------
    let offline_dir = TestTempDir::new("s3-recover")?;
    let key_file = offline_dir.join("gen-1.age");
    let id_file = offline_dir.join("recovery.key");
    let raw_ct_file = offline_dir.join("blob.lcb2");
    let recovered_file = offline_dir.join("recovered.pdf");

    std::fs::write(
        &key_file,
        mock_s3
            .get_raw_object("prod/keys/gen-1.age")
            .context("missing prod/keys/gen-1.age in mock_s3")?,
    )?;
    std::fs::write(&id_file, &recovery_raw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&id_file, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::write(
        &raw_ct_file,
        mock_s3
            .get_raw_object(&large_s3_key)
            .context("missing large blob in mock_s3")?,
    )?;

    let recovered_info = run_recover_blob_offline(&RecoverBlobOfflineOptions {
        key_file,
        identity_file: id_file,
        store_id: init_outcome.store_id,
        blob_id: large_blob_id,
        input_path: raw_ct_file,
        output_path: recovered_file.clone(),
    })?;
    assert_eq!(recovered_info.plaintext_len, large_len as u64);
    assert_eq!(recovered_info.plaintext_sha256_hex, large_checksum);
    assert_eq!(std::fs::read(&recovered_file)?, large_pdf);
    drop(offline_dir);

    // ------------------------------------------------------------------------
    // 11. `doctor` Check [3]: passes on valid store & warns on unlisted `gen-99.age`
    // ------------------------------------------------------------------------
    let doc_ok = check_blob_stores(&s3_cfg_v2).await;
    assert!(doc_ok.passed, "doctor check [3] failed: {}", doc_ok.detail);
    assert!(doc_ok.detail.contains("[myb2 (default)]"));
    assert!(
        doc_ok
            .detail
            .contains(&format!("store_id={}", init_outcome.store_id))
    );
    assert!(doc_ok.detail.contains("active_gen=1"));
    assert!(doc_ok.detail.contains("min_next_gen=2"));
    assert!(doc_ok.detail.contains("verified_gens=1"));
    assert!(doc_ok.detail.contains("identities=1"));
    assert!(doc_ok.detail.contains("recipients=2"));
    assert!(!doc_ok.detail.contains("WARNING:"));
    assert!(!doc_ok.detail.contains(secret_key));
    assert!(!doc_ok.detail.contains("AGE-SECRET-KEY"));

    mock_s3.put_raw_object(
        "prod/keys/gen-99.age",
        b"unlisted-retired-envelope".to_vec(),
    );
    let doc_warn = check_blob_stores(&s3_cfg_v2).await;
    assert!(
        doc_warn.passed,
        "doctor check [3] should warn (not fail) on unlisted gen-99.age: {}",
        doc_warn.detail
    );
    assert!(
        doc_warn.detail.contains("WARNING:") && doc_warn.detail.contains("gen-99.age"),
        "expected WARNING mentioning gen-99.age, got: {}",
        doc_warn.detail
    );

    s3_server_task.abort();
    Ok(())
}
