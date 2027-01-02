use std::collections::{HashMap, HashSet};
use std::ops::AsyncFnOnce;
use std::sync::Arc;
use std::time::Duration;

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_admin::blobs::{VerifyBlobsOptions, run_keys_drain_uploads, run_verify_blobs_encrypted};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::maintenance::init_keys;
use myctx_blobs::{
    EncryptedStore, LCB2_FULL_RECORD_BYTES, S3EncryptedBlobStore, StoreRegistry,
    lcb2_ciphertext_len,
};
use myctx_config::stores;
use myctx_config::{Config, RuntimeSecrets};
use myctx_database::db::DbPools;
use myctx_database::records::files::contents::NewContents;
use myctx_database::records::files::place::UploadPlace;
use myctx_database::records::texts::{RowSealed as _, StoredText};
use myctx_database::transfers::publish::publish_multipart_upload;
use myctx_database::{Caller, Database, TokenHash};
use myctx_identity::OAuthState;
use myctx_server::options::{file_options, oauth_options};
use myctx_server::{ServerComponents, build_app};
use myctx_test_server::fixtures::{
    FULL_MCP_SCOPES, RECORD_ACCESS, TEST_OIDC_ISSUER, TestServer, mint_web_cookie, sha256_hex,
};
use myctx_test_server::fixtures::{shown, with_fixture};
use myctx_test_stores::{MockS3Server, test_s3_credentials};
use myctx_transfers::{
    FileTransfers, MultipartCaller, MultipartInitInput, TransferError, UploadError, UploadErrorCode,
};
use myctx_types::{
    BlobPutResult, BlobRef, EffectiveScopes, RecordPrefix, RecordUuid, StoreName, VersionUuid,
};
use rstest::rstest;
use serde_json::{Value, json};
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::instrument::WithSubscriber as _;
use tracing::subscriber::NoSubscriber;
use uuid::Uuid;

const MIB: usize = 1024 * 1024;
const PART_CHUNKS: u32 = 5;
const PART_PLAINTEXT_BYTES: usize = (PART_CHUNKS as usize) * MIB;
const LCB2_NONCE_BYTES: usize = 24;

/// Deterministic PDF-prefixed payload of exact byte length `len` parameterized by `seed`.
fn make_pdf_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let prefix = b"%PDF-1.7\n";
    let head_len = prefix.len().min(len);
    out[..head_len].copy_from_slice(&prefix[..head_len]);
    out.iter_mut()
        .enumerate()
        .skip(head_len)
        .for_each(|(idx, b)| {
            *b = seed
                .wrapping_mul(31)
                .wrapping_add((idx & 0xFF) as u8)
                .wrapping_add(((idx >> 8) & 0xFF) as u8)
                .wrapping_add(((idx >> 16) & 0xFF) as u8);
        });
    out
}

struct LiveS3Server {
    base_url: String,
    config: Arc<Config>,
    registry: Arc<StoreRegistry>,
    transfers: Arc<FileTransfers>,
    task: JoinHandle<()>,
}

impl Drop for LiveS3Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct S3ServerOpts {
    store_name: StoreName,
    store_id: Uuid,
    commitment: String,
    pub1: String,
    pub_recovery: String,
    main_keys: AgeIdentities,
    access_key: &'static str,
    secret_key: &'static str,
}

async fn start_s3_server(
    env: &TestServer,
    mock_s3: &MockS3Server,
    opts: &S3ServerOpts,
) -> Result<LiveS3Server> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let mut store_identities = HashMap::new();
    store_identities.insert(opts.store_name.clone(), opts.main_keys.clone());
    let secrets = RuntimeSecrets {
        store_identities,
        ..Default::default()
    };

    let toml = format!(
        r#"
[server]
bind_addr = "{addr}"
public_base_url = "{base_url}"
db_max_connections = 8
db_file_pool_connections = 2

[server.origins]
base = "bundled"
additional = ["{base_url}"]

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "{TEST_OIDC_ISSUER}"
internal_url = "http://{rauthy_addr}"
forward_public_host = true
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
default_store = "myb2"
max_blob_bytes = 33554432
max_direct_upload_bytes = 1048576
upload_cutoff_bytes = 2097152
multipart_chunks_per_part = {PART_CHUNKS}
max_proxied_chunks_per_part = 16
download_ttl = "15m"
upload_ttl = "10m"
max_inline_image_bytes = 1572864
max_concurrent_transfers = 4
allow_inline_images = true

[files.stores.myb2]
type = "s3"
access_key_id = "{access_key}"
secret_access_key = "{secret_key}"
endpoint = "{endpoint}"
region = "us-east-1"
bucket = "{bucket}"
prefix = "prod"
path_style = true
allow_insecure_http = true
upload_cutoff_bytes = 3145728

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
        store_id = opts.store_id,
        commitment = opts.commitment,
        pub1 = opts.pub1,
        pub_recovery = opts.pub_recovery,
        access_key = opts.access_key,
        secret_key = opts.secret_key,
    );

    let mut cfg_mut = Config::from_toml_and_secrets(&toml, secrets)?;
    cfg_mut.verify_runtime_prereqs()?;
    let registry = Arc::new(stores::open_registry(&cfg_mut).await?);
    cfg_mut.secrets.drop_private_keys();
    let config = Arc::new(cfg_mut);

    let oauth = Arc::new(OAuthState::new(oauth_options(&config), env.pools.clone())?);
    let database = Database::new(
        env.pools.clone(),
        env.keys.clone(),
        config.server.trash_days,
    );
    let transfers = Arc::new(FileTransfers::with_registry(
        Arc::new(file_options(&config)),
        database.clone(),
        env.pools.clone(),
        env.keys.clone(),
        registry.clone(),
    ));
    let app = build_app(ServerComponents {
        config: config.clone(),
        database,
        pools: env.pools.clone(),
        keys: env.keys.clone(),
        oauth,
        transfers: transfers.clone(),
        connected_accounts: None,
    })?;

    let task = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!("mock server failed: {err}");
        }
    });

    Ok(LiveS3Server {
        base_url,
        config,
        registry,
        transfers,
        task,
    })
}

async fn console_session(
    env: &TestServer,
    server: &LiveS3Server,
    user_id: myctx_types::UserId,
    sub: &str,
) -> Result<(String, String, Value)> {
    let cookie = mint_web_cookie(&env.pools, user_id, TEST_OIDC_ISSUER, sub).await?;
    let resp = env
        .http
        .get(format!("{}/api/me", server.base_url))
        .header(header::COOKIE, &cookie)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let me: Value = resp.json().await?;
    let csrf = me["csrf_token"]
        .as_str()
        .context("missing csrf_token in /api/me")?
        .to_string();
    Ok((cookie, csrf, me))
}

async fn mcp_call(
    http: &reqwest::Client,
    base_url: &str,
    jwt: &str,
    name: &str,
    args: Value,
) -> Result<(bool, Value)> {
    let resp = http
        .post(format!("{base_url}/mcp"))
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
    Ok((is_err, payload))
}

async fn wait_for_in_flight_part(
    pool: &sqlx::PgPool,
    upload_id: Uuid,
    expected_part: i32,
) -> Result<()> {
    for _ in 0..80 {
        let cur: Option<i32> =
            sqlx::query_scalar("SELECT in_flight_part FROM mcp.blob_uploads WHERE id = $1")
                .bind(upload_id)
                .fetch_one(pool)
                .await?;
        if cur == Some(expected_part) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    anyhow::bail!("timed out waiting for in_flight_part == {expected_part} on {upload_id}")
}

async fn wait_for_status(pool: &sqlx::PgPool, upload_id: Uuid, expected: &str) -> Result<()> {
    let reached = async {
        while sqlx::query_scalar::<_, String>("SELECT status FROM mcp.blob_uploads WHERE id = $1")
            .bind(upload_id)
            .fetch_one(pool)
            .await?
            != expected
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(10), reached)
        .await
        .with_context(|| format!("still not {expected}"))?
}

struct UploadFixture {
    mock_s3: MockS3Server,
    server_opts: S3ServerOpts,
    srv: LiveS3Server,
    alice_cookie: String,
    alice_csrf: String,
    alice_jwt: String,
    bob_jwt: String,
    document_a: Uuid,
    bob_document: Uuid,
}

async fn setup(env: &TestServer) -> Result<UploadFixture> {
    let mock_s3 = MockS3Server::start("myctx-api-mp").await?;
    let store_name = StoreName::parse_strict("myb2")?;

    let id1 = age::pq::Identity::generate();
    let recovery_id = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let pub_recovery = recovery_id.to_public().to_string();
    let main_keys = AgeIdentities::parse(
        &id1.to_string().expose_secret().into(),
        ClassicalKeys::Refused,
    )?;
    let access_key = "AKIAE2EPHASE2KEY";
    let secret_key = "e2e-phase2-super-secret-s3-key";

    let bootstrap_toml = format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
access_key_id = "{access_key}"
secret_access_key = "{secret_key}"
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
    let bootstrap_bundle = Config::from_toml_for_encrypted_keys_init(&bootstrap_toml, &store_name)?;
    let parsed_id1 = AgeIdentities::parse(
        &id1.to_string().expose_secret().into(),
        ClassicalKeys::Refused,
    )?;
    let init_outcome = init_keys(&stores::key_setup(&bootstrap_bundle), Some(&parsed_id1)).await?;

    let server_opts = S3ServerOpts {
        store_name,
        store_id: init_outcome.store_id.as_uuid(),
        commitment: init_outcome.commitment.as_str().to_owned(),
        pub1,
        pub_recovery,
        main_keys,
        access_key,
        secret_key,
    };
    let srv = start_s3_server(env, &mock_s3, &server_opts).await?;

    let (alice_cookie, alice_csrf, alice_me) =
        console_session(env, &srv, env.alice_id, "rauthy-sub-alice").await?;
    assert_eq!(alice_me["uploads"]["multipart_enabled"], true);
    // The store has a cutoff of its own.
    assert_eq!(alice_me["uploads"]["upload_cutoff_bytes"], 3_145_728);
    assert_eq!(alice_me["uploads"]["max_blob_bytes"], 33_554_432);

    let alice_jwt = env.rauthy.sign_access_token(
        &format!("{}/mcp", srv.base_url),
        "rauthy-sub-alice",
        FULL_MCP_SCOPES,
    )?;
    let bob_jwt = env.rauthy.sign_access_token(
        &format!("{}/mcp", srv.base_url),
        "rauthy-sub-bob",
        FULL_MCP_SCOPES,
    )?;

    // Create a document for Alice and one for Bob.
    let (is_err, document_a_json) = mcp_call(
        &env.http,
        &srv.base_url,
        &alice_jwt,
        "save_record",
        json!({
            "space": env.alice_space,
            "title": "Phase 2 Multipart Primary Dossier",
            "text": "Holds multi-part encrypted S3 attachments.",
            "tags": ["s3", "phase2"],
            "reason": "e2e phase2 setup"
        }),
    )
    .await?;
    assert!(!is_err, "save_record document_a failed: {document_a_json}");
    let document_a = Uuid::parse_str(
        document_a_json["id"]
            .as_str()
            .context("missing document_a id")?,
    )?;

    let (is_err, bob_document_json) = mcp_call(
        &env.http,
        &srv.base_url,
        &bob_jwt,
        "save_record",
        json!({
            "space": env.bob_role,
            "title": "Bob Multipart Dossier",
            "text": "Used for sweeper and disable revocation tests.",
            "tags": ["s3"],
            "reason": "e2e phase2 bob document"
        }),
    )
    .await?;
    assert!(
        !is_err,
        "save_record bob_document failed: {bob_document_json}"
    );
    let bob_document = Uuid::parse_str(
        bob_document_json["id"]
            .as_str()
            .context("missing bob_document id")?,
    )?;
    Ok(UploadFixture {
        mock_s3,
        server_opts,
        srv,
        alice_cookie,
        alice_csrf,
        alice_jwt,
        bob_jwt,
        document_a,
        bob_document,
    })
}

#[rstest]
#[case::part_boundaries(part_boundaries)]
#[case::retry_after_interrupted_part(retry_after_interrupted_part)]
#[case::resume_after_restart(resume_after_restart)]
#[case::concurrent_parts(concurrent_parts)]
#[case::publisher_and_sweeper(publisher_and_sweeper)]
#[case::access_revocation(access_revocation)]
#[case::completion_reconciliation(completion_reconciliation)]
#[case::link_expiry(link_expiry)]
#[case::lease_recovery(lease_recovery)]
#[case::cleanup_keeps_published_contents(cleanup_keeps_published_contents)]
#[case::shutdown_during_an_abort(shutdown_during_an_abort)]
#[case::shutdown_while_joining_parts(shutdown_while_joining_parts)]
#[case::one_lost_answer_stops_the_sweep(one_lost_answer_stops_the_sweep)]
#[case::unreadable_uploads_do_not_stop_the_sweeper(unreadable_uploads_do_not_stop_the_sweeper)]
#[case::approved_replacement(approved_replacement)]
#[case::limits_of_a_person(limits_of_a_person)]
#[case::finish_after_an_error_of_s3(finish_after_an_error_of_s3)]
#[case::finish_after_a_final_answer_of_s3(finish_after_a_final_answer_of_s3)]
#[case::finish_after_the_page_is_closed(finish_after_the_page_is_closed)]
#[case::finish_under_another_prefix(finish_under_another_prefix)]
#[case::finish_while_the_trash_is_emptied(finish_while_the_trash_is_emptied)]
#[case::finish_an_upload_that_ends_meanwhile(finish_an_upload_that_ends_meanwhile)]
#[case::finish_with_another_checksum(finish_with_another_checksum)]
#[case::send_a_part_of_a_lost_upload(send_a_part_of_a_lost_upload)]
#[case::start_while_the_database_fails(start_while_the_database_fails)]
#[tokio::test]
async fn upload<F>(#[case] scenario: F) -> Result<()>
where
    F: AsyncFnOnce(&TestServer, UploadFixture) -> Result<()>,
{
    with_fixture("", Default::default(), None, async |env| {
        let fixture = Box::pin(setup(env)).await?;
        Box::pin(scenario(env, fixture)).await
    })
    .await
}

async fn part_boundaries(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        server_opts,
        srv,
        alice_cookie,
        alice_csrf,
        alice_jwt,
        document_a,
        ..
    } = fixture;
    let payload_12m = make_pdf_payload(12 * MIB, 0x11);
    let sha_12m = sha256_hex(&payload_12m);

    let init_request = |reason: &str, description: &str| {
        env.http
            .post(format!("{}/api/content/files/multipart/init", srv.base_url))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
            .json(&json!({
                "attach_to": document_a,
                "filename": "archive-12m.pdf",
                "sensitive": true,
                "total_size_bytes": payload_12m.len(),
                "mime_type": "application/pdf",
                "expected_sha256": sha_12m,
                "description": description,
                "reason": reason,
            }))
    };
    let full_reason = "界".repeat(500);
    for invalid in [format!("{full_reason}x"), "bad\nreason".to_string()] {
        let response = init_request(&invalid, "Archive").send().await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    // Longer than the note of a link, and with several lines, like the text of a document.
    let full_description = "É\n".repeat(10_000) + "end";
    let response = init_request("Archive", "bad\0description").send().await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let refused: Value = response.json().await?;
    assert_eq!(refused["error"]["code"], "INVALID_INPUT");
    let created: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mcp.blob_uploads WHERE document_id=$1)")
            .bind(document_a)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert!(!created, "invalid metadata created an upload session");
    let init_12m_resp = init_request(
        &format!("  {full_reason}  "),
        &format!("  {full_description}  "),
    )
    .send()
    .await?;
    assert_eq!(init_12m_resp.status(), StatusCode::CREATED);
    let init_12m: Value = init_12m_resp.json().await?;
    let up_12m = Uuid::parse_str(init_12m["upload_id"].as_str().context("upload_id")?)?;
    let (stored_reason, readable, sealed, file): (String, String, Vec<u8>, Uuid) = sqlx::query_as(
        "SELECT reason, description, sealed_description, file_id FROM mcp.blob_uploads WHERE id=$1",
    )
    .bind(up_12m)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(stored_reason, full_reason);
    assert_eq!(readable, "");
    let file = VersionUuid::from_non_nil(file)?;
    let stored_description =
        StoredText::sealed(sealed)?.open(|sealed| env.keys.open_upload(file, sealed))?;
    assert_eq!(stored_description.as_ref().expose(), full_description);
    assert_eq!(init_12m["part_size_bytes"], PART_PLAINTEXT_BYTES as u64);
    assert_eq!(init_12m["total_parts"], 3);
    assert_eq!(init_12m["next_part_number"], 1);

    // Nobody else can see the upload.
    let status_for_bob = env
        .http
        .get(format!(
            "{}/api/content/files/multipart/{up_12m}/status",
            srv.base_url
        ))
        .header(
            header::COOKIE,
            env.web_cookie(env.bob_id, "rauthy-sub-bob").await?,
        )
        .send()
        .await?;
    assert_eq!(status_for_bob.status(), StatusCode::NOT_FOUND);

    for part_num in 1u32..=3 {
        let start = ((part_num - 1) as usize) * PART_PLAINTEXT_BYTES;
        let end = (start + PART_PLAINTEXT_BYTES).min(payload_12m.len());
        let resp = env
            .http
            .put(format!(
                "{}/api/content/files/multipart/{up_12m}/parts/{part_num}",
                srv.base_url
            ))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_12m[start..end].to_vec())
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await?;
        assert_eq!(body["next_part_number"], part_num + 1);
        assert_eq!(body["complete_ready"], part_num == 3);
    }
    let encrypted_sizes: Vec<i64> = sqlx::query_scalar(
        "SELECT ciphertext_bytes FROM mcp.blob_upload_parts WHERE upload_id=$1 ORDER BY part_number",
    )
    .bind(up_12m)
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    // R2 wants the same size for all parts but the last, which has two records and the end of the file.
    let full = i64::try_from(u64::from(PART_CHUNKS) * LCB2_FULL_RECORD_BYTES)?;
    let last = i64::try_from(2 * LCB2_FULL_RECORD_BYTES + 160)?;
    assert_eq!(encrypted_sizes, [full, full, last]);
    let comp_12m_resp = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_12m}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(comp_12m_resp.status(), StatusCode::CREATED);
    let comp_12m: Value = comp_12m_resp.json().await?;
    let file_12m_id = Uuid::parse_str(comp_12m["file_id"].as_str().context("file_12m_id")?)?;
    assert_eq!(comp_12m["size_bytes"], payload_12m.len() as u64);
    assert_eq!(comp_12m["checksum"], sha_12m);

    // Idempotent second complete returns 200 OK.
    let comp_12m_again = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_12m}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(comp_12m_again.status(), StatusCode::OK);

    // Verify DB state (`context.record_versions` + cleared `encrypted_dek` on published `mcp.blob_uploads`).
    let vf_row = sqlx::query(
        "SELECT b.uri, f.size_bytes, f.checksum, r.sensitive, f.body, f.sealed
         FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum
         JOIN context.records r ON r.id = f.record_id WHERE r.id = $1",
    )
    .bind(file_12m_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(vf_row.get::<bool, _>("sensitive"));
    assert_eq!(vf_row.get::<String, _>("body"), "");
    let published = env.keys.open_text(
        RecordUuid::from_non_nil(file_12m_id)?,
        &vf_row.sealed("sealed")?,
    )?;
    assert_eq!(published.as_ref().expose(), full_description);
    let uri_12m: String = vf_row.get("uri");
    let ext_sz_12m: i64 = vf_row.get("size_bytes");
    let db_sha_12m: String = vf_row.get("checksum");
    assert!(uri_12m.starts_with("store:myb2/v1/"));
    assert_eq!(ext_sz_12m, payload_12m.len() as i64);
    assert_eq!(db_sha_12m, sha_12m);

    let up_row = sqlx::query(
        "SELECT status, encrypted_dek IS NULL AS dek_cleared FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(up_12m)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(up_row.get::<String, _>("status"), "published");
    assert!(up_row.get::<bool, _>("dek_cleared"));

    // Full GET + interior Range 206 straddling the Part 1 / Part 2 boundary.
    let dl_12m = env
        .http
        .get(format!("{}/api/content/files/{file_12m_id}", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(dl_12m.status(), StatusCode::OK);
    let dl_12m_bytes = dl_12m.bytes().await?;
    assert_eq!(dl_12m_bytes.as_ref(), payload_12m.as_slice());

    let range_start = PART_PLAINTEXT_BYTES - 10;
    let range_end = PART_PLAINTEXT_BYTES + 19;
    let range_resp = env
        .http
        .get(format!("{}/api/content/files/{file_12m_id}", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::RANGE, format!("bytes={range_start}-{range_end}"))
        .send()
        .await?;
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    let range_bytes = range_resp.bytes().await?;
    assert_eq!(range_bytes.as_ref(), &payload_12m[range_start..=range_end]);

    // 1b. Exact 10 MiB (2 * 5 MiB) boundary via Console API (`M = 2`, no trailing empty record).
    let payload_10m = make_pdf_payload(10 * MIB, 0x22);
    let init_10m: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "exact-10m.pdf",
            "total_size_bytes": payload_10m.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(init_10m["total_parts"], 2);
    let up_10m = Uuid::parse_str(init_10m["upload_id"].as_str().context("up_10m")?)?;
    for part_num in 1u32..=2 {
        let start = ((part_num - 1) as usize) * PART_PLAINTEXT_BYTES;
        let end = start + PART_PLAINTEXT_BYTES;
        let r = env
            .http
            .put(format!(
                "{}/api/content/files/multipart/{up_10m}/parts/{part_num}",
                srv.base_url
            ))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_10m[start..end].to_vec())
            .send()
            .await?;
        assert_eq!(r.status(), StatusCode::OK);
        // Only the first part shows the type, and every answer names it.
        let answer: Value = r.json().await?;
        assert_eq!(answer["resolved_mime_type"], "application/pdf", "{answer}");
    }
    let saved_type: String =
        sqlx::query_scalar("SELECT resolved_mime_type FROM mcp.blob_uploads WHERE id = $1")
            .bind(up_10m)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(saved_type, "application/pdf");
    let comp_10m_resp = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_10m}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(comp_10m_resp.status(), StatusCode::CREATED);
    let comp_10m: Value = comp_10m_resp.json().await?;
    let file_10m_id = Uuid::parse_str(comp_10m["file_id"].as_str().context("file_10m_id")?)?;
    let dl_10m = env
        .http
        .get(format!("{}/api/content/files/{file_10m_id}", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .bytes()
        .await?;
    assert_eq!(dl_10m.as_ref(), payload_10m.as_slice());

    // 1c. Exact 5 MiB (`M = 1` single-part MPU) via an upload link.
    let (is_err, link_5m) = mcp_call(
        &env.http,
        &srv.base_url,
        &alice_jwt,
        "create_upload_link",
        json!({
            "document_id": document_a.to_string(),
            "text": "5 MiB single-part MPU via /u/{tok}",
            "reason": "e2e phase2 link 5m"
        }),
    )
    .await?;
    assert!(!is_err, "create_upload_link failed: {link_5m}");
    let link_url_5m = link_5m["upload_url"]
        .as_str()
        .context("upload_url")?
        .to_string();

    // Verify GET /u/{tok} mobile upload HTML includes connect-src 'self' CSP and multipartEnabled = true.
    let link_page = env.http.get(&link_url_5m).send().await?;
    assert_eq!(link_page.status(), StatusCode::OK);
    let csp = link_page
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("connect-src 'self'"), "missing CSP: {csp}");
    let link_html = link_page.text().await?;
    assert!(link_html.contains("multipartEnabled = true"));
    // The link uses the store cutoff, not the smaller global one.
    assert!(link_html.contains("var uploadCutoffBytes = 3145728;"));
    assert!(link_html.contains("up to and including 3145728 bytes"));
    assert!(link_html.contains("Larger files can use any format"));
    assert!(!link_html.contains(" accept="));

    // A rejected digest must release the link, so the corrected request below works at once.
    let bad_digest = env
        .http
        .post(format!("{link_url_5m}/multipart/init"))
        .json(&json!({
            "filename": "link-single-5m.pdf",
            "total_size_bytes": 5 * MIB,
            "expected_sha256": "abc"
        }))
        .send()
        .await?;
    assert_eq!(bad_digest.status(), StatusCode::BAD_REQUEST);

    let payload_5m = make_pdf_payload(5 * MIB, 0x33);
    let init_5m_resp = env
        .http
        .post(format!("{link_url_5m}/multipart/init"))
        .json(&json!({
            "filename": "link-single-5m.pdf",
            "total_size_bytes": payload_5m.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?;
    assert_eq!(init_5m_resp.status(), StatusCode::CREATED);
    let init_5m: Value = init_5m_resp.json().await?;
    assert_eq!(init_5m["total_parts"], 1);
    let up_5m = Uuid::parse_str(init_5m["upload_id"].as_str().context("up_5m")?)?;

    let p1_5m = env
        .http
        .put(format!("{link_url_5m}/multipart/{up_5m}/parts/1"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_5m.clone())
        .send()
        .await?;
    assert_eq!(p1_5m.status(), StatusCode::OK);
    let p1_5m_json: Value = p1_5m.json().await?;
    assert_eq!(p1_5m_json["complete_ready"], true);

    let comp_5m_resp = env
        .http
        .post(format!("{link_url_5m}/multipart/{up_5m}/complete"))
        .send()
        .await?;
    assert_eq!(comp_5m_resp.status(), StatusCode::CREATED);
    let comp_5m: Value = comp_5m_resp.json().await?;
    let file_5m_id = Uuid::parse_str(comp_5m["file_id"].as_str().context("file_5m_id")?)?;

    // Download via `/f/raw` full GET + interior Range 206.
    let (is_err, gf_5m) = mcp_call(
        &env.http,
        &srv.base_url,
        &alice_jwt,
        "get_record",
        json!({ "id": file_5m_id, "file_as": "download" }),
    )
    .await?;
    assert!(!is_err, "get_record failed: {gf_5m}");
    let raw_url_5m = format!("{}/f/raw", srv.base_url);
    let auth_5m = gf_5m["raw_download_header"]
        .as_str()
        .and_then(|header| header.strip_prefix("Authorization: "))
        .context("raw_download_header")?;
    let raw_5m_resp = env
        .http
        .get(&raw_url_5m)
        .header(header::AUTHORIZATION, auth_5m)
        .send()
        .await?;
    assert_eq!(raw_5m_resp.status(), StatusCode::OK);
    let raw_5m = raw_5m_resp.bytes().await?;
    assert_eq!(raw_5m.as_ref(), payload_5m.as_slice());

    let raw_5m_range = env
        .http
        .get(&raw_url_5m)
        .header(header::AUTHORIZATION, auth_5m)
        .header(header::RANGE, "bytes=1048570-1048599")
        .send()
        .await?;
    assert_eq!(raw_5m_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        raw_5m_range.bytes().await?.as_ref(),
        &payload_5m[1_048_570..=1_048_599]
    );

    // 1d. `verify-blobs` verifies all 3 multipart S3 objects (footers + full streaming decryption + SHA-256).
    let name = &server_opts.store_name;
    let files = &srv.config.files;
    let enc_store = S3EncryptedBlobStore::open(
        name.clone(),
        stores::s3_store(files.s3_store(name).context("store")?, files)?,
        &test_s3_credentials(server_opts.access_key, server_opts.secret_key),
        &server_opts.main_keys,
    )
    .await?;
    let enc_store = EncryptedStore::S3(Arc::new(enc_store));
    let owner_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(env.context_url.as_ref().expose())
        .await?;
    let verify_report =
        run_verify_blobs_encrypted(&enc_store, &owner_pool, VerifyBlobsOptions::default()).await?;
    owner_pool.close().await;
    assert_eq!(verify_report.checked, 3);
    assert_eq!(verify_report.verified, 3);
    assert_eq!(verify_report.failed, 0);
    Ok(())
}

async fn retry_after_interrupted_part(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_cookie,
        alice_csrf,
        document_a,
        ..
    } = fixture;
    mock_s3.set_record_part_attempts(true);
    let mut payload_splice = make_pdf_payload(12 * MIB, 0x44);
    let part2_v1 = payload_splice[PART_PLAINTEXT_BYTES..2 * PART_PLAINTEXT_BYTES].to_vec();
    let mut part2_v2 = part2_v1.clone();
    // Mutate bytes across all 5 chunks of Part 2 on retry!
    (0..(PART_CHUNKS as usize)).for_each(|chunk_idx| {
        part2_v2[chunk_idx * MIB + 128] ^= 0xA5;
    });
    payload_splice[PART_PLAINTEXT_BYTES..2 * PART_PLAINTEXT_BYTES].copy_from_slice(&part2_v2);

    let init_sp: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "retry-splice-12m.pdf",
            "total_size_bytes": payload_splice.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_sp = Uuid::parse_str(init_sp["upload_id"].as_str().context("up_sp")?)?;

    // Upload Part 1 cleanly.
    let p1_sp = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_sp}/parts/1",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_splice[..PART_PLAINTEXT_BYTES].to_vec())
        .send()
        .await?;
    assert_eq!(p1_sp.status(), StatusCode::OK);

    // Fail Part 2 attempt 1 with S3 503 -> verify 503 + Retry-After: 5.
    mock_s3.inject_next_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "SlowDown",
        "simulated transient part 2 S3 503",
    );
    let p2_fail = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_sp}/parts/2",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(part2_v1)
        .send()
        .await?;
    assert_eq!(p2_fail.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        p2_fail
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("5")
    );

    // Retry Part 2 with mutated plaintext -> succeeds with 200 OK.
    let p2_ok = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_sp}/parts/2",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(part2_v2)
        .send()
        .await?;
    assert_eq!(p2_ok.status(), StatusCode::OK);

    // Inspect both recorded ciphertext attempts for Part 2: assert ZERO 24-byte nonce reuse!
    let sp_row = sqlx::query("SELECT s3_upload_id, s3_key FROM mcp.blob_uploads WHERE id = $1")
        .bind(up_sp)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    let s3_up_sp: String = sp_row.get("s3_upload_id");
    let s3_key_sp: String = sp_row.get("s3_key");
    let attempts = mock_s3.recorded_part_attempts(&s3_up_sp, 2);
    assert_eq!(attempts.len(), 2, "expected 2 recorded attempts for Part 2");
    let expected_part_ct = (PART_CHUNKS as usize) * (LCB2_FULL_RECORD_BYTES as usize);
    assert_eq!(attempts[0].len(), expected_part_ct);
    assert_eq!(attempts[1].len(), expected_part_ct);

    let mut nonces: HashSet<[u8; LCB2_NONCE_BYTES]> = HashSet::new();
    attempts.iter().for_each(|attempt_ct| {
        (0..(PART_CHUNKS as usize)).for_each(|chunk_idx| {
            let offset = chunk_idx * (LCB2_FULL_RECORD_BYTES as usize);
            let mut nonce = [0u8; LCB2_NONCE_BYTES];
            nonce.copy_from_slice(&attempt_ct[offset..offset + LCB2_NONCE_BYTES]);
            assert!(
                nonces.insert(nonce),
                "AEAD nonce reuse detected on Part 2 retry chunk {chunk_idx}!"
            );
        });
    });
    assert_eq!(nonces.len(), (PART_CHUNKS as usize) * 2);

    // Finish Part 3 and complete -> intact GET returns exact attempt-2 plaintext.
    let p3_sp = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_sp}/parts/3",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_splice[2 * PART_PLAINTEXT_BYTES..].to_vec())
        .send()
        .await?;
    assert_eq!(p3_sp.status(), StatusCode::OK);

    let comp_sp: Value = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_sp}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?
        .json()
        .await?;
    let file_sp_id = Uuid::parse_str(comp_sp["file_id"].as_str().context("file_sp_id")?)?;
    let dl_sp_ok = env
        .http
        .get(format!("{}/api/content/files/{file_sp_id}", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .bytes()
        .await?;
    assert_eq!(dl_sp_ok.as_ref(), payload_splice.as_slice());

    // Malicious S3 provider splices validly-MAC'd attempt-1 ciphertext into Part 2 of assembled object!
    let attempt1_ct = attempts[0].clone();
    mock_s3.set_record_part_attempts(false);
    let spliced = mock_s3.mutate_object_bytes(&s3_key_sp, true, |buf| {
        buf[expected_part_ct..2 * expected_part_ct].copy_from_slice(&attempt1_ct);
    });
    assert!(spliced, "failed to splice attempt-1 ciphertext into S3");

    // Full streaming GET MUST detect whole-object SHA-256 mismatch and abort strictly short of Content-Length!
    let spliced_resp = env
        .http
        .get(format!("{}/api/content/files/{file_sp_id}", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(spliced_resp.status(), StatusCode::OK);
    let advertised_len = spliced_resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    assert_eq!(advertised_len, payload_splice.len());
    let body_res = spliced_resp.bytes().await;
    match body_res {
        Err(_) => {} // Expected HTTP framing abort short of Content-Length!
        Ok(b) => {
            assert!(
                b.len() < payload_splice.len(),
                "spliced full GET must abort strictly short of Content-Length (got {} bytes)",
                b.len()
            );
        }
    }
    Ok(())
}

async fn resume_after_restart(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        server_opts,
        srv,
        alice_cookie,
        alice_csrf,
        alice_jwt,
        document_a,
        ..
    } = fixture;
    let payload_res_console = make_pdf_payload(10 * MIB, 0x55);
    let payload_res_link = make_pdf_payload(10 * MIB, 0x66);

    // Start Console upload + upload Part 1 against Server #1.
    let init_rc: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "restart-console-10m.pdf",
            "total_size_bytes": payload_res_console.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_rc = Uuid::parse_str(init_rc["upload_id"].as_str().context("up_rc")?)?;
    let p1_rc = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_rc}/parts/1",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_res_console[..PART_PLAINTEXT_BYTES].to_vec())
        .send()
        .await?;
    assert_eq!(p1_rc.status(), StatusCode::OK);

    // Start `/u/{tok}` upload + upload Part 1 against Server #1.
    let (is_err, link_res) = mcp_call(
        &env.http,
        &srv.base_url,
        &alice_jwt,
        "create_upload_link",
        json!({
            "document_id": document_a.to_string(),
            "text": "Restart-resumable /u/{tok} upload",
            "reason": "e2e phase2 restart link"
        }),
    )
    .await?;
    assert!(!is_err);
    let link_url_res = link_res["upload_url"]
        .as_str()
        .context("upload_url")?
        .to_string();
    let link_tok_res = link_url_res
        .rsplit('/')
        .next()
        .context("extract link token")?
        .to_string();

    let init_r_link: Value = env
        .http
        .post(format!("{link_url_res}/multipart/init"))
        .json(&json!({
            "filename": "restart-link-10m.pdf",
            "total_size_bytes": payload_res_link.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_r_link = Uuid::parse_str(init_r_link["upload_id"].as_str().context("up_r_link")?)?;
    let p1_r_link = env
        .http
        .put(format!("{link_url_res}/multipart/{up_r_link}/parts/1"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_res_link[..PART_PLAINTEXT_BYTES].to_vec())
        .send()
        .await?;
    assert_eq!(p1_r_link.status(), StatusCode::OK);

    // Shut down Server #1 and construct Server #2 (independent pools,
    // StoreRegistry, FileTransfers, and Axum app).
    drop(srv);
    let srv2 = start_s3_server(env, &mock_s3, &server_opts).await?;

    let (alice_cookie2, alice_csrf2, _) =
        console_session(env, &srv2, env.alice_id, "rauthy-sub-alice").await?;
    // Resume Console upload on Server #2.
    let st_rc: Value = env
        .http
        .get(format!(
            "{}/api/content/files/multipart/{up_rc}/status",
            srv2.base_url
        ))
        .header(header::COOKIE, &alice_cookie2)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(st_rc["status"], "open");
    assert_eq!(st_rc["next_part_number"], 2);

    let p2_rc = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_rc}/parts/2",
            srv2.base_url
        ))
        .header(header::COOKIE, &alice_cookie2)
        .header(header::ORIGIN, &srv2.base_url)
        .header("x-csrf-token", &alice_csrf2)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_res_console[PART_PLAINTEXT_BYTES..].to_vec())
        .send()
        .await?;
    assert_eq!(p2_rc.status(), StatusCode::OK);

    let comp_rc: Value = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_rc}/complete",
            srv2.base_url
        ))
        .header(header::COOKIE, &alice_cookie2)
        .header(header::ORIGIN, &srv2.base_url)
        .header("x-csrf-token", &alice_csrf2)
        .send()
        .await?
        .json()
        .await?;
    let file_rc_id = Uuid::parse_str(comp_rc["file_id"].as_str().context("file_rc_id")?)?;
    let dl_rc = env
        .http
        .get(format!("{}/api/content/files/{file_rc_id}", srv2.base_url))
        .header(header::COOKIE, &alice_cookie2)
        .send()
        .await?
        .bytes()
        .await?;
    assert_eq!(dl_rc.as_ref(), payload_res_console.as_slice());

    // Resume `/u/{tok}` upload on Server #2 (using PostgreSQL).
    let link_url_res2 = format!("{}/u/{link_tok_res}", srv2.base_url);
    // A lost init response leaves the browser with the link but no session ID.
    let retry = |filename: &str| {
        env.http.post(format!("{link_url_res2}/multipart/init"))
        .json(&json!({"filename":filename,"total_size_bytes":payload_res_link.len(),"mime_type":"application/pdf"})).send()
    };
    let recovered: Value = retry("restart-link-10m.pdf")
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(recovered["upload_id"], init_r_link["upload_id"]);
    assert_eq!(recovered["next_part_number"], 2);
    assert_eq!(retry("other.pdf").await?.status(), StatusCode::CONFLICT);

    let st_r_link: Value = env
        .http
        .get(format!("{link_url_res2}/multipart/{up_r_link}/status"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(st_r_link["status"], "open");
    assert_eq!(st_r_link["next_part_number"], 2);

    let p2_r_link = env
        .http
        .put(format!("{link_url_res2}/multipart/{up_r_link}/parts/2"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_res_link[PART_PLAINTEXT_BYTES..].to_vec())
        .send()
        .await?;
    assert_eq!(p2_r_link.status(), StatusCode::OK);

    let comp_r_link: Value = env
        .http
        .post(format!("{link_url_res2}/multipart/{up_r_link}/complete"))
        .send()
        .await?
        .json()
        .await?;
    let file_r_link_id =
        Uuid::parse_str(comp_r_link["file_id"].as_str().context("file_r_link_id")?)?;
    let dl_r_link = env
        .http
        .get(format!(
            "{}/api/content/files/{file_r_link_id}",
            srv2.base_url
        ))
        .header(header::COOKIE, &alice_cookie2)
        .send()
        .await?
        .bytes()
        .await?;
    assert_eq!(dl_r_link.as_ref(), payload_res_link.as_slice());
    Ok(())
}

async fn concurrent_parts(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_cookie,
        alice_csrf,
        document_a,
        ..
    } = fixture;
    let payload_lease = make_pdf_payload(12 * MIB, 0x77);
    let init_ls: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "lease-race-12m.pdf",
            "total_size_bytes": payload_lease.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_ls = Uuid::parse_str(init_ls["upload_id"].as_str().context("up_ls")?)?;

    // 4a. Concurrent PUT .../parts/1 -> 409 PART_IN_FLIGHT.
    mock_s3.delay_next_upload_part(Duration::from_millis(600));
    let http_a = env.http.clone();
    let url_p1 = format!(
        "{}/api/content/files/multipart/{up_ls}/parts/1",
        srv.base_url
    );
    let ck_a = alice_cookie.clone();
    let orig_a = srv.base_url.clone();
    let csrf_a = alice_csrf.clone();
    let body_p1 = payload_lease[..PART_PLAINTEXT_BYTES].to_vec();
    let task_a = tokio::spawn(async move {
        http_a
            .put(&url_p1)
            .header(header::COOKIE, &ck_a)
            .header(header::ORIGIN, &orig_a)
            .header("x-csrf-token", &csrf_a)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(body_p1)
            .send()
            .await
    });

    wait_for_in_flight_part(&env.ephemeral_admin_pool, up_ls, 1).await?;

    let dup_inflight = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_ls}/parts/1",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_lease[..PART_PLAINTEXT_BYTES].to_vec())
        .send()
        .await?;
    assert_eq!(dup_inflight.status(), StatusCode::CONFLICT);
    let dup_inflight_json: Value = dup_inflight.json().await?;
    assert_eq!(dup_inflight_json["code"], "PART_IN_FLIGHT");

    let res_a = task_a.await??;
    assert_eq!(res_a.status(), StatusCode::OK);

    // 4b. Duplicate PUT .../parts/1 -> 409 PART_ALREADY_UPLOADED with next_part_number == 2.
    let dup_done = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_ls}/parts/1",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_lease[..PART_PLAINTEXT_BYTES].to_vec())
        .send()
        .await?;
    assert_eq!(dup_done.status(), StatusCode::CONFLICT);
    let dup_done_json: Value = dup_done.json().await?;
    assert_eq!(dup_done_json["code"], "PART_ALREADY_UPLOADED");
    assert_eq!(dup_done_json["next_part_number"], 2);

    // 4c. Out-of-order PUT .../parts/3 -> 409 OUT_OF_ORDER_PART.
    let ooo_resp = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_ls}/parts/3",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_lease[2 * PART_PLAINTEXT_BYTES..].to_vec())
        .send()
        .await?;
    assert_eq!(ooo_resp.status(), StatusCode::CONFLICT);
    let ooo_json: Value = ooo_resp.json().await?;
    assert_eq!(ooo_json["code"], "OUT_OF_ORDER_PART");

    // 4d. A part that is still arriving renews its lease after 4 MiB.
    let (body_tx, body_rx) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(1);
    let slow_body =
        reqwest::Body::wrap_stream(futures_util::stream::unfold(body_rx, |mut rx| async move {
            rx.recv().await.map(|chunk| (chunk, rx))
        }));
    let slow_part = tokio::spawn(
        env.http
            .put(format!(
                "{}/api/content/files/multipart/{up_ls}/parts/2",
                srv.base_url
            ))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(slow_body)
            .send(),
    );
    let part_2 = &payload_lease[PART_PLAINTEXT_BYTES..2 * PART_PLAINTEXT_BYTES];
    body_tx.send(Ok(part_2[..3 * MIB].to_vec())).await?;
    wait_for_in_flight_part(&env.ephemeral_admin_pool, up_ls, 2).await?;
    sqlx::query(
        "UPDATE mcp.blob_uploads SET in_flight_until = now() + interval '30 seconds' WHERE id = $1",
    )
    .bind(up_ls)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    body_tx.send(Ok(part_2[3 * MIB..4 * MIB].to_vec())).await?;
    let renewed = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT in_flight_until > now() + interval '1 minute' FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(up_ls)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(10), renewed)
        .await
        .context("the lease was not renewed")??;
    // The body ends early, so part 2 can be sent again below.
    drop(body_tx);
    let short: Value = slow_part.await??.json().await?;
    assert_eq!(short["code"], "INVALID_PART_LENGTH");

    // 4e. Expired lease during in-flight S3 upload -> 409 LEASE_EXPIRED (zero part 2 row persisted).
    mock_s3.delay_next_upload_part(Duration::from_millis(600));
    let http_c = env.http.clone();
    let url_p2 = format!(
        "{}/api/content/files/multipart/{up_ls}/parts/2",
        srv.base_url
    );
    let ck_c = alice_cookie.clone();
    let orig_c = srv.base_url.clone();
    let csrf_c = alice_csrf.clone();
    let body_p2 = payload_lease[PART_PLAINTEXT_BYTES..2 * PART_PLAINTEXT_BYTES].to_vec();
    let task_c = tokio::spawn(async move {
        http_c
            .put(&url_p2)
            .header(header::COOKIE, &ck_c)
            .header(header::ORIGIN, &orig_c)
            .header("x-csrf-token", &csrf_c)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(body_p2)
            .send()
            .await
    });

    wait_for_in_flight_part(&env.ephemeral_admin_pool, up_ls, 2).await?;
    sqlx::query(
        "UPDATE mcp.blob_uploads SET in_flight_until = now() - interval '2 seconds' WHERE id = $1",
    )
    .bind(up_ls)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let res_c = task_c.await??;
    assert_eq!(res_c.status(), StatusCode::CONFLICT);
    let res_c_json: Value = res_c.json().await?;
    assert_eq!(res_c_json["code"], "LEASE_EXPIRED");
    let p2_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp.blob_upload_parts WHERE upload_id = $1 AND part_number = 2",
    )
    .bind(up_ls)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(p2_count, 0);

    // 4f. DELETE during active upload clears lease so late attempt fails fenced commit.
    mock_s3.delay_next_upload_part(Duration::from_millis(600));
    let http_d = env.http.clone();
    let url_p2_d = format!(
        "{}/api/content/files/multipart/{up_ls}/parts/2",
        srv.base_url
    );
    let ck_d = alice_cookie.clone();
    let orig_d = srv.base_url.clone();
    let csrf_d = alice_csrf.clone();
    let body_p2_d = payload_lease[PART_PLAINTEXT_BYTES..2 * PART_PLAINTEXT_BYTES].to_vec();
    let task_d = tokio::spawn(async move {
        http_d
            .put(&url_p2_d)
            .header(header::COOKIE, &ck_d)
            .header(header::ORIGIN, &orig_d)
            .header("x-csrf-token", &csrf_d)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(body_p2_d)
            .send()
            .await
    });

    wait_for_in_flight_part(&env.ephemeral_admin_pool, up_ls, 2).await?;
    let del_resp = env
        .http
        .delete(format!(
            "{}/api/content/files/multipart/{up_ls}",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let res_d = task_d.await??;
    assert_eq!(res_d.status(), StatusCode::CONFLICT);
    let post_del_row = sqlx::query(
        "SELECT status, in_flight_part, in_flight_lease_epoch, encrypted_dek IS NULL AS dek_cleared
         FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(up_ls)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(post_del_row.get::<String, _>("status"), "aborted");
    assert!(post_del_row.get::<bool, _>("dek_cleared"));
    assert_eq!(post_del_row.get::<Option<i32>, _>("in_flight_part"), None);
    assert!(post_del_row.get::<i64, _>("in_flight_lease_epoch") > 0);
    let p2_count_after_del: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp.blob_upload_parts WHERE upload_id = $1 AND part_number = 2",
    )
    .bind(up_ls)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(p2_count_after_del, 0);
    Ok(())
}

async fn publisher_and_sweeper(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        bob_document,
        ..
    } = fixture;
    let (bob_cookie, bob_csrf, _) =
        console_session(env, &srv, env.bob_id, "rauthy-sub-bob").await?;
    // 5a. Publisher-first + user disabled right after `context.record_versions` commits while row is `object_committed`:
    // sweeper sees `mcp.check_file_published == true`, transitions `published`, clears `encrypted_dek`,
    // and PRESERVES the S3 object!
    let payload_5a = make_pdf_payload(5 * MIB, 0x81);
    let init_5a: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .json(&json!({
            "attach_to": bob_document,
            "filename": "bob-rls-preserve.pdf",
            "total_size_bytes": payload_5a.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_5a = Uuid::parse_str(init_5a["upload_id"].as_str().context("up_5a")?)?;
    let p1_5a = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_5a}/parts/1",
            srv.base_url
        ))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_5a.clone())
        .send()
        .await?;
    assert_eq!(p1_5a.status(), StatusCode::OK);
    let comp_5a = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_5a}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .send()
        .await?;
    assert_eq!(comp_5a.status(), StatusCode::CREATED);

    let s3_key_5a: String = sqlx::query_scalar("SELECT s3_key FROM mcp.blob_uploads WHERE id = $1")
        .bind(up_5a)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert!(mock_s3.get_raw_object(&s3_key_5a).is_some());

    // Simulate crash right after context.record_versions committed while upload row remained expired `object_committed`,
    // AND disable Bob so RLS hides Bob's context.record_versions rows!
    sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'object_committed',
             encrypted_dek = $2,
             expires_at = now() - interval '1 hour',
             updated_at = now() - interval '1 hour'
         WHERE id = $1",
    )
    .bind(up_5a)
    .bind(vec![0xABu8; 72])
    .execute(&env.ephemeral_admin_pool)
    .await?;

    sqlx::query("UPDATE context.users SET enabled = FALSE WHERE id = $1")
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;

    let sweep_5a = srv.transfers.run_sweeper_once().await?;
    assert!(
        sweep_5a.object_committed_published >= 1,
        "sweeper must reconcile RLS-hidden published file via mcp.check_file_published: {sweep_5a:?}"
    );
    let row_5a = sqlx::query(
        "SELECT status, encrypted_dek IS NULL AS dek_cleared FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(up_5a)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(row_5a.get::<String, _>("status"), "published");
    assert!(row_5a.get::<bool, _>("dek_cleared"));
    assert!(
        mock_s3.get_raw_object(&s3_key_5a).is_some(),
        "S3 object MUST be preserved when context.record_versions already published!"
    );

    // Re-enable Bob for subsequent scenarios.
    sqlx::query("UPDATE context.users SET enabled = TRUE WHERE id = $1")
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;

    // 5b. Sweeper commits `abort_requested` on expired `object_committed` -> late publisher calling
    // `publish_multipart_upload` sees `context.assert_upload_publishable == false` and writes nothing
    // -> sweeper deletes S3 object cleanly!
    let payload_5b = make_pdf_payload(5 * MIB, 0x82);
    let init_5b: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .json(&json!({
            "attach_to": bob_document,
            "filename": "bob-sweeper-first.pdf",
            "total_size_bytes": payload_5b.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_5b = Uuid::parse_str(init_5b["upload_id"].as_str().context("up_5b")?)?;
    let file_5b_id = Uuid::parse_str(init_5b["version_id"].as_str().context("file_5b_id")?)?;
    let p1_5b = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_5b}/parts/1",
            srv.base_url
        ))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_5b.clone())
        .send()
        .await?;
    assert_eq!(p1_5b.status(), StatusCode::OK);

    let row_5b_meta = sqlx::query(
        "SELECT s3_upload_id, s3_key, store_name, blob_id, computed_sha256 FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(up_5b)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    let s3_up_5b: String = row_5b_meta.get("s3_upload_id");
    let s3_key_5b: String = row_5b_meta.get("s3_key");
    let store_5b: String = row_5b_meta.get("store_name");
    let blob_5b: Uuid = row_5b_meta.get("blob_id");
    let sha_5b: String = row_5b_meta.get("computed_sha256");
    let uri_5b = format!("store:{store_5b}/v1/{blob_5b}");

    // Assemble S3 object out-of-band and mark row expired `object_committed` (un-published).
    assert!(
        mock_s3
            .finalize_multipart_upload_out_of_band(&s3_up_5b)
            .is_some()
    );
    assert!(mock_s3.get_raw_object(&s3_key_5b).is_some());
    // What must wait goes to the end of the line, so that the next pass comes to others.
    let waited = async |status: &str| {
        sqlx::query(
            "UPDATE mcp.blob_uploads SET status = $2, updated_at = now() - interval '1 hour' WHERE id = $1",
        )
        .bind(up_5b)
        .bind(status)
        .execute(&env.ephemeral_admin_pool)
        .await?;
        srv.transfers.run_sweeper_once().await?;
        let (now, recent): (String, bool) = sqlx::query_as(
            "SELECT status::text, updated_at > now() - interval '1 minute' FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(up_5b)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!((now.as_str(), recent), (status, true));
        anyhow::Ok(())
    };
    waited("object_committed").await?;
    mock_s3.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "not now");
    waited("abort_requested").await?;
    sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'object_committed',
             s3_etag = '\"etag-5b\"',
             expires_at = now() - interval '1 hour',
             updated_at = now() - interval '1 hour'
         WHERE id = $1",
    )
    .bind(up_5b)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    // Pause S3 DeleteObject on pass 1 so we can race the late publisher right after `abort_requested` commits!
    // Pass 1 S3 ops for abort_requested: 1) AbortMultipartUpload (tolerate 404), 2) DeleteObject (fail 403 -> defer).
    mock_s3.inject_next_error(StatusCode::NOT_FOUND, "NoSuchUpload", "already assembled");
    mock_s3.inject_next_error(
        StatusCode::FORBIDDEN,
        "AccessDenied",
        "pause delete to test late publisher",
    );

    let sweep_5b_1 = srv.transfers.run_sweeper_once().await?;
    assert!(sweep_5b_1.object_committed_expired_to_abort >= 1);
    assert!(sweep_5b_1.abort_requested_deferred >= 1);
    let status_5b: String = sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
        .bind(up_5b)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(status_5b, "abort_requested");

    // The late publisher comes with the ID that the upload has reserved for its version.
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    let caller = Caller::new(env.bob_id, EffectiveScopes::console_full(), "console")
        .with_reason("late publisher race test");
    let late = publish_multipart_upload(
        &env.pools,
        &env.keys,
        &caller,
        NewContents {
            place: UploadPlace::New {
                space: None,
                prefix: myctx_types::RecordPrefix::default(),
                sensitive: false,
                attach_to: Some(myctx_types::RecordUuid::from_non_nil(bob_document)?),
                details: Default::default(),
            },
            filename: "bob-sweeper-first.pdf".to_string(),
            description: Default::default(),
            mime_type: "application/pdf".to_string(),
        },
        BlobPutResult {
            blob_ref: BlobRef::parse(&uri_5b).context("invalid uri_5b")?,
            sha256_hex: myctx_types::Sha256Hex::try_new(sha_5b)?,
            size_bytes: payload_5b.len() as u64,
        },
        myctx_types::VersionUuid::from_non_nil(file_5b_id)?,
    )
    .await?;
    assert!(late.is_none(), "{late:?}");
    let vf_count_5b: i64 =
        sqlx::query_scalar("SELECT count(*) FROM context.record_versions WHERE id = $1")
            .bind(file_5b_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(vf_count_5b, 0, "the late publisher must write nothing");

    // A missing bucket, such as one with a wrong name in the settings, says nothing about the upload.
    mock_s3.inject_next_error(StatusCode::NOT_FOUND, "NoSuchBucket", "no such bucket");
    let without_bucket = srv.transfers.run_sweeper_once().await?;
    assert!(without_bucket.abort_requested_deferred >= 1);
    let kept: String = sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
        .bind(up_5b)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(kept, "abort_requested");

    // Pass 2 of sweeper deletes the unreferenced S3 object cleanly and transitions to `aborted`.
    let sweep_5b_2 = srv.transfers.run_sweeper_once().await?;
    assert!(sweep_5b_2.abort_requested_finalized >= 1);
    let row_5b_final = sqlx::query(
        "SELECT status, encrypted_dek IS NULL AS dek_cleared FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(up_5b)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(row_5b_final.get::<String, _>("status"), "aborted");
    assert!(row_5b_final.get::<bool, _>("dek_cleared"));
    assert!(
        mock_s3.get_raw_object(&s3_key_5b).is_none(),
        "sweeper must delete unreferenced S3 object after abort_requested"
    );
    Ok(())
}

async fn access_revocation(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        srv,
        alice_cookie,
        alice_csrf,
        alice_jwt,
        bob_jwt,
        document_a,
        bob_document,
        mock_s3,
        ..
    } = fixture;
    let (bob_cookie, bob_csrf, _) =
        console_session(env, &srv, env.bob_id, "rauthy-sub-bob").await?;
    // 6a. Mid-upload user disable on `/u/{tok}` -> next PUT part & complete immediately reject with 403.
    let (is_err, bob_link1) = mcp_call(
        &env.http,
        &srv.base_url,
        &bob_jwt,
        "create_upload_link",
        json!({ "document_id": bob_document.to_string(), "reason": "mid-upload disable part test" }),
    )
    .await?;
    assert!(!is_err);
    let bob_link1_url = bob_link1["upload_url"].as_str().context("url")?.to_string();

    let (is_err, bob_link2) = mcp_call(
        &env.http,
        &srv.base_url,
        &bob_jwt,
        "create_upload_link",
        json!({ "document_id": bob_document.to_string(), "reason": "mid-upload disable complete test" }),
    )
    .await?;
    assert!(!is_err);
    let bob_link2_url = bob_link2["upload_url"].as_str().context("url")?.to_string();

    let payload_6a = make_pdf_payload(10 * MIB, 0x91);
    let init_6a_part: Value = env
        .http
        .post(format!("{bob_link1_url}/multipart/init"))
        .json(&json!({
            "filename": "bob-disable-part.pdf",
            "total_size_bytes": payload_6a.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_6a_part = Uuid::parse_str(init_6a_part["upload_id"].as_str().context("up_6a_part")?)?;
    assert_eq!(
        env.http
            .put(format!("{bob_link1_url}/multipart/{up_6a_part}/parts/1"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_6a[..PART_PLAINTEXT_BYTES].to_vec())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let payload_6a_comp = make_pdf_payload(5 * MIB, 0x92);
    let init_6a_comp: Value = env
        .http
        .post(format!("{bob_link2_url}/multipart/init"))
        .json(&json!({
            "filename": "bob-disable-complete.pdf",
            "total_size_bytes": payload_6a_comp.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_6a_comp = Uuid::parse_str(init_6a_comp["upload_id"].as_str().context("up_6a_comp")?)?;
    assert_eq!(
        env.http
            .put(format!("{bob_link2_url}/multipart/{up_6a_comp}/parts/1"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_6a_comp.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // Disable Bob mid-upload!
    sqlx::query("UPDATE context.users SET enabled = FALSE WHERE id = $1")
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;

    let disabled_part_resp = env
        .http
        .put(format!("{bob_link1_url}/multipart/{up_6a_part}/parts/2"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_6a[PART_PLAINTEXT_BYTES..].to_vec())
        .send()
        .await?;
    assert_eq!(disabled_part_resp.status(), StatusCode::FORBIDDEN);

    let disabled_comp_resp = env
        .http
        .post(format!("{bob_link2_url}/multipart/{up_6a_comp}/complete"))
        .send()
        .await?;
    assert_eq!(disabled_comp_resp.status(), StatusCode::FORBIDDEN);

    // Re-enable Bob.
    sqlx::query("UPDATE context.users SET enabled = TRUE WHERE id = $1")
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;

    // 6b. Mid-upload document write revocation (Alice shares document_a with Bob as `write`, then demotes to `read`).
    let (failed, uploaded) = mcp_call(
        &env.http,
        &srv.base_url,
        &alice_jwt,
        "upload_file",
        json!({
            "document_id": document_a, "filename":"private.txt",
            "content_text":"private note", "reason":"stays private"
        }),
    )
    .await?;
    assert!(!failed, "upload failed: {uploaded}");
    let id = uploaded["id"].as_str().context("file id")?;
    let revision = &uploaded["revision"];
    let protected = env
        .http
        .put(format!("{}/api/content/records/sensitive", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&shown(
            [(id, revision.clone())],
            json!({ "sensitive": true }),
        ))
        .send()
        .await?;
    assert_eq!(protected.status(), StatusCode::OK);

    let share = || {
        env.http
            .post(format!("{}{RECORD_ACCESS}", srv.base_url))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
    };
    let grant_resp = share()
        .json(&json!({ "ids": [document_a], "member": env.bob_role, "role": "write" }))
        .send()
        .await?;
    assert!(
        grant_resp.status().is_success(),
        "failed granting Bob write on document_a: {}",
        grant_resp.status()
    );
    // Sharing a document shares no file on it, so nothing asks about the sensitive one.
    let hidden = env
        .http
        .get(format!("{}/api/content/files/{id}", srv.base_url))
        .header(header::COOKIE, &bob_cookie)
        .send()
        .await?;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);

    let init_6b_part: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "bob-revoke-part.pdf",
            "total_size_bytes": payload_6a.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_6b_part = Uuid::parse_str(init_6b_part["upload_id"].as_str().context("up_6b_part")?)?;
    assert_eq!(
        env.http
            .put(format!(
                "{}/api/content/files/multipart/{up_6b_part}/parts/1",
                srv.base_url
            ))
            .header(header::COOKIE, &bob_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &bob_csrf)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_6a[..PART_PLAINTEXT_BYTES].to_vec())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let init_6b_comp: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "bob-revoke-complete.pdf",
            "total_size_bytes": payload_6a_comp.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_6b_comp = Uuid::parse_str(init_6b_comp["upload_id"].as_str().context("up_6b_comp")?)?;
    assert_eq!(
        env.http
            .put(format!(
                "{}/api/content/files/multipart/{up_6b_comp}/parts/1",
                srv.base_url
            ))
            .header(header::COOKIE, &bob_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &bob_csrf)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_6a_comp.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // Alice demotes Bob from `write` to `read` on document_a, while S3 still works on another upload of his!
    let bob = Console {
        env,
        base_url: &srv.base_url,
        cookie: &bob_cookie,
        csrf: &bob_csrf,
    };
    let working = bob
        .send_parts(json!({ "attach_to": document_a }), &payload_6a_comp)
        .await?;
    mock_s3.delay_next_answer(Duration::from_secs(2));
    let demote = async {
        wait_for_status(&env.ephemeral_admin_pool, working, "completing").await?;
        let answer = env
            .http
            .put(format!("{}{RECORD_ACCESS}", srv.base_url))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
            .json(&json!({ "ids": [document_a], "member": env.bob_role, "role": "read" }))
            .send()
            .await?;
        anyhow::Ok(answer)
    };
    let (_refused, demote_resp) =
        tokio::try_join!(bob.complete(working, StatusCode::FORBIDDEN), demote)?;
    // Nothing is published.
    wait_for_status(&env.ephemeral_admin_pool, working, "abort_requested").await?;
    assert!(
        demote_resp.status().is_success(),
        "failed demoting Bob to read: {}",
        demote_resp.status()
    );

    let revoked_part_resp = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_6b_part}/parts/2",
            srv.base_url
        ))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(payload_6a[PART_PLAINTEXT_BYTES..].to_vec())
        .send()
        .await?;
    assert_eq!(revoked_part_resp.status(), StatusCode::FORBIDDEN);

    let revoked_comp_resp = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_6b_comp}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &bob_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &bob_csrf)
        .send()
        .await?;
    assert_eq!(revoked_comp_resp.status(), StatusCode::FORBIDDEN);

    // Nobody else can end his uploads, but he still can. They count against his limit.
    let cancel = async |cookie: &str, csrf: &str| {
        let response = env
            .http
            .delete(format!(
                "{}/api/content/files/multipart/{up_6b_part}",
                srv.base_url
            ))
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", csrf)
            .send()
            .await?;
        anyhow::Ok(response.status())
    };
    assert_eq!(
        cancel(&alice_cookie, &alice_csrf).await?,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        cancel(&bob_cookie, &bob_csrf).await?,
        StatusCode::NO_CONTENT
    );
    Ok(())
}

async fn completion_reconciliation(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_cookie,
        alice_csrf,
        document_a,
        ..
    } = fixture;
    let payload_7 = make_pdf_payload(5 * MIB, 0xA1);
    let init_7: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "reconcile-footer-5m.pdf",
            "total_size_bytes": payload_7.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_7 = Uuid::parse_str(init_7["upload_id"].as_str().context("up_7")?)?;
    assert_eq!(
        env.http
            .put(format!(
                "{}/api/content/files/multipart/{up_7}/parts/1",
                srv.base_url
            ))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_7.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // Inject S3 503 on CompleteMultipartUpload -> returns 503 + Retry-After: 5, and the upload is open again.
    mock_s3.inject_next_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "SlowDown",
        "transient S3 503 during CompleteMultipartUpload",
    );
    let comp_7_503 = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_7}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(comp_7_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        comp_7_503
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("5")
    );

    let row_7 = sqlx::query("SELECT status, s3_upload_id FROM mcp.blob_uploads WHERE id = $1")
        .bind(up_7)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(row_7.get::<String, _>("status"), "open");
    let s3_up_7: String = row_7.get("s3_upload_id");

    // Simulate S3 having completed the MPU out-of-band (so CompleteMultipartUpload returns NoSuchUpload,
    // while the assembled object with valid 160B authenticated EOF footer exists in S3!).
    let s3_key_7 = mock_s3
        .finalize_multipart_upload_out_of_band(&s3_up_7)
        .context("finalize_multipart_upload_out_of_band")?;
    let expected_lc_7 = lcb2_ciphertext_len(payload_7.len() as u64).context("lcb2 len")?;
    assert_eq!(
        mock_s3.get_raw_object(&s3_key_7).map(|v| v.len() as u64),
        Some(expected_lc_7)
    );

    // As if the attempt never came back (> 15m), so sweeper runs NoSuchUpload + 160B EOF footer reconciliation!
    sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'completing', updated_at = now() - interval '20 minutes'
         WHERE id = $1",
    )
    .bind(up_7)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let sweep_7 = srv.transfers.run_sweeper_once().await?;
    assert!(
        sweep_7.completing_reconciled_committed >= 1,
        "sweeper must reconcile NoSuchUpload via authenticated 160B footer: {sweep_7:?}"
    );
    let status_7_reconciled: String =
        sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
            .bind(up_7)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(status_7_reconciled, "object_committed");

    // Retrying POST .../complete now publishes cleanly into context.record_versions and decrypts identically!
    let comp_7_ok = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_7}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(comp_7_ok.status(), StatusCode::CREATED);
    let comp_7_json: Value = comp_7_ok.json().await?;
    let file_7_id = Uuid::parse_str(comp_7_json["file_id"].as_str().context("file_7_id")?)?;
    let dl_7 = env
        .http
        .get(format!("{}/api/content/files/{file_7_id}", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .bytes()
        .await?;
    assert_eq!(dl_7.as_ref(), payload_7.as_slice());
    Ok(())
}

async fn link_expiry(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_jwt,
        document_a,
        ..
    } = fixture;
    let (is_err, link_8) = mcp_call(
        &env.http,
        &srv.base_url,
        &alice_jwt,
        "create_upload_link",
        json!({ "document_id": document_a.to_string(), "reason": "scenario 8 link csrf/expiry/retry" }),
    )
    .await?;
    assert!(!is_err);
    let link_8_url = link_8["upload_url"].as_str().context("url")?.to_string();
    let link_8_tok = link_8_url.rsplit('/').next().context("link_8_tok")?;
    let link_8_hash = TokenHash::of(link_8_tok);
    let payload_8 = make_pdf_payload(5 * MIB, 0xB2);

    // 8a. Foreign Origin -> 403 Forbidden (UploadLink remains unconsumed).
    let foreign_resp = env
        .http
        .post(format!("{link_8_url}/multipart/init"))
        .header(header::ORIGIN, "https://evil.example")
        .json(&json!({
            "filename": "link-csrf-test.pdf",
            "total_size_bytes": payload_8.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?;
    assert_eq!(foreign_resp.status(), StatusCode::FORBIDDEN);

    // 8b. Failed CreateMultipartUpload during init (missing Origin / CLI allowed!) ->
    // marks row `aborted` (encrypted_dek cleared) AND releases UploadLink so retry succeeds!
    mock_s3.inject_next_error(
        StatusCode::FORBIDDEN,
        "AccessDenied",
        "simulated CreateMultipartUpload denial",
    );
    let failed_init = env
        .http
        .post(format!("{link_8_url}/multipart/init"))
        .json(&json!({
            "filename": "link-retry-init.pdf",
            "total_size_bytes": payload_8.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?;
    assert!(
        failed_init.status().is_server_error(),
        "expected 5xx on S3 CreateMultipartUpload failure, got {}",
        failed_init.status()
    );
    let failed_row = sqlx::query(
        "SELECT status, encrypted_dek IS NULL AS dek_cleared
         FROM mcp.blob_uploads
         WHERE capability_token_hash = $1",
    )
    .bind(link_8_hash.to_bytes())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(failed_row.get::<String, _>("status"), "aborted");
    assert!(failed_row.get::<bool, _>("dek_cleared"));

    // Fail at COMMIT, after the session update and the link spend have
    // both succeeded. The rollback must leave no extra MPU or blocked link.
    let active_before = mock_s3.active_multipart_uploads();
    sqlx::raw_sql(
        "CREATE FUNCTION mcp.reject_test_open() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'test open commit rollback'; END;
        $$;
        CREATE CONSTRAINT TRIGGER reject_test_open AFTER UPDATE ON mcp.blob_uploads
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (NEW.status='open' AND NEW.filename='rollback-open.pdf')
            EXECUTE FUNCTION mcp.reject_test_open()",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let failed_open = env
        .http
        .post(format!("{link_8_url}/multipart/init"))
        .json(&json!({
            "filename": "rollback-open.pdf",
            "total_size_bytes": payload_8.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?;
    sqlx::raw_sql(
        "DROP TRIGGER reject_test_open ON mcp.blob_uploads; DROP FUNCTION mcp.reject_test_open()",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    assert!(failed_open.status().is_server_error());
    assert_eq!(mock_s3.active_multipart_uploads(), active_before);
    let cleaned: bool = sqlx::query_scalar(
        "SELECT status='aborted' AND encrypted_dek IS NULL AND s3_upload_id IS NOT NULL
        FROM mcp.blob_uploads WHERE filename='rollback-open.pdf'",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(cleaned);

    // 8c. Retry init with missing Origin (CLI) succeeds because UploadLink was reverted!
    let retry_init = env
        .http
        .post(format!("{link_8_url}/multipart/init"))
        .json(&json!({
            "filename": "link-retry-init.pdf",
            "total_size_bytes": payload_8.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?;
    assert_eq!(retry_init.status(), StatusCode::CREATED);
    let retry_init_json: Value = retry_init.json().await?;
    let up_8 = Uuid::parse_str(retry_init_json["upload_id"].as_str().context("up_8")?)?;
    let used = env.http.get(&link_8_url).send().await?;
    assert_eq!(used.status(), StatusCode::GONE);
    assert!(used.text().await?.contains("Upload already started"));
    let raw_retry = env
        .http
        .put(format!("{link_8_url}/raw"))
        .header("x-filename", "again.pdf")
        .body("%PDF-1.4")
        .send()
        .await?;
    assert_eq!(raw_retry.status(), StatusCode::CONFLICT);

    // Even if the link were free again, it would not open a second upload beside the first.
    let set_outcome = async |outcome: Option<&str>| {
        sqlx::query("UPDATE mcp.file_links SET outcome = $2 WHERE digest = $1")
            .bind(link_8_hash.to_bytes())
            .bind(outcome)
            .execute(&env.ephemeral_admin_pool)
            .await
    };
    set_outcome(None).await?;
    let second = env
        .http
        .post(format!("{link_8_url}/multipart/init"))
        .json(&json!({
            "filename": "second.pdf",
            "total_size_bytes": payload_8.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?;
    assert_eq!(second.status(), StatusCode::CONFLICT);
    let refused = second.text().await?;
    assert!(
        refused.contains("An active upload session already exists for this upload link."),
        "{refused}"
    );
    set_outcome(Some("multipart")).await?;

    assert_eq!(
        env.http
            .put(format!("{link_8_url}/multipart/{up_8}/parts/1"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_8)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // 8d. Expired `expires_at` on `complete` through a link -> 410 Gone!
    sqlx::query(
        "UPDATE mcp.blob_uploads SET expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(up_8)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let expired_comp = env
        .http
        .post(format!("{link_8_url}/multipart/{up_8}/complete"))
        .send()
        .await?;
    assert_eq!(expired_comp.status(), StatusCode::GONE);
    Ok(())
}

async fn lease_recovery(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        server_opts,
        srv,
        alice_cookie,
        alice_csrf,
        alice_jwt,
        document_a,
        ..
    } = fixture;
    // R1 (P1-1): an error in an HTTP-200 answer opens the upload again (503 + Retry-After: 5),
    // while definite S3 400 InvalidPart transitions `completing -> abort_requested` (409 UPLOAD_CONFLICT).
    let payload_r1 = make_pdf_payload(5 * MIB, 0xC1);
    let init_r1: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "p1-1-complete-classify.pdf",
            "total_size_bytes": payload_r1.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_r1 = Uuid::parse_str(init_r1["upload_id"].as_str().context("up_r1")?)?;
    assert_eq!(
        env.http
            .put(format!(
                "{}/api/content/files/multipart/{up_r1}/parts/1",
                srv.base_url
            ))
            .header(header::COOKIE, &alice_cookie)
            .header(header::ORIGIN, &srv.base_url)
            .header("x-csrf-token", &alice_csrf)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(payload_r1.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    mock_s3.inject_complete_http200_error("AmbiguousPost200Code", "uncertain completion after 200");
    let ambig_resp = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_r1}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(ambig_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        ambig_resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("5")
    );
    let r1_status_after_ambig: String =
        sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
            .bind(up_r1)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(r1_status_after_ambig, "open");

    // The next attempt gets a definite S3 400 InvalidPart -> 409 UPLOAD_CONFLICT + abort_requested.
    mock_s3.inject_next_error(
        StatusCode::BAD_REQUEST,
        "InvalidPart",
        "definite ETag mismatch",
    );
    let definite_resp = env
        .http
        .post(format!(
            "{}/api/content/files/multipart/{up_r1}/complete",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .send()
        .await?;
    assert_eq!(definite_resp.status(), StatusCode::CONFLICT);
    let definite_json: Value = definite_resp.json().await?;
    assert_eq!(definite_json["code"], "UPLOAD_CONFLICT");
    let r1_status_after_def: String =
        sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
            .bind(up_r1)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(r1_status_after_def, "abort_requested");

    // The sweeper keeps an upload that S3 refuses, but only until the upload expires.
    for (expires, expected) in [("1 hour", "completing"), ("-1 hour", "aborted")] {
        sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'completing', updated_at = now() - interval '20 minutes',
                 expires_at = now() + $2::interval
             WHERE id = $1",
        )
        .bind(up_r1)
        .bind(expires)
        .execute(&env.ephemeral_admin_pool)
        .await?;
        mock_s3.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "key revoked");
        srv.transfers.run_sweeper_once().await?;
        let status: String =
            sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
                .bind(up_r1)
                .fetch_one(&env.ephemeral_admin_pool)
                .await?;
        assert_eq!(status, expected);
    }

    // R2 (P1-2a): Dropped handler future releases fenced lease immediately.
    let init_r2: Value = env
        .http
        .post(format!("{}/api/content/files/multipart/init", srv.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({
            "attach_to": document_a,
            "filename": "p1-2-lease-guard.pdf",
            "total_size_bytes": payload_r1.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_r2 = Uuid::parse_str(init_r2["upload_id"].as_str().context("up_r2")?)?;
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    let alice_caller = MultipartCaller {
        caller: Caller::new(env.alice_id, EffectiveScopes::console_full(), "console"),
        capability_token_hash: None,
    };
    let up_r2_typed = myctx_types::UploadUuid::from_non_nil(up_r2)?;
    // Cancel as soon as the lease is visible, which can be before the handler sees its commit.
    for _ in 0..20 {
        let lease_visible = async {
            loop {
                let part: Option<i32> =
                    sqlx::query_scalar("SELECT in_flight_part FROM mcp.blob_uploads WHERE id = $1")
                        .bind(up_r2)
                        .fetch_one(&env.ephemeral_admin_pool)
                        .await?;
                if part.is_some() {
                    return anyhow::Ok(());
                }
            }
        };
        tokio::select! {
            biased;
            visible = lease_visible => visible?,
            uploaded = srv.transfers.upload_part_stream(
                &alice_caller,
                up_r2_typed,
                1,
                futures_util::stream::pending(),
            ) => anyhow::bail!("upload finished without a body: {uploaded:?}"),
        }

        let mut lease_released = false;
        for _ in 0..80 {
            let cur: Option<i32> =
                sqlx::query_scalar("SELECT in_flight_part FROM mcp.blob_uploads WHERE id = $1")
                    .bind(up_r2)
                    .fetch_one(&env.ephemeral_admin_pool)
                    .await?;
            if cur.is_none() {
                lease_released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            lease_released,
            "a dropped handler future must release its lease at once"
        );
    }

    // R3 (P1-2c): Stale `initializing` row (> 60s) holding capability_token_hash is reclaimed on retry.
    let (is_err, link_r3) = mcp_call(
        &env.http,
        &srv.base_url,
        &alice_jwt,
        "create_upload_link",
        json!({ "document_id": document_a.to_string(), "reason": "stale initializing reclaim test" }),
    )
    .await?;
    assert!(!is_err);
    let link_r3_url = link_r3["upload_url"].as_str().context("url")?.to_string();
    let link_r3_tok = link_r3_url.rsplit('/').next().context("link_r3_tok")?;
    let link_r3_hash = TokenHash::of(link_r3_tok);
    let stale_init_id = Uuid::now_v7();
    let stale_file_id = Uuid::now_v7();
    let stale_blob_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO mcp.blob_uploads (
           id, file_id, user_id, actor, document_id, capability_token_hash,
           store_name, store_id, blob_id, s3_key, s3_upload_id,
           chunks_per_part,
           gen_id, gen_commitment, encrypted_dek,
           filename, description, reason,
           total_size_bytes, part_size_bytes, total_parts,
           next_part_number, status, updated_at, expires_at
         ) VALUES (
           $1, $2, $3, 'claude-mcp', $4, $5,
           'myb2', $6, $7, 'prod/blobs/00/00/stale', NULL,
           5,
           1, $8, $9,
           'stale.pdf', '', 'stale test',
           5242880, 5242880, 1,
           1, 'initializing', now() - interval '90 seconds', now() + interval '1 hour'
         )",
    )
    .bind(stale_init_id)
    .bind(stale_file_id)
    .bind(env.alice_id.as_uuid())
    .bind(document_a)
    .bind(link_r3_hash.to_bytes())
    .bind(server_opts.store_id)
    .bind(stale_blob_id)
    .bind(server_opts.commitment.as_str())
    .bind(vec![0x55u8; 72])
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let reclaim_resp = env
        .http
        .post(format!("{link_r3_url}/multipart/init"))
        .json(&json!({
            "filename": "reclaimed-init.pdf",
            "total_size_bytes": payload_r1.len(),
            "mime_type": "application/pdf"
        }))
        .send()
        .await?;
    assert_eq!(reclaim_resp.status(), StatusCode::CREATED);
    let stale_after = sqlx::query(
        "SELECT status, encrypted_dek IS NULL AS dek_cleared FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(stale_init_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(stale_after.get::<String, _>("status"), "aborted");
    assert!(stale_after.get::<bool, _>("dek_cleared"));

    // R4 (P2-4): Hard raw-body limit (`max_part_bytes + 64 KiB`) returns 413.
    let over_limit_len = (16 * MIB) + (128 * 1024);
    let over_limit_resp = env
        .http
        .put(format!(
            "{}/api/content/files/multipart/{up_r2}/parts/1",
            srv.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, &srv.base_url)
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(vec![0u8; over_limit_len])
        .send()
        .await?;
    assert_eq!(over_limit_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}

/// A request to the console of the server with the store, and its answer.
struct Console<'a> {
    env: &'a TestServer,
    base_url: &'a str,
    cookie: &'a str,
    csrf: &'a str,
}

impl Console<'_> {
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: impl Into<reqwest::Body>,
        content_type: &str,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let response = self
            .env
            .http
            .request(method, format!("{}{path}", self.base_url))
            .header(header::COOKIE, self.cookie)
            .header(header::ORIGIN, self.base_url)
            .header("x-csrf-token", self.csrf)
            .header(header::CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await?;
        Ok((response.status(), response.bytes().await?.to_vec()))
    }

    async fn post(&self, path: &str, body: Value, expected: StatusCode) -> Result<Value> {
        let (status, body) = self
            .send(
                reqwest::Method::POST,
                path,
                body.to_string(),
                "application/json",
            )
            .await?;
        let body: Value = serde_json::from_slice(&body)?;
        assert_eq!(status, expected, "{path}: {body}");
        Ok(body)
    }

    /// Make a change that the console asks about, and confirm it.
    async fn confirm(&self, method: reqwest::Method, path: &str, mut body: Value) -> Result<()> {
        for expected in [StatusCode::CONFLICT, StatusCode::OK] {
            let (status, answer) = self
                .send(method.clone(), path, body.to_string(), "application/json")
                .await?;
            let answer: Value = serde_json::from_slice(&answer)?;
            assert_eq!(status, expected, "{path}: {answer}");
            body["seen"] = answer["error"]["details"]["seen"].clone();
        }
        Ok(())
    }

    async fn contents(&self, path: &str) -> Result<(StatusCode, Vec<u8>)> {
        let path = format!("/api/content/files/{path}");
        self.send(reqwest::Method::GET, &path, "", "application/json")
            .await
    }

    /// Send all parts but do not complete. Returns the ID of the upload.
    async fn send_parts(&self, place: Value, contents: &[u8]) -> Result<Uuid> {
        let mut init = json!({"filename": "scan.pdf", "total_size_bytes": contents.len(), "mime_type": "application/pdf"});
        init.as_object_mut()
            .context("init")?
            .extend(place.as_object().context("place")?.clone());
        let started = self
            .post(
                "/api/content/files/multipart/init",
                init,
                StatusCode::CREATED,
            )
            .await?;
        let upload = Uuid::parse_str(started["upload_id"].as_str().context("upload_id")?)?;
        for (part, bytes) in contents.chunks(PART_PLAINTEXT_BYTES).enumerate() {
            let path = format!("/api/content/files/multipart/{upload}/parts/{}", part + 1);
            let (status, _) = self
                .send(
                    reqwest::Method::PUT,
                    &path,
                    bytes.to_vec(),
                    "application/octet-stream",
                )
                .await?;
            assert_eq!(status, StatusCode::OK);
        }
        Ok(upload)
    }

    async fn complete(&self, upload: Uuid, expected: StatusCode) -> Result<Value> {
        let path = format!("/api/content/files/multipart/{upload}/complete");
        self.post(&path, json!({}), expected).await
    }
}

/// The server stopped after it published the contents and before it noted that. Neither the sweeper nor the
/// drain may delete them then: for a new file, for a new version and for a version that was replaced since.
async fn cleanup_keeps_published_contents(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        server_opts,
        srv,
        alice_cookie,
        alice_csrf,
        ..
    } = fixture;
    let admin = &env.ephemeral_admin_pool;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let name = server_opts.store_name.clone();
    let store = srv.config.files.s3_store(&name).context("store")?;
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(env.context_url.as_ref().expose())
        .await?;
    let object = async |upload: Uuid| {
        let key: String = sqlx::query_scalar("SELECT s3_key FROM mcp.blob_uploads WHERE id = $1")
            .bind(upload)
            .fetch_one(admin)
            .await?;
        anyhow::Ok(mock_s3.get_raw_object(&key).is_some())
    };

    for (round, drain) in [(0_u8, false), (1, true)] {
        let versions: Vec<_> = (0..3)
            .map(|n| make_pdf_payload(6 * MIB, 0x10 * (round + 1) + n))
            .collect();
        let mut place = json!({});
        let mut uploads = Vec::new();
        let mut file = String::new();
        let mut late = None;
        for contents in &versions {
            if uploads.len() == 2 {
                // This one loses the race against the last version, so nobody needs its contents.
                let other = make_pdf_payload(6 * MIB, 0x70 + round);
                late = Some(alice.send_parts(place.clone(), &other).await?);
            }
            let upload = alice.send_parts(place, contents).await?;
            let done = alice.complete(upload, StatusCode::CREATED).await?;
            file = done["file_id"].as_str().context("file_id")?.to_owned();
            place = json!({"replace_file_id": file, "expected_revision": done["revision"]});
            uploads.push(upload);
        }
        let late = late.context("late")?;
        // The same contents again are no new version, but the upload is done all the same.
        let contents = versions.last().context("versions")?;
        let last = alice.send_parts(place, contents).await?;
        alice.complete(last, StatusCode::CREATED).await?;
        alice.complete(late, StatusCode::CONFLICT).await?;
        uploads.push(last);

        sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'object_committed', encrypted_dek = $2, expires_at = now() - interval '1 hour',
                 updated_at = now() - interval '1 hour'
             WHERE id = ANY($1)",
        )
        .bind(&uploads)
        .bind(vec![0xABu8; 72])
        .execute(admin)
        .await?;
        if drain {
            let report = run_keys_drain_uploads(&name, store, &owner, None).await?;
            assert_eq!(report.reconciled_published, 4, "{report:?}");
            // Only the `late` uploads of both rounds. All their parts were sent, so S3 could have joined them.
            assert_eq!(report.s3_deleted_objects, 2, "{report:?}");
            assert_eq!(report.remaining_non_terminal, 0, "{report:?}");
        } else {
            let stats = srv.transfers.run_sweeper_once().await?;
            assert_eq!(stats.object_committed_published, 4, "{stats:?}");
        }
        for (n, contents) in versions.iter().enumerate() {
            let found = alice.contents(&format!("{file}?version={}", n + 1)).await?;
            assert_eq!(found, (StatusCode::OK, contents.clone()));
        }
        srv.transfers.run_sweeper_once().await?;
        for upload in uploads {
            assert!(object(upload).await?);
        }
        assert!(!object(late).await?);
    }
    owner.close().await;
    Ok(())
}

/// Two uploads sent all parts and the last attempt to join or discard them stalled.
async fn stale_uploads(env: &TestServer, fixture: &UploadFixture, status: &str) -> Result<()> {
    let alice = Console {
        env,
        base_url: &fixture.srv.base_url,
        cookie: &fixture.alice_cookie,
        csrf: &fixture.alice_csrf,
    };
    for seed in 0..2 {
        let contents = make_pdf_payload(MIB, seed);
        let id = alice.send_parts(json!({}), &contents).await?;
        sqlx::query(
            "UPDATE mcp.blob_uploads SET status = $2, updated_at = now() - interval '20 minutes'
             WHERE id = $1",
        )
        .bind(id)
        .bind(status)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    }
    fixture.mock_s3.reset_request_count();
    Ok(())
}

async fn stop_after_one(env: &TestServer, fixture: &UploadFixture, status: &str) -> Result<()> {
    stale_uploads(env, fixture, status).await?;
    let (stop, receiver) = watch::channel(false);
    let signal = stop.clone();
    fixture.mock_s3.before_next_answer(move || {
        signal.send_replace(true);
    });
    let transfers = &fixture.srv.transfers;
    let worker = transfers
        .clone()
        .run_background_sweeper(Duration::from_secs(3600), receiver);
    tokio::time::timeout(Duration::from_secs(30), worker).await?;
    assert!(*stop.borrow());
    assert_eq!(fixture.mock_s3.request_count(), 1);
    // The second upload must keep its place in the queue, even for an unjournaled join.
    let untouched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp.blob_uploads
         WHERE status = $1 AND updated_at < now() - interval '15 minutes'",
    )
    .bind(status)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(untouched, 1);
    let released: bool =
        sqlx::query_scalar("SELECT ticket IS NULL AND request_id IS NULL FROM mcp.maintenance")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert!(released);
    Ok(())
}

async fn shutdown_during_an_abort(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    stop_after_one(env, &fixture, "abort_requested").await?;
    let next = fixture.srv.transfers.run_sweeper_once().await?;
    assert_eq!(next.abort_requested_finalized, 2);
    Ok(())
}

async fn shutdown_while_joining_parts(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    stop_after_one(env, &fixture, "completing").await?;
    let next = fixture.srv.transfers.run_sweeper_once().await?;
    assert_eq!(next.completing_reconciled_committed, 1);
    Ok(())
}

async fn one_lost_answer_stops_the_sweep(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    stale_uploads(env, &fixture, "abort_requested").await?;
    fixture
        .mock_s3
        .inject_next_error(StatusCode::BAD_GATEWAY, "", "lost reply");
    let _second = tracing::Dispatch::new(NoSubscriber::new());
    let (logs, writer) = std::io::pipe()?;
    let logged = tokio::task::spawn_blocking(move || std::io::read_to_string(logs));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Arc::new(writer))
        .finish();
    let result = fixture
        .srv
        .transfers
        .run_sweeper_once()
        .with_subscriber(subscriber)
        .await;
    let logged = logged.await??;
    assert!(result.is_err(), "{result:?}");
    let warning = "sweeper AbortMultipartUpload failed";
    assert!(logged.contains(warning), "{logged}");
    assert!(!logged.contains("sweeper could not postpone"), "{logged}");
    assert_eq!(fixture.mock_s3.request_count(), 1);
    let pending: bool = sqlx::query_scalar(
        "SELECT request_id IS NOT NULL AND targets IS NOT NULL FROM mcp.maintenance",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(pending);
    Ok(())
}

/// As many of them as one pass takes, and all are older than the uploads that can be finished.
async fn unreadable_uploads_do_not_stop_the_sweeper(
    env: &TestServer,
    fixture: UploadFixture,
) -> Result<()> {
    let UploadFixture {
        srv,
        alice_cookie,
        alice_csrf,
        ..
    } = fixture;
    let admin = &env.ephemeral_admin_pool;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let steps = ["completing", "object_committed", "abort_requested"];
    let mut uploads = Vec::new();
    for seed in 0..3 {
        let contents = make_pdf_payload(MIB, seed);
        uploads.push(alice.send_parts(json!({}), &contents).await?);
    }
    for (upload, status) in uploads.iter().zip(steps) {
        sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = $2, updated_at = now() - interval '20 minutes' WHERE id = $1",
        )
        .bind(upload)
        .bind(status)
        .execute(admin)
        .await?;
        sqlx::query(
            "INSERT INTO mcp.blob_uploads
             SELECT (jsonb_populate_record(u, jsonb_build_object(
               'id', uuidv7(), 'file_id', uuidv7(), 'blob_id', uuidv7(),
               'details', jsonb_build_object('tags', 'not a list'),
               'updated_at', now() - interval '1 hour'
             ))).*
             FROM mcp.blob_uploads u, generate_series(1, 100) WHERE u.id = $1",
        )
        .bind(upload)
        .execute(admin)
        .await?;
    }
    let statuses = async || -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT status FROM mcp.blob_uploads WHERE id = ANY($1) ORDER BY array_position($1, id)",
        )
        .bind(&uploads)
        .fetch_all(admin)
        .await?)
    };

    // The first pass finds only the others. It cannot move the first hundred, because somebody holds one of them, but it
    // goes on with the next steps.
    let mut holder = admin.begin().await?;
    let held: Uuid = sqlx::query_scalar(
        "SELECT id FROM mcp.blob_uploads
         WHERE status = 'completing' AND details->>'tags' = 'not a list' LIMIT 1 FOR UPDATE",
    )
    .fetch_one(&mut *holder)
    .await?;
    // With a single subscriber, a parallel test that logs first can disable the log line.
    let _second = tracing::Dispatch::new(NoSubscriber::new());
    let (logs, writer) = std::io::pipe()?;
    let logged = tokio::task::spawn_blocking(move || std::io::read_to_string(logs));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Arc::new(writer))
        .finish();
    srv.transfers
        .run_sweeper_once()
        .with_subscriber(subscriber)
        .await?;
    holder.rollback().await?;
    let logged = logged.await??;
    let line = logged
        .lines()
        .find(|line| line.contains(&held.to_string()))
        .context("the upload is not in the log")?;
    assert!(line.contains("cannot read column"), "{line}");
    assert!(line.contains("details"), "{line}");
    assert!(!logged.contains("not a list"));
    assert!(logged.contains("cannot put unreadable uploads at the end"));
    assert_eq!(statuses().await?, steps);

    // Now the first step moves the others away. Somebody holds the upload to cancel, which does not end the pass.
    let mut holder = admin.begin().await?;
    sqlx::query("SELECT FROM mcp.blob_uploads WHERE id = $1 FOR UPDATE")
        .bind(uploads[2])
        .execute(&mut *holder)
        .await?;
    srv.transfers.run_sweeper_once().await?;
    holder.rollback().await?;
    assert_eq!(statuses().await?, steps);
    srv.transfers.run_sweeper_once().await?;
    assert_eq!(
        statuses().await?,
        ["object_committed", "object_committed", "aborted"]
    );
    let taken: bool = sqlx::query_scalar(
        "SELECT updated_at > now() - interval '5 minutes' FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(uploads[1])
    .fetch_one(admin)
    .await?;
    assert!(taken);

    // They are still there, for somebody to look at, and nobody seems to work on them.
    let kept: Vec<(String, i64)> = sqlx::query_as(
        "SELECT status, count(*) FROM mcp.blob_uploads
         WHERE details->>'tags' = 'not a list' AND updated_at < now() - interval '15 minutes'
         GROUP BY status ORDER BY status",
    )
    .fetch_all(admin)
    .await?;
    assert_eq!(
        kept,
        ["abort_requested", "completing", "object_committed"]
            .map(|status| (status.to_owned(), 100))
    );
    Ok(())
}

/// The approval is checked again when the upload ends. The contents wait for another one.
async fn approved_replacement(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        srv,
        alice_cookie,
        alice_csrf,
        alice_jwt,
        ..
    } = fixture;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let first = make_pdf_payload(6 * MIB, 1);
    let place = json!({
        "sensitive": true,
        "details": {"title": "Passport", "tags": ["Travel"], "ends_on": "2031-01-01T00:00:00Z"}
    });
    let upload = alice.send_parts(place, &first).await?;
    let file = alice.complete(upload, StatusCode::CREATED).await?["file_id"].clone();
    let path = file.as_str().context("file_id")?.to_owned();
    let (title, tags, dated): (String, Vec<String>, bool) = sqlx::query_as(
        "SELECT title, tags, ends_on IS NOT NULL FROM context.records WHERE id = $1",
    )
    .bind(Uuid::parse_str(&path)?)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!((title.as_str(), dated), ("Passport.pdf", true));
    assert_eq!(tags, ["travel"]);
    let tool = async |name: &str, args: Value| {
        mcp_call(&env.http, &srv.base_url, &alice_jwt, name, args).await
    };
    let allow = async || {
        let ask = json!({"edit_ids": [file], "reason": "a sharp scan"});
        let (failed, asked) = tool("create_approval_link", ask).await?;
        assert!(!failed, "{asked}");
        let url = asked["approval_url"].as_str().context("approval_url")?;
        let question = format!("/api/questions/{}", url.rsplit('/').next().context("id")?);
        let allow = json!({"allow": [{"id": file, "level": "edit", "time": "ten_minutes"}]});
        alice.post(&question, allow, StatusCode::OK).await
    };
    let link = json!({"replace_file_id": file, "expected_revision": 1, "reason": "a sharp scan"});
    let (failed, refused) = tool("create_upload_link", link.clone()).await?;
    assert!(failed);
    assert_eq!(refused["error"]["code"], "APPROVAL_REQUIRED");
    allow().await?;
    let (failed, link) = tool("create_upload_link", link).await?;
    assert!(!failed, "{link}");
    let url = link["upload_url"].as_str().context("upload_url")?;

    let second = make_pdf_payload(6 * MIB, 2);
    let init = json!({"filename": "x.pdf", "total_size_bytes": second.len(), "mime_type": "application/pdf"});
    // A new version keeps the description of the file. Another one is refused here, before any part is sent.
    let mut described = init.clone();
    described["description"] = json!("Another");
    let refused = env
        .http
        .post(format!("{url}/multipart/init"))
        .json(&described)
        .send()
        .await?;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let refused = refused.text().await?;
    assert!(
        refused.contains("keeps the description of the file"),
        "{refused}"
    );
    described["replace_file_id"] = file.clone();
    described["expected_revision"] = json!(1);
    let init_url = "/api/content/files/multipart/init";
    let refused = alice
        .post(init_url, described, StatusCode::BAD_REQUEST)
        .await?;
    assert!(
        refused
            .to_string()
            .contains("keeps the description of the file"),
        "{refused}"
    );
    // The link still works.
    let started = env
        .http
        .post(format!("{url}/multipart/init"))
        .json(&init)
        .send()
        .await?;
    assert_eq!(started.status(), StatusCode::CREATED);
    let started: Value = started.json().await?;
    let upload = started["upload_id"].as_str().context("upload_id")?;
    for (part, bytes) in second.chunks(PART_PLAINTEXT_BYTES).enumerate() {
        let sent = env
            .http
            .put(format!("{url}/multipart/{upload}/parts/{}", part + 1))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await?;
        assert_eq!(sent.status(), StatusCode::OK);
    }
    let complete = async || {
        let response = env
            .http
            .post(format!("{url}/multipart/{upload}/complete"))
            .send()
            .await?;
        anyhow::Ok((response.status(), response.json::<Value>().await?))
    };

    sqlx::query("DELETE FROM context.record_grants")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let (status, refused) = complete().await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert!(refused.to_string().contains("APPROVAL_REQUIRED"));
    assert_eq!(
        alice.contents(&path).await?,
        (StatusCode::OK, first.clone())
    );

    allow().await?;
    let (status, done) = complete().await?;
    assert_eq!(status, StatusCode::CREATED, "{done}");
    assert_eq!(done["file_id"], file);
    assert_eq!(done["version_id"], started["version_id"]);
    let told =
        |done: &Value| ["filename", "description", "created_by"].map(|field| done[field].clone());
    let answer = |name: &str| [json!(name), json!(""), json!(env.alice_role)];
    assert_eq!(told(&done), answer("Passport.pdf"));
    assert_eq!(
        alice.contents(&path).await?,
        (StatusCode::OK, second.clone())
    );
    let old = alice.contents(&format!("{path}?version=1")).await?;
    assert_eq!(old, (StatusCode::OK, first));

    // The server stopped before it noted that, and the answer was lost. The approval ended meanwhile. The file
    // has the new contents, so the assistant hears that and no conflict.
    sqlx::query(
        "WITH ended AS (DELETE FROM context.record_grants)
         UPDATE mcp.blob_uploads SET status = 'object_committed', encrypted_dek = $2 WHERE id = $1",
    )
    .bind(Uuid::parse_str(upload)?)
    .bind(vec![0xABu8; 72])
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let progress = env
        .http
        .get(format!("{url}/multipart/{upload}/status"))
        .send()
        .await?;
    assert_eq!(progress.status(), StatusCode::OK);
    for expected in [StatusCode::CREATED, StatusCode::OK] {
        let (status, again) = complete().await?;
        assert_eq!(status, expected, "{again}");
        assert_eq!(again["version_id"], started["version_id"]);
    }

    // The same contents in another upload change nothing, and the answer names the version that has them.
    let place = json!({"replace_file_id": file, "expected_revision": 2});
    let same = alice.send_parts(place, &second).await?;
    for expected in [StatusCode::CREATED, StatusCode::OK] {
        let done = alice.complete(same, expected).await?;
        assert_eq!(done["version_id"], started["version_id"]);
        assert_eq!(
            (&done["version"], &done["revision"]),
            (&json!(2), &json!(2))
        );
    }

    // Somebody replaces the file since. The same answer still names the version that this upload found.
    let place = json!({"replace_file_id": file, "expected_revision": 2});
    let third = alice
        .send_parts(place, &make_pdf_payload(6 * MIB, 3))
        .await?;
    let third = alice.complete(third, StatusCode::CREATED).await?;
    assert_eq!(third["version"], 3, "{third}");
    // Whoever has only the link does not read what was written later.
    let edit = json!({"expected_revision": 3, "title": "Later.pdf", "text": "Written later"});
    let record = format!("/api/content/records/{path}");
    let (status, edited) = alice
        .send(
            reqwest::Method::PATCH,
            &record,
            edit.to_string(),
            "application/json",
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{edited:?}");
    let done = alice.complete(same, StatusCode::OK).await?;
    assert_eq!(
        (&done["version_id"], &done["version"]),
        (&started["version_id"], &json!(2))
    );
    assert_eq!(
        (&done["filename"], &done["description"]),
        (&json!("Passport.pdf"), &json!(""))
    );
    let status = format!("/api/content/files/multipart/{same}/status");
    let (_, status) = alice
        .send(reqwest::Method::GET, &status, "", "application/json")
        .await?;
    let status: Value = serde_json::from_slice(&status)?;
    assert_eq!(status["version_id"], started["version_id"], "{status}");

    // Later the link does not tell the name of the file, neither of a sensitive one nor after its version was deleted.
    let (status, again) = complete().await?;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(told(&again), answer("x.pdf"));
    let revision = async || {
        let (_, shown) = alice
            .send(reqwest::Method::GET, &record, "", "application/json")
            .await?;
        anyhow::Ok(serde_json::from_slice::<Value>(&shown)?["revision"].clone())
    };
    let ordinary = shown([(&path, revision().await?)], json!({ "sensitive": false }));
    alice
        .confirm(
            reqwest::Method::PUT,
            "/api/content/records/sensitive",
            ordinary,
        )
        .await?;
    let (_, again) = complete().await?;
    assert_eq!(again["filename"], "Passport.pdf", "{again}");
    let delete = json!({"expected_revision": revision().await?});
    let version = format!("{record}/versions/2/delete");
    alice
        .confirm(reqwest::Method::POST, &version, delete)
        .await?;
    let (status, again) = complete().await?;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(told(&again), answer("x.pdf"));

    // The last answer needs one connection at a time, or many of them wait for each other.
    let one = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect(&env.proxy_url)
        .await?;
    let timeout = Duration::from_secs(10);
    let pools = DbPools::from_pools(one.clone(), one, timeout, timeout);
    let transfers = Arc::new(FileTransfers::with_registry(
        srv.transfers.options().clone(),
        Database::new(
            pools.clone(),
            env.keys.clone(),
            env.config.server.trash_days,
        ),
        pools,
        env.keys.clone(),
        srv.registry.clone(),
    ));
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    let caller = MultipartCaller {
        caller: Caller::new(env.alice_id, EffectiveScopes::console_full(), "claude-mcp"),
        capability_token_hash: None,
    };
    transfers.complete_upload(&caller, upload.parse()?).await?;
    Ok(())
}

async fn limits_of_a_person(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let srv = fixture.srv;
    let mut options = (**srv.transfers.options()).clone();
    options.multipart_session_ttl = Duration::from_hours(3);
    options.max_open_uploads_per_user = 2;
    options.multipart_strict_mime_allowlist = true;
    let transfers = FileTransfers::with_registry(
        Arc::new(options),
        Database::new(
            env.pools.clone(),
            env.keys.clone(),
            env.config.server.trash_days,
        ),
        env.pools.clone(),
        env.keys.clone(),
        srv.registry.clone(),
    );
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    let caller = MultipartCaller {
        caller: Caller::new(env.alice_id, EffectiveScopes::console_full(), "console"),
        capability_token_hash: None,
    };
    let start = || {
        transfers.init_upload(
            &caller,
            MultipartInitInput {
                place: UploadPlace::New {
                    space: None,
                    prefix: RecordPrefix::default(),
                    sensitive: false,
                    attach_to: None,
                    details: Default::default(),
                },
                filename: "scan.pdf".to_owned(),
                description: "".into(),
                declared_mime_type: None,
                total_size_bytes: 12 * MIB as u64,
                expected_sha256: None,
                reason: String::new(),
            },
        )
    };
    let first = start().await?;
    let left = first.expires_at.duration_since(jiff::Timestamp::now());
    assert_eq!((left.as_secs() + 60) / 3600, 3);
    start().await?;
    assert!(matches!(
        start().await,
        Err(UploadError::Coded {
            code: UploadErrorCode::TooManyOpenUploads,
            ..
        })
    ));

    let text = futures_util::stream::iter([Ok(b"not a type of the list".as_slice().into())]);
    assert!(matches!(
        transfers
            .upload_part_stream(&caller, first.upload_id, 1, text)
            .await,
        Err(UploadError::Transfer(TransferError::WrongFileType(_)))
    ));
    let status: String = sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id=$1")
        .bind(first.upload_id.as_uuid())
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(status, "abort_requested");
    Ok(())
}

/// After an answer of S3 the user can try again or cancel at once. Without one, S3 may still be at work.
async fn finish_after_an_error_of_s3(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_cookie,
        alice_csrf,
        document_a,
        ..
    } = fixture;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let place = json!({ "attach_to": document_a });
    let contents = make_pdf_payload(MIB, 0xD1);
    let fail_to_finish = async |code: &str| -> Result<Uuid> {
        let upload = alice.send_parts(place.clone(), &contents).await?;
        mock_s3.inject_next_error(StatusCode::SERVICE_UNAVAILABLE, code, "later");
        alice
            .complete(upload, StatusCode::SERVICE_UNAVAILABLE)
            .await?;
        Ok(upload)
    };

    let join_parts = async |upload: Uuid| -> Result<String> {
        let row = sqlx::query("SELECT s3_upload_id, s3_key FROM mcp.blob_uploads WHERE id = $1")
            .bind(upload)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
        mock_s3
            .finalize_multipart_upload_out_of_band(row.get("s3_upload_id"))
            .context("no such upload")?;
        Ok(row.get("s3_key"))
    };
    let status_of = async |upload: Uuid| -> Result<String> {
        Ok(
            sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
                .bind(upload)
                .fetch_one(&env.ephemeral_admin_pool)
                .await?,
        )
    };

    let again = fail_to_finish("SlowDown").await?;
    alice.complete(again, StatusCode::CREATED).await?;

    // S3 had joined the parts before its error.
    let joined = fail_to_finish("SlowDown").await?;
    join_parts(joined).await?;
    let file = alice.complete(joined, StatusCode::CREATED).await?;
    let id = file["file_id"].as_str().context("file_id")?;
    let (status, saved) = alice.contents(id).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(saved == contents);

    let cancelled = fail_to_finish("SlowDown").await?;
    let s3_key = join_parts(cancelled).await?;
    let cancel = async |upload: Uuid| {
        let path = format!("/api/content/files/multipart/{upload}");
        alice
            .send(reqwest::Method::DELETE, &path, "", "application/json")
            .await
    };
    assert_eq!(cancel(cancelled).await?.0, StatusCode::NO_CONTENT);
    srv.transfers.run_sweeper_once().await?;
    assert_eq!(status_of(cancelled).await?, "aborted");
    assert!(mock_s3.get_raw_object(&s3_key).is_none());

    let unclear = fail_to_finish("").await?;
    let busy = alice.complete(unclear, StatusCode::CONFLICT).await?;
    assert_eq!(busy["code"], "COMPLETION_IN_PROGRESS");
    assert_eq!(cancel(unclear).await?.0, StatusCode::CONFLICT);

    // A clear error of the second attempt says nothing about the first.
    let set_age = async |upload: Uuid, age: &str| -> Result<()> {
        sqlx::query("UPDATE mcp.blob_uploads SET updated_at = now() - $2::interval WHERE id = $1")
            .bind(upload)
            .bind(age)
            .execute(&env.ephemeral_admin_pool)
            .await?;
        Ok(())
    };
    set_age(unclear, "20 minutes").await?;
    mock_s3.inject_next_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
    alice
        .complete(unclear, StatusCode::SERVICE_UNAVAILABLE)
        .await?;
    assert_eq!(status_of(unclear).await?, "completing");

    // Another attempt takes over while S3 still works on the first.
    let late = alice.send_parts(place.clone(), &contents).await?;
    mock_s3.inject_next_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
    mock_s3.delay_next_answer(Duration::from_secs(2));
    let take_over = async {
        wait_for_status(&env.ephemeral_admin_pool, late, "completing").await?;
        set_age(late, "1 minute").await
    };
    tokio::try_join!(
        alice.complete(late, StatusCode::SERVICE_UNAVAILABLE),
        take_over
    )?;
    assert_eq!(status_of(late).await?, "completing");
    Ok(())
}

/// The request and the sweeper draw the same conclusion from an answer that S3 will not change.
async fn finish_after_a_final_answer_of_s3(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_cookie,
        alice_csrf,
        document_a,
        ..
    } = fixture;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let contents = make_pdf_payload(MIB, 0xD3);
    let send = || alice.send_parts(json!({ "attach_to": document_a }), &contents);
    let saved = async |upload: Uuid| {
        sqlx::query(
            "SELECT status, s3_key, s3_upload_id, encrypted_dek IS NULL AS key_is_gone
             FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(upload)
        .fetch_one(&env.ephemeral_admin_pool)
        .await
    };
    for (answer, status, code, expected) in [
        (
            "damaged",
            StatusCode::INTERNAL_SERVER_ERROR,
            Value::Null,
            "aborted",
        ),
        (
            "absent",
            StatusCode::CONFLICT,
            json!("UPLOAD_ABORTED"),
            "abort_requested",
        ),
        (
            "rejected",
            StatusCode::CONFLICT,
            json!("UPLOAD_CONFLICT"),
            "abort_requested",
        ),
    ] {
        let prepare = async |upload: Uuid| -> Result<String> {
            let row = saved(upload).await?;
            let key: String = row.get("s3_key");
            match answer {
                "damaged" => {
                    mock_s3
                        .finalize_multipart_upload_out_of_band(row.get("s3_upload_id"))
                        .context("no such upload")?;
                    assert!(mock_s3.mutate_object_bytes(&key, true, |bytes| {
                        if let Some(last) = bytes.last_mut() {
                            *last ^= 1;
                        }
                    }));
                }
                "absent" => {
                    mock_s3.inject_next_error(StatusCode::NOT_FOUND, "NoSuchUpload", "gone");
                }
                _ => mock_s3.inject_next_error(StatusCode::BAD_REQUEST, "InvalidPart", "no"),
            }
            Ok(key)
        };
        let check = async |upload: Uuid, key: &str| -> Result<()> {
            let row = saved(upload).await?;
            assert_eq!(row.get::<String, _>("status"), expected, "{answer}");
            assert_eq!(row.get::<bool, _>("key_is_gone"), expected == "aborted");
            // Somebody may want to look at a damaged object.
            assert_eq!(mock_s3.get_raw_object(key).is_some(), answer == "damaged");
            Ok(())
        };

        let asked = send().await?;
        let key = prepare(asked).await?;
        let refused = alice.complete(asked, status).await?;
        assert_eq!(refused["code"], code, "{refused}");
        if answer == "absent" {
            let text = "The storage no longer has this upload. Start a new one. If you used a link, ask for a new link.";
            assert_eq!(refused["error"]["message"], text, "{refused}");
        }
        check(asked, &key).await?;

        // The sweeper cleans up an upload with `abort_requested` in the same pass.
        sqlx::query("DELETE FROM mcp.blob_uploads WHERE id = $1")
            .bind(asked)
            .execute(&env.ephemeral_admin_pool)
            .await?;
        let stalled = send().await?;
        let key = prepare(stalled).await?;
        sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'completing', updated_at = now() - interval '20 minutes' WHERE id = $1",
        )
        .bind(stalled)
        .execute(&env.ephemeral_admin_pool)
        .await?;
        let swept = srv.transfers.run_sweeper_once().await?;
        assert_eq!(
            (swept.completing_quarantined, swept.completing_aborted),
            if answer == "damaged" { (1, 0) } else { (0, 1) },
            "{answer}"
        );
        assert_eq!(saved(stalled).await?.get::<String, _>("status"), "aborted");
        assert_eq!(mock_s3.get_raw_object(&key).is_some(), answer == "damaged");
    }

    // S3 refuses to cancel: the upload is over for the user, and the sweeper tries again.
    let cancelled = send().await?;
    sqlx::query(
        "UPDATE mcp.blob_uploads SET next_part_number = 1, computed_sha256 = NULL, resolved_mime_type = NULL WHERE id = $1",
    )
    .bind(cancelled)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let path = format!("/api/content/files/multipart/{cancelled}");
    mock_s3.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "key revoked");
    let (status, _) = alice
        .send(reqwest::Method::DELETE, &path, "", "application/json")
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        saved(cancelled).await?.get::<String, _>("status"),
        "abort_requested"
    );
    srv.transfers.run_sweeper_once().await?;
    assert_eq!(
        saved(cancelled).await?.get::<String, _>("status"),
        "aborted"
    );
    Ok(())
}

/// The user closes the page before S3 answers. The server goes on without the request.
async fn finish_after_the_page_is_closed(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_cookie,
        alice_csrf,
        document_a,
        ..
    } = fixture;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let contents = make_pdf_payload(MIB, 0xD2);
    let reaches = |upload, status| wait_for_status(&env.ephemeral_admin_pool, upload, status);
    let finish_and_close = async |fails: bool| -> Result<Uuid> {
        let place = json!({ "attach_to": document_a });
        let upload = alice.send_parts(place, &contents).await?;
        if fails {
            mock_s3.inject_next_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
        }
        mock_s3.delay_next_answer(Duration::from_secs(2));
        tokio::select! {
            answer = alice.complete(upload, StatusCode::CREATED) => anyhow::bail!("too early: {answer:?}"),
            started = reaches(upload, "completing") => started?,
        }
        Ok(upload)
    };
    let closed = finish_and_close(false).await?;
    reaches(closed, "published").await?;
    let has_etag: bool =
        sqlx::query_scalar("SELECT s3_etag <> '' FROM mcp.blob_uploads WHERE id = $1")
            .bind(closed)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert!(has_etag);
    let file = alice.complete(closed, StatusCode::OK).await?;
    let id = file["file_id"].as_str().context("file_id")?;
    assert!(alice.contents(id).await?.1 == contents);
    let failed = finish_and_close(true).await?;
    reaches(failed, "open").await?;
    Ok(())
}

/// S3 finished the object, and the server stopped before it published the file. Then the prefix changed.
async fn finish_under_another_prefix(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        srv,
        alice_cookie,
        alice_csrf,
        ..
    } = fixture;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let upload = alice
        .send_parts(json!({}), &make_pdf_payload(MIB, 0xE1))
        .await?;
    sqlx::query("UPDATE mcp.blob_uploads SET status = 'object_committed' WHERE id = $1")
        .bind(upload)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    // The saved key is the one of another prefix. That is the same as other settings, without another server.
    let move_key = async |change: &'static str| {
        sqlx::query(change)
            .bind(upload)
            .execute(&env.ephemeral_admin_pool)
            .await
    };
    let away = "UPDATE mcp.blob_uploads SET s3_key = 'old/' || s3_key WHERE id = $1";
    let back = "UPDATE mcp.blob_uploads SET s3_key = substr(s3_key, 5) WHERE id = $1";

    move_key(away).await?;
    let refused = alice.complete(upload, StatusCode::CONFLICT).await?;
    assert_eq!(refused["error"]["code"], "GENERATION_REVOKED", "{refused}");
    let message = "The storage settings of the server changed, so this upload cannot go on. Start a new one, or ask your administrator. If you used a link, ask for a new link.";
    assert_eq!(refused["error"]["message"], message);
    let is_published: bool = sqlx::query_scalar(
        "SELECT mcp.check_file_published(file_id) FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(upload)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(!is_published);

    // With the old prefix it goes on. Once the file is there, the answer stays the same.
    move_key(back).await?;
    alice.complete(upload, StatusCode::CREATED).await?;
    move_key(away).await?;
    alice.complete(upload, StatusCode::OK).await?;
    Ok(())
}

/// The upload replaces an earlier version, whose time in the trash is over, with the contents that the file has now.
/// The trash is emptied after the upload may publish and before it gets the file.
async fn finish_while_the_trash_is_emptied(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        mock_s3,
        srv,
        alice_cookie,
        alice_csrf,
        ..
    } = fixture;
    let admin = &env.ephemeral_admin_pool;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let contents = make_pdf_payload(MIB, 0xF1);
    let first = alice.send_parts(json!({}), &contents).await?;
    let file = alice.complete(first, StatusCode::CREATED).await?["file_id"].clone();
    let path = file.as_str().context("file_id")?.to_owned();
    let place = json!({"replace_file_id": file, "expected_revision": 1});
    let upload = alice.send_parts(place, &contents).await?;

    // Another name makes a second version with the same contents.
    let edit = json!({"expected_revision": 1, "title": "Later.pdf"});
    let (status, edited) = alice
        .send(
            reqwest::Method::PATCH,
            &format!("/api/content/records/{path}"),
            edit.to_string(),
            "application/json",
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{edited:?}");
    let record = Uuid::parse_str(&path)?;
    let overdue = sqlx::query(
        "UPDATE context.record_versions SET purge_at = now() - interval '1 hour'
         WHERE record_id = $1 AND version = 1",
    )
    .bind(record)
    .execute(admin)
    .await?;
    assert_eq!(overdue.rows_affected(), 1);

    let refused = refused_by(&alice, upload, record, async |tx| {
        let versions: i32 = sqlx::query_scalar("SELECT versions FROM context.purge_trash()")
            .fetch_one(tx)
            .await?;
        assert_eq!(versions, 1);
        Ok(())
    })
    .await?;
    assert_eq!(refused["error"]["code"], "UPLOAD_ABORTED", "{refused}");

    srv.transfers.run_sweeper_once().await?;
    let (status, key): (String, String) =
        sqlx::query_as("SELECT status, s3_key FROM mcp.blob_uploads WHERE id = $1")
            .bind(upload)
            .fetch_one(admin)
            .await?;
    assert_eq!(status, "aborted");
    assert!(mock_s3.get_raw_object(&key).is_none());
    assert_eq!(alice.contents(&path).await?, (StatusCode::OK, contents));
    Ok(())
}

/// Complete an upload that gets refused, because `change` is made after the upload may publish and before it gets the
/// record. Returns the answer.
async fn refused_by(
    alice: &Console<'_>,
    upload: Uuid,
    record: Uuid,
    change: impl AsyncFnOnce(&mut sqlx::PgConnection) -> Result<()>,
) -> Result<Value> {
    let admin = &alice.env.ephemeral_admin_pool;
    let mut tx = admin.begin().await?;
    let blocker: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM context.records WHERE id = $1 FOR UPDATE")
            .bind(record)
            .fetch_one(&mut *tx)
            .await?;
    let change = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(blocker)
        .fetch_one(admin)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        change(&mut tx).await?;
        tx.commit().await?;
        anyhow::Ok(())
    };
    let finish = alice.complete(upload, StatusCode::CONFLICT);
    let (refused, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(finish, change)
    })
    .await??;
    Ok(refused)
}

/// The new version is written already when the server notices that the upload has ended, so it must be undone.
async fn finish_an_upload_that_ends_meanwhile(
    env: &TestServer,
    fixture: UploadFixture,
) -> Result<()> {
    let UploadFixture {
        srv,
        alice_cookie,
        alice_csrf,
        ..
    } = fixture;
    let admin = &env.ephemeral_admin_pool;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let contents = make_pdf_payload(MIB, 0xF2);
    let first = alice.send_parts(json!({}), &contents).await?;
    let file = alice.complete(first, StatusCode::CREATED).await?["file_id"].clone();
    let path = file.as_str().context("file_id")?.to_owned();
    let record = Uuid::parse_str(&path)?;
    let place = json!({"replace_file_id": file, "expected_revision": 1});
    let upload = alice
        .send_parts(place, &make_pdf_payload(MIB, 0xF3))
        .await?;

    let refused = refused_by(&alice, upload, record, async |tx| {
        let ended =
            sqlx::query("UPDATE mcp.blob_uploads SET status = 'abort_requested' WHERE id = $1")
                .bind(upload)
                .execute(tx)
                .await?;
        assert_eq!(ended.rows_affected(), 1);
        Ok(())
    })
    .await?;
    assert_eq!(refused["error"]["code"], "UPLOAD_ABORTED", "{refused}");
    let versions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM context.record_versions WHERE record_id = $1")
            .bind(record)
            .fetch_one(admin)
            .await?;
    assert_eq!(versions, 1);
    assert_eq!(alice.contents(&path).await?, (StatusCode::OK, contents));
    Ok(())
}

/// The answer is an error, but what it means for the upload must be saved.
async fn finish_with_another_checksum(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let UploadFixture {
        srv,
        alice_cookie,
        alice_csrf,
        ..
    } = fixture;
    let alice = Console {
        env,
        base_url: &srv.base_url,
        cookie: &alice_cookie,
        csrf: &alice_csrf,
    };
    let expected = json!({"expected_sha256": "0".repeat(64)});
    let upload = alice
        .send_parts(expected, &make_pdf_payload(MIB, 0xF4))
        .await?;
    let refused = alice
        .complete(upload, StatusCode::UNPROCESSABLE_ENTITY)
        .await?;
    assert_eq!(refused["error"]["code"], "CHECKSUM_MISMATCH", "{refused}");
    let status: String = sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
        .bind(upload)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(status, "abort_requested");
    Ok(())
}

/// The person has to start again, so the lost upload no longer counts as open.
async fn send_a_part_of_a_lost_upload(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let alice = Console {
        env,
        base_url: &fixture.srv.base_url,
        cookie: &fixture.alice_cookie,
        csrf: &fixture.alice_csrf,
    };
    let contents = make_pdf_payload(MIB, 0xE1);
    for (code, http, answer, expected) in [
        (
            "NoSuchUpload",
            StatusCode::CONFLICT,
            json!("UPLOAD_ABORTED"),
            "abort_requested",
        ),
        // A wrong name in the settings does not end the uploads.
        (
            "NoSuchBucket",
            StatusCode::SERVICE_UNAVAILABLE,
            Value::Null,
            "open",
        ),
    ] {
        let init = json!({"filename": "scan.pdf", "total_size_bytes": contents.len(), "mime_type": "application/pdf", "attach_to": fixture.document_a});
        let path = "/api/content/files/multipart";
        let started = alice
            .post(&format!("{path}/init"), init, StatusCode::CREATED)
            .await?;
        let upload = Uuid::parse_str(started["upload_id"].as_str().context("upload_id")?)?;
        fixture
            .mock_s3
            .inject_next_error(StatusCode::NOT_FOUND, code, "gone");
        let (status, refused) = alice
            .send(
                reqwest::Method::PUT,
                &format!("{path}/{upload}/parts/1"),
                contents.clone(),
                "application/octet-stream",
            )
            .await?;
        let refused: Value = serde_json::from_slice(&refused)?;
        assert_eq!((status, &refused["code"]), (http, &answer), "{refused}");
        let (status, claimed): (String, bool) = sqlx::query_as(
            "SELECT status, in_flight_attempt_id IS NOT NULL FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(upload)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!((status.as_str(), claimed), (expected, false), "{refused}");
    }
    Ok(())
}

/// The clean-up after the first error can fail too. The person still reads the first one.
async fn start_while_the_database_fails(env: &TestServer, fixture: UploadFixture) -> Result<()> {
    let alice = Console {
        env,
        base_url: &fixture.srv.base_url,
        cookie: &fixture.alice_cookie,
        csrf: &fixture.alice_csrf,
    };
    sqlx::raw_sql(
        "CREATE FUNCTION public.refuse() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'refused' USING ERRCODE = TG_ARGV[0]; END $$;
         CREATE CONSTRAINT TRIGGER first AFTER UPDATE ON mcp.blob_uploads DEFERRABLE INITIALLY DEFERRED
           FOR EACH ROW WHEN (NEW.status = 'open') EXECUTE FUNCTION public.refuse('40P01')",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    for (clean_up, left) in [
        ("abort_requested", "initializing"),
        ("aborted", "abort_requested"),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE OR REPLACE TRIGGER second BEFORE UPDATE ON mcp.blob_uploads
               FOR EACH ROW WHEN (NEW.status = '{clean_up}') EXECUTE FUNCTION public.refuse('XX000')"
        )))
        .execute(&env.ephemeral_admin_pool)
        .await?;
        let init = json!({"filename": "scan.pdf", "total_size_bytes": MIB, "mime_type": "application/pdf", "attach_to": fixture.document_a});
        let (_, refused) = alice
            .send(
                reqwest::Method::POST,
                "/api/content/files/multipart/init",
                init.to_string(),
                "application/json",
            )
            .await?;
        let refused: Value = serde_json::from_slice(&refused)?;
        let text = "Somebody else is changing this right now. Please retry shortly.";
        assert_eq!(refused["error"]["message"], text, "{clean_up}: {refused}");
        let status: String = sqlx::query_scalar(
            "SELECT status FROM mcp.blob_uploads ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!(status, left);
    }
    Ok(())
}
