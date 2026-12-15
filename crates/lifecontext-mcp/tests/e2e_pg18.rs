//! End-to-end live PostgreSQL 18 + Axum HTTP integration test suite for `lifecontext-mcp`.
//!
//! Gated on `LIFECONTEXT_TEST_ADMIN_URL` (e.g. `postgresql://postgres:postgres@127.0.0.1:5432/context`).
//! When unset, prints a skip notice and succeeds cleanly so `cargo test --workspace` works without Postgres.

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use futures_util::FutureExt as _;
use http::{HeaderMap, StatusCode, header};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use lifecontext_mcp::config::{Config, RuntimeSecrets, normalize_database_url};
use lifecontext_mcp::db::DbPools;
use lifecontext_mcp::error::AppError;
use lifecontext_mcp::files::{FilesState, InMemoryCapabilityStore, LocalFsBlobStore, run_gc_blobs};
use lifecontext_mcp::oauth::{OAuthState, compute_pkce_s256, hash_token};
use lifecontext_mcp::server::{ServerComponents, build_app};
use lifecontext_mcp::sources::store::list_due_sources;
use lifecontext_mcp::sources::{
    EndpointBinding, FetchedMessage, FetchedSingleMessage, FolderFetchResult, ImapCredentials,
    ImapCursor, ImapSearchHit, ImapSearchRequest, ImapSearchResult, ImapSourceConfig, ImapTlsMode,
    ImapTransport, PaperlessCredentials, PaperlessDocumentDetail, PaperlessDocumentSummary,
    PaperlessDownloadedPdf, PaperlessEndpointBinding, PaperlessListResult, PaperlessSourceConfig,
    PaperlessTestResult, PaperlessTransport, SourceCipher, SourceDraftStore, SourceSyncEngine,
    SourcesState,
};
use lifecontext_mcp::types::{BlobStore, BoxFuture, CapabilityStore, parse_blob_sha256_uri};
use lifecontext_mcp::validated::UserId;
use reqwest::Client;
use reqwest::redirect::Policy;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

const MIGRATION_01: &str = include_str!("../../../migrations/20261213000001_init.sql");
const MIGRATION_02: &str = include_str!("../../../migrations/20261213000002_mcp_oauth.sql");
const MIGRATION_03: &str = include_str!("../../../migrations/20261213000003_mcp_users.sql");
const MIGRATION_04: &str = include_str!("../../../migrations/20261213000004_mcp_oauth_clients.sql");
const MIGRATION_05: &str =
    include_str!("../../../migrations/20261213000005_vault_secret_versions.sql");
const MIGRATION_06: &str = include_str!("../../../migrations/20261213000006_ingest_sources.sql");
const MIGRATION_07: &str =
    include_str!("../../../migrations/20261213000007_circles_and_item_acl.sql");
const MIGRATION_08: &str =
    include_str!("../../../migrations/20261213000008_security_hardening.sql");
const MIGRATION_09: &str = include_str!("../../../migrations/20261213000009_item_links.sql");
const MIGRATION_10: &str = include_str!("../../../migrations/20261214000001_email_triage.sql");
const MIGRATION_11: &str = include_str!("../../../migrations/20261214000002_paperless_triage.sql");
const MIGRATION_12: &str =
    include_str!("../../../migrations/20261214000003_sql_users_and_admin.sql");
const ROLES_SQL: &str = include_str!("../../../docs/roles.sql");
const TEST_OIDC_ISSUER: &str = "https://id.ts.example.com/auth/v1";
const TEST_PROXY_PW: &str = "lifecontext_mcp_e2e_pw";
static ROLE_BOOTSTRAP_LOCK: std::sync::LazyLock<Mutex<()>> =
    std::sync::LazyLock::new(|| Mutex::new(()));

struct MockImapTransport;

impl ImapTransport for MockImapTransport {
    fn test_and_list_folders<'a>(
        &'a self,
        _cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>>> {
        Box::pin(async move {
            anyhow::ensure!(
                creds.username == "alice@gmail.com" && creds.password == "super-secret-app-pw",
                "unexpected mock IMAP credentials"
            );
            Ok(vec!["INBOX".to_string(), "School".to_string()])
        })
    }

    fn fetch_folder<'a>(
        &'a self,
        _cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        _folder: &'a str,
        cursor: Option<&'a ImapCursor>,
        _max_message_bytes: usize,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<FolderFetchResult>> {
        Box::pin(async move {
            anyhow::ensure!(
                creds.username == "alice@gmail.com" && creds.password == "super-secret-app-pw",
                "unexpected mock IMAP credentials"
            );
            let uidvalidity = 9001u32;
            let already_synced =
                cursor.is_some_and(|c| c.uidvalidity == uidvalidity && c.last_uid >= 101);
            if already_synced {
                return Ok(FolderFetchResult {
                    uidvalidity,
                    highest_seen_uid: 101,
                    messages: Vec::new(),
                    skipped_oversized: 0,
                });
            }
            let raw = concat!(
                "From: Oakwood Elementary <notices@school-portal.example>\r\n",
                "To: Alice <alice@gmail.com>\r\n",
                "Subject: Field Trip Permission Slip\r\n",
                "Date: Fri, 11 Dec 2026 14:30:00 +0000\r\n",
                "Message-ID: <trip-e2e-101@school-portal.example>\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/mixed; boundary=\"E2EBOUND\"\r\n",
                "\r\n",
                "--E2EBOUND\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "\r\n",
                "Please sign the attached permission slip by Friday.\r\n",
                "--E2EBOUND\r\n",
                "Content-Type: application/pdf; name=\"permission.pdf\"\r\n",
                "Content-Disposition: attachment; filename=\"permission.pdf\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "JVBERi0xLjQKJSBlMmUgcGRmCg==\r\n",
                "--E2EBOUND--\r\n"
            );
            Ok(FolderFetchResult {
                uidvalidity,
                highest_seen_uid: 101,
                messages: vec![FetchedMessage {
                    uid: 101,
                    raw_rfc822: raw.as_bytes().to_vec(),
                }],
                skipped_oversized: 0,
            })
        })
    }

    fn search_messages<'a>(
        &'a self,
        _cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        req: &'a ImapSearchRequest,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<ImapSearchResult, AppError>> {
        Box::pin(async move {
            if creds.username != "alice@gmail.com" || creds.password != "super-secret-app-pw" {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "unexpected mock IMAP credentials"
                )));
            }
            let folder = if req.folder.trim().is_empty() {
                "INBOX".to_string()
            } else {
                req.folder.clone()
            };
            let from = "USCIS <no-reply@uscis.dhs.gov>";
            let subject = "I-485 Receipt Notice";
            let body_text = "Your Form I-485 receipt notice is attached.";
            let matches_query = req.query.as_deref().is_none_or(|q| {
                let ql = q.to_ascii_lowercase();
                from.to_ascii_lowercase().contains(&ql)
                    || subject.to_ascii_lowercase().contains(&ql)
                    || body_text.to_ascii_lowercase().contains(&ql)
            });
            let matches_from = req
                .from
                .as_deref()
                .is_none_or(|f| from.to_ascii_lowercase().contains(&f.to_ascii_lowercase()));
            let matches_subject = req.subject.as_deref().is_none_or(|s| {
                subject
                    .to_ascii_lowercase()
                    .contains(&s.to_ascii_lowercase())
            });

            let mut messages = Vec::new();
            if matches_query && matches_from && matches_subject {
                messages.push(ImapSearchHit {
                    uid: 202,
                    from: from.to_string(),
                    to: "Alice <alice@gmail.com>".to_string(),
                    subject: subject.to_string(),
                    date: chrono::DateTime::parse_from_rfc2822("Sat, 12 Dec 2026 10:15:00 +0000")
                        .ok()
                        .map(|d| d.with_timezone(&chrono::Utc)),
                    message_id: Some("<uscis-receipt-202@uscis.dhs.gov>".to_string()),
                    in_reply_to: None,
                    references: Vec::new(),
                    size_bytes: 640,
                    unseen: true,
                    has_attachments: true,
                });
            }
            let total_matches = messages.len();
            if req.limit > 0 && messages.len() > req.limit {
                messages.truncate(req.limit);
            }
            Ok(ImapSearchResult {
                folder,
                uidvalidity: 9001,
                total_matches,
                messages,
            })
        })
    }

    fn fetch_single_message<'a>(
        &'a self,
        _cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        folder: &'a str,
        uid: u32,
        expected_uidvalidity: u32,
        _max_message_bytes: usize,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<FetchedSingleMessage, AppError>> {
        Box::pin(async move {
            if creds.username != "alice@gmail.com" || creds.password != "super-secret-app-pw" {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "unexpected mock IMAP credentials"
                )));
            }
            let server_uidvalidity = 9001u32;
            if expected_uidvalidity != server_uidvalidity {
                return Err(AppError::Conflict(format!(
                    "IMAP mailbox UIDVALIDITY changed (expected {expected_uidvalidity}, server {server_uidvalidity}). Re-run search_emails."
                )));
            }
            if uid == 202 {
                let raw = concat!(
                    "From: USCIS <no-reply@uscis.dhs.gov>\r\n",
                    "To: Alice <alice@gmail.com>\r\n",
                    "Subject: I-485 Receipt Notice\r\n",
                    "Date: Sat, 12 Dec 2026 10:15:00 +0000\r\n",
                    "Message-ID: <uscis-receipt-202@uscis.dhs.gov>\r\n",
                    "MIME-Version: 1.0\r\n",
                    "Content-Type: multipart/mixed; boundary=\"USCISBOUND\"\r\n",
                    "\r\n",
                    "--USCISBOUND\r\n",
                    "Content-Type: text/plain; charset=utf-8\r\n",
                    "\r\n",
                    "Your Form I-485 receipt notice is attached.\r\n",
                    "--USCISBOUND\r\n",
                    "Content-Type: application/pdf; name=\"receipt-i485.pdf\"\r\n",
                    "Content-Disposition: attachment; filename=\"receipt-i485.pdf\"\r\n",
                    "Content-Transfer-Encoding: base64\r\n",
                    "\r\n",
                    "JVBERi0xLjQKJSBlMmUgdXNjaXMgcmVjZWlwdAolJUVPRgo=\r\n",
                    "--USCISBOUND--\r\n"
                );
                let raw_bytes = raw.as_bytes().to_vec();
                let size_bytes = raw_bytes.len();
                return Ok(FetchedSingleMessage {
                    folder: folder.to_string(),
                    uid: 202,
                    uidvalidity: server_uidvalidity,
                    size_bytes,
                    raw_rfc822: raw_bytes,
                });
            }
            if uid == 203 {
                let raw = concat!(
                    "From: Alice <alice@gmail.com>\r\n",
                    "To: USCIS <no-reply@uscis.dhs.gov>\r\n",
                    "Subject: Re: I-485 Receipt Notice\r\n",
                    "Date: Sat, 12 Dec 2026 12:00:00 +0000\r\n",
                    "Message-ID: <uscis-receipt-203@alice.example>\r\n",
                    "In-Reply-To: <uscis-receipt-202@uscis.dhs.gov>\r\n",
                    "References: <uscis-receipt-202@uscis.dhs.gov>\r\n",
                    "Content-Type: text/plain; charset=utf-8\r\n",
                    "\r\n",
                    "Confirming receipt saved to family records.\r\n"
                );
                let raw_bytes = raw.as_bytes().to_vec();
                let size_bytes = raw_bytes.len();
                return Ok(FetchedSingleMessage {
                    folder: folder.to_string(),
                    uid: 203,
                    uidvalidity: server_uidvalidity,
                    size_bytes,
                    raw_rfc822: raw_bytes,
                });
            }
            Err(AppError::NotFound(format!("Message UID {uid} not found.")))
        })
    }
}

struct MockPaperlessTransport;

impl PaperlessTransport for MockPaperlessTransport {
    fn test_connection<'a>(
        &'a self,
        _cfg: &'a PaperlessSourceConfig,
        creds: &'a PaperlessCredentials,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<PaperlessTestResult, AppError>> {
        Box::pin(async move {
            if creds.api_token != "pl-test-token-secret" {
                return Err(AppError::Unauthorized(
                    "Invalid Paperless API token.".to_string(),
                ));
            }
            Ok(PaperlessTestResult {
                document_count: 1,
                tags: vec!["housing".to_string(), "lease".to_string()],
            })
        })
    }

    fn list_documents<'a>(
        &'a self,
        _cfg: &'a PaperlessSourceConfig,
        creds: &'a PaperlessCredentials,
        query: Option<&'a str>,
        limit: usize,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<PaperlessListResult, AppError>> {
        Box::pin(async move {
            if creds.api_token != "pl-test-token-secret" {
                return Err(AppError::Unauthorized(
                    "Invalid Paperless API token.".to_string(),
                ));
            }
            let title = "2026 Lease Agreement";
            let matches = query.is_none_or(|q| {
                let ql = q.to_ascii_lowercase();
                title.to_ascii_lowercase().contains(&ql)
                    || "oakwood realty".contains(&ql)
                    || "lease".contains(&ql)
            });
            let mut documents = Vec::new();
            if matches && limit > 0 {
                documents.push(PaperlessDocumentSummary {
                    doc_id: 418,
                    title: title.to_string(),
                    correspondent: Some("Oakwood Realty".to_string()),
                    document_type: Some("Contract".to_string()),
                    tags: vec!["housing".to_string(), "lease".to_string()],
                    created: chrono::DateTime::parse_from_rfc3339("2026-12-10T09:00:00Z")
                        .ok()
                        .map(|d| d.with_timezone(&chrono::Utc)),
                    archive_serial_number: Some(42),
                    original_file_name: Some("lease-2026.pdf".to_string()),
                });
            }
            let total_count = documents.len() as u64;
            Ok(PaperlessListResult {
                total_count,
                has_more: false,
                documents,
            })
        })
    }

    fn get_document<'a>(
        &'a self,
        _cfg: &'a PaperlessSourceConfig,
        creds: &'a PaperlessCredentials,
        doc_id: u64,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<PaperlessDocumentDetail, AppError>> {
        Box::pin(async move {
            if creds.api_token != "pl-test-token-secret" {
                return Err(AppError::Unauthorized(
                    "Invalid Paperless API token.".to_string(),
                ));
            }
            if doc_id != 418 {
                return Err(AppError::NotFound(format!(
                    "Paperless document {doc_id} not found."
                )));
            }
            Ok(PaperlessDocumentDetail {
                doc_id: 418,
                title: "2026 Lease Agreement".to_string(),
                content: "Signed 2026 lease agreement for 123 Main St. Monthly rent $2,500."
                    .to_string(),
                correspondent: Some("Oakwood Realty".to_string()),
                document_type: Some("Contract".to_string()),
                tags: vec!["housing".to_string(), "lease".to_string()],
                created: chrono::DateTime::parse_from_rfc3339("2026-12-10T09:00:00Z")
                    .ok()
                    .map(|d| d.with_timezone(&chrono::Utc)),
                archive_serial_number: Some(42),
                original_file_name: Some("lease-2026.pdf".to_string()),
            })
        })
    }

    fn download_document_pdf<'a>(
        &'a self,
        _cfg: &'a PaperlessSourceConfig,
        creds: &'a PaperlessCredentials,
        doc_id: u64,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<PaperlessDownloadedPdf, AppError>> {
        Box::pin(async move {
            if creds.api_token != "pl-test-token-secret" {
                return Err(AppError::Unauthorized(
                    "Invalid Paperless API token.".to_string(),
                ));
            }
            if doc_id != 418 {
                return Err(AppError::NotFound(format!(
                    "Paperless document {doc_id} not found."
                )));
            }
            Ok(PaperlessDownloadedPdf {
                filename: "lease-2026.pdf".to_string(),
                bytes: b"%PDF-1.4\n%mock-paperless-lease-418\n%%EOF\n".to_vec(),
            })
        })
    }
}

// Minimal valid 1x1 PNG bytes for `get_file(inline_image = true)` verification.
const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82,
];

fn ed25519_pkcs8_pem(key: &ed25519_dalek::SigningKey) -> String {
    let mut der = [0u8; 48];
    der[..16].copy_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der[16..].copy_from_slice(&key.to_bytes());
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        B64_STD.encode(der)
    )
}

fn replace_db_and_creds(
    base_url: &str,
    user: Option<&str>,
    password: Option<&str>,
    database: &str,
) -> Result<String> {
    let normalized = normalize_database_url(base_url);
    let mut url = Url::parse(&normalized).context("invalid LIFECONTEXT_TEST_ADMIN_URL")?;
    if let Some(u) = user {
        url.set_username(u)
            .map_err(|_| anyhow::anyhow!("failed to set username on DB URL"))?;
    }
    if let Some(pw) = password {
        url.set_password(Some(pw))
            .map_err(|_| anyhow::anyhow!("failed to set password on DB URL"))?;
    }
    url.set_path(&format!("/{database}"));
    Ok(url.to_string())
}

fn build_multipart_body(
    boundary: &str,
    fields: &[(&str, &str)],
    file_part: Option<(&str, &str, &str, &[u8])>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, val) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(val.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    if let Some((field_name, filename, content_type, data)) = file_part {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{field_name}\"; filename=\"{filename}\"\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

// Ephemeral test-only P-256 (ES256) private key for E2E multi-algorithm OIDC tests.
const TEST_E2E_ES256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfPYM2W8hk5hhj8TU
YPjEvkW6eqPqNhPvdiHcVjOO4SKhRANCAAQ0CjVFKtx7h30TK9M+mzzDBkYYP5wE
6hqgWeZu/MXcHQsIRczj1vMLGt2aHAdu6BY4jmxrRS32HUkx0JEhpHTq
-----END PRIVATE KEY-----";

struct MockRauthyIdentity {
    sub: String,
    email: String,
    use_es256: bool,
}

struct MockRauthy {
    addr: std::net::SocketAddr,
    captured_nonce: Arc<Mutex<String>>,
    next_identity: Arc<Mutex<MockRauthyIdentity>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockRauthy {
    async fn start() -> Result<Self> {
        let rauthy_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let rauthy_pub = rauthy_key.verifying_key().to_bytes();
        let x_b64 = B64_URL.encode(rauthy_pub);
        let rauthy_pem = ed25519_pkcs8_pem(&rauthy_key);
        let es_enc = EncodingKey::from_ec_pem(TEST_E2E_ES256_PEM.as_bytes())?;
        let mut es_jwk = jsonwebtoken::jwk::Jwk::from_encoding_key(&es_enc, Algorithm::ES256)?;
        es_jwk.common.key_id = Some("rauthy-es256-kid".to_string());
        es_jwk.common.public_key_use = Some(jsonwebtoken::jwk::PublicKeyUse::Signature);
        let es_jwk_json = serde_json::to_value(&es_jwk)?;

        let captured_nonce = Arc::new(Mutex::new(String::new()));
        let next_identity = Arc::new(Mutex::new(MockRauthyIdentity {
            sub: "rauthy-sub-alice".to_string(),
            email: "alice@example.com".to_string(),
            use_es256: false,
        }));

        let app = Router::new()
            .route(
                "/auth/v1/.well-known/openid-configuration",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                        Some("id.ts.example.com"),
                        "broker must forward Host: id.ts.example.com to loopback Rauthy discovery"
                    );
                    assert_eq!(
                        headers
                            .get("x-forwarded-proto")
                            .and_then(|v| v.to_str().ok()),
                        Some("https"),
                        "broker must forward X-Forwarded-Proto: https to loopback Rauthy discovery"
                    );
                    Json(json!({
                        "issuer": "https://id.ts.example.com/auth/v1",
                        "authorization_endpoint": "https://id.ts.example.com/auth/v1/oidc/authorize",
                        "token_endpoint": "https://id.ts.example.com/auth/v1/oidc/token",
                        "jwks_uri": "https://id.ts.example.com/auth/v1/oidc/certs"
                    }))
                }),
            )
            .route(
                "/auth/v1/oidc/certs",
                get({
                    let x_b64 = x_b64.clone();
                    let es_jwk_json = es_jwk_json.clone();
                    move |headers: HeaderMap| {
                        let x_b64 = x_b64.clone();
                        let es_jwk_json = es_jwk_json.clone();
                        async move {
                            assert_eq!(
                                headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                                Some("id.ts.example.com"),
                                "broker must forward Host: id.ts.example.com to loopback Rauthy"
                            );
                            assert_eq!(
                                headers
                                    .get("x-forwarded-proto")
                                    .and_then(|v| v.to_str().ok()),
                                Some("https"),
                                "broker must forward X-Forwarded-Proto: https to loopback Rauthy"
                            );
                            Json(json!({
                                "keys": [
                                    {
                                        "kty": "OKP",
                                        "crv": "Ed25519",
                                        "kid": "rauthy-e2e-kid",
                                        "alg": "EdDSA",
                                        "use": "sig",
                                        "x": x_b64
                                    },
                                    es_jwk_json
                                ]
                            }))
                        }
                    }
                }),
            )
            .route(
                "/auth/v1/oidc/token",
                post({
                    let captured_nonce = captured_nonce.clone();
                    let next_identity = next_identity.clone();
                    move |headers: HeaderMap, Form(form): Form<HashMap<String, String>>| {
                        let captured_nonce = captured_nonce.clone();
                        let next_identity = next_identity.clone();
                        let rauthy_pem = rauthy_pem.clone();
                        async move {
                            assert_eq!(
                                headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                                Some("id.ts.example.com")
                            );
                            assert_eq!(
                                headers
                                    .get("x-forwarded-proto")
                                    .and_then(|v| v.to_str().ok()),
                                Some("https")
                            );
                            assert_eq!(
                                form.get("grant_type").map(String::as_str),
                                Some("authorization_code")
                            );
                            assert!(form.contains_key("code_verifier"));

                            let nonce = captured_nonce.lock().await.clone();
                            let (sub, email, use_es256) = {
                                let guard = next_identity.lock().await;
                                (guard.sub.clone(), guard.email.clone(), guard.use_es256)
                            };
                            let now = chrono::Utc::now().timestamp();
                            let (hdr, enc) = if use_es256 {
                                let mut h = Header::new(Algorithm::ES256);
                                h.kid = Some("rauthy-es256-kid".to_string());
                                let e = EncodingKey::from_ec_pem(TEST_E2E_ES256_PEM.as_bytes())
                                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                                (h, e)
                            } else {
                                let mut h = Header::new(Algorithm::EdDSA);
                                h.kid = Some("rauthy-e2e-kid".to_string());
                                let e = EncodingKey::from_ed_pem(rauthy_pem.as_bytes())
                                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                                (h, e)
                            };
                            let id_token = jsonwebtoken::encode(
                                &hdr,
                                &json!({
                                    "iss": "https://id.ts.example.com/auth/v1",
                                    "sub": sub,
                                    "aud": "lifecontext-mcp",
                                    "exp": now + 300,
                                    "iat": now,
                                    "nonce": nonce,
                                    "email": email,
                                    "email_verified": true
                                }),
                                &enc,
                            )
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

                            Ok::<_, StatusCode>(Json(json!({
                                "access_token": "unused-rauthy-at",
                                "token_type": "Bearer",
                                "id_token": id_token
                            })))
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Self {
            addr,
            captured_nonce,
            next_identity,
            task,
        })
    }
}

struct E2eEnv {
    admin_pool: PgPool,
    ephemeral_admin_pool: PgPool,
    db_name: String,
    alice_id: UserId,
    bob_id: UserId,
    kid_id: UserId,
    alice_role: String,
    bob_role: String,
    kid_role: String,
    alice_space: String,
    proxy_url: String,
    context_url: String,
    blob_dir: PathBuf,
    base_url: String,
    config: Arc<Config>,
    pools: DbPools,
    oauth: Arc<OAuthState>,
    rauthy: MockRauthy,
    server_task: tokio::task::JoinHandle<()>,
    http: Client,
}

impl E2eEnv {
    async fn setup(admin_url: &str) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        // Use the random tail of UUIDv7 (not the leading ms timestamp) so concurrent tests never collide.
        let suffix = &Uuid::now_v7().simple().to_string()[22..];
        let db_name = format!("lifecontext_e2e_{suffix}");
        let alice_role = format!("e2e_alice_{suffix}");
        let bob_role = format!("e2e_bob_{suffix}");
        let kid_role = format!("e2e_kid_{suffix}");
        let alice_space = alice_role.clone();
        let proxy_pw = TEST_PROXY_PW;

        // Connect to postgres maintenance DB to create the ephemeral database & static roles
        let admin_maint_url = replace_db_and_creds(admin_url, None, None, "postgres")?;
        let admin_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&admin_maint_url)
            .await
            .context("failed to connect to LIFECONTEXT_TEST_ADMIN_URL")?;

        // Serialize cluster-global static role creation (`context`, `lifecontext_*`) across parallel tests.
        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            let context_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'context')",
            )
            .fetch_one(&admin_pool)
            .await?;
            if !context_exists {
                admin_pool
                    .execute("CREATE ROLE context LOGIN PASSWORD 'context'")
                    .await?;
            }
        }

        // Create isolated ephemeral database owned by `context`
        admin_pool
            .execute(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE {db_name} OWNER context"
            )))
            .await
            .with_context(|| format!("failed to create ephemeral database {db_name}"))?;

        let ephemeral_admin_url = replace_db_and_creds(admin_url, None, None, &db_name)?;
        let ephemeral_admin_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&ephemeral_admin_url)
            .await?;

        // Install built-in PG18 extensions
        ephemeral_admin_pool
            .execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
            .await?;
        ephemeral_admin_pool
            .execute("CREATE EXTENSION IF NOT EXISTS unaccent")
            .await?;

        // Apply all 11 migrations as `context` (matching `lifecontext migrate` ownership!)
        {
            let mut conn = ephemeral_admin_pool.acquire().await?;
            conn.execute("SET ROLE context").await?;
            conn.execute(MIGRATION_01)
                .await
                .context("failed applying 20261213000001_init.sql")?;
            conn.execute(MIGRATION_02)
                .await
                .context("failed applying 20261213000002_mcp_oauth.sql")?;
            conn.execute(MIGRATION_03)
                .await
                .context("failed applying 20261213000003_mcp_users.sql")?;
            conn.execute(MIGRATION_04)
                .await
                .context("failed applying 20261213000004_mcp_oauth_clients.sql")?;
            conn.execute(MIGRATION_05)
                .await
                .context("failed applying 20261213000005_vault_secret_versions.sql")?;
            conn.execute(MIGRATION_06)
                .await
                .context("failed applying 20261213000006_ingest_sources.sql")?;
            conn.execute(MIGRATION_07)
                .await
                .context("failed applying 20261213000007_circles_and_item_acl.sql")?;
            conn.execute(MIGRATION_08)
                .await
                .context("failed applying 20261213000008_security_hardening.sql")?;
            conn.execute(MIGRATION_09)
                .await
                .context("failed applying 20261213000009_item_links.sql")?;
            conn.execute(MIGRATION_10)
                .await
                .context("failed applying 20261214000001_email_triage.sql")?;
            conn.execute(MIGRATION_11)
                .await
                .context("failed applying 20261214000002_paperless_triage.sql")?;
            conn.execute(MIGRATION_12)
                .await
                .context("failed applying 20261214000003_sql_users_and_admin.sql")?;
            conn.execute("RESET ROLE").await?;
        }

        // Apply static 4-role bootstrap (`docs/roles.sql`) + set test password on `lifecontext_mcp`.
        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            ephemeral_admin_pool
                .execute(ROLES_SQL)
                .await
                .context("failed applying docs/roles.sql")?;
            ephemeral_admin_pool
                .execute(sqlx::AssertSqlSafe(format!(
                    "ALTER ROLE lifecontext_mcp PASSWORD '{proxy_pw}' CONNECTION LIMIT 100"
                )))
                .await?;
        }

        // Seed SQL-managed users in `context.users` and OIDC identities in `mcp.user_identities`
        // (zero per-user PG roles!). Vault granted ONLY to alice & bob (NOT kid!).
        let alice_id = UserId::from_non_nil(Uuid::now_v7())?;
        let bob_id = UserId::from_non_nil(Uuid::now_v7())?;
        let kid_id = UserId::from_non_nil(Uuid::now_v7())?;
        let seed_users_sql = format!(
            r#"
            INSERT INTO context.users (id, username, display_name, can_access_vault, is_admin, enabled) VALUES
              ('{alice_id}', '{alice_role}', 'Alice', TRUE,  TRUE,  TRUE),
              ('{bob_id}',   '{bob_role}',   'Bob',   TRUE,  FALSE, TRUE),
              ('{kid_id}',   '{kid_role}',   'Kid',   FALSE, FALSE, TRUE);

            INSERT INTO mcp.user_identities (issuer, subject, user_id, email) VALUES
              ('{TEST_OIDC_ISSUER}', 'rauthy-sub-alice', '{alice_id}', 'alice@example.com'),
              ('{TEST_OIDC_ISSUER}', 'rauthy-sub-bob',   '{bob_id}',   'bob@example.com'),
              ('{TEST_OIDC_ISSUER}', 'rauthy-sub-kid',   '{kid_id}',   'kid@example.com');
            "#
        );
        ephemeral_admin_pool
            .execute(sqlx::AssertSqlSafe(seed_users_sql))
            .await
            .context("failed seeding context.users and mcp.user_identities")?;

        // Bootstrap starter SQL-managed `family` circle as alice via static `lifecontext_vault` + GUC.
        {
            let mut tx = ephemeral_admin_pool.begin().await?;
            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'lifecontext_vault', true),
                   pg_catalog.set_config('lifecontext.user_id', $1, true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(alice_id.to_string())
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO context.circles (name, description, auto_co_own)
                 VALUES ('family', 'Shared family circle', FALSE)",
            )
            .execute(&mut *tx)
            .await
            .context("failed creating starter family circle")?;
            sqlx::query(
                "INSERT INTO context.circle_members (circle, user_id, role)
                 VALUES ('family', $1, 'owner'), ('family', $2, 'write')",
            )
            .bind(bob_id.as_uuid())
            .bind(kid_id.as_uuid())
            .execute(&mut *tx)
            .await
            .context("failed adding starter family circle members")?;
            tx.commit().await?;
        }

        let proxy_url =
            replace_db_and_creds(admin_url, Some("lifecontext_mcp"), Some(proxy_pw), &db_name)?;
        let context_url =
            replace_db_and_creds(admin_url, Some("context"), Some("context"), &db_name)?;

        let rauthy = MockRauthy::start().await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let bind_addr = listener.local_addr()?;
        let base_url = format!("http://{bind_addr}");

        let blob_dir = std::env::temp_dir().join(format!("lifecontext-e2e-blobs-{suffix}"));
        let broker_key = ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]);
        let broker_pem = ed25519_pkcs8_pem(&broker_key);

        let toml = format!(
            r#"
[server]
bind_addr = "{bind_addr}"
public_base_url = "{base_url}"
db_max_connections = 6
db_file_pool_connections = 2

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://{rauthy_addr}"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai", "{base_url}"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "{blob_dir}"
inline_threshold_bytes = 0
max_blob_bytes = 10485760
download_ttl_secs = 900
upload_ttl_secs = 600
max_inline_image_bytes = 1572864
max_concurrent_transfers = 2
allow_inline_images = true

[sources]
enabled = true
poll_tick_secs = 60
default_poll_interval_secs = 300
max_initial_messages = 25
"#,
            rauthy_addr = rauthy.addr,
            blob_dir = blob_dir.display(),
        );

        let sources_key_hex = "a5".repeat(32);
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(proxy_url.clone()),
            oauth_signing_key_pem: SecretString::from(broker_pem),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            sources_key: Some(SecretString::from(sources_key_hex)),
            sources_key_path: None,
        };
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let verified_key = config.verify_runtime_prereqs()?;
        let pools = DbPools::connect(&config).await?;
        let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(blob_dir.clone())?);
        let caps: Arc<dyn CapabilityStore> =
            Arc::new(InMemoryCapabilityStore::from_config(&config.files));
        let oauth = Arc::new(OAuthState::new(
            config.clone(),
            pools.clone(),
            verified_key,
        )?);
        let files = Arc::new(FilesState::new(
            config.clone(),
            pools.clone(),
            caps.clone(),
            blobs.clone(),
        ));
        let cipher = Arc::new(SourceCipher::new(
            &*config
                .secrets
                .parse_sources_key()?
                .context("expected sources encryption key")?,
        )?);
        let sync_engine = Arc::new(SourceSyncEngine::with_transports(
            config.clone(),
            pools.clone(),
            blobs.clone(),
            cipher,
            Arc::new(MockImapTransport),
            Arc::new(MockPaperlessTransport),
        ));
        let sources_state = Arc::new(SourcesState {
            config: config.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            sync: Some(sync_engine),
            drafts: Some(Arc::new(SourceDraftStore::new())),
            blobs: blobs.clone(),
            transfer_semaphore: files.transfer_semaphore.clone(),
        });

        let app = build_app(ServerComponents {
            config: config.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            files,
            caps,
            blobs,
            sources: Some(sources_state),
        })?;

        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let http = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;

        Ok(Self {
            admin_pool,
            ephemeral_admin_pool,
            db_name,
            alice_id,
            bob_id,
            kid_id,
            alice_role,
            bob_role,
            kid_role,
            alice_space,
            proxy_url,
            context_url,
            blob_dir,
            base_url,
            config,
            pools,
            oauth,
            rauthy,
            server_task,
            http,
        })
    }

    async fn post_form(&self, path: &str, pairs: &[(&str, &str)]) -> Result<reqwest::Response> {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            ser.append_pair(k, v);
        }
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(ser.finish())
            .send()
            .await?;
        Ok(resp)
    }

    async fn sources_api(
        &self,
        method: reqwest::Method,
        path: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
        body: Option<Value>,
    ) -> Result<reqwest::Response> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base_url))
            .header(header::ORIGIN, &self.base_url);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        if let Some(tok) = csrf {
            req = req.header("x-csrf-token", tok);
        }
        if let Some(b) = body {
            req = req
                .header(header::CONTENT_TYPE, "application/json")
                .json(&b);
        }
        Ok(req.send().await?)
    }

    async fn mcp_call(&self, jwt: &str, method: &str, params: Value) -> Result<Value> {
        let resp = self
            .http
            .post(format!("{}/mcp", self.base_url))
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params
            }))
            .send()
            .await?;

        let status = resp.status();
        let body = resp.text().await?;
        anyhow::ensure!(
            status == StatusCode::OK,
            "MCP {method} failed with HTTP {status}: {body}"
        );
        let parsed: Value = serde_json::from_str(&body)
            .with_context(|| format!("invalid JSON-RPC response for {method}: {body}"))?;
        Ok(parsed)
    }

    async fn call_tool(
        &self,
        jwt: &str,
        name: &str,
        arguments: Value,
    ) -> Result<(bool, Value, Value)> {
        let rpc = self
            .mcp_call(
                jwt,
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments
                }),
            )
            .await?;
        anyhow::ensure!(
            rpc.get("error").is_none(),
            "unexpected JSON-RPC protocol error calling {name}: {rpc}"
        );
        let result = rpc["result"].clone();
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .with_context(|| format!("tool {name} returned no text block: {result}"))?;
        let payload: Value = serde_json::from_str(text)
            .with_context(|| format!("tool {name} text was not JSON: {text}"))?;
        Ok((is_error, payload, result))
    }

    async fn teardown(self) {
        self.server_task.abort();
        self.rauthy.task.abort();
        self.pools.close().await;
        self.ephemeral_admin_pool.close().await;

        let _ = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(&self.db_name)
        .execute(&self.admin_pool)
        .await;

        let _ = self
            .admin_pool
            .execute(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {}",
                self.db_name
            )))
            .await;

        self.admin_pool.close().await;
        let _ = std::fs::remove_dir_all(&self.blob_dir);
    }
}

#[tokio::test]
async fn e2e_lifecontext_mcp_against_postgres_18() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED e2e_pg18: set LIFECONTEXT_TEST_ADMIN_URL to run live PostgreSQL 18 integration tests."
        );
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        eprintln!("SKIPPED e2e_pg18: LIFECONTEXT_TEST_ADMIN_URL is empty.");
        return Ok(());
    }

    let env = E2eEnv::setup(&admin_url).await?;
    let outcome = AssertUnwindSafe(Box::pin(run_all_flows(&env)))
        .catch_unwind()
        .await;
    env.teardown().await;
    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

#[tokio::test]
async fn e2e_bootstrap_admin_and_migrator_happy_path() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED e2e_bootstrap_admin: set LIFECONTEXT_TEST_ADMIN_URL to run live PostgreSQL 18 tests."
        );
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        return Ok(());
    }

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let suffix = &Uuid::now_v7().simple().to_string()[22..];
    let db_name = format!("lifecontext_boot_{suffix}");
    let maint_url = replace_db_and_creds(&admin_url, None, None, "postgres")?;
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&maint_url)
        .await?;

    {
        let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
        let context_exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'context')")
                .fetch_one(&admin_pool)
                .await?;
        if !context_exists {
            admin_pool
                .execute("CREATE ROLE context LOGIN PASSWORD 'context'")
                .await?;
        }
    }
    admin_pool
        .execute(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {db_name} OWNER context"
        )))
        .await?;

    let res: Result<()> = async {
        let eph_admin_url = replace_db_and_creds(&admin_url, None, None, &db_name)?;
        let eph_admin = PgPoolOptions::new()
            .max_connections(2)
            .connect(&eph_admin_url)
            .await?;
        eph_admin
            .execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
            .await?;
        eph_admin
            .execute("CREATE EXTENSION IF NOT EXISTS unaccent")
            .await?;
        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            eph_admin.execute(ROLES_SQL).await?;
        }
        eph_admin.close().await;

        let ctx_url = replace_db_and_creds(&admin_url, Some("context"), Some("context"), &db_name)?;
        let ctx_pool = lifecontext::connect(&ctx_url).await?;

        // Run embedded sqlx MIGRATOR via unified `lifecontext` library!
        lifecontext::cmd_migrate(&ctx_pool).await?;

        // Upgraded-DB guard: if a non-admin user already exists with 0 enabled admins,
        // `bootstrap` must return an actionable error pointing to `users update <user> --admin true`.
        sqlx::query(
            "INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
             VALUES ('legacy_existing', 'Legacy User', TRUE, FALSE, TRUE)",
        )
        .execute(&ctx_pool)
        .await?;
        let upgrade_err = lifecontext::bootstrap_admin(
            &ctx_pool,
            &lifecontext::BootstrapArgs {
                database_url: None,
                username: "legacy_existing".to_string(),
                display_name: "Legacy User".to_string(),
                vault: true,
                ttl_minutes: 15,
                public_base_url: None,
                force_invite: false,
            },
        )
        .await
        .err()
        .context("expected bootstrap to fail cleanly for existing non-admin user")?;
        assert!(
            upgrade_err
                .to_string()
                .contains("users update legacy_existing --admin true"),
            "unexpected upgrade bootstrap error: {upgrade_err}"
        );

        // Happy-path Day-1 admin bootstrap on DB with 0 enabled admins.
        let inv1 = lifecontext::bootstrap_admin(
            &ctx_pool,
            &lifecontext::BootstrapArgs {
                database_url: None,
                username: "founder".to_string(),
                display_name: "Founder Admin".to_string(),
                vault: true,
                ttl_minutes: 15,
                public_base_url: None,
                force_invite: false,
            },
        )
        .await?;
        assert!(inv1.invite_url.starts_with("/invite/"));

        // Second bootstrap without `--force-invite` MUST fail.
        assert!(
            lifecontext::bootstrap_admin(
                &ctx_pool,
                &lifecontext::BootstrapArgs {
                    database_url: None,
                    username: "founder".to_string(),
                    display_name: String::new(),
                    vault: true,
                    ttl_minutes: 15,
                    public_base_url: None,
                    force_invite: false,
                },
            )
            .await
            .is_err()
        );

        // `--force-invite` succeeds while founder has 0 linked identities.
        let inv2 = lifecontext::bootstrap_admin(
            &ctx_pool,
            &lifecontext::BootstrapArgs {
                database_url: None,
                username: "founder".to_string(),
                display_name: String::new(),
                vault: true,
                ttl_minutes: 15,
                public_base_url: Some("https://ctx.example.com".to_string()),
                force_invite: true,
            },
        )
        .await?;
        assert!(
            inv2.invite_url
                .starts_with("https://ctx.example.com/invite/")
        );

        // Redeem invite -> founder now has 1 linked identity, so `--force-invite` MUST fail.
        let h2 = hash_token(&inv2.token);
        let redeemed: (String, String, bool, bool) = sqlx::query_as(
            "SELECT username, display_name, can_access_vault, is_admin
             FROM mcp.redeem_invite($1, $2, 'sub-founder', 'founder@example.com')",
        )
        .bind(h2.as_slice())
        .bind(TEST_OIDC_ISSUER)
        .fetch_one(&ctx_pool)
        .await?;
        assert_eq!(redeemed.0, "founder");
        assert!(redeemed.2);
        assert!(redeemed.3);

        assert!(
            lifecontext::bootstrap_admin(
                &ctx_pool,
                &lifecontext::BootstrapArgs {
                    database_url: None,
                    username: "founder".to_string(),
                    display_name: String::new(),
                    vault: true,
                    ttl_minutes: 15,
                    public_base_url: None,
                    force_invite: true,
                },
            )
            .await
            .is_err(),
            "--force-invite must refuse once admin already has a linked identity"
        );

        ctx_pool.close().await;
        Ok(())
    }
    .await;

    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(&db_name)
    .execute(&admin_pool)
    .await;
    let _ = admin_pool
        .execute(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {db_name}"
        )))
        .await;
    admin_pool.close().await;

    res
}

async fn run_all_flows(env: &E2eEnv) -> Result<()> {
    // =========================================================================
    // Flow 1: Boot self-check + /healthz + /readyz proxy guard
    // =========================================================================
    let enabled_users = env
        .pools
        .boot_self_check()
        .await
        .context("Flow 1: boot_self_check failed")?;
    assert_eq!(
        enabled_users.len(),
        3,
        "expected 3 enabled users in mcp.users_ro"
    );

    let hz = env
        .http
        .get(format!("{}/healthz", env.base_url))
        .send()
        .await?;
    assert_eq!(hz.status(), StatusCode::OK);
    let hz_json: Value = hz.json().await?;
    assert_eq!(hz_json["status"], "ok");

    let rz = env
        .http
        .get(format!("{}/readyz", env.base_url))
        .send()
        .await?;
    assert_eq!(rz.status(), StatusCode::OK);
    let rz_json: Value = rz.json().await?;
    assert_eq!(rz_json["status"], "ready");
    assert_eq!(rz_json["db"], "ok");
    assert_eq!(rz_json["blob_store"], "ok");

    for (hdr_name, hdr_val) in [
        ("X-Forwarded-For", "203.0.113.1"),
        ("X-Forwarded-Proto", "https"),
        ("Forwarded", "for=203.0.113.1;proto=https"),
    ] {
        let proxied = env
            .http
            .get(format!("{}/readyz", env.base_url))
            .header(hdr_name, hdr_val)
            .send()
            .await?;
        assert_eq!(
            proxied.status(),
            StatusCode::NOT_FOUND,
            "/readyz must return 404 when {hdr_name} is set"
        );
    }

    // =========================================================================
    // Flow 2: OAuth 2.1 Broker + Mock Rauthy + Refresh Grace + Reuse + Revoke
    // =========================================================================
    let pkce_verifier = "e2e-pkce-verifier-with-plenty-of-entropy-0123456789";
    let pkce_challenge = compute_pkce_s256(pkce_verifier);

    // Omit `scope` intentionally to verify default `lifecontext offline_access`!
    let authorize_url = format!(
        "{}/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={pkce_challenge}&code_challenge_method=S256&state=cli-e2e-1&resource={}",
        env.base_url,
        url::form_urlencoded::byte_serialize(env.config.server.mcp_resource_uri().as_bytes())
            .collect::<String>()
    );
    let auth_resp = env.http.get(&authorize_url).send().await?;
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let oauth_login_cookie = auth_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_oauth_login="))
        .context("GET /oauth/authorize must set lc_oauth_login binding cookie")?
        .split(';')
        .next()
        .context("empty lc_oauth_login Set-Cookie header")?
        .to_string();
    let rauthy_loc = Url::parse(
        auth_resp
            .headers()
            .get(header::LOCATION)
            .context("missing Location header on /oauth/authorize")?
            .to_str()?,
    )?;
    let rauthy_params: HashMap<_, _> = rauthy_loc.query_pairs().into_owned().collect();
    let upstream_state = rauthy_params["state"].clone();
    *env.rauthy.captured_nonce.lock().await = rauthy_params["nonce"].clone();

    let cb_resp = env
        .http
        .get(format!(
            "{}/oauth/callback?code=rauthy-code-e2e&state={upstream_state}",
            env.base_url
        ))
        .header(header::COOKIE, &oauth_login_cookie)
        .send()
        .await?;
    assert_eq!(cb_resp.status(), StatusCode::OK);
    let consent_cookie = cb_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_consent=") && !c.contains("Max-Age=0"))
        .context("/oauth/callback must set lc_consent binding cookie")?
        .split(';')
        .next()
        .context("empty lc_consent Set-Cookie header")?
        .to_string();
    let consent_html = cb_resp.text().await?;
    let consent_marker = r#"name="consent_token" value=""#;
    let c_start = consent_html
        .find(consent_marker)
        .context("missing consent_token marker in consent HTML")?
        + consent_marker.len();
    let c_end = consent_html[c_start..]
        .find('"')
        .context("unterminated consent_token attribute")?
        + c_start;
    let consent_token = &consent_html[c_start..c_end];

    let consent_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("consent_token", consent_token)
        .append_pair("decision", "approve")
        .finish();
    let consent_resp = env
        .http
        .post(format!("{}/oauth/consent", env.base_url))
        .header(header::ORIGIN, &env.base_url)
        .header(header::COOKIE, &consent_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(consent_body)
        .send()
        .await?;
    assert_eq!(consent_resp.status(), StatusCode::FOUND);
    let client_loc = Url::parse(
        consent_resp
            .headers()
            .get(header::LOCATION)
            .context("missing Location header on /oauth/consent")?
            .to_str()?,
    )?;
    let cb_params: HashMap<_, _> = client_loc.query_pairs().into_owned().collect();
    assert_eq!(cb_params["state"], "cli-e2e-1");
    assert_eq!(cb_params["iss"], env.base_url);
    let mcp_code = cb_params["code"].clone();

    let token_resp = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", mcp_code.as_str()),
                ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                ("client_id", "claude-lifecontext"),
                ("code_verifier", pkce_verifier),
                ("resource", env.config.server.mcp_resource_uri().as_str()),
            ],
        )
        .await?;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tok1: Value = token_resp.json().await?;
    let mut alice_jwt = tok1["access_token"]
        .as_str()
        .context("missing access_token in token response")?
        .to_string();
    let rt1 = tok1["refresh_token"]
        .as_str()
        .context("omitted scope must default to offline_access and issue refresh_token")?
        .to_string();

    // Rotate rt1 -> rt2
    let rot1 = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt1.as_str()),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(rot1.status(), StatusCode::OK);
    let tok2: Value = rot1.json().await?;
    let rt2 = tok2["refresh_token"]
        .as_str()
        .context("missing refresh_token in rotation 1")?
        .to_string();
    assert_ne!(rt1, rt2);

    // 15s rotation grace window: immediate reuse of rt1 returns 400 invalid_grant WITHOUT revoking family!
    let grace_reuse = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt1.as_str()),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(grace_reuse.status(), StatusCode::BAD_REQUEST);
    let grace_json: Value = grace_reuse.json().await?;
    assert_eq!(grace_json["error"], "invalid_grant");

    // Family is still alive: rt2 rotates cleanly to rt3!
    let rot2 = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt2.as_str()),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(rot2.status(), StatusCode::OK);
    let tok3: Value = rot2.json().await?;
    let rt3 = tok3["refresh_token"]
        .as_str()
        .context("missing refresh_token in rotation 2")?
        .to_string();

    // Post-grace reuse: backdate rt2.replaced_at > 15s -> reusing rt2 revokes the ENTIRE family!
    let rt2_hash = hash_token(&rt2);
    sqlx::query(
        "UPDATE mcp.refresh_tokens SET replaced_at = now() - interval '30 seconds' WHERE token_hash = $1",
    )
    .bind(rt2_hash.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let post_grace_reuse = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt2.as_str()),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(post_grace_reuse.status(), StatusCode::BAD_REQUEST);

    // Now rt3 (same family) MUST fail with 400 invalid_grant!
    let rt3_after_nuke = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt3.as_str()),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(rt3_after_nuke.status(), StatusCode::BAD_REQUEST);

    // RFC 7009 /oauth/revoke on a fresh token
    let rt_revoke = "e2e-direct-revoke-token-value-0123456789abcdef";
    let rt_revoke_hash = hash_token(rt_revoke);
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-alice', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '30 days')",
    )
    .bind(rt_revoke_hash.as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.alice_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let revoke_resp = env
        .post_form(
            "/oauth/revoke",
            &[("token", rt_revoke), ("token_type_hint", "refresh_token")],
        )
        .await?;
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let after_revoke = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt_revoke),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(after_revoke.status(), StatusCode::BAD_REQUEST);

    // =========================================================================
    // Flow 2b: RFC 7591 Dynamic Client Registration (POST /oauth/register)
    // =========================================================================
    let as_meta: Value = env
        .http
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            env.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        as_meta["registration_endpoint"],
        format!("{}/oauth/register", env.base_url)
    );

    // Reject untrusted redirect URI with 400 invalid_redirect_uri
    let bad_dcr = env
        .http
        .post(format!("{}/oauth/register", env.base_url))
        .json(&json!({
            "client_name": "Untrusted",
            "redirect_uris": ["https://evil.example/cb"]
        }))
        .send()
        .await?;
    assert_eq!(bad_dcr.status(), StatusCode::BAD_REQUEST);
    let bad_dcr_json: Value = bad_dcr.json().await?;
    assert_eq!(bad_dcr_json["error"], "invalid_redirect_uri");

    // Register loopback CLI client (e.g. Antigravity / Claude Code) -> 201 Created
    let dcr_redirect = "http://127.0.0.1:43210/callback";
    let dcr_resp = env
        .http
        .post(format!("{}/oauth/register", env.base_url))
        .json(&json!({
            "client_name": "Antigravity CLI",
            "redirect_uris": [dcr_redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await?;
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    let dcr_json: Value = dcr_resp.json().await?;
    let dcr_client_id = dcr_json["client_id"]
        .as_str()
        .context("missing client_id in DCR response")?
        .to_string();
    assert!(dcr_client_id.starts_with("dcr_"));
    assert_eq!(dcr_json["token_endpoint_auth_method"], "none");

    // Retrying DCR with identical (client_name, redirect_uris) reuses the existing client_id
    // and bumps last_used_at instead of inserting duplicate rows.
    let dcr_retry = env
        .http
        .post(format!("{}/oauth/register", env.base_url))
        .json(&json!({
            "client_name": "Antigravity CLI",
            "redirect_uris": [dcr_redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await?;
    assert_eq!(dcr_retry.status(), StatusCode::CREATED);
    let dcr_retry_json: Value = dcr_retry.json().await?;
    assert_eq!(
        dcr_retry_json["client_id"]
            .as_str()
            .context("missing client_id in DCR retry response")?,
        dcr_client_id,
        "DCR retry with identical (client_name, redirect_uris) must reuse existing client_id"
    );
    let (dcr_row_count, dcr_has_last_used): (i64, bool) = sqlx::query_as(
        "SELECT COUNT(*)::bigint, BOOL_AND(last_used_at IS NOT NULL)
         FROM mcp.oauth_clients
         WHERE client_name = 'Antigravity CLI'",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(dcr_row_count, 1);
    assert!(
        !dcr_has_last_used,
        "unauthenticated DCR retries must NOT set last_used_at before a real user consent grant"
    );

    // Different redirect_uris mints a distinct client_id.
    let dcr_distinct = env
        .http
        .post(format!("{}/oauth/register", env.base_url))
        .json(&json!({
            "client_name": "Antigravity CLI",
            "redirect_uris": ["http://127.0.0.1:43211/callback"]
        }))
        .send()
        .await?;
    assert_eq!(dcr_distinct.status(), StatusCode::CREATED);
    let dcr_distinct_json: Value = dcr_distinct.json().await?;
    let dcr_distinct_id = dcr_distinct_json["client_id"]
        .as_str()
        .context("missing client_id in distinct DCR response")?;
    assert!(dcr_distinct_id.starts_with("dcr_"));
    assert_ne!(dcr_distinct_id, dcr_client_id);

    // Full OAuth handshake with DCR client_id -> POST /mcp `orient` succeeds
    let dcr_verifier = "dcr-pkce-verifier-with-plenty-of-entropy-0123456789";
    let dcr_challenge = compute_pkce_s256(dcr_verifier);
    let dcr_auth_url = format!(
        "{}/oauth/authorize?response_type=code&client_id={dcr_client_id}&redirect_uri={}&code_challenge={dcr_challenge}&code_challenge_method=S256&state=dcr-state-1",
        env.base_url,
        url::form_urlencoded::byte_serialize(dcr_redirect.as_bytes()).collect::<String>()
    );
    let dcr_auth_resp = env.http.get(&dcr_auth_url).send().await?;
    assert_eq!(dcr_auth_resp.status(), StatusCode::FOUND);
    let dcr_oauth_login_cookie = dcr_auth_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_oauth_login="))
        .context("DCR /oauth/authorize must set lc_oauth_login cookie")?
        .split(';')
        .next()
        .context("empty DCR lc_oauth_login Set-Cookie header")?
        .to_string();
    let dcr_rauthy_loc = Url::parse(
        dcr_auth_resp
            .headers()
            .get(header::LOCATION)
            .context("missing Location header on DCR /oauth/authorize")?
            .to_str()?,
    )?;
    let dcr_rauthy_params: HashMap<_, _> = dcr_rauthy_loc.query_pairs().into_owned().collect();
    *env.rauthy.captured_nonce.lock().await = dcr_rauthy_params["nonce"].clone();

    let dcr_cb_resp = env
        .http
        .get(format!(
            "{}/oauth/callback?code=rauthy-code-dcr&state={}",
            env.base_url, dcr_rauthy_params["state"]
        ))
        .header(header::COOKIE, &dcr_oauth_login_cookie)
        .send()
        .await?;
    assert_eq!(dcr_cb_resp.status(), StatusCode::OK);
    let dcr_consent_cookie = dcr_cb_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_consent=") && !c.contains("Max-Age=0"))
        .context("DCR /oauth/callback must set lc_consent cookie")?
        .split(';')
        .next()
        .context("empty DCR lc_consent Set-Cookie header")?
        .to_string();
    let dcr_consent_html = dcr_cb_resp.text().await?;
    assert!(dcr_consent_html.contains("Dynamically Registered (DCR)"));
    let c_start = dcr_consent_html
        .find(consent_marker)
        .context("missing consent_token marker in DCR consent HTML")?
        + consent_marker.len();
    let c_end = dcr_consent_html[c_start..]
        .find('"')
        .context("unterminated DCR consent_token attribute")?
        + c_start;
    let dcr_consent_token = &dcr_consent_html[c_start..c_end];

    let dcr_consent_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("consent_token", dcr_consent_token)
        .append_pair("decision", "approve")
        .finish();
    let dcr_consent_resp = env
        .http
        .post(format!("{}/oauth/consent", env.base_url))
        .header(header::ORIGIN, &env.base_url)
        .header(header::COOKIE, &dcr_consent_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(dcr_consent_body)
        .send()
        .await?;
    assert_eq!(dcr_consent_resp.status(), StatusCode::FOUND);
    let dcr_cb_loc = Url::parse(
        dcr_consent_resp
            .headers()
            .get(header::LOCATION)
            .context("missing Location header on DCR /oauth/consent")?
            .to_str()?,
    )?;
    let dcr_cb_params: HashMap<_, _> = dcr_cb_loc.query_pairs().into_owned().collect();
    assert_eq!(dcr_cb_params["state"], "dcr-state-1");

    // Now that the user explicitly approved consent, last_used_at MUST be populated.
    let dcr_authorized_now: bool = sqlx::query_scalar(
        "SELECT last_used_at IS NOT NULL FROM mcp.oauth_clients WHERE client_id = $1",
    )
    .bind(&dcr_client_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(dcr_authorized_now);

    let dcr_tok_resp = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", dcr_cb_params["code"].as_str()),
                ("redirect_uri", dcr_redirect),
                ("client_id", dcr_client_id.as_str()),
                ("code_verifier", dcr_verifier),
            ],
        )
        .await?;
    assert_eq!(dcr_tok_resp.status(), StatusCode::OK);
    let dcr_tok: Value = dcr_tok_resp.json().await?;
    let dcr_jwt = dcr_tok["access_token"]
        .as_str()
        .context("missing access_token in DCR token response")?;
    let (is_err, dcr_orient, _) = env.call_tool(dcr_jwt, "orient", json!({})).await?;
    assert!(!is_err, "DCR client orient failed: {dcr_orient}");
    assert_eq!(dcr_orient["db_user"], env.alice_role);

    // Mint bob & kid JWTs for cross-user RLS checks
    let bob_jwt = env.oauth.mint_access_token(
        env.bob_id,
        "rauthy-sub-bob",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let kid_jwt = env.oauth.mint_access_token(
        env.kid_id,
        "rauthy-sub-kid",
        "claude-lifecontext",
        "lifecontext",
    )?;

    // =========================================================================
    // Flow 3: All 8 MCP Tools over POST /mcp + RLS + Pre-Commit Secret Gate
    // =========================================================================
    let init_rpc = env
        .mcp_call(
            &alice_jwt,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "1.0" }
            }),
        )
        .await?;
    assert!(
        init_rpc["result"]["instructions"]
            .as_str()
            .context("missing instructions in initialize response")?
            .contains("orient")
    );

    let list_rpc = env.mcp_call(&alice_jwt, "tools/list", json!({})).await?;
    let tools = list_rpc["result"]["tools"]
        .as_array()
        .context("missing tools array in tools/list response")?;
    assert_eq!(
        tools.len(),
        17,
        "expected 17 unified MCP tools with allow_secrets and sources enabled"
    );
    let tools_json_bytes = serde_json::to_string(&list_rpc["result"]["tools"])?.len();
    assert!(
        tools_json_bytes < 18_000,
        "tools/list payload must stay < 18,000 bytes (actual: {tools_json_bytes})"
    );
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(tool_names.contains(&"get_secret"));
    assert!(tool_names.contains(&"set_secret"));
    assert!(tool_names.contains(&"upload_file"));
    assert!(tool_names.contains(&"manage_item"));
    assert!(tool_names.contains(&"manage_circle"));
    assert!(tool_names.contains(&"manage_item_access"));
    assert!(tool_names.contains(&"manage_item_links"));
    assert!(tool_names.contains(&"search_sources"));
    assert!(tool_names.contains(&"get_source_item"));
    assert!(tool_names.contains(&"import_source_item"));
    assert!(tool_names.contains(&"manage_source"));

    // 3.1 orient (includes `sources` + `sources_console_url` when sources are enabled)
    let (is_err, orient_out, _) = env.call_tool(&alice_jwt, "orient", json!({})).await?;
    assert!(!is_err);
    assert_eq!(orient_out["db_user"], env.alice_role);
    assert_eq!(orient_out["can_access_vault"], true);
    assert_eq!(
        orient_out["sources_console_url"],
        format!("{}/?tab=sources", env.base_url)
    );
    assert!(orient_out["sources"].is_array());

    // 3.2 save_item: create, idempotent external_key upsert (`unchanged`), update, VERSION_CONFLICT
    let (is_err, created, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821.",
                "tags": ["Alice", "Passport", "passport"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "initial create"
            }),
        )
        .await?;
    assert!(!is_err, "save_item create failed: {created}");
    assert_eq!(created["outcome"], "created");
    assert_eq!(created["version"], 1);
    let item_id = created["id"]
        .as_str()
        .context("missing id in created item")?
        .to_string();
    let item_uuid = Uuid::parse_str(&item_id)?;

    // Idempotent upsert (reordered uppercase tags, identical values) -> unchanged!
    let (is_err, noop, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821.",
                "tags": ["PASSPORT", "alice"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "idempotent re-sync"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(noop["outcome"], "unchanged");
    assert_eq!(noop["changed"], false);
    assert_eq!(noop["version"], 1);

    // Meaningful upsert bumps to v2
    let (is_err, upserted, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821. Renewed in NY.",
                "tags": ["alice", "passport"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "added issue city"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(upserted["outcome"], "updated");
    assert_eq!(upserted["version"], 2);

    // Optimistic lock miss (stale expected_version = 1) -> VERSION_CONFLICT
    let (is_err, conflict, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "id": item_id,
                "expected_version": 1,
                "body": "stale write",
                "reason": "should conflict"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(conflict["error"]["code"], "VERSION_CONFLICT");
    assert_eq!(conflict["error"]["details"]["current_version"], 2);

    // Valid optimistic update v2 -> v3
    let (is_err, updated, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "id": item_id,
                "expected_version": 2,
                "body": "US biometric passport (загранпаспорт). Last 4: 4821. Issued in New York.",
                "reason": "clarified city"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(updated["outcome"], "updated");
    assert_eq!(updated["version"], 3);

    // 3.3 search_items (Russian FTS + expiring_within_days)
    let (is_err, search_ru, _) = env
        .call_tool(
            &alice_jwt,
            "search_items",
            json!({ "query": "загранпаспорт 4821" }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(search_ru["items"][0]["id"], item_id);

    let (is_err, search_exp, _) = env
        .call_tool(
            &alice_jwt,
            "search_items",
            json!({ "expiring_within_days": 3650 }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(search_exp["items"][0]["id"], item_id);
    assert_eq!(search_exp["items"][0]["match_type"], "expiring");

    // 3.3b Historical get_item(version: 1) reads original v1 snapshot from context.item_versions
    let (is_err, hist_item, _) = env
        .call_tool(
            &alice_jwt,
            "get_item",
            json!({ "id": item_id, "version": 1 }),
        )
        .await?;
    assert!(
        !is_err,
        "historical get_item(version: 1) failed: {hist_item}"
    );
    assert_eq!(hist_item["version"], 1);
    assert_eq!(hist_item["latest_version"], 3);
    assert_eq!(hist_item["is_historical"], true);
    assert_eq!(
        hist_item["body"],
        "US biometric passport (загранпаспорт). Last 4: 4821."
    );
    assert_eq!(hist_item["change_reason"], "initial create");

    // 3.4 set_secret + get_secret versioning, optimistic lock, READ audit & RLS
    // Empty secret object must fail with INVALID_INPUT
    let (is_err, empty_sec_err, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": {},
                "reason": "empty should fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(empty_sec_err["error"]["code"], "INVALID_INPUT");

    // Initial set_secret insert as alice -> v1 (created)
    let (is_err, sec_set1, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "passport_number": "RAW-SECRET-999994821" },
                "reason": "store passport number"
            }),
        )
        .await?;
    assert!(!is_err, "set_secret initial failed: {sec_set1}");
    assert_eq!(sec_set1["item_id"], item_id);
    assert_eq!(sec_set1["version"], 1);
    assert_eq!(sec_set1["outcome"], "created");
    assert_eq!(sec_set1["changed"], true);
    assert_eq!(sec_set1["keys"], json!(["passport_number"]));
    assert_eq!(sec_set1["merge"], true);
    assert!(!sec_set1.to_string().contains("RAW-SECRET-999994821"));

    // Merge update (merge omitted -> defaults to true) -> v2 (updated)
    let (is_err, sec_set2, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "mrz_line1": "P<USAALICE<<<" },
                "reason": "add mrz line"
            }),
        )
        .await?;
    assert!(!is_err, "set_secret merge failed: {sec_set2}");
    assert_eq!(sec_set2["version"], 2);
    assert_eq!(sec_set2["outcome"], "updated");
    assert_eq!(sec_set2["changed"], true);
    assert_eq!(sec_set2["keys"], json!(["mrz_line1", "passport_number"]));
    assert_eq!(sec_set2["merge"], true);

    // No-op set_secret (identical value) stays v2 with outcome = "unchanged"
    let (is_err, sec_noop, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "mrz_line1": "P<USAALICE<<<" },
                "reason": "idempotent noop"
            }),
        )
        .await?;
    assert!(!is_err, "set_secret noop failed: {sec_noop}");
    assert_eq!(sec_noop["version"], 2);
    assert_eq!(sec_noop["outcome"], "unchanged");
    assert_eq!(sec_noop["changed"], false);

    // Optimistic lock miss (stale expected_version = 1) -> VERSION_CONFLICT
    let (is_err, sec_conflict, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "expected_version": 1,
                "secret": { "mrz_line1": "STALE" },
                "reason": "should conflict"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(sec_conflict["error"]["code"], "VERSION_CONFLICT");
    assert_eq!(sec_conflict["error"]["details"]["current_version"], 2);

    // get_secret by id returns v2 + versions_available [1, 2]
    let (is_err, got_sec_id, _) = env
        .call_tool(
            &alice_jwt,
            "get_secret",
            json!({ "id": item_id, "reason": "check passport for visa form" }),
        )
        .await?;
    assert!(!is_err, "get_secret by id failed: {got_sec_id}");
    assert_eq!(got_sec_id["item_id"], item_id);
    assert_eq!(got_sec_id["space"], env.alice_space);
    assert_eq!(got_sec_id["version"], 2);
    assert_eq!(got_sec_id["latest_version"], 2);
    assert_eq!(got_sec_id["versions_available"], json!([1, 2]));
    assert_eq!(got_sec_id["is_historical"], false);
    assert_eq!(
        got_sec_id["secret"]["passport_number"],
        "RAW-SECRET-999994821"
    );
    assert_eq!(got_sec_id["secret"]["mrz_line1"], "P<USAALICE<<<");

    // get_secret by (space, external_key) returns the same secret
    let (is_err, got_sec_key, _) = env
        .call_tool(
            &alice_jwt,
            "get_secret",
            json!({
                "space": env.alice_space,
                "external_key": "passport:alice-us"
            }),
        )
        .await?;
    assert!(!is_err, "get_secret by external_key failed: {got_sec_key}");
    assert_eq!(got_sec_key["item_id"], item_id);
    assert_eq!(got_sec_key["version"], 2);
    assert_eq!(
        got_sec_key["secret"]["passport_number"],
        "RAW-SECRET-999994821"
    );
    assert_eq!(got_sec_key["secret"]["mrz_line1"], "P<USAALICE<<<");

    // Replace update (merge: false, expected_version: 2) -> v3, drops omitted keys
    let (is_err, sec_replace, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "expected_version": 2,
                "secret": { "passport_number": "RAW-SECRET-999994821" },
                "merge": false,
                "reason": "replace with passport only"
            }),
        )
        .await?;
    assert!(!is_err, "set_secret replace failed: {sec_replace}");
    assert_eq!(sec_replace["version"], 3);
    assert_eq!(sec_replace["outcome"], "updated");
    assert_eq!(sec_replace["changed"], true);
    assert_eq!(sec_replace["keys"], json!(["passport_number"]));
    assert_eq!(sec_replace["merge"], false);

    // Historical get_secret(version: 2) returns v2 snapshot with mrz_line1 intact!
    let (is_err, hist_sec, _) = env
        .call_tool(
            &alice_jwt,
            "get_secret",
            json!({ "id": item_id, "version": 2, "reason": "inspect prior mrz" }),
        )
        .await?;
    assert!(
        !is_err,
        "historical get_secret(version: 2) failed: {hist_sec}"
    );
    assert_eq!(hist_sec["version"], 2);
    assert_eq!(hist_sec["latest_version"], 3);
    assert_eq!(hist_sec["versions_available"], json!([1, 2, 3]));
    assert_eq!(hist_sec["is_historical"], true);
    assert_eq!(hist_sec["secret"]["mrz_line1"], "P<USAALICE<<<");

    // Call get_secret via DCR client JWT and confirm READ audit stamps `:dcr_...` actor_app!
    let (is_err, got_sec_dcr, _) = env
        .call_tool(
            dcr_jwt,
            "get_secret",
            json!({ "id": item_id, "reason": "dcr form fill" }),
        )
        .await?;
    assert!(!is_err, "DCR get_secret failed: {got_sec_dcr}");
    assert_eq!(got_sec_dcr["version"], 3);
    assert_eq!(
        got_sec_dcr["secret"],
        json!({ "passport_number": "RAW-SECRET-999994821" })
    );

    // Verify context.audit_log records key names ONLY (never secret values) for BOTH writes & READs!
    {
        type SecretAuditRow = (
            String,
            Option<i32>,
            Option<String>,
            Option<String>,
            Option<Value>,
            Option<Value>,
            Vec<String>,
        );
        let audit_rows: Vec<SecretAuditRow> = sqlx::query_as(
            "SELECT action, item_version, actor_app, change_reason, old_data, new_data, changed_fields
             FROM context.audit_log
             WHERE table_name = 'vault.secrets' AND item_id = $1
             ORDER BY id",
        )
        .bind(item_uuid)
        .fetch_all(&env.ephemeral_admin_pool)
        .await?;
        // 3 writes (INSERT v1, UPDATE v2, UPDATE v3; no-op ignored) + 4 READs
        assert_eq!(
            audit_rows.len(),
            7,
            "expected 3 writes + 4 reads in vault.secrets audit_log"
        );
        let dump = format!("{audit_rows:?}");
        assert!(!dump.contains("RAW-SECRET-999994821"));
        assert!(!dump.contains("P<USAALICE<<<"));
        assert!(dump.contains("passport_number"));
        assert!(dump.contains("mrz_line1"));

        let dcr_prefix = &dcr_client_id[..dcr_client_id.len().min(12)];
        let dcr_read = audit_rows
            .iter()
            .find(|r| r.0 == "READ" && r.3.as_deref() == Some("dcr form fill"))
            .context("missing DCR secret READ audit row")?;
        assert_eq!(dcr_read.1, Some(3));
        assert!(
            dcr_read
                .2
                .as_deref()
                .unwrap_or_default()
                .ends_with(&format!(":{dcr_prefix}")),
            "DCR actor_app must include :{dcr_prefix}, got {:?}",
            dcr_read.2
        );
        assert_eq!(dcr_read.6, vec!["passport_number".to_string()]);
    }

    // get_item exposes has_secret: true and never leaks raw secret values
    let (is_err, got_item, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(got_item["has_secret"], true);
    assert!(!got_item.to_string().contains("RAW-SECRET-999994821"));

    // Cross-user RLS: bob gets NOT_FOUND on alice's private item & secret
    let (is_err, bob_priv, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(is_err);
    assert_eq!(bob_priv["error"]["code"], "NOT_FOUND");

    let (is_err, bob_priv_sec, _) = env
        .call_tool(&bob_jwt, "get_secret", json!({ "id": item_id }))
        .await?;
    assert!(is_err);
    assert_eq!(bob_priv_sec["error"]["code"], "NOT_FOUND");

    let (is_err, bob_priv_set, _) = env
        .call_tool(
            &bob_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "hack": "no" },
                "reason": "rls check"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_priv_set["error"]["code"], "NOT_FOUND");

    // 3.5 manage_item(move_space) pre-commit secret gate: MUST abort BEFORE commit when confirm_share_secret omitted!
    let (is_err, gate_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item",
            json!({
                "action": "move_space",
                "id": item_id,
                "expected_version": 3,
                "target_space": "family",
                "reason": "share passport with family"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(
        gate_err["error"]["code"],
        "SECRET_SHARE_CONFIRMATION_REQUIRED"
    );

    // Stray parameter on manage_item(move_space) -> INVALID_INPUT
    let (is_err, stray_move_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item",
            json!({
                "action": "move_space",
                "id": item_id,
                "ids": [item_id],
                "expected_version": 3,
                "target_space": "family",
                "reason": "stray ids rejected"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(stray_move_err["error"]["code"], "INVALID_INPUT");

    // Verify space is STILL alice's private space (aborted before commit!)
    let (_, still_priv, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert_eq!(still_priv["space"], env.alice_space);
    assert_eq!(still_priv["version"], 3);

    // Retry manage_item(move_space) WITH confirm_share_secret: true -> succeeds!
    let (is_err, moved, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item",
            json!({
                "action": "move_space",
                "id": item_id,
                "expected_version": 3,
                "target_space": "family",
                "confirm_share_secret": true,
                "reason": "confirmed family share"
            }),
        )
        .await?;
    assert!(!is_err, "manage_item(move_space) failed: {moved}");
    assert_eq!(moved["to_space"], "family");
    assert_eq!(moved["audit_redaction"], "old_data_redacted");
    assert_eq!(moved["has_attached_secret"], true);
    assert_eq!(moved["version"], 4);

    // Bob and kid_novault can now read the shared family item, while kid_novault gets has_secret: null & VAULT_ACCESS_DENIED
    let (is_err, bob_fam, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(bob_fam["space"], "family");

    let (is_err, kid_fam, _) = env
        .call_tool(&kid_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(!is_err);
    assert!(kid_fam["has_secret"].is_null());
    assert_eq!(
        kid_fam["files"]
            .as_array()
            .context("missing files array on kid_fam")?
            .len(),
        0
    );

    let (is_err, kid_upload, _) = env
        .call_tool(
            &kid_jwt,
            "create_upload_link",
            json!({ "item_id": item_id }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(kid_upload["error"]["code"], "VAULT_ACCESS_DENIED");

    // kid_novault gets VAULT_ACCESS_DENIED on both get_secret and set_secret even on shared family item
    let (is_err, kid_get_sec, _) = env
        .call_tool(&kid_jwt, "get_secret", json!({ "id": item_id }))
        .await?;
    assert!(is_err);
    assert_eq!(kid_get_sec["error"]["code"], "VAULT_ACCESS_DENIED");

    let (is_err, kid_set_sec, _) = env
        .call_tool(
            &kid_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "pin": "0000" },
                "reason": "no vault role"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(kid_set_sec["error"]["code"], "VAULT_ACCESS_DENIED");

    // bob (who has vault access + space_family) can now read the shared family secret,
    // but RLS hides pre-share secret versions (v1..v3 recorded under alice's private space)!
    let (is_err, bob_fam_sec, _) = env
        .call_tool(&bob_jwt, "get_secret", json!({ "id": item_id }))
        .await?;
    assert!(
        !is_err,
        "bob get_secret on family item failed: {bob_fam_sec}"
    );
    assert_eq!(
        bob_fam_sec["secret"]["passport_number"],
        "RAW-SECRET-999994821"
    );
    assert_eq!(bob_fam_sec["version"], 3);
    assert_eq!(bob_fam_sec["versions_available"], json!([]));

    let (is_err, bob_pre_share_ver, _) = env
        .call_tool(
            &bob_jwt,
            "get_secret",
            json!({ "id": item_id, "version": 2 }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_pre_share_ver["error"]["code"], "NOT_FOUND");

    // Once alice updates the secret inside `family` (v4), bob sees v4 (and STILL not v1..v3)
    let (is_err, sec_v4, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "expected_version": 3,
                "secret": { "issue_country": "USA" },
                "reason": "shared metadata"
            }),
        )
        .await?;
    assert!(!is_err, "set_secret v4 failed: {sec_v4}");
    assert_eq!(sec_v4["version"], 4);

    let (is_err, bob_v4, _) = env
        .call_tool(
            &bob_jwt,
            "get_secret",
            json!({ "id": item_id, "version": 4 }),
        )
        .await?;
    assert!(!is_err, "bob historical get_secret v4 failed: {bob_v4}");
    assert_eq!(bob_v4["version"], 4);
    assert_eq!(bob_v4["versions_available"], json!([4]));
    assert_eq!(bob_v4["secret"]["issue_country"], "USA");

    // =========================================================================
    // Flow 4: Server-Owned blob_dir Upload, Unfurler-Safe Download & gc-blobs
    // =========================================================================
    // Create a private alice item for upload/download + bob RLS isolation tests
    let (is_err, priv_item, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Private Scan <Alice & \"Bob\">",
                "body": "Private scan container",
                "tags": ["private"],
                "reason": "upload test item"
            }),
        )
        .await?;
    assert!(!is_err);
    let priv_item_id = priv_item["id"]
        .as_str()
        .context("missing id on priv_item")?
        .to_string();
    let priv_item_uuid = Uuid::parse_str(&priv_item_id)?;

    let (is_err, upload_link, _) = env
        .call_tool(
            &alice_jwt,
            "create_upload_link",
            json!({
                "item_id": priv_item_id,
                "description": "Bio page scan",
                "reason": "attach passport scan"
            }),
        )
        .await?;
    assert!(!is_err, "create_upload_link failed: {upload_link}");
    let upload_url = upload_link["upload_url"]
        .as_str()
        .context("missing upload_url")?
        .to_string();
    let raw_upload_url = upload_link["raw_upload_url"]
        .as_str()
        .context("create_upload_link must return raw_upload_url")?;
    assert_eq!(raw_upload_url, format!("{upload_url}/raw"));

    // GET /u/<tok>: unfurler-safe (omits private item title/space) + nonce CSP
    let u_get = env.http.get(&upload_url).send().await?;
    assert_eq!(u_get.status(), StatusCode::OK);
    let u_csp = u_get
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .context("missing CSP header on upload page")?
        .to_str()?;
    assert!(u_csp.contains("script-src 'nonce-"));
    let u_html = u_get.text().await?;
    assert!(u_html.contains("Attach File"));
    assert!(
        !u_html.contains("Private Scan"),
        "GET /u/<tok> must not leak private item titles to unauthenticated unfurlers"
    );

    // POST /u/<tok> with disallowed HTML payload -> 415 AND token is NOT burned!
    let boundary = "----lc-e2e-boundary";
    let bad_mp = build_multipart_body(
        boundary,
        &[("description", "Evil HTML")],
        Some((
            "file",
            "evil.html",
            "text/html",
            b"<html><script>alert(1)</script></html>",
        )),
    );
    let bad_post = env
        .http
        .post(&upload_url)
        .header(header::ORIGIN, &env.base_url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(bad_mp)
        .send()
        .await?;
    assert_eq!(bad_post.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Retry same upload_url with valid PDF -> 200 OK (proving revert_upload worked!)
    let pdf_bytes = b"%PDF-1.4\n%e2e-blob-content-payload-0123456789\n%%EOF\n";
    let ok_mp = build_multipart_body(
        boundary,
        &[("description", "Clean PDF scan")],
        Some(("file", "passport.pdf", "application/pdf", pdf_bytes)),
    );
    let ok_post = env
        .http
        .post(&upload_url)
        .header(header::ORIGIN, &env.base_url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(ok_mp.clone())
        .send()
        .await?;
    assert_eq!(ok_post.status(), StatusCode::OK);

    // Replay consumed upload token -> rejected!
    let replay_post = env
        .http
        .post(&upload_url)
        .header(header::ORIGIN, &env.base_url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(ok_mp)
        .send()
        .await?;
    assert!(
        matches!(
            replay_post.status(),
            StatusCode::CONFLICT | StatusCode::NOT_FOUND | StatusCode::GONE
        ),
        "replaying consumed upload token must fail, got {}",
        replay_post.status()
    );

    // Inspect item via get_item -> see active blob file with resolved size_bytes
    let (is_err, priv_got, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": priv_item_id }))
        .await?;
    assert!(!is_err);
    let files_arr = priv_got["files"]
        .as_array()
        .context("missing files array on priv_got")?;
    assert_eq!(files_arr.len(), 1);
    let uploaded_file_id = files_arr[0]["id"]
        .as_str()
        .context("missing uploaded file id")?
        .to_string();
    assert_eq!(files_arr[0]["storage"], "blob");
    assert_eq!(files_arr[0]["size_bytes"], pdf_bytes.len() as u64);
    let active_blob_hex = parse_blob_sha256_uri(
        files_arr[0]["external_uri"]
            .as_str()
            .context("missing external_uri on uploaded file")?,
    )
    .context("invalid blob sha256 external_uri")?
    .to_string();

    // get_file -> unfurler-safe /f/<tok> flow + Range 206 + HEAD
    let (is_err, gf_out, _) = env
        .call_tool(
            &alice_jwt,
            "get_file",
            json!({ "file_id": uploaded_file_id }),
        )
        .await?;
    assert!(!is_err);
    let dl_url = gf_out["download_url"]
        .as_str()
        .context("missing download_url")?
        .to_string();

    // Step 1: GET /f/<tok> returns 1-tap interstitial HTML (NOT raw PDF bytes!)
    let f_get = env.http.get(&dl_url).send().await?;
    assert_eq!(f_get.status(), StatusCode::OK);
    let f_ct = f_get
        .headers()
        .get(header::CONTENT_TYPE)
        .context("missing Content-Type header on download interstitial")?
        .to_str()?;
    assert!(f_ct.starts_with("text/html"));
    let f_html = f_get.text().await?;
    assert!(!f_html.contains("%PDF-1.4"));
    assert!(!f_html.contains("passport.pdf"));

    // Step 2: POST /f/<tok> -> 303 See Other + lc_dl cookie
    let f_post = env
        .http
        .post(&dl_url)
        .header(header::ORIGIN, &env.base_url)
        .send()
        .await?;
    assert_eq!(f_post.status(), StatusCode::SEE_OTHER);
    let raw_loc = f_post
        .headers()
        .get(header::LOCATION)
        .context("missing Location header on download POST")?
        .to_str()?
        .to_string();
    let set_cookie = f_post
        .headers()
        .get(header::SET_COOKIE)
        .context("missing Set-Cookie header on download POST")?
        .to_str()?
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie
        .split(';')
        .next()
        .context("empty lc_dl Set-Cookie header")?
        .to_string();

    let raw_url = format!("{}{raw_loc}", env.base_url);

    // Step 3: GET /f/<tok>/raw with Range: bytes=0-7 -> 206 Partial Content
    let range_resp = env
        .http
        .get(&raw_url)
        .header(header::COOKIE, &cookie_pair)
        .header(header::RANGE, "bytes=0-7")
        .send()
        .await?;
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_resp
            .headers()
            .get(header::ACCEPT_RANGES)
            .context("missing Accept-Ranges header")?,
        "bytes"
    );
    assert_eq!(
        range_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing X-Content-Type-Options header")?,
        "nosniff"
    );
    assert!(
        range_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing CSP header on range response")?
            .to_str()?
            .contains("default-src 'none'")
    );
    assert_eq!(range_resp.bytes().await?.as_ref(), &pdf_bytes[0..=7]);

    // Step 4: HEAD /f/<tok>/raw -> 200 OK with exact Content-Length
    let head_resp = env
        .http
        .head(&raw_url)
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await?;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .context("missing Content-Length header on HEAD")?,
        &pdf_bytes.len().to_string()
    );

    // Cross-user RLS on files: bob gets NOT_FOUND on alice's private file
    let (is_err, bob_file, _) = env
        .call_tool(&bob_jwt, "get_file", json!({ "file_id": uploaded_file_id }))
        .await?;
    assert!(is_err);
    assert_eq!(bob_file["error"]["code"], "NOT_FOUND");

    // Upload a second distinct PDF and soft-archive it via archive_item(file_id) to test gc-blobs preservation!
    let (is_err, ul2, _) = env
        .call_tool(
            &alice_jwt,
            "create_upload_link",
            json!({ "item_id": priv_item_id }),
        )
        .await?;
    assert!(!is_err);
    let pdf2_bytes = b"%PDF-1.4\n%archived-scan-must-survive-gc\n%%EOF\n";
    let mp2 = build_multipart_body(
        boundary,
        &[("description", "Old scan")],
        Some(("file", "old.pdf", "application/pdf", pdf2_bytes)),
    );
    let p2 = env
        .http
        .post(
            ul2["upload_url"]
                .as_str()
                .context("missing upload_url on ul2")?,
        )
        .header(header::ORIGIN, &env.base_url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp2)
        .send()
        .await?;
    assert_eq!(p2.status(), StatusCode::OK);

    let (_, priv_got2, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": priv_item_id }))
        .await?;
    let archived_file = priv_got2["files"]
        .as_array()
        .context("missing files array on priv_got2")?
        .iter()
        .find(|f| f["filename"] == "old.pdf")
        .context("missing old.pdf in priv_got2 files")?;
    let archived_file_id = archived_file["id"]
        .as_str()
        .context("missing id on archived_file")?
        .to_string();
    let archived_blob_hex = parse_blob_sha256_uri(
        archived_file["external_uri"]
            .as_str()
            .context("missing external_uri on archived_file")?,
    )
    .context("invalid blob sha256 external_uri on archived_file")?
    .to_string();

    let (is_err, arch_f, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item",
            json!({ "action": "archive", "file_id": archived_file_id, "reason": "superseded scan" }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(arch_f["target"], "file");
    assert_eq!(arch_f["archived"], true);
    assert_eq!(arch_f["changed"], true);

    // Plant an unreferenced 48h-old orphan blob on disk
    let orphan_hex = "deadbeef".repeat(8);
    let orphan_dir = env
        .blob_dir
        .join("sha256")
        .join(&orphan_hex[0..2])
        .join(&orphan_hex[2..4]);
    std::fs::create_dir_all(&orphan_dir)?;
    let orphan_path = orphan_dir.join(&orphan_hex);
    std::fs::write(&orphan_path, b"orphan-garbage")?;
    let old_time = SystemTime::now() - Duration::from_secs(48 * 3600);
    std::fs::File::options()
        .write(true)
        .open(&orphan_path)?
        .set_modified(old_time)?;

    // gc-blobs MUST refuse to run as lifecontext_mcp!
    assert!(
        run_gc_blobs(&env.config, &env.proxy_url).await.is_err(),
        "gc-blobs must refuse lifecontext_mcp"
    );

    // gc-blobs as `context` deletes ONLY the old orphan and preserves BOTH active and archived blobs!
    let gc_stats = run_gc_blobs(&env.config, &env.context_url).await?;
    assert_eq!(gc_stats.deleted, 1);
    assert!(!orphan_path.exists());
    assert!(
        env.blob_dir
            .join("sha256")
            .join(&active_blob_hex[0..2])
            .join(&active_blob_hex[2..4])
            .join(&active_blob_hex)
            .exists(),
        "active referenced blob must be preserved"
    );
    assert!(
        env.blob_dir
            .join("sha256")
            .join(&archived_blob_hex[0..2])
            .join(&archived_blob_hex[2..4])
            .join(&archived_blob_hex)
            .exists(),
        "soft-archived referenced blob must be preserved"
    );

    // =========================================================================
    // Flow 5: Legacy Inline vault.files.data (No Accept-Ranges) + XSS Guard + Inline Image
    // =========================================================================
    let inline_pdf_bytes = b"%PDF-1.4\n%legacy-inline-bytea-pdf\n%%EOF\n";
    let inline_html_bytes = b"<html><body><script>alert(1)</script></body></html>";
    let inline_svg_bytes =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";

    let (inline_pdf_id, inline_html_id, inline_svg_id, inline_png_id) =
        Box::pin(seed_flow5_inline_files(
            &env.ephemeral_admin_pool,
            env.alice_id,
            priv_item_uuid,
            inline_pdf_bytes,
            inline_html_bytes,
            inline_svg_bytes,
        ))
        .await?;

    // Helper: mint download link -> POST /f/<tok> -> GET /f/<tok>/raw
    async fn download_raw(env: &E2eEnv, jwt: &str, file_id: Uuid) -> Result<reqwest::Response> {
        let (is_err, gf, _) = env
            .call_tool(jwt, "get_file", json!({ "file_id": file_id.to_string() }))
            .await?;
        anyhow::ensure!(!is_err, "get_file failed: {gf}");
        let dl_url = gf["download_url"]
            .as_str()
            .context("missing download_url in get_file response")?;
        let post_resp = env
            .http
            .post(dl_url)
            .header(header::ORIGIN, &env.base_url)
            .send()
            .await?;
        anyhow::ensure!(post_resp.status() == StatusCode::SEE_OTHER);
        let raw_loc = post_resp
            .headers()
            .get(header::LOCATION)
            .context("missing Location header in download_raw")?
            .to_str()?;
        let cookie_pair = post_resp
            .headers()
            .get(header::SET_COOKIE)
            .context("missing Set-Cookie header in download_raw")?
            .to_str()?
            .split(';')
            .next()
            .context("empty Set-Cookie header in download_raw")?
            .to_string();
        let raw_resp = env
            .http
            .get(format!("{}{raw_loc}", env.base_url))
            .header(header::COOKIE, cookie_pair)
            .send()
            .await?;
        Ok(raw_resp)
    }

    // Inline PDF -> 200 OK WITHOUT Accept-Ranges (prevents Safari TOAST amplification!)
    let ipdf_resp = download_raw(env, &alice_jwt, inline_pdf_id).await?;
    assert_eq!(ipdf_resp.status(), StatusCode::OK);
    assert!(
        ipdf_resp.headers().get(header::ACCEPT_RANGES).is_none(),
        "legacy inline BYTEA must NOT advertise Accept-Ranges"
    );
    assert!(
        ipdf_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .context("missing Content-Disposition header on inline PDF")?
            .to_str()?
            .starts_with("inline")
    );
    assert_eq!(ipdf_resp.bytes().await?.as_ref(), inline_pdf_bytes);

    // Inline HTML & SVG -> FORCED attachment + sandbox CSP!
    for (fid, label) in [
        (inline_html_id, "text/html"),
        (inline_svg_id, "image/svg+xml"),
    ] {
        let resp = download_raw(env, &alice_jwt, fid).await?;
        assert_eq!(resp.status(), StatusCode::OK, "{label} download status");
        assert!(
            resp.headers()
                .get(header::CONTENT_DISPOSITION)
                .context("missing Content-Disposition header")?
                .to_str()?
                .starts_with("attachment"),
            "{label} MUST force Content-Disposition: attachment"
        );
        assert!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .context("missing CSP header")?
                .to_str()?
                .contains("sandbox"),
            "{label} MUST include sandbox CSP"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .context("missing X-Content-Type-Options header")?,
            "nosniff"
        );
    }

    // Opt-in inline_image on tiny PNG returns 2 blocks (text + image)
    let (is_err, png_meta, png_raw_result) = env
        .call_tool(
            &alice_jwt,
            "get_file",
            json!({ "file_id": inline_png_id.to_string(), "inline_image": true }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(png_meta["inline_image_included"], true);
    let blocks = png_raw_result["content"]
        .as_array()
        .context("missing content blocks on get_file response")?;
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1]["type"], "image");
    assert_eq!(blocks[1]["mimeType"], "image/png");

    // Soft-archive the private item + idempotent replay
    let (is_err, arch_item, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item",
            json!({ "action": "archive", "id": priv_item_id, "expected_version": 1, "reason": "done testing" }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(arch_item["target"], "item");
    assert_eq!(arch_item["archived"], true);
    assert_eq!(arch_item["changed"], true);

    let (is_err, arch_again, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item",
            json!({ "action": "archive", "id": priv_item_id, "expected_version": 1, "reason": "idempotent archive" }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(arch_again["archived"], true);
    assert_eq!(arch_again["changed"], false);

    // =========================================================================
    // Flow 9: Per-User Self-Service IMAP Email Sources (Embedded Svelte UI + JSON API + Sync)
    // =========================================================================
    env.pools
        .verify_ingest_schema()
        .await
        .context("Flow 9: verify_ingest_schema failed")?;

    // Embedded Svelte UI shell at root `/` + strict CSP (zero unsafe-inline) + static JS/CSS assets
    let index_resp = env.http.get(format!("{}/", env.base_url)).send().await?;
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert_eq!(
        index_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .context("missing Content-Type on GET /")?,
        "text/html; charset=utf-8"
    );
    assert_eq!(
        index_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on GET /")?,
        "no-store"
    );
    assert_eq!(
        index_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing X-Content-Type-Options on GET /")?,
        "nosniff"
    );
    assert_eq!(
        index_resp
            .headers()
            .get(header::REFERRER_POLICY)
            .context("missing Referrer-Policy on GET /")?,
        "no-referrer"
    );
    let csp = index_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .context("GET / must include strict CSP")?
        .to_str()?;
    assert!(csp.contains("default-src 'none'"), "unexpected CSP: {csp}");
    assert!(csp.contains("script-src 'self'"), "unexpected CSP: {csp}");
    assert!(csp.contains("style-src 'self'"), "unexpected CSP: {csp}");
    assert!(
        !csp.contains("unsafe-inline"),
        "CSP must not allow unsafe-inline: {csp}"
    );
    let index_html = index_resp.text().await?;
    assert!(index_html.contains("/assets/app.js"));
    assert!(index_html.contains("/assets/app.css"));

    // Legacy `/sources` redirects cleanly to `/?tab=sources` (and preserves `?draft=...`)
    let legacy_redir = env
        .http
        .get(format!("{}/sources", env.base_url))
        .send()
        .await?;
    assert_eq!(legacy_redir.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        legacy_redir
            .headers()
            .get(header::LOCATION)
            .context("missing Location on /sources redirect")?,
        "/?tab=sources"
    );
    let legacy_draft_redir = env
        .http
        .get(format!("{}/sources?draft=legacy-tok", env.base_url))
        .send()
        .await?;
    assert_eq!(legacy_draft_redir.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        legacy_draft_redir
            .headers()
            .get(header::LOCATION)
            .context("missing Location on /sources?draft redirect")?,
        "/?draft=legacy-tok"
    );

    let js_resp = env
        .http
        .get(format!("{}/assets/app.js", env.base_url))
        .send()
        .await?;
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert_eq!(
        js_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .context("missing Content-Type on app.js")?,
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        js_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing X-Content-Type-Options on app.js")?,
        "nosniff"
    );
    assert_eq!(
        js_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on app.js")?,
        "no-cache"
    );
    assert!(!js_resp.text().await?.is_empty());

    let css_resp = env
        .http
        .get(format!("{}/assets/app.css", env.base_url))
        .send()
        .await?;
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert_eq!(
        css_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .context("missing Content-Type on app.css")?,
        "text/css; charset=utf-8"
    );
    assert_eq!(
        css_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing X-Content-Type-Options on app.css")?,
        "nosniff"
    );
    assert_eq!(
        css_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on app.css")?,
        "no-cache"
    );
    assert!(!css_resp.text().await?.is_empty());

    // Unauthenticated GET /api/me returns { "authenticated": false, "sources_enabled": true }
    let anon_me_resp = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .send()
        .await?;
    assert_eq!(anon_me_resp.status(), StatusCode::OK);
    assert_eq!(
        anon_me_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on /api/me")?,
        "no-store"
    );
    assert_eq!(
        anon_me_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing X-Content-Type-Options on /api/me")?,
        "nosniff"
    );
    let anon_me: Value = anon_me_resp.json().await?;
    assert_eq!(anon_me["authenticated"], false);
    assert_eq!(anon_me["sources_enabled"], true);

    // Unauthenticated POST /api/sources is rejected with 401
    let unauth_create = env
        .sources_api(
            reqwest::Method::POST,
            "/api/sources",
            None,
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(unauth_create.status(), StatusCode::UNAUTHORIZED);

    // Rauthy passkey browser login -> GET /login sets lc_web_login binding cookie.
    // First verify that hitting /oauth/callback WITHOUT lc_web_login is rejected (Login CSRF defense).
    let login_resp_no_cookie = env
        .http
        .get(format!("{}/login", env.base_url))
        .send()
        .await?;
    assert_eq!(login_resp_no_cookie.status(), StatusCode::FOUND);
    let login_loc_no_cookie = Url::parse(
        login_resp_no_cookie
            .headers()
            .get(header::LOCATION)
            .context("missing Location on /login")?
            .to_str()?,
    )?;
    let mut blocked_state = String::new();
    let mut blocked_nonce = String::new();
    for (k, v) in login_loc_no_cookie.query_pairs() {
        match k.as_ref() {
            "state" => blocked_state = v.into_owned(),
            "nonce" => blocked_nonce = v.into_owned(),
            _ => {}
        }
    }
    *env.rauthy.captured_nonce.lock().await = blocked_nonce;
    let rejected_cb = env
        .http
        .get(format!(
            "{}/oauth/callback?code=rauthy-code-alice-csrf&state={blocked_state}",
            env.base_url
        ))
        .send()
        .await?;
    assert_eq!(rejected_cb.status(), StatusCode::SEE_OTHER);
    assert!(
        rejected_cb
            .headers()
            .get(header::LOCATION)
            .context("missing Location on rejected /oauth/callback")?
            .to_str()?
            .starts_with("/?err="),
        "callback without lc_web_login cookie MUST be rejected"
    );
    for sc in rejected_cb.headers().get_all(header::SET_COOKIE) {
        assert!(
            !sc.to_str()?.starts_with("lc_session="),
            "rejected callback must never issue lc_session"
        );
    }

    // Agent-assisted setup: Alice creates a single-use, owner-bound /?draft=<tok> link via MCP
    let (is_err, draft_out, _) = env
        .call_tool(
            &alice_jwt,
            "manage_source",
            json!({
                "action": "setup_link",
                "kind": "imap",
                "name": "Alice Private Inbox",
                "host_or_url": "imap.gmail.com",
                "username": "alice@gmail.com"
            }),
        )
        .await?;
    assert!(!is_err, "manage_source(setup_link) failed: {draft_out}");
    assert_eq!(draft_out["action"], "setup_link");
    assert_eq!(draft_out["mode"], "create");
    let draft_url = Url::parse(
        draft_out["url"]
            .as_str()
            .context("missing url in create_source_setup_link response")?,
    )?;
    assert_eq!(draft_url.path(), "/");
    let draft_tok = draft_url
        .query_pairs()
        .find(|(k, _)| k == "draft")
        .map(|(_, v)| v.into_owned())
        .context("draft link must contain ?draft=<tok>")?;
    assert_eq!(draft_tok.len(), 43);

    // Proper Rauthy passkey browser login with ?return_to=/?draft=<tok> -> /oauth/callback preserves return_to
    let return_to_path = format!("/?draft={draft_tok}");
    let return_to_encoded: String =
        url::form_urlencoded::byte_serialize(return_to_path.as_bytes()).collect();
    let login_resp = env
        .http
        .get(format!(
            "{}/login?return_to={return_to_encoded}",
            env.base_url
        ))
        .send()
        .await?;
    assert_eq!(login_resp.status(), StatusCode::FOUND);
    let login_set_cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .context("GET /login must set lc_web_login binding cookie")?
        .to_str()?;
    assert!(login_set_cookie.starts_with("lc_web_login="));
    assert!(login_set_cookie.contains("HttpOnly"));
    assert!(login_set_cookie.contains("SameSite=Lax"));
    assert!(login_set_cookie.contains("Path=/;"));
    let web_login_cookie_pair = login_set_cookie
        .split(';')
        .next()
        .context("empty lc_web_login Set-Cookie header")?
        .to_string();

    let login_loc = Url::parse(
        login_resp
            .headers()
            .get(header::LOCATION)
            .context("missing Location on /login")?
            .to_str()?,
    )?;
    let mut web_state = String::new();
    let mut web_nonce = String::new();
    for (k, v) in login_loc.query_pairs() {
        match k.as_ref() {
            "state" => web_state = v.into_owned(),
            "nonce" => web_nonce = v.into_owned(),
            _ => {}
        }
    }
    *env.rauthy.captured_nonce.lock().await = web_nonce;
    let web_cb = env
        .http
        .get(format!(
            "{}/oauth/callback?code=rauthy-code-alice-web&state={web_state}",
            env.base_url
        ))
        .header(header::COOKIE, &web_login_cookie_pair)
        .send()
        .await?;
    assert_eq!(web_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        web_cb
            .headers()
            .get(header::LOCATION)
            .context("missing Location on web callback")?
            .to_str()?,
        return_to_path
    );
    let cb_set_cookies: Vec<String> = web_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| {
            v.to_str()
                .map(str::to_string)
                .context("non-ASCII Set-Cookie header on web callback")
        })
        .collect::<Result<_>>()?;
    assert!(
        cb_set_cookies
            .iter()
            .any(|c| c.starts_with("lc_web_login=;") && c.contains("Max-Age=0")),
        "callback must clear lc_web_login cookie, got {cb_set_cookies:?}"
    );
    let mut alice_session_cookie = cb_set_cookies
        .iter()
        .find(|c| c.starts_with("lc_session="))
        .context("callback must set lc_session cookie")?
        .split(';')
        .next()
        .context("empty lc_session Set-Cookie header")?
        .to_string();
    let alice_session_jwt = alice_session_cookie
        .strip_prefix("lc_session=")
        .context("missing lc_session= prefix")?
        .to_string();

    // Verify web session JWT is REJECTED by /mcp Bearer auth
    let web_on_mcp = env
        .http
        .post(format!("{}/mcp", env.base_url))
        .header(header::AUTHORIZATION, format!("Bearer {alice_session_jwt}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": { "name": "orient", "arguments": {} }
        }))
        .send()
        .await?;
    assert_eq!(web_on_mcp.status(), StatusCode::UNAUTHORIZED);

    // Load authenticated session & CSRF token via GET /api/me
    let me_resp = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let alice_me: Value = me_resp.json().await?;
    assert_eq!(alice_me["authenticated"], true);
    assert_eq!(alice_me["user"], env.alice_role);
    assert_eq!(alice_me["target_space"], env.alice_role);
    assert_eq!(
        alice_me["sources"]
            .as_array()
            .context("missing sources array on alice_me")?
            .len(),
        0
    );
    let mut alice_csrf = alice_me["csrf_token"]
        .as_str()
        .context("GET /api/me must return csrf_token")?
        .to_string();
    assert!(!alice_csrf.is_empty());

    // Invalid X-CSRF-Token on POST /api/sources MUST be rejected with 403
    let bad_csrf_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/sources",
            Some(&alice_session_cookie),
            Some("forged-csrf-token"),
            Some(json!({
                "name": "Should Never Exist",
                "host": "imap.gmail.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "super-secret-app-pw",
                "folders": ["INBOX"],
                "default_tags": ["email"],
                "sender_rules_text": "",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 50,
                "poll_interval_secs": 300,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(bad_csrf_resp.status(), StatusCode::FORBIDDEN);
    let bad_csrf_body: Value = bad_csrf_resp.json().await?;
    assert!(
        bad_csrf_body["error"]["message"]
            .as_str()
            .context("missing error message on bad CSRF response")?
            .contains("Session security token"),
        "expected CSRF rejection error, got {bad_csrf_body}"
    );

    // Alice connects a new IMAP email source via POST /api/sources
    let create_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/sources",
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({
                "name": "Alice Private Inbox",
                "host": "imap.gmail.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "super-secret-app-pw",
                "folders": ["INBOX"],
                "default_tags": ["email", "personal"],
                "sender_rules_text": "school-portal.example=school",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 50,
                "poll_interval_secs": 300,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    assert_eq!(
        create_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on create source")?,
        "no-store"
    );
    let created_body: Value = create_resp.json().await?;
    assert_eq!(created_body["source"]["name"], "Alice Private Inbox");
    assert_eq!(created_body["source"]["username"], "alice@gmail.com");
    assert!(created_body["source"].get("password").is_none());
    let source_id = Uuid::parse_str(
        created_body["source"]["id"]
            .as_str()
            .context("missing source id in created_body")?,
    )?;

    // GET /api/me shows username & source name but NEVER echoes the password
    let me2_text = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?
        .text()
        .await?;
    assert!(me2_text.contains("Alice Private Inbox"));
    assert!(me2_text.contains("alice@gmail.com"));
    assert!(!me2_text.contains("super-secret-app-pw"));

    // Bob logs in and CANNOT see or delete Alice's source
    let bob_web_tok = env
        .oauth
        .mint_web_session_token(env.bob_id, "rauthy-sub-bob")?;
    let bob_session_cookie = format!("lc_session={bob_web_tok}");
    let bob_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &bob_session_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(bob_me["authenticated"], true);
    assert_eq!(
        bob_me["sources"]
            .as_array()
            .context("missing sources array on bob_me")?
            .len(),
        0
    );
    let bob_csrf = bob_me["csrf_token"]
        .as_str()
        .context("missing csrf_token on bob_me")?
        .to_string();

    let bob_del = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/sources/{source_id}"),
            Some(&bob_session_cookie),
            Some(&bob_csrf),
            None,
        )
        .await?;
    assert_eq!(bob_del.status(), StatusCode::NOT_FOUND);
    let bob_del_body: Value = bob_del.json().await?;
    assert_eq!(bob_del_body["error"]["message"], "Source not found.");

    // Alice tests connection & lists folders via MockImapTransport
    let test_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/sources/{source_id}/test"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(test_resp.status(), StatusCode::OK);
    let test_body: Value = test_resp.json().await?;
    assert_eq!(test_body["folders"], json!(["INBOX", "School"]));

    // Alice triggers Sync Now -> imports school email + PDF attachment into alice's userspace
    let sync_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/sources/{source_id}/sync"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(sync_resp.status(), StatusCode::OK);
    let sync_body: Value = sync_resp.json().await?;
    assert_eq!(sync_body["outcome"]["fetched_messages"], 1);
    assert_eq!(sync_body["outcome"]["imported_items"], 1);
    assert_eq!(sync_body["outcome"]["attached_files"], 1);
    assert_eq!(sync_body["source"]["last_sync_count"], 1);
    assert!(sync_body["source"]["last_sync_at"].is_string());
    assert!(sync_body["source"]["last_success_at"].is_string());
    assert!(sync_body["source"]["next_sync_at"].is_string());
    assert_eq!(sync_body["source"]["consecutive_errors"], 0);

    // Verify synced email landed in Alice's private userspace (`space = alice_role`) with school tag + PDF file
    let (is_err, search_school, _) = env
        .call_tool(
            &alice_jwt,
            "search_items",
            json!({ "query": "Field Trip Permission", "space": env.alice_role, "tags": ["school"] }),
        )
        .await?;
    assert!(!is_err, "alice search_items failed: {search_school}");
    let hits = search_school["items"]
        .as_array()
        .context("missing items array in search_school")?;
    assert_eq!(
        hits.len(),
        1,
        "expected 1 synced school email in alice userspace"
    );
    let synced_item_id = hits[0]["id"]
        .as_str()
        .context("missing id on synced school email")?;

    let (is_err, synced_item, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": synced_item_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(synced_item["space"], env.alice_role);
    let synced_files = synced_item["files"]
        .as_array()
        .context("missing files array on synced_item")?;
    assert_eq!(
        synced_files.len(),
        1,
        "expected PDF attachment in vault.files"
    );
    assert_eq!(synced_files[0]["filename"], "permission.pdf");
    assert_eq!(synced_files[0]["mime_type"], "application/pdf");

    // Bob CANNOT see Alice's synced email
    let (is_err, bob_search_school, _) = env
        .call_tool(
            &bob_jwt,
            "search_items",
            json!({ "query": "Field Trip Permission" }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(
        bob_search_school["items"]
            .as_array()
            .context("missing items array in bob_search_school")?
            .len(),
        0
    );

    // Re-sync is incremental & idempotent (0 new emails fetched because cursor advanced)
    let sync_again = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/sources/{source_id}/sync"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(sync_again.status(), StatusCode::OK);
    let sync_again_body: Value = sync_again.json().await?;
    assert_eq!(sync_again_body["outcome"]["imported_items"], 0);
    assert_eq!(sync_again_body["outcome"]["fetched_messages"], 0);

    // PUT leaving password blank MUST FAIL if host changes (blocks write-only password exfiltration)
    let host_swap_resp = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/sources/{source_id}"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({
                "name": "Alice Private Inbox",
                "host": "attacker.example.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "",
                "folders": ["INBOX"],
                "default_tags": ["email", "personal"],
                "sender_rules_text": "school-portal.example=school",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 50,
                "poll_interval_secs": 300,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(host_swap_resp.status(), StatusCode::BAD_REQUEST);
    let host_swap_body: Value = host_swap_resp.json().await?;
    assert!(
        host_swap_body["error"]["message"]
            .as_str()
            .context("missing error message on host swap")?
            .contains("Password must be re-entered"),
        "expected password re-entry requirement on host swap, got {host_swap_body}"
    );

    // PUT leaving password blank SUCCEEDS when host/port/tls_mode stay unchanged
    let edit_resp = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/sources/{source_id}"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({
                "name": "Alice Private Inbox Updated",
                "host": "imap.gmail.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "",
                "folders": ["INBOX"],
                "default_tags": ["email", "personal"],
                "sender_rules_text": "school-portal.example=school",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 50,
                "poll_interval_secs": 300,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(edit_resp.status(), StatusCode::OK);
    let edit_body: Value = edit_resp.json().await?;
    assert_eq!(edit_body["source"]["name"], "Alice Private Inbox Updated");
    assert_eq!(edit_body["source"]["consecutive_errors"], 0);
    assert!(edit_body["source"]["next_sync_at"].is_null());

    // Run /test immediately after blank-password edit to prove encrypted password was preserved
    let test_after_edit = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/sources/{source_id}/test"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(test_after_edit.status(), StatusCode::OK);
    let test_after_body: Value = test_after_edit.json().await?;
    assert_eq!(test_after_body["folders"], json!(["INBOX", "School"]));

    // Toggle source enabled -> paused -> enabled
    let toggle_pause = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/sources/{source_id}/toggle"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(toggle_pause.status(), StatusCode::OK);
    assert_eq!(toggle_pause.json::<Value>().await?["enabled"], false);

    let toggle_enable = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/sources/{source_id}/toggle"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(toggle_enable.status(), StatusCode::OK);
    assert_eq!(toggle_enable.json::<Value>().await?["enabled"], true);

    // Verify draft token is owner-bound (Bob 404 without burning Alice's token) & single-use
    let bob_draft_resp = env
        .http
        .get(format!("{}/api/draft/{draft_tok}", env.base_url))
        .header(header::COOKIE, &bob_session_cookie)
        .send()
        .await?;
    assert_eq!(bob_draft_resp.status(), StatusCode::NOT_FOUND);

    let alice_draft_resp = env
        .http
        .get(format!("{}/api/draft/{draft_tok}", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?;
    assert_eq!(alice_draft_resp.status(), StatusCode::OK);
    let alice_draft_body: Value = alice_draft_resp.json().await?;
    assert_eq!(alice_draft_body["draft"]["name"], "Alice Private Inbox");
    assert_eq!(alice_draft_body["draft"]["host"], "imap.gmail.com");
    assert_eq!(alice_draft_body["draft"]["username"], "alice@gmail.com");

    // Replaying the consumed draft token returns 404
    let alice_draft_replay = env
        .http
        .get(format!("{}/api/draft/{draft_tok}", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?;
    assert_eq!(alice_draft_replay.status(), StatusCode::NOT_FOUND);

    // Verify `orient` folded sources + `manage_source(sync/update)` (per-user isolated)
    let (is_err, alice_orient_src, _) = env.call_tool(&alice_jwt, "orient", json!({})).await?;
    assert!(!is_err, "alice orient failed: {alice_orient_src}");
    assert_eq!(
        alice_orient_src["sources_console_url"],
        format!("{}/?tab=sources", env.base_url)
    );
    assert_eq!(
        alice_orient_src["sources"]
            .as_array()
            .context("missing sources array in alice orient")?
            .len(),
        1
    );
    assert_eq!(alice_orient_src["sources"][0]["kind"], "imap");
    assert!(alice_orient_src["sources"][0].get("password").is_none());

    let (is_err, bob_orient_src, _) = env.call_tool(&bob_jwt, "orient", json!({})).await?;
    assert!(!is_err);
    assert_eq!(
        bob_orient_src["sources"]
            .as_array()
            .context("missing sources array in bob orient")?
            .len(),
        0
    );

    let (is_err, bob_sync_mcp, _) = env
        .call_tool(
            &bob_jwt,
            "manage_source",
            json!({ "action": "sync", "source_id": source_id.to_string() }),
        )
        .await?;
    assert!(is_err, "bob must not be able to sync alice's source");
    assert_eq!(bob_sync_mcp["error"]["code"], "NOT_FOUND");

    // Edit setup_link anti-phishing guard: cannot swap `host_or_url` on existing source
    let (is_err, edit_endpoint_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_source",
            json!({
                "action": "setup_link",
                "source_id": source_id.to_string(),
                "host_or_url": "evil.example.com"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(edit_endpoint_err["error"]["code"], "INVALID_INPUT");

    // MCP `manage_source(sync)` refuses `manual` (on-demand) sources with clear guidance
    let (is_err, manual_sync_refused, _) = env
        .call_tool(
            &alice_jwt,
            "manage_source",
            json!({ "action": "sync", "source_id": source_id.to_string() }),
        )
        .await?;
    assert!(
        is_err,
        "MCP manage_source(sync) must refuse manual-mode sources: {manual_sync_refused}"
    );
    assert_eq!(manual_sync_refused["error"]["code"], "INVALID_INPUT");
    let refused_msg = manual_sync_refused["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        refused_msg.contains("configured for on-demand (manual) mode")
            && refused_msg.contains("search_sources"),
        "expected clear manual-mode refusal message, got: {refused_msg}"
    );

    // Switch source to `auto` mode directly via MCP `manage_source(action: "update")`!
    let (is_err, upd_auto, _) = env
        .call_tool(
            &alice_jwt,
            "manage_source",
            json!({
                "action": "update",
                "source_id": source_id.to_string(),
                "name": "Alice Private Inbox Updated",
                "sync_mode": "auto",
                "enabled": true
            }),
        )
        .await?;
    assert!(!is_err, "alice manage_source(update) failed: {upd_auto}");
    assert_eq!(upd_auto["action"], "update");
    assert_eq!(upd_auto["name"], "Alice Private Inbox Updated");
    assert_eq!(upd_auto["sync_mode"], "auto");
    assert_eq!(upd_auto["enabled"], true);

    let (is_err, alice_sync_mcp, _) = env
        .call_tool(
            &alice_jwt,
            "manage_source",
            json!({ "action": "sync", "source_id": source_id.to_string() }),
        )
        .await?;
    assert!(
        !is_err,
        "alice manage_source(sync) via MCP failed on auto source: {alice_sync_mcp}"
    );
    assert_eq!(alice_sync_mcp["action"], "sync");
    assert_eq!(alice_sync_mcp["source_id"], source_id.to_string());

    // Console Auth tab: GET /api/auth + per-session & revoke-all MCP session revocation
    let fam_1 = Uuid::now_v7();
    let fam_2 = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-alice', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days'),
                ($5, $6, $3, 'rauthy-sub-alice', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days')",
    )
    .bind(hash_token("alice-auth-tab-session-1").as_slice())
    .bind(fam_1)
    .bind(TEST_OIDC_ISSUER)
    .bind(env.alice_id.as_uuid())
    .bind(hash_token("alice-auth-tab-session-2").as_slice())
    .bind(fam_2)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let auth_resp = env
        .http
        .get(format!("{}/api/auth", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?;
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body: Value = auth_resp.json().await?;
    assert_eq!(auth_body["user"], env.alice_role);
    assert!(
        auth_body["keys"]["jwt_kid"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        auth_body["keys"]["session_jti"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        auth_body["keys"]["enc_key_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("v1:"))
    );
    assert!(
        auth_body["mcp_sessions"]
            .as_array()
            .context("missing mcp_sessions array in /api/auth")?
            .len()
            >= 2
    );
    assert!(
        !auth_body["audit_log"]
            .as_array()
            .context("missing audit_log array in /api/auth")?
            .is_empty()
    );

    // Bob CANNOT revoke Alice's MCP session family
    let bob_revoke_alice = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/auth/sessions/{fam_1}/revoke"),
            Some(&bob_session_cookie),
            Some(&bob_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(bob_revoke_alice.status(), StatusCode::NOT_FOUND);

    // Alice revokes fam_1, then revokes all remaining sessions
    let alice_revoke_one = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/auth/sessions/{fam_1}/revoke"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(alice_revoke_one.status(), StatusCode::OK);
    assert_eq!(alice_revoke_one.json::<Value>().await?["revoked"], 1);

    let alice_revoke_all = env
        .sources_api(
            reqwest::Method::POST,
            "/api/auth/sessions/revoke-all",
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(alice_revoke_all.status(), StatusCode::OK);
    let revoke_all_json: Value = alice_revoke_all.json().await?;
    assert!(
        revoke_all_json["revoked"]
            .as_u64()
            .context("missing revoked count in revoke-all response")?
            >= 1
    );
    assert_eq!(revoke_all_json["signed_out"], true);

    // Persistent `tokens_valid_after` cutoff MUST immediately invalidate both the old
    // web session cookie and the old MCP Bearer JWT.
    let stale_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        stale_me["authenticated"], false,
        "POST /api/auth/sessions/revoke-all must immediately invalidate active web session"
    );
    let stale_mcp_resp = env
        .http
        .post(format!("{}/mcp", env.base_url))
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 910,
            "method": "tools/call",
            "params": { "name": "orient", "arguments": {} }
        }))
        .send()
        .await?;
    assert_eq!(
        stale_mcp_resp.status(),
        StatusCode::UNAUTHORIZED,
        "POST /api/auth/sessions/revoke-all must immediately invalidate active MCP access JWT"
    );

    // Wait >1s past second-truncated `tokens_valid_after`, then re-mint Alice's session & JWT
    // so subsequent E2E flows proceed cleanly.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    alice_jwt = env.oauth.mint_access_token(
        env.alice_id,
        "rauthy-sub-alice",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let fresh_alice_web = env
        .oauth
        .mint_web_session_token(env.alice_id, "rauthy-sub-alice")?;
    alice_session_cookie = format!("lc_session={fresh_alice_web}");
    let fresh_alice_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(fresh_alice_me["authenticated"], true);
    alice_csrf = fresh_alice_me["csrf_token"]
        .as_str()
        .context("missing csrf_token on re-authenticated alice_me")?
        .to_string();

    // Deleting source removes it cleanly without deleting already-imported items
    let del_resp = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/sources/{source_id}"),
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            None,
        )
        .await?;
    assert_eq!(del_resp.status(), StatusCode::OK);
    assert_eq!(del_resp.json::<Value>().await?["deleted"], true);
    let (is_err, still_there, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": synced_item_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(still_there["title"], "Field Trip Permission Slip");

    // =========================================================================
    // DB Content Preview API (/api/content/*): RLS, Vault, Search,
    // Body Pagination, Non-Vault Role Safety & Safe File Download
    // =========================================================================
    verify_content_preview_api(
        env,
        &alice_session_cookie,
        &bob_session_cookie,
        &alice_jwt,
        synced_item_id,
    )
    .await?;

    // Logout revokes the session JWT's jti immediately (replaying the old cookie returns authenticated: false)
    let logout_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/logout",
            Some(&alice_session_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(logout_resp.status(), StatusCode::OK);
    let logout_cookies: Vec<&str> = logout_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().context("non-ASCII Set-Cookie header on logout"))
        .collect::<Result<_>>()?;
    assert!(
        logout_cookies
            .iter()
            .any(|c| c.contains("Path=/;") && c.contains("Max-Age=0")),
        "logout must clear Path=/ cookie, got {logout_cookies:?}"
    );
    assert!(
        logout_cookies
            .iter()
            .any(|c| c.contains("Path=/sources;") && c.contains("Max-Age=0")),
        "logout must clear legacy Path=/sources cookie, got {logout_cookies:?}"
    );
    assert_eq!(logout_resp.json::<Value>().await?["ok"], true);

    let replay_after_logout: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        replay_after_logout["authenticated"], false,
        "replaying a logged-out lc_session JWT must be rejected immediately"
    );

    // Verify append-only ingest.audit_log recorded every action with key/session attribution and zero leaked passwords
    let audit_rows = sqlx::query(
        "SELECT action, actor, source_id, auth_key_id, session_jti, enc_key_id, details::text AS details_text
         FROM ingest.audit_log
         WHERE owner_role = $1
         ORDER BY id ASC",
    )
    .bind(&env.alice_role)
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;

    let actions: Vec<String> = audit_rows
        .iter()
        .map(|r| sqlx::Row::get::<String, _>(r, "action"))
        .collect();
    for expected_action in [
        "source.draft_created",
        "session.login",
        "source.created",
        "source.tested",
        "source.synced",
        "source.updated",
        "source.toggled",
        "mcp_session.revoked",
        "mcp_session.revoked_all",
        "source.deleted",
        "session.logout",
    ] {
        assert!(
            actions.iter().any(|a| a == expected_action),
            "expected {expected_action:?} in ingest.audit_log, got {actions:?}"
        );
    }

    for row in &audit_rows {
        let action: String = sqlx::Row::get(row, "action");
        let actor: String = sqlx::Row::get(row, "actor");
        let auth_key_id: Option<String> = sqlx::Row::get(row, "auth_key_id");
        let session_jti: Option<String> = sqlx::Row::get(row, "session_jti");
        let enc_key_id: Option<String> = sqlx::Row::get(row, "enc_key_id");
        let details_text: String = sqlx::Row::get(row, "details_text");

        assert!(
            auth_key_id.as_deref().is_some_and(|s| !s.is_empty()),
            "expected non-empty auth_key_id on {action}"
        );
        if actor == "sources-ui" {
            assert!(
                session_jti.as_deref().is_some_and(|s| !s.is_empty()),
                "expected non-empty session_jti on sources-ui action {action}"
            );
        } else {
            assert_eq!(actor, "claude-mcp");
            assert!(session_jti.is_none());
        }
        if matches!(
            action.as_str(),
            "source.created" | "source.tested" | "source.synced" | "source.updated"
        ) {
            assert!(
                enc_key_id.as_deref().is_some_and(|s| s.starts_with("v1:")),
                "expected v1:* enc_key_id on {action}, got {enc_key_id:?}"
            );
        }
        assert!(
            !details_text.contains("super-secret-app-pw"),
            "password must NEVER appear in ingest.audit_log details ({action})"
        );
        assert!(
            !details_text.contains(&alice_session_jwt),
            "session JWT must NEVER appear in ingest.audit_log details ({action})"
        );
    }

    // =========================================================================
    // Flow 10: SQL-Managed Circles, Joint Ownership & Fine-Grained Item ACLs
    // =========================================================================

    // 10.1 orient returns SQL-managed `circles` with `my_role` & `members` (and preserves `allowed_spaces`)
    let (is_err, alice_orient_c, _) = env.call_tool(&alice_jwt, "orient", json!({})).await?;
    assert!(!is_err, "Flow 10 orient (alice) failed: {alice_orient_c}");
    let alice_circles = alice_orient_c["circles"]
        .as_array()
        .context("orient must return circles array")?;
    let fam_circle = alice_circles
        .iter()
        .find(|c| c["name"] == "family")
        .context("family circle must appear in orient.circles")?;
    assert_eq!(fam_circle["my_role"], "owner");
    assert_eq!(fam_circle["auto_co_own"], false);
    assert_eq!(fam_circle["member_count"], 3);
    let fam_members = fam_circle["members"]
        .as_array()
        .context("missing members array on family circle")?;
    assert_eq!(fam_members.len(), 3);
    assert!(
        fam_members
            .iter()
            .any(|m| m["member"] == env.alice_role && m["role"] == "owner")
    );
    assert!(
        fam_members
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "owner")
    );
    assert!(
        fam_members
            .iter()
            .any(|m| m["member"] == env.kid_role && m["role"] == "write")
    );
    let alice_spaces: Vec<&str> = alice_orient_c["allowed_spaces"]
        .as_array()
        .context("missing allowed_spaces array on alice orient")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(alice_spaces.contains(&env.alice_role.as_str()));
    assert!(alice_spaces.contains(&"family"));

    let (is_err, kid_orient_c, _) = env.call_tool(&kid_jwt, "orient", json!({})).await?;
    assert!(!is_err, "Flow 10 orient (kid) failed: {kid_orient_c}");
    let kid_fam_circle = kid_orient_c["circles"]
        .as_array()
        .context("missing circles array on kid orient")?
        .iter()
        .find(|c| c["name"] == "family")
        .context("kid must see family circle")?;
    assert_eq!(kid_fam_circle["my_role"], "write");

    // 10.2 manage_circle lifecycle + Iron Ownership Rules (self-deassign only, last-owner protection)
    let (is_err, parents_created, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "create",
                "circle": "parents",
                "description": "Parents private circle",
                "auto_co_own": true,
                "reason": "create parents circle"
            }),
        )
        .await?;
    assert!(!is_err, "manage_circle create failed: {parents_created}");
    assert_eq!(parents_created["circle"], "parents");
    assert_eq!(parents_created["action"], "create");
    assert_eq!(parents_created["auto_co_own"], true);
    assert_eq!(parents_created["my_role"], "owner");
    assert_eq!(
        parents_created["members"]
            .as_array()
            .context("missing members array on parents_created")?
            .len(),
        1
    );

    // Last-owner protection on solo circle
    let (is_err, last_owner_circle_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "leave",
                "circle": "parents",
                "reason": "sole owner cannot leave"
            }),
        )
        .await?;
    assert!(is_err, "last circle owner leaving must fail");
    assert_eq!(
        last_owner_circle_err["error"]["code"],
        "LAST_OWNER_PROTECTED"
    );

    // Update circle description
    let (is_err, parents_updated, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "update",
                "circle": "parents",
                "description": "Parents joint documents",
                "reason": "clarify description"
            }),
        )
        .await?;
    assert!(!is_err, "manage_circle update failed: {parents_updated}");
    assert_eq!(parents_updated["description"], "Parents joint documents");

    // Invite bob as owner and kid as read
    let (is_err, inv_bob, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "invite",
                "circle": "parents",
                "member": env.bob_role,
                "role": "owner",
                "reason": "add bob as co-owner"
            }),
        )
        .await?;
    assert!(!is_err, "invite bob failed: {inv_bob}");
    assert_eq!(
        inv_bob["members"]
            .as_array()
            .context("missing members array on inv_bob")?
            .len(),
        2
    );

    let (is_err, inv_kid, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "invite",
                "circle": "parents",
                "member": env.kid_role,
                "role": "read",
                "reason": "temp read member"
            }),
        )
        .await?;
    assert!(!is_err, "invite kid failed: {inv_kid}");
    assert_eq!(
        inv_kid["members"]
            .as_array()
            .context("missing members array on inv_kid")?
            .len(),
        3
    );

    // Co-owner protection: alice CANNOT demote or remove co-owner bob
    let (is_err, demote_co_owner, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "set_role",
                "circle": "parents",
                "member": env.bob_role,
                "role": "write",
                "reason": "attempt co-owner demote"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(demote_co_owner["error"]["code"], "CANNOT_MODIFY_CO_OWNER");

    let (is_err, remove_co_owner, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "remove",
                "circle": "parents",
                "member": env.bob_role,
                "reason": "attempt co-owner remove"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(remove_co_owner["error"]["code"], "CANNOT_MODIFY_CO_OWNER");

    // Non-owner (`kid`) cannot change circle roles
    let (is_err, kid_set_role, _) = env
        .call_tool(
            &kid_jwt,
            "manage_circle",
            json!({
                "action": "set_role",
                "circle": "parents",
                "member": env.kid_role,
                "role": "owner",
                "reason": "self-promotion attempt"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(kid_set_role["error"]["code"], "OWNER_ACCESS_REQUIRED");

    // Owner promotes kid read -> write, then removes kid cleanly
    let (is_err, kid_promoted, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "set_role",
                "circle": "parents",
                "member": env.kid_role,
                "role": "write",
                "reason": "promote kid"
            }),
        )
        .await?;
    assert!(!is_err, "set_role kid failed: {kid_promoted}");
    assert!(
        kid_promoted["members"]
            .as_array()
            .context("missing members array on kid_promoted")?
            .iter()
            .any(|m| m["member"] == env.kid_role && m["role"] == "write")
    );

    let (is_err, kid_removed, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "remove",
                "circle": "parents",
                "member": env.kid_role,
                "reason": "remove kid from parents"
            }),
        )
        .await?;
    assert!(!is_err, "remove kid failed: {kid_removed}");
    assert_eq!(
        kid_removed["members"]
            .as_array()
            .context("missing members array on kid_removed")?
            .len(),
        2
    );

    // auto_co_own = true: item created in `parents` stamps bob as joint direct owner,
    // so bob keeps `owner` access even when `parents` is archived!
    let (is_err, auto_co_item, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": "parents",
                "title": "House Deed",
                "body": "Jointly owned house deed.",
                "tags": ["housing"],
                "reason": "create joint parents doc"
            }),
        )
        .await?;
    assert!(!is_err, "create in parents circle failed: {auto_co_item}");
    let auto_co_item_id = auto_co_item["id"]
        .as_str()
        .context("missing id on auto_co_item")?
        .to_string();

    let (is_err, auto_co_get, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": auto_co_item_id }))
        .await?;
    assert!(
        !is_err,
        "bob get_item on auto_co_own doc failed: {auto_co_get}"
    );
    assert_eq!(auto_co_get["my_access"], "owner");
    assert!(
        auto_co_get["members"]
            .as_array()
            .context("missing members array on auto_co_get")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "owner")
    );

    // Archive & restore `parents` circle; archived circle rejects new invites while co-owner keeps access
    let (is_err, parents_arch, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "archive",
                "circle": "parents",
                "reason": "archive parents circle"
            }),
        )
        .await?;
    assert!(!is_err, "archive circle failed: {parents_arch}");
    assert!(parents_arch["archived_at"].is_string());

    let (is_err, inv_archived, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "invite",
                "circle": "parents",
                "member": env.kid_role,
                "role": "read",
                "reason": "invite to archived circle must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(inv_archived["error"]["code"], "INVALID_INPUT");

    // Bob still owns the auto_co_own doc even while `parents` is archived!
    let (is_err, bob_still_owner, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": auto_co_item_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(bob_still_owner["my_access"], "owner");

    let (is_err, parents_restored, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "restore",
                "circle": "parents",
                "reason": "restore parents circle"
            }),
        )
        .await?;
    assert!(!is_err, "restore circle failed: {parents_restored}");
    assert!(parents_restored["archived_at"].is_null());

    // Voluntary circle `leave` succeeds when another owner remains
    let (is_err, temp_circle, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "create",
                "circle": "trip2027",
                "description": "Trip planning",
                "reason": "create temp circle"
            }),
        )
        .await?;
    assert!(!is_err, "create trip2027 failed: {temp_circle}");
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "invite",
                "circle": "trip2027",
                "member": env.bob_role,
                "role": "owner",
                "reason": "co-owner for trip"
            }),
        )
        .await?;
    assert!(!is_err);
    let (is_err, bob_left_trip, _) = env
        .call_tool(
            &bob_jwt,
            "manage_circle",
            json!({
                "action": "leave",
                "circle": "trip2027",
                "reason": "bob leaves trip circle"
            }),
        )
        .await?;
    assert!(!is_err, "bob leave trip2027 failed: {bob_left_trip}");
    assert!(bob_left_trip["my_role"].is_null());

    // 10.3 save_item with create-only `co_owners` + `circles` (rejected on `id`-update)
    let (is_err, co_created, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "title": "Shared Itinerary",
                "body": "Itinerary created with co_owners and read-capped circle.",
                "tags": ["travel"],
                "co_owners": [env.bob_role],
                "circles": [{ "circle": "family", "access": "read" }],
                "reason": "create with co_owners and circles"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "save_item with co_owners+circles failed: {co_created}"
    );
    assert_eq!(co_created["space"], env.alice_role);
    let co_item_id = co_created["id"]
        .as_str()
        .context("missing id on co_created")?
        .to_string();

    let (is_err, co_item_got, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": co_item_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(co_item_got["my_access"], "owner");
    assert_eq!(
        co_item_got["members"]
            .as_array()
            .context("missing members array on co_item_got")?
            .len(),
        2
    );
    assert_eq!(
        co_item_got["circles"]
            .as_array()
            .context("missing circles array on co_item_got")?
            .len(),
        1
    );
    assert_eq!(co_item_got["circles"][0]["circle"], "family");
    assert_eq!(co_item_got["circles"][0]["access"], "read");

    // Reject `co_owners` and `circles` on `id`-update mode
    let (is_err, upd_co_err, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "id": co_item_id,
                "expected_version": 1,
                "body": "updated",
                "co_owners": [env.kid_role],
                "reason": "must reject co_owners on update"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(upd_co_err["error"]["code"], "INVALID_INPUT");

    let (is_err, upd_circ_err, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "id": co_item_id,
                "expected_version": 1,
                "body": "updated",
                "circles": [{ "circle": "parents", "access": "read" }],
                "reason": "must reject circles on update"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(upd_circ_err["error"]["code"], "INVALID_INPUT");

    // Joint item ownership: alice cannot remove co-owner bob; bob can leave; last owner alice cannot leave
    let (is_err, rm_item_co_owner, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": co_item_id,
                "action": "remove_member",
                "member": env.bob_role,
                "reason": "attempt remove co-owner"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(rm_item_co_owner["error"]["code"], "CANNOT_MODIFY_CO_OWNER");

    let (is_err, bob_left_item, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item_access",
            json!({
                "id": co_item_id,
                "action": "leave",
                "reason": "bob leaves co-owned item"
            }),
        )
        .await?;
    assert!(!is_err, "bob leave co-owned item failed: {bob_left_item}");
    // Bob still has read access via `family` circle link (`access: read`)
    assert_eq!(bob_left_item["my_access"], "read");

    let (is_err, alice_last_owner_leave, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": co_item_id,
                "action": "leave",
                "reason": "last owner cannot leave"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(
        alice_last_owner_leave["error"]["code"],
        "LAST_OWNER_PROTECTED"
    );

    // 10.4 Fine-grained ACLs: secret gate, history hiding (`from_version`/`from_secret_version`),
    //      read-only enforcement across MCP + `/f/{tok}` + post-mint demotion `/u/{tok}`,
    //      and read-capped circle links.
    let (is_err, acl_v1, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "title": "ACL Protected Doc",
                "body": "Version 1 private draft that must stay hidden from later shares.",
                "tags": ["acl"],
                "reason": "acl v1 draft"
            }),
        )
        .await?;
    assert!(!is_err, "acl_v1 create failed: {acl_v1}");
    let acl_item_id = acl_v1["id"]
        .as_str()
        .context("missing id on acl_v1")?
        .to_string();
    let acl_item_uuid = Uuid::parse_str(&acl_item_id)?;

    let (is_err, acl_v2, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "id": acl_item_id,
                "expected_version": 1,
                "body": "Version 2 sanitized text ready to share.",
                "reason": "acl v2 share-ready"
            }),
        )
        .await?;
    assert!(!is_err, "acl_v2 update failed: {acl_v2}");
    assert_eq!(acl_v2["version"], 2);

    // Attach secret v1 and update to v2 BEFORE sharing
    let (is_err, acl_sec1, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": acl_item_id,
                "secret": { "code": "PRE-SHARE-V1" },
                "reason": "secret v1"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(acl_sec1["version"], 1);

    let (is_err, acl_sec2, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": acl_item_id,
                "expected_version": 1,
                "secret": { "code": "CURRENT-V2" },
                "reason": "secret v2"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(acl_sec2["version"], 2);

    // Attach a PDF scan to the item via /u/{tok}
    let (is_err, acl_ul, _) = env
        .call_tool(
            &alice_jwt,
            "create_upload_link",
            json!({ "item_id": acl_item_id, "reason": "attach acl scan" }),
        )
        .await?;
    assert!(!is_err);
    let acl_pdf_bytes = b"%PDF-1.4\n%acl-readonly-download-verify\n%%EOF\n";
    let acl_mp = build_multipart_body(
        boundary,
        &[("description", "ACL scan")],
        Some(("file", "acl-scan.pdf", "application/pdf", acl_pdf_bytes)),
    );
    let acl_upload_resp = env
        .http
        .post(
            acl_ul["upload_url"]
                .as_str()
                .context("missing upload_url on acl_ul")?,
        )
        .header(header::ORIGIN, &env.base_url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(acl_mp)
        .send()
        .await?;
    assert_eq!(acl_upload_resp.status(), StatusCode::OK);

    let (_, acl_item_after_ul, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": acl_item_id }))
        .await?;
    let acl_file_id = acl_item_after_ul["files"][0]["id"]
        .as_str()
        .context("missing uploaded file id on acl_item_after_ul")?
        .to_string();
    let acl_file_uuid = Uuid::parse_str(&acl_file_id)?;

    // Pre-commit confirm_share_secret gate on BOTH `add_member` and `link_circle`
    let (is_err, add_gate_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "reason": "missing secret confirmation"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(
        add_gate_err["error"]["code"],
        "SECRET_SHARE_CONFIRMATION_REQUIRED"
    );

    let (is_err, link_gate_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "link_circle",
                "circle": "family",
                "access": "read",
                "reason": "missing secret confirmation"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(
        link_gate_err["error"]["code"],
        "SECRET_SHARE_CONFIRMATION_REQUIRED"
    );

    // Confirm bob still cannot see the item (aborted pre-commit)
    let (is_err, bob_before_share, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": acl_item_id }))
        .await?;
    assert!(is_err);
    assert_eq!(bob_before_share["error"]["code"], "NOT_FOUND");

    // Share with bob as direct `read` WITH confirm_share_secret: true
    let (is_err, shared_bob_read, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "confirm_share_secret": true,
                "reason": "grant bob direct read"
            }),
        )
        .await?;
    assert!(!is_err, "add_member bob read failed: {shared_bob_read}");
    assert_eq!(shared_bob_read["has_attached_secret"], true);

    // Read-only bob CAN read current item, secret, and file (/f/{tok} -> /f/{tok}/raw),
    // AND pre-share history (`version: 1` item & `version: 1` secret) is hidden!
    let (is_err, bob_read_item, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": acl_item_id }))
        .await?;
    assert!(!is_err, "bob read get_item failed: {bob_read_item}");
    assert_eq!(bob_read_item["my_access"], "read");
    assert_eq!(bob_read_item["version"], 2);

    let (is_err, bob_hist_item_v1, _) = env
        .call_tool(
            &bob_jwt,
            "get_item",
            json!({ "id": acl_item_id, "version": 1 }),
        )
        .await?;
    assert!(is_err, "pre-share item v1 MUST be hidden from bob");
    assert_eq!(bob_hist_item_v1["error"]["code"], "NOT_FOUND");

    let (is_err, bob_read_sec, _) = env
        .call_tool(
            &bob_jwt,
            "get_secret",
            json!({ "id": acl_item_id, "reason": "readonly secret check" }),
        )
        .await?;
    assert!(!is_err, "bob read get_secret failed: {bob_read_sec}");
    assert_eq!(bob_read_sec["version"], 2);
    assert_eq!(bob_read_sec["secret"]["code"], "CURRENT-V2");
    assert_eq!(bob_read_sec["versions_available"], json!([]));

    let (is_err, bob_hist_sec_v1, _) = env
        .call_tool(
            &bob_jwt,
            "get_secret",
            json!({ "id": acl_item_id, "version": 1 }),
        )
        .await?;
    assert!(is_err, "pre-share secret v1 MUST be hidden from bob");
    assert_eq!(bob_hist_sec_v1["error"]["code"], "NOT_FOUND");

    // Verify vault.log_secret_read succeeded for read-only bob in context.audit_log
    let bob_sec_read_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log
         WHERE table_name = 'vault.secrets' AND action = 'READ'
           AND item_id = $1 AND changed_by = $2",
    )
    .bind(acl_item_uuid)
    .bind(&env.bob_role)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        bob_sec_read_count, 1,
        "read-only user get_secret must record READ via vault.log_secret_read"
    );

    // Post-share secret v3 IS visible to bob while v1 remains hidden
    let (is_err, acl_sec3, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": acl_item_id,
                "expected_version": 2,
                "secret": { "code": "POST-SHARE-V3" },
                "reason": "secret v3"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(acl_sec3["version"], 3);

    let (is_err, bob_sec_v3, _) = env
        .call_tool(
            &bob_jwt,
            "get_secret",
            json!({ "id": acl_item_id, "version": 3 }),
        )
        .await?;
    assert!(!is_err, "bob must see post-share secret v3: {bob_sec_v3}");
    assert_eq!(bob_sec_v3["versions_available"], json!([3]));
    assert_eq!(bob_sec_v3["secret"]["code"], "POST-SHARE-V3");

    // Read-only bob CAN download attached file via get_file + /f/{tok} -> /f/{tok}/raw
    let bob_dl_resp = download_raw(env, &bob_jwt, acl_file_uuid).await?;
    assert_eq!(bob_dl_resp.status(), StatusCode::OK);
    assert_eq!(bob_dl_resp.bytes().await?.as_ref(), acl_pdf_bytes);

    // Read-only bob is BLOCKED from all mutations: save_item, set_secret, archive_item (item & file),
    // move_item_space, and create_upload_link!
    let (is_err, bob_save_err, _) = env
        .call_tool(
            &bob_jwt,
            "save_item",
            json!({
                "id": acl_item_id,
                "expected_version": 2,
                "body": "unauthorized edit",
                "reason": "should fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_save_err["error"]["code"], "WRITE_ACCESS_DENIED");

    let (is_err, bob_set_sec_err, _) = env
        .call_tool(
            &bob_jwt,
            "set_secret",
            json!({
                "id": acl_item_id,
                "expected_version": 3,
                "secret": { "code": "HACKED" },
                "reason": "should fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_set_sec_err["error"]["code"], "WRITE_ACCESS_DENIED");

    let (is_err, bob_arch_item_err, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "id": acl_item_id,
                "expected_version": 2,
                "reason": "should fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_arch_item_err["error"]["code"], "OWNER_ACCESS_REQUIRED");

    let (is_err, bob_arch_file_err, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "file_id": acl_file_id,
                "reason": "should fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_arch_file_err["error"]["code"], "WRITE_ACCESS_DENIED");

    let (is_err, bob_move_err, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item",
            json!({
                "action": "move_space",
                "id": acl_item_id,
                "expected_version": 2,
                "target_space": "family",
                "confirm_share_secret": true,
                "reason": "should fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_move_err["error"]["code"], "OWNER_ACCESS_REQUIRED");

    let (is_err, bob_ul_err, _) = env
        .call_tool(
            &bob_jwt,
            "create_upload_link",
            json!({ "item_id": acl_item_id }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_ul_err["error"]["code"], "WRITE_ACCESS_DENIED");

    // Read-only bob calling manage_item_access(add_member) must get OWNER_ACCESS_REQUIRED (not NOT_FOUND!)
    let (is_err, bob_add_err, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "add_member",
                "member": env.kid_role,
                "role": "read",
                "confirm_share_secret": true,
                "reason": "readonly cannot share"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_add_err["error"]["code"], "OWNER_ACCESS_REQUIRED");

    // Post-mint demotion test: promote bob -> write, mint /u/{tok}, demote bob -> read,
    // verify BOTH GET /u/{tok} and POST /u/{tok} fail fast with 403 and zero orphan blobs!
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "set_member_role",
                "member": env.bob_role,
                "role": "write",
                "reason": "temporarily grant write"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, bob_minted_ul, _) = env
        .call_tool(
            &bob_jwt,
            "create_upload_link",
            json!({ "item_id": acl_item_id, "reason": "minted while write" }),
        )
        .await?;
    assert!(
        !is_err,
        "bob create_upload_link while write failed: {bob_minted_ul}"
    );
    let bob_upload_url = bob_minted_ul["upload_url"]
        .as_str()
        .context("missing upload_url on bob_minted_ul")?
        .to_string();

    // Demote bob back to read BEFORE he uploads
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "set_member_role",
                "member": env.bob_role,
                "role": "read",
                "reason": "demote back to read"
            }),
        )
        .await?;
    assert!(!is_err);

    let demoted_get = env.http.get(&bob_upload_url).send().await?;
    assert_eq!(
        demoted_get.status(),
        StatusCode::FORBIDDEN,
        "GET /u/{{tok}} must fail with 403 after demotion to read"
    );

    let blocked_pdf = b"%PDF-1.4\n%must-never-be-written-to-blob-store\n%%EOF\n";
    let blocked_mp = build_multipart_body(
        boundary,
        &[("description", "Blocked post-demotion upload")],
        Some(("file", "blocked.pdf", "application/pdf", blocked_pdf)),
    );
    let demoted_post = env
        .http
        .post(&bob_upload_url)
        .header(header::ORIGIN, &env.base_url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(blocked_mp)
        .send()
        .await?;
    assert_eq!(
        demoted_post.status(),
        StatusCode::FORBIDDEN,
        "POST /u/{{tok}} must fail fast with 403 after demotion to read"
    );

    // Confirm zero new file row was inserted
    let (_, acl_after_blocked_ul, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": acl_item_id }))
        .await?;
    assert_eq!(
        acl_after_blocked_ul["files"]
            .as_array()
            .context("missing files array on acl_after_blocked_ul")?
            .len(),
        1
    );

    // Read-capped circle link: remove bob's direct membership and link `family` with `access: "read"`
    // Even though bob is `owner` of `family`, effective access = min(owner, read) = `read`!
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "remove_member",
                "member": env.bob_role,
                "reason": "remove direct share before testing circle read cap"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, linked_read_cap, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "link_circle",
                "circle": "family",
                "access": "read",
                "confirm_share_secret": true,
                "reason": "link family read-only"
            }),
        )
        .await?;
    assert!(!is_err, "link_circle read failed: {linked_read_cap}");

    let (is_err, bob_capped_get, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": acl_item_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(bob_capped_get["my_access"], "read");

    let (is_err, bob_capped_save, _) = env
        .call_tool(
            &bob_jwt,
            "save_item",
            json!({
                "id": acl_item_id,
                "expected_version": 2,
                "body": "blocked by circle read cap",
                "reason": "should fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_capped_save["error"]["code"], "WRITE_ACCESS_DENIED");

    // Upgrade circle link access -> `write` -> bob can now edit!
    let (is_err, upgraded_link, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "set_circle_access",
                "circle": "family",
                "access": "write",
                "reason": "upgrade family link to write"
            }),
        )
        .await?;
    assert!(!is_err, "set_circle_access write failed: {upgraded_link}");

    let (is_err, bob_edited, _) = env
        .call_tool(
            &bob_jwt,
            "save_item",
            json!({
                "id": acl_item_id,
                "expected_version": 2,
                "body": "Version 3 edited by bob via write circle link.",
                "reason": "bob edit via circle"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "bob save_item via write circle failed: {bob_edited}"
    );
    assert_eq!(bob_edited["version"], 3);

    // Unlink `family` -> bob loses access immediately
    let (is_err, unlinked, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": acl_item_id,
                "action": "unlink_circle",
                "circle": "family",
                "reason": "revoke family link"
            }),
        )
        .await?;
    assert!(!is_err, "unlink_circle failed: {unlinked}");

    let (is_err, bob_after_unlink, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": acl_item_id }))
        .await?;
    assert!(is_err);
    assert_eq!(bob_after_unlink["error"]["code"], "NOT_FOUND");

    // 10.5 Archived items cannot be shared (`add_member` and `link_circle` -> ITEM_ARCHIVED)
    let (is_err, arch_add_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": priv_item_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "reason": "cannot share archived item"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(arch_add_err["error"]["code"], "ITEM_ARCHIVED");

    let (is_err, arch_link_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": priv_item_id,
                "action": "link_circle",
                "circle": "family",
                "access": "read",
                "reason": "cannot link archived item"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(arch_link_err["error"]["code"], "ITEM_ARCHIVED");

    // 10.6 Sole-owner auto-detach on circle removal preserves owner access and detaches circle link
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "create",
                "circle": "collab",
                "description": "Temporary collaboration circle",
                "auto_co_own": false,
                "reason": "create collab circle"
            }),
        )
        .await?;
    assert!(!is_err);
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "invite",
                "circle": "collab",
                "member": env.bob_role,
                "role": "write",
                "reason": "invite bob to collab"
            }),
        )
        .await?;
    assert!(!is_err);

    // Bob creates a personal doc linked to `collab` (bob is its sole owner)
    let (is_err, bob_collab_doc, _) = env
        .call_tool(
            &bob_jwt,
            "save_item",
            json!({
                "space": "collab",
                "title": "Bob Collab Notes",
                "body": "Owned solely by bob and linked to collab.",
                "tags": ["collab"],
                "reason": "bob creates doc in collab"
            }),
        )
        .await?;
    assert!(!is_err, "bob create in collab failed: {bob_collab_doc}");
    let bob_collab_id = bob_collab_doc["id"]
        .as_str()
        .context("missing id on bob_collab_doc")?
        .to_string();

    // Alice (circle owner) sees bob's doc while bob is in `collab`
    let (is_err, alice_sees_collab, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": bob_collab_id }))
        .await?;
    assert!(!is_err);
    assert_eq!(alice_sees_collab["my_access"], "write");

    // Alice removes bob from `collab` -> sole-owner link auto-detaches!
    let (is_err, rm_bob_collab, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "remove",
                "circle": "collab",
                "member": env.bob_role,
                "reason": "remove bob from collab"
            }),
        )
        .await?;
    assert!(!is_err, "remove bob from collab failed: {rm_bob_collab}");
    assert_eq!(rm_bob_collab["detached_item_count"], 1);

    // Bob retains 100% owner access (and space was reassigned out of `collab` to bob's personal namespace)!
    let (is_err, bob_keeps_doc, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": bob_collab_id }))
        .await?;
    assert!(
        !is_err,
        "bob MUST keep access to own doc after circle removal: {bob_keeps_doc}"
    );
    assert_eq!(bob_keeps_doc["my_access"], "owner");
    assert_eq!(bob_keeps_doc["space"], env.bob_role);
    assert_eq!(
        bob_keeps_doc["circles"]
            .as_array()
            .context("missing circles array on bob_keeps_doc")?
            .len(),
        0
    );

    // Alice no longer sees bob's detached doc!
    let (is_err, alice_after_detach, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": bob_collab_id }))
        .await?;
    assert!(is_err);
    assert_eq!(alice_after_detach["error"]["code"], "NOT_FOUND");

    // 10.7 Write (non-owner) circle member (`kid` in `family`) CAN `link_circle` their own personal doc to `family`,
    //      and `orient(space: "family")` surfaces multi-circle linked items whose primary `space` is `kid_role`!
    let (is_err, kid_doc, _) = env
        .call_tool(
            &kid_jwt,
            "save_item",
            json!({
                "title": "Kid School Project",
                "body": "Owned by kid, linked into family circle by a write (non-owner) circle member.",
                "tags": ["school"],
                "reason": "kid creates personal doc"
            }),
        )
        .await?;
    assert!(!is_err, "kid save_item failed: {kid_doc}");
    let kid_doc_id = kid_doc["id"]
        .as_str()
        .context("missing id on kid_doc")?
        .to_string();

    let (is_err, kid_linked, _) = env
        .call_tool(
            &kid_jwt,
            "manage_item_access",
            json!({
                "id": kid_doc_id,
                "action": "link_circle",
                "circle": "family",
                "access": "write",
                "reason": "write circle member links own doc to family"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "write (non-owner) circle member must be able to link_circle own doc: {kid_linked}"
    );

    let (is_err, alice_orient_fam, _) = env
        .call_tool(&alice_jwt, "orient", json!({ "space": "family" }))
        .await?;
    assert!(!is_err, "orient(space: family) failed: {alice_orient_fam}");
    assert!(
        alice_orient_fam["recent_items"]
            .as_array()
            .context("missing recent_items array on alice_orient_fam")?
            .iter()
            .any(|item| item["id"] == kid_doc_id),
        "orient(space: family) must include items linked to family via item_circles"
    );

    // =========================================================================
    // Flow 11: 2-Tier MCP File Uploads (`upload_file` + `PUT /u/{tok}/raw`)
    // =========================================================================
    fn count_disk_blobs(blob_dir: &std::path::Path) -> usize {
        fn walk(dir: &std::path::Path) -> usize {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return 0;
            };
            let mut total = 0;
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    total += walk(&p);
                } else if p.is_file() {
                    total += 1;
                }
            }
            total
        }
        walk(&blob_dir.join("sha256"))
    }

    let (is_err, up_item, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "title": "MCP Direct & Raw Upload Target",
                "body": "Container for Flow 11 2-tier upload E2E checks.",
                "tags": ["uploads"],
                "reason": "create Flow 11 target item"
            }),
        )
        .await?;
    assert!(!is_err, "Flow 11 create target item failed: {up_item}");
    let up_item_id = up_item["id"]
        .as_str()
        .context("missing id on up_item")?
        .to_string();

    // Grant bob direct `read` access on up_item so we can test read-only rejections & demotion
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": up_item_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "reason": "grant bob read access for upload checks"
            }),
        )
        .await?;
    assert!(!is_err);

    // 11.1 `upload_file` with `content_text` -> auto `text/plain` + bit-for-bit download
    let text_payload = "Hello from MCP direct upload!\nLine 2 with UTF-8: привет.";
    let (is_err, up_txt, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": up_item_id,
                "filename": "notes.txt",
                "content_text": text_payload,
                "description": "Direct UTF-8 notes",
                "reason": "attach text notes via upload_file"
            }),
        )
        .await?;
    assert!(!is_err, "upload_file content_text failed: {up_txt}");
    assert_eq!(up_txt["item_id"], up_item_id);
    assert_eq!(up_txt["space"], env.alice_space);
    assert_eq!(up_txt["filename"], "notes.txt");
    assert_eq!(up_txt["mime_type"], "text/plain");
    assert_eq!(up_txt["storage"], "blob");
    assert_eq!(up_txt["size_bytes"], text_payload.len() as u64);
    assert!(up_txt["replaced_file_id"].is_null());
    let txt_checksum = up_txt["checksum"]
        .as_str()
        .context("missing checksum on up_txt")?;
    assert_eq!(txt_checksum.len(), 64);
    assert_eq!(
        up_txt["external_uri"],
        format!("blob:sha256/{txt_checksum}")
    );
    let txt_file_uuid = Uuid::parse_str(up_txt["id"].as_str().context("missing id on up_txt")?)?;
    let txt_dl = download_raw(env, &alice_jwt, txt_file_uuid).await?;
    assert_eq!(txt_dl.status(), StatusCode::OK);
    assert_eq!(txt_dl.bytes().await?.as_ref(), text_payload.as_bytes());

    // 11.2 `upload_file` with `content_base64` (PDF + PNG magic-byte sniff) + `replace_file_id`
    let pdf_v1_bytes = b"%PDF-1.4\n%flow11-direct-pdf-v1\n%%EOF\n";
    let (is_err, up_pdf1, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": up_item_id,
                "filename": "scan-v1.pdf",
                "content_base64": B64_STD.encode(pdf_v1_bytes),
                "description": "Initial PDF scan",
                "reason": "attach pdf v1 via upload_file"
            }),
        )
        .await?;
    assert!(!is_err, "upload_file PDF base64 failed: {up_pdf1}");
    assert_eq!(up_pdf1["mime_type"], "application/pdf");
    assert_eq!(up_pdf1["size_bytes"], pdf_v1_bytes.len() as u64);
    let pdf_v1_id = up_pdf1["id"]
        .as_str()
        .context("missing id on up_pdf1")?
        .to_string();
    let pdf_v1_uuid = Uuid::parse_str(&pdf_v1_id)?;

    // URL-safe base64 PNG magic-byte sniff
    let (is_err, up_png, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": up_item_id,
                "filename": "tiny.png",
                "content_base64": B64_URL.encode(TINY_PNG),
                "reason": "attach png via upload_file"
            }),
        )
        .await?;
    assert!(!is_err, "upload_file PNG url-safe base64 failed: {up_png}");
    assert_eq!(up_png["mime_type"], "image/png");
    assert_eq!(up_png["size_bytes"], TINY_PNG.len() as u64);

    // Append-only replace_file_id: soft-archives scan-v1.pdf and attaches scan-v2.pdf
    let pdf_v2_bytes = b"%PDF-1.4\n%flow11-direct-pdf-v2-replacement\n%%EOF\n";
    let (is_err, up_pdf2, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": up_item_id,
                "filename": "scan-v2.pdf",
                "content_base64": B64_STD.encode(pdf_v2_bytes),
                "description": "Replaced PDF scan",
                "replace_file_id": pdf_v1_id,
                "reason": "replace scan v1 with v2"
            }),
        )
        .await?;
    assert!(!is_err, "upload_file replace_file_id failed: {up_pdf2}");
    assert_eq!(up_pdf2["replaced_file_id"], pdf_v1_id);
    assert_eq!(up_pdf2["mime_type"], "application/pdf");
    assert_eq!(up_pdf2["size_bytes"], pdf_v2_bytes.len() as u64);
    let pdf_v2_uuid = Uuid::parse_str(up_pdf2["id"].as_str().context("missing id on up_pdf2")?)?;
    let pdf_v2_sha = up_pdf2["checksum"]
        .as_str()
        .context("missing checksum on up_pdf2")?;
    assert_eq!(up_pdf2["external_uri"], format!("blob:sha256/{pdf_v2_sha}"));

    // Verify `get_item` shows 3 active files (`notes.txt`, `tiny.png`, `scan-v2.pdf`) and NOT `scan-v1.pdf`
    let (_, up_item_got, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": up_item_id }))
        .await?;
    let active_names: Vec<&str> = up_item_got["files"]
        .as_array()
        .context("missing files array on up_item_got")?
        .iter()
        .filter_map(|f| f["filename"].as_str())
        .collect();
    assert_eq!(active_names.len(), 3);
    assert!(active_names.contains(&"notes.txt"));
    assert!(active_names.contains(&"tiny.png"));
    assert!(active_names.contains(&"scan-v2.pdf"));
    assert!(!active_names.contains(&"scan-v1.pdf"));

    // Confirm old file row was soft-archived (append-only) rather than hard-deleted
    let v1_archived: bool =
        sqlx::query_scalar("SELECT archived_at IS NOT NULL FROM vault.files WHERE id = $1")
            .bind(pdf_v1_uuid)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert!(
        v1_archived,
        "replaced file must be soft-archived in vault.files"
    );

    // Download replacement PDF via get_file + /f/{tok}/raw and confirm exact bytes
    let pdf_v2_dl = download_raw(env, &alice_jwt, pdf_v2_uuid).await?;
    assert_eq!(pdf_v2_dl.status(), StatusCode::OK);
    assert_eq!(pdf_v2_dl.bytes().await?.as_ref(), pdf_v2_bytes);

    // 11.3 `upload_file` rejection cases - ALL must leave zero new blobs on disk!
    let blobs_before_rejects = count_disk_blobs(&env.blob_dir);

    // Exceeds default max_direct_upload_bytes (1 MiB) -> INVALID_INPUT suggesting create_upload_link
    let oversized_text = "x".repeat(1_048_577);
    let (is_err, oversized_err, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": up_item_id,
                "filename": "too-big.txt",
                "content_text": oversized_text,
                "reason": "oversized direct upload must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(oversized_err["error"]["code"], "INVALID_INPUT");
    assert!(
        oversized_err["error"]["message"]
            .as_str()
            .context("missing error message on oversized upload_file")?
            .contains("create_upload_link"),
        "oversized upload_file error must suggest create_upload_link, got {oversized_err}"
    );

    // Missing replace_file_id -> NOT_FOUND
    let (is_err, missing_repl_err, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": up_item_id,
                "filename": "missing-repl.txt",
                "content_text": "unique-never-stored-missing-repl",
                "replace_file_id": Uuid::now_v7().to_string(),
                "reason": "missing replace_file_id must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(missing_repl_err["error"]["code"], "NOT_FOUND");

    // Read-only user (`bob`) -> WRITE_ACCESS_DENIED
    let (is_err, ro_up_err, _) = env
        .call_tool(
            &bob_jwt,
            "upload_file",
            json!({
                "item_id": up_item_id,
                "filename": "ro-blocked.txt",
                "content_text": "unique-never-stored-readonly-user",
                "reason": "read-only user cannot upload_file"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(ro_up_err["error"]["code"], "WRITE_ACCESS_DENIED");

    // Archived item (`priv_item_id`, archived in Flow 5) -> ITEM_ARCHIVED
    let (is_err, arch_up_err, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": priv_item_id,
                "filename": "archived-blocked.txt",
                "content_text": "unique-never-stored-archived-item",
                "reason": "archived item cannot accept upload_file"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(arch_up_err["error"]["code"], "ITEM_ARCHIVED");

    // Non-vault user (`kid`) on shared family item (`item_id`) -> VAULT_ACCESS_DENIED
    let (is_err, kid_up_err, _) = env
        .call_tool(
            &kid_jwt,
            "upload_file",
            json!({
                "item_id": item_id,
                "filename": "kid-blocked.txt",
                "content_text": "unique-never-stored-non-vault-user",
                "reason": "non-vault user cannot upload_file"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(kid_up_err["error"]["code"], "VAULT_ACCESS_DENIED");

    assert_eq!(
        count_disk_blobs(&env.blob_dir),
        blobs_before_rejects,
        "rejected upload_file calls must write zero orphan blobs to disk"
    );

    // 11.4 `PUT /u/{tok}/raw`: Origin CSRF rejection (token stays usable), streaming binary upload -> 201 Created,
    //      single-use replay, bit-for-bit download, and post-mint demotion -> 403 with zero orphan blobs!
    let (is_err, raw_ul_link, _) = env
        .call_tool(
            &alice_jwt,
            "create_upload_link",
            json!({
                "item_id": up_item_id,
                "description": "Default desc",
                "reason": "mint link for PUT /u/{tok}/raw"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "create_upload_link for raw PUT failed: {raw_ul_link}"
    );
    let raw_put_url = raw_ul_link["raw_upload_url"]
        .as_str()
        .context("missing raw_upload_url on raw_ul_link")?
        .to_string();
    assert_eq!(
        raw_put_url,
        format!(
            "{}/raw",
            raw_ul_link["upload_url"]
                .as_str()
                .context("missing upload_url on raw_ul_link")?
        )
    );

    let raw_pdf_bytes = b"%PDF-1.4\n%flow11-raw-put-streamed-binary-payload-9876543210\n%%EOF\n";

    // Any Origin header on PUT /u/{tok}/raw MUST be rejected with 403 AND leave token usable!
    let origin_put = env
        .http
        .put(&raw_put_url)
        .header(header::ORIGIN, "https://evil.example")
        .header("x-filename", "raw-scan.pdf")
        .header("x-description", "Should be rejected")
        .body(raw_pdf_bytes.as_slice())
        .send()
        .await?;
    assert_eq!(
        origin_put.status(),
        StatusCode::FORBIDDEN,
        "PUT /u/{{tok}}/raw with Origin header must return 403"
    );

    // Valid programmatic PUT /u/{tok}/raw (no Origin header) -> 201 Created JSON!
    let ok_raw_put = env
        .http
        .put(&raw_put_url)
        .header("x-filename", "raw-scan.pdf")
        .header("x-description", "CLI streamed PDF scan")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(raw_pdf_bytes.as_slice())
        .send()
        .await?;
    assert_eq!(ok_raw_put.status(), StatusCode::CREATED);
    assert_eq!(
        ok_raw_put
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on raw PUT")?,
        "no-store"
    );
    assert_eq!(
        ok_raw_put
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing X-Content-Type-Options on raw PUT")?,
        "nosniff"
    );
    let raw_put_json: Value = ok_raw_put.json().await?;
    assert_eq!(raw_put_json["item_id"], up_item_id);
    assert_eq!(raw_put_json["space"], env.alice_space);
    assert_eq!(raw_put_json["filename"], "raw-scan.pdf");
    assert_eq!(raw_put_json["description"], "CLI streamed PDF scan");
    assert_eq!(raw_put_json["mime_type"], "application/pdf");
    assert_eq!(raw_put_json["size_bytes"], raw_pdf_bytes.len() as u64);
    let raw_put_sha = raw_put_json["checksum"]
        .as_str()
        .context("missing checksum on raw_put_json")?;
    assert_eq!(raw_put_sha.len(), 64);
    assert_eq!(
        raw_put_json["external_uri"],
        format!("blob:sha256/{raw_put_sha}")
    );
    let raw_put_file_uuid = Uuid::parse_str(
        raw_put_json["file_id"]
            .as_str()
            .context("missing file_id on raw_put_json")?,
    )?;

    // Single-use replay of consumed PUT /u/{tok}/raw -> 410/404/409
    let replay_raw_put = env
        .http
        .put(&raw_put_url)
        .header("x-filename", "raw-scan.pdf")
        .body(raw_pdf_bytes.as_slice())
        .send()
        .await?;
    assert!(
        matches!(
            replay_raw_put.status(),
            StatusCode::GONE | StatusCode::NOT_FOUND | StatusCode::CONFLICT
        ),
        "replaying consumed PUT /u/{{tok}}/raw must fail, got {}",
        replay_raw_put.status()
    );

    // Download via /f/{tok}/raw and confirm bit-for-bit match
    let raw_put_dl = download_raw(env, &alice_jwt, raw_put_file_uuid).await?;
    assert_eq!(raw_put_dl.status(), StatusCode::OK);
    assert_eq!(raw_put_dl.bytes().await?.as_ref(), raw_pdf_bytes);

    // Post-mint demotion on PUT /u/{tok}/raw: promote bob -> write, mint link, demote bob -> read,
    // verify PUT /u/{tok}/raw returns 403 AND writes zero orphan blobs!
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": up_item_id,
                "action": "set_member_role",
                "member": env.bob_role,
                "role": "write",
                "reason": "grant bob write to mint raw upload link"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, bob_raw_link, _) = env
        .call_tool(
            &bob_jwt,
            "create_upload_link",
            json!({
                "item_id": up_item_id,
                "reason": "bob mints link before demotion"
            }),
        )
        .await?;
    assert!(!is_err, "bob create_upload_link failed: {bob_raw_link}");
    let bob_raw_put_url = bob_raw_link["raw_upload_url"]
        .as_str()
        .context("missing raw_upload_url on bob_raw_link")?
        .to_string();

    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": up_item_id,
                "action": "set_member_role",
                "member": env.bob_role,
                "role": "read",
                "reason": "demote bob to read before PUT /u/{tok}/raw"
            }),
        )
        .await?;
    assert!(!is_err);

    let blobs_before_demoted_raw = count_disk_blobs(&env.blob_dir);
    let demoted_raw_put = env
        .http
        .put(&bob_raw_put_url)
        .header("x-filename", "demoted-raw.pdf")
        .body(b"%PDF-1.4\n%unique-demoted-raw-put-must-never-hit-disk\n%%EOF\n".as_slice())
        .send()
        .await?;
    assert_eq!(
        demoted_raw_put.status(),
        StatusCode::FORBIDDEN,
        "demoted read-only user must get 403 on PUT /u/{{tok}}/raw"
    );
    assert_eq!(
        count_disk_blobs(&env.blob_dir),
        blobs_before_demoted_raw,
        "demoted PUT /u/{{tok}}/raw must write zero orphan blobs"
    );

    // =========================================================================
    // Flow 12: Native Typed Item Links (`context.item_links` + `manage_item_links`)
    // =========================================================================

    // Create shared dossier, exhibit, an archived superseded doc, and private docs for Alice & Bob
    let (is_err, dossier_res, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": "family",
                "title": "I-485 Dossier",
                "body": "Green card filing packet.",
                "tags": ["immigration"],
                "external_key": "e2e-dossier-i485",
                "reason": "create dossier for item_links test"
            }),
        )
        .await?;
    assert!(!is_err, "create dossier failed: {dossier_res}");
    let dossier_id = dossier_res["id"]
        .as_str()
        .context("missing id on dossier_res")?
        .to_string();

    let (is_err, exhibit_res, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": "family",
                "title": "Joint Lease 2026",
                "body": "Bona fide marriage evidence.",
                "tags": ["housing"],
                "external_key": "e2e-exhibit-lease",
                "reason": "create exhibit for item_links test"
            }),
        )
        .await?;
    assert!(!is_err, "create exhibit failed: {exhibit_res}");
    let exhibit_id = exhibit_res["id"]
        .as_str()
        .context("missing id on exhibit_res")?
        .to_string();

    let (is_err, old_doc_res, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": "family",
                "title": "Old Lease 2024",
                "body": "Superseded lease.",
                "tags": ["housing"],
                "reason": "create superseded doc"
            }),
        )
        .await?;
    assert!(!is_err);
    let old_doc_id = old_doc_res["id"]
        .as_str()
        .context("missing id on old_doc_res")?
        .to_string();
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "id": old_doc_id,
                "expected_version": 1,
                "reason": "archive superseded lease"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, alice_priv_link_res, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "title": "Alice Private Immigration Notes",
                "body": "Strictly private notes.",
                "tags": ["private"],
                "reason": "create private doc for two-sided RLS link check"
            }),
        )
        .await?;
    assert!(!is_err);
    let alice_priv_link_id = alice_priv_link_res["id"]
        .as_str()
        .context("missing id on alice_priv_link_res")?
        .to_string();
    let alice_priv_link_uuid = Uuid::parse_str(&alice_priv_link_id)?;

    let (is_err, ro_target_res, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "title": "Read-Only Reference Doc",
                "body": "Shared read-only with Bob.",
                "tags": ["reference"],
                "reason": "create read-only target for item_links test"
            }),
        )
        .await?;
    assert!(!is_err);
    let ro_target_id = ro_target_res["id"]
        .as_str()
        .context("missing id on ro_target_res")?
        .to_string();
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": ro_target_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "reason": "share read-only with bob"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, bob_priv_link_res, _) = env
        .call_tool(
            &bob_jwt,
            "save_item",
            json!({
                "title": "Bob Checklist",
                "body": "Bob private checklist referencing read-only doc.",
                "tags": ["checklist"],
                "reason": "create bob writable doc"
            }),
        )
        .await?;
    assert!(!is_err);
    let bob_priv_link_id = bob_priv_link_res["id"]
        .as_str()
        .context("missing id on bob_priv_link_res")?
        .to_string();

    // 12.1 Unlinked item omits `links` key completely on get_item
    let (is_err, unlinked_got, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": dossier_id }))
        .await?;
    assert!(!is_err);
    assert!(
        unlinked_got.get("links").is_none(),
        "unlinked item must omit `links` key completely, got {unlinked_got}"
    );

    // 12.2 Canonical relations, idempotent upsert (`changed: false` no-op, `changed: true` note update),
    //      and bidirectional outgoing/incoming including `archived: true` target
    let (is_err, link1, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "evidence_for",
                "note": "Exhibit A",
                "reason": "link lease as dossier evidence"
            }),
        )
        .await?;
    assert!(!is_err, "link evidence_for failed: {link1}");
    assert_eq!(link1["action"], "link");
    assert_eq!(link1["relation"], "evidence_for");
    assert_eq!(link1["note"], "Exhibit A");
    assert_eq!(link1["changed"], true);

    // Idempotent no-op upsert -> changed: false
    let (is_err, link1_noop, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "evidence_for",
                "note": "Exhibit A",
                "reason": "idempotent replay"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(link1_noop["changed"], false);

    // Note update upsert -> changed: true
    let (is_err, link1_upd, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "evidence_for",
                "note": "Exhibit A (certified copy)",
                "reason": "clarify exhibit note"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(link1_upd["changed"], true);
    assert_eq!(link1_upd["note"], "Exhibit A (certified copy)");

    // Add `part_of`, `supersedes` (to archived target), and reverse `related_to`
    let (is_err, link_part, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "part_of",
                "reason": "part of dossier"
            }),
        )
        .await?;
    assert!(!is_err, "link part_of failed: {link_part}");
    assert_eq!(link_part["changed"], true);

    let (is_err, link_sup, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": old_doc_id,
                "relation": "supersedes",
                "note": "Renewed for 2026",
                "reason": "link renewed lease to archived old lease"
            }),
        )
        .await?;
    assert!(!is_err, "link supersedes failed: {link_sup}");
    assert_eq!(link_sup["changed"], true);

    let (is_err, link_rel, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": dossier_id,
                "to_id": exhibit_id,
                "relation": "related_to",
                "reason": "cross-reference exhibit"
            }),
        )
        .await?;
    assert!(!is_err, "link related_to failed: {link_rel}");
    assert_eq!(link_rel["changed"], true);

    // Bidirectional get_item checks
    let (is_err, exhibit_got, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": exhibit_id }))
        .await?;
    assert!(!is_err);
    let ex_out = exhibit_got["links"]["outgoing"]
        .as_array()
        .context("missing outgoing links on exhibit_got")?;
    let ex_in = exhibit_got["links"]["incoming"]
        .as_array()
        .context("missing incoming links on exhibit_got")?;
    assert_eq!(ex_out.len(), 3);
    assert!(ex_out.iter().any(|l| l["item_id"] == dossier_id
        && l["relation"] == "evidence_for"
        && l["note"] == "Exhibit A (certified copy)"
        && l["archived"] == false));
    assert!(
        ex_out
            .iter()
            .any(|l| l["item_id"] == dossier_id && l["relation"] == "part_of")
    );
    assert!(ex_out.iter().any(|l| l["item_id"] == old_doc_id
        && l["relation"] == "supersedes"
        && l["archived"] == true));
    assert_eq!(ex_in.len(), 1);
    assert_eq!(ex_in[0]["item_id"], dossier_id);
    assert_eq!(ex_in[0]["relation"], "related_to");

    // 12.3 Two-sided privacy-safe RLS: Alice links private <-> shared `dossier_id`;
    //      Bob sees ZERO private links on get_item AND ZERO private entries in context.audit_log!
    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": alice_priv_link_id,
                "to_id": dossier_id,
                "relation": "related_to",
                "note": "PRIVATE-ALICE-NOTE-OUT",
                "reason": "private to shared link"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, _, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": dossier_id,
                "to_id": alice_priv_link_id,
                "relation": "evidence_for",
                "note": "PRIVATE-ALICE-NOTE-IN",
                "reason": "shared to private link"
            }),
        )
        .await?;
    assert!(!is_err);

    // Alice sees both private links on dossier_id
    let (_, alice_dossier_got, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": dossier_id }))
        .await?;
    assert!(
        alice_dossier_got["links"]["outgoing"]
            .as_array()
            .context("missing outgoing links on alice_dossier_got")?
            .iter()
            .any(|l| l["item_id"] == alice_priv_link_id)
    );
    assert!(
        alice_dossier_got["links"]["incoming"]
            .as_array()
            .context("missing incoming links on alice_dossier_got")?
            .iter()
            .any(|l| l["item_id"] == alice_priv_link_id)
    );

    // Bob sees ZERO private links or notes on dossier_id
    let (is_err, bob_dossier_got, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": dossier_id }))
        .await?;
    assert!(!is_err);
    let bob_dossier_dump = bob_dossier_got.to_string();
    assert!(!bob_dossier_dump.contains(&alice_priv_link_id));
    assert!(!bob_dossier_dump.contains("PRIVATE-ALICE-NOTE"));

    // Verify context.audit_log hides private link entries from Bob while showing them to Alice
    Box::pin(verify_private_link_audit_visibility(
        &env.ephemeral_admin_pool,
        env.bob_id,
        env.alice_id,
        alice_priv_link_uuid,
    ))
    .await?;

    // 12.4 Read-only enforcement, validation, and unlink
    // Read-only bob on from_id -> WRITE_ACCESS_DENIED
    let (is_err, bob_ro_from_err, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": ro_target_id,
                "to_id": dossier_id,
                "relation": "related_to",
                "reason": "readonly from_id must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_ro_from_err["error"]["code"], "WRITE_ACCESS_DENIED");

    // Bob CAN link his own writable from_id -> read-only to_id!
    let (is_err, bob_to_ro_ok, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": bob_priv_link_id,
                "to_id": ro_target_id,
                "relation": "related_to",
                "note": "Reference link from writable doc",
                "reason": "link writable doc to read-only target"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "linking writable from_id -> read-only to_id must succeed: {bob_to_ro_ok}"
    );
    assert_eq!(bob_to_ro_ok["changed"], true);

    // Linking to inaccessible to_id -> NOT_FOUND
    let (is_err, bob_inacc_to_err, _) = env
        .call_tool(
            &bob_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": bob_priv_link_id,
                "to_id": alice_priv_link_id,
                "relation": "related_to",
                "reason": "inaccessible to_id must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_inacc_to_err["error"]["code"], "NOT_FOUND");

    // Self-link -> INVALID_INPUT
    let (is_err, self_link_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "link",
                "from_id": dossier_id,
                "to_id": dossier_id,
                "relation": "related_to",
                "reason": "self-link must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(self_link_err["error"]["code"], "INVALID_INPUT");

    // `note` on `unlink` -> INVALID_INPUT
    let (is_err, unlink_note_err, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "unlink",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "part_of",
                "note": "not allowed on unlink",
                "reason": "note on unlink must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(unlink_note_err["error"]["code"], "INVALID_INPUT");

    // Valid `unlink` succeeds and second `unlink` returns NOT_FOUND
    let (is_err, unlinked_ok, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "unlink",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "part_of",
                "reason": "remove part_of link"
            }),
        )
        .await?;
    assert!(!is_err, "unlink part_of failed: {unlinked_ok}");
    assert_eq!(unlinked_ok["action"], "unlink");
    assert_eq!(unlinked_ok["changed"], true);

    let (is_err, unlinked_again, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_links",
            json!({
                "action": "unlink",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "part_of",
                "reason": "second unlink must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(unlinked_again["error"]["code"], "NOT_FOUND");

    // =========================================================================
    // Flow 13: On-Demand Email MCP (`search_emails`, `get_email`, `import_email`, `sync_mode = "manual"`)
    // =========================================================================
    Box::pin(run_flow_13_on_demand_email(
        env,
        &alice_jwt,
        &bob_jwt,
        &dossier_id,
        &exhibit_id,
    ))
    .await?;

    // =========================================================================
    // Flow 14: Web Content Archive/Restore/Bulk-Archive + MCP Bulk Archive & Restore
    // =========================================================================
    Box::pin(run_flow_14_archive_restore(
        env, &alice_jwt, &bob_jwt, &kid_jwt,
    ))
    .await?;

    // =========================================================================
    // Flow 15: Circles & Document Access Web Console API + MCP `manage_circle(list)`
    // =========================================================================
    Box::pin(run_flow_15_circles_and_access_ui(
        env, &alice_jwt, &bob_jwt, &kid_jwt,
    ))
    .await?;

    // =========================================================================
    // Instant <1ms Kill-Switches:
    //   1) UPDATE context.users SET enabled = FALSE (blocks Bearer middleware with 401 immediately)
    // =========================================================================
    sqlx::query("UPDATE context.users SET enabled = FALSE WHERE username = $1")
        .bind(&env.bob_role)
        .execute(&env.ephemeral_admin_pool)
        .await?;

    let bob_disabled_resp = env
        .http
        .post(format!("{}/mcp", env.base_url))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": "orient", "arguments": {} }
        }))
        .send()
        .await?;
    assert_eq!(
        bob_disabled_resp.status(),
        StatusCode::UNAUTHORIZED,
        "valid 15m JWT must be rejected with 401 immediately after disabling user in context.users"
    );

    Ok(())
}

async fn seed_flow5_inline_files(
    pool: &PgPool,
    alice_id: UserId,
    priv_item_uuid: Uuid,
    inline_pdf_bytes: &[u8],
    inline_html_bytes: &[u8],
    inline_svg_bytes: &[u8],
) -> Result<(Uuid, Uuid, Uuid, Uuid)> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', 'lifecontext_vault', true),
           pg_catalog.set_config('lifecontext.user_id', $1, true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
    )
    .bind(alice_id.to_string())
    .execute(&mut *tx)
    .await?;

    let pdf_id: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
         VALUES ($1, 'legacy.pdf', 'Inline PDF', 'application/pdf', $2) RETURNING id",
    )
    .bind(priv_item_uuid)
    .bind(inline_pdf_bytes)
    .fetch_one(&mut *tx)
    .await?;

    let html_id: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
         VALUES ($1, 'xss.html', 'Inline HTML', 'text/html', $2) RETURNING id",
    )
    .bind(priv_item_uuid)
    .bind(inline_html_bytes)
    .fetch_one(&mut *tx)
    .await?;

    let svg_id: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
         VALUES ($1, 'xss.svg', 'Inline SVG', 'image/svg+xml', $2) RETURNING id",
    )
    .bind(priv_item_uuid)
    .bind(inline_svg_bytes)
    .fetch_one(&mut *tx)
    .await?;

    let png_id: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
         VALUES ($1, 'tiny.png', 'Tiny PNG', 'image/png', $2) RETURNING id",
    )
    .bind(priv_item_uuid)
    .bind(TINY_PNG)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok((pdf_id, html_id, svg_id, png_id))
}

async fn verify_private_link_audit_visibility(
    pool: &PgPool,
    bob_id: UserId,
    alice_id: UserId,
    alice_priv_link_uuid: Uuid,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', 'lifecontext_vault', true),
           pg_catalog.set_config('lifecontext.user_id', $1, true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
    )
    .bind(bob_id.to_string())
    .execute(&mut *tx)
    .await?;
    let bob_priv_audit_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log
         WHERE table_name = 'context.item_links'
           AND (item_id = $1
                OR (new_data->>'to_id')::uuid = $1
                OR (old_data->>'to_id')::uuid = $1)",
    )
    .bind(alice_priv_link_uuid)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(
        bob_priv_audit_cnt, 0,
        "Bob must see 0 audit_log rows for links touching Alice's private item"
    );
    tx.rollback().await?;

    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', 'lifecontext_vault', true),
           pg_catalog.set_config('lifecontext.user_id', $1, true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
    )
    .bind(alice_id.to_string())
    .execute(&mut *tx)
    .await?;
    let alice_priv_audit_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.audit_log
         WHERE table_name = 'context.item_links'
           AND (item_id = $1
                OR (new_data->>'to_id')::uuid = $1
                OR (old_data->>'to_id')::uuid = $1)",
    )
    .bind(alice_priv_link_uuid)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(
        alice_priv_audit_cnt, 2,
        "Alice must see both audit_log rows for her private item links"
    );
    tx.rollback().await?;
    Ok(())
}

#[tokio::test]
async fn e2e_sql_users_cli_and_tokens_valid_after() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED e2e_sql_users_cli: set LIFECONTEXT_TEST_ADMIN_URL to run live PostgreSQL 18 tests."
        );
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        return Ok(());
    }

    let env = E2eEnv::setup(&admin_url).await?;
    let alice_jwt = env.oauth.mint_access_token(
        env.alice_id,
        "rauthy-sub-alice",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let bob_jwt = env.oauth.mint_access_token(
        env.bob_id,
        "rauthy-sub-bob",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let kid_jwt = env.oauth.mint_access_token(
        env.kid_id,
        "rauthy-sub-kid",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let outcome = AssertUnwindSafe(Box::pin(run_flow_16_sql_users_and_cli(
        &env, &alice_jwt, &bob_jwt, &kid_jwt,
    )))
    .catch_unwind()
    .await;
    env.teardown().await;
    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

async fn run_flow_16_sql_users_and_cli(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
    let context_pool = lifecontext::connect(&env.context_url).await?;
    let proxy_pool = lifecontext::connect(&env.proxy_url).await?;

    // 1. Offline owner CLI helpers MUST reject `lifecontext_mcp` proxy connections.
    assert!(
        lifecontext::list_users(&proxy_pool).await.is_err(),
        "users CLI must refuse to run as lifecontext_mcp"
    );
    assert!(
        lifecontext::revoke_user_sessions(&proxy_pool, Some(&env.bob_role))
            .await
            .is_err(),
        "revoke_user_sessions owner helper must refuse lifecontext_mcp"
    );
    proxy_pool.close().await;

    // 2. `users list` returns the 3 seeded users with identity counts.
    let listed = lifecontext::list_users(&context_pool).await?;
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|u| u.identity_count == 1));

    // 3. `bootstrap` refuses when an enabled admin (`alice`) already exists.
    let boot_err = lifecontext::bootstrap_admin(
        &context_pool,
        &lifecontext::BootstrapArgs {
            database_url: None,
            username: "second_admin".to_string(),
            display_name: "Second".to_string(),
            vault: true,
            ttl_minutes: 15,
            public_base_url: Some("https://ctx.example.com".to_string()),
            force_invite: false,
        },
    )
    .await;
    assert!(
        boot_err.is_err(),
        "bootstrap_admin must refuse when an enabled admin already exists"
    );

    // 4. Last-admin protection in CLI `users update` and `users disable`.
    assert!(
        lifecontext::update_user(
            &context_pool,
            &lifecontext::UsersUpdateArgs {
                username: env.alice_role.clone(),
                rename: None,
                display_name: None,
                vault: None,
                admin: Some(false),
            },
        )
        .await
        .is_err(),
        "cannot demote the last enabled admin via CLI"
    );
    assert!(
        lifecontext::disable_user(&context_pool, &env.alice_role)
            .await
            .is_err(),
        "cannot disable the last enabled admin via CLI"
    );

    // 5. `users add` + `users invite` + `mcp.redeem_invite` + `bind_legacy_issuer`.
    let guest_user = format!("guest_{}", &Uuid::now_v7().simple().to_string()[24..]);
    lifecontext::add_user(
        &context_pool,
        &lifecontext::UsersAddArgs {
            username: guest_user.clone(),
            display_name: "Guest User".to_string(),
            vault: false,
            admin: false,
            oidc_issuer: None,
            oidc_sub: None,
        },
    )
    .await?;

    let inv = lifecontext::create_user_invite(
        &context_pool,
        &lifecontext::UsersInviteArgs {
            username: guest_user.clone(),
            circles: vec!["family".to_string()],
            ttl_hours: 24,
            public_base_url: Some("https://ctx.example.com".to_string()),
        },
    )
    .await?;
    assert!(
        inv.invite_url
            .starts_with("https://ctx.example.com/invite/"),
        "unexpected invite URL format: {}",
        inv.invite_url
    );

    let inv_hash = hash_token(&inv.token);
    let redeemed: (Uuid, String, String, bool, bool) = sqlx::query_as(
        "SELECT user_id, username, display_name, can_access_vault, is_admin
         FROM mcp.redeem_invite($1, $2, 'rauthy-sub-guest', 'guest@example.com')",
    )
    .bind(inv_hash.as_slice())
    .bind(TEST_OIDC_ISSUER)
    .fetch_one(env.pools.main_pool())
    .await?;
    let guest_user_id = UserId::from_non_nil(redeemed.0)?;
    assert_eq!(guest_user_id, inv.user_id);
    assert_eq!(redeemed.1, guest_user);
    assert_eq!(redeemed.2, "Guest User");
    assert!(!redeemed.3);
    assert!(!redeemed.4);

    // Re-redeeming the same single-use invite must fail.
    assert!(
        sqlx::query("SELECT * FROM mcp.redeem_invite($1, $2, 'rauthy-sub-guest-2', '')")
            .bind(inv_hash.as_slice())
            .bind(TEST_OIDC_ISSUER)
            .fetch_one(env.pools.main_pool())
            .await
            .is_err(),
        "redeemed invite must not be reusable"
    );

    // Verify `bind_legacy_issuer` atomically rebinds `'__legacy__'` rows and becomes a no-op.
    sqlx::query(
        "INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
         VALUES ('__legacy__', 'legacy-sub-guest', $1, '')",
    )
    .bind(guest_user_id.as_uuid())
    .execute(&context_pool)
    .await?;
    let rebound_first = env.pools.bind_legacy_issuer(TEST_OIDC_ISSUER).await?;
    assert_eq!(rebound_first, 1);
    let rebound_second = env.pools.bind_legacy_issuer(TEST_OIDC_ISSUER).await?;
    assert_eq!(rebound_second, 0);

    // 6. Dynamic vault capability isolation (`lifecontext_user` vs `lifecontext_vault`) via CLI `users update`.
    // Kid starts with `can_access_vault = false` -> `orient` reports `can_access_vault = false`.
    let (is_err, kid_orient_before, _) = env.call_tool(kid_jwt, "orient", json!({})).await?;
    assert!(!is_err);
    assert_eq!(kid_orient_before["can_access_vault"], false);

    // Grant vault dynamically (zero DDL!), verify `orient` immediately reports `can_access_vault = true`.
    lifecontext::update_user(
        &context_pool,
        &lifecontext::UsersUpdateArgs {
            username: env.kid_role.clone(),
            rename: None,
            display_name: None,
            vault: Some(true),
            admin: None,
        },
    )
    .await?;
    let (is_err, kid_orient_vault, _) = env.call_tool(kid_jwt, "orient", json!({})).await?;
    assert!(!is_err);
    assert_eq!(kid_orient_vault["can_access_vault"], true);

    // Revoke vault dynamically, verify `orient` immediately returns `can_access_vault = false`.
    lifecontext::update_user(
        &context_pool,
        &lifecontext::UsersUpdateArgs {
            username: env.kid_role.clone(),
            rename: None,
            display_name: None,
            vault: Some(false),
            admin: None,
        },
    )
    .await?;
    let (is_err, kid_orient_after, _) = env.call_tool(kid_jwt, "orient", json!({})).await?;
    assert!(!is_err);
    assert_eq!(kid_orient_after["can_access_vault"], false);

    // 7. `tokens_valid_after` persistent session invalidation via `revoke_user_sessions`.
    let bob_web_tok = env
        .oauth
        .mint_web_session_token(env.bob_id, "rauthy-sub-bob")?;
    let bob_cookie = format!("lc_session={bob_web_tok}");

    let me_before: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me_before["authenticated"], true);

    let bob_rt = "e2e-flow16-bob-refresh-token-value-1234567890";
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-bob', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days')",
    )
    .bind(hash_token(bob_rt).as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.bob_id.as_uuid())
    .execute(&context_pool)
    .await?;

    let rev = lifecontext::revoke_user_sessions(&context_pool, Some(&env.bob_role)).await?;
    assert_eq!(rev.users_updated, 1);
    assert!(rev.refresh_tokens_revoked >= 1);

    // Existing Bearer JWT for Bob must be rejected immediately with 401.
    let bob_mcp_after = env
        .http
        .post(format!("{}/mcp", env.base_url))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1601,
            "method": "tools/call",
            "params": { "name": "orient", "arguments": {} }
        }))
        .send()
        .await?;
    assert_eq!(
        bob_mcp_after.status(),
        StatusCode::UNAUTHORIZED,
        "existing Bearer JWT must be invalidated immediately by tokens_valid_after"
    );

    // Existing Web Console cookie for Bob must be rejected immediately.
    let me_after: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        me_after["authenticated"], false,
        "existing web session cookie must be invalidated immediately by tokens_valid_after"
    );

    // Existing refresh token for Bob must fail with invalid_grant.
    let rt_after = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", bob_rt),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(rt_after.status(), StatusCode::BAD_REQUEST);

    // Same-second re-revocation MUST invalidate a fresh token minted with `clamped_iat`!
    let bob_cutoff_1 = env
        .pools
        .lookup_user_by_username(&env.bob_role)
        .await?
        .and_then(|u| u.tokens_valid_after);
    let (bob_web_tok_2, _) = env.oauth.mint_web_session_token_with_cutoff(
        env.bob_id,
        TEST_OIDC_ISSUER,
        "rauthy-sub-bob",
        bob_cutoff_1,
    )?;
    let bob_cookie_2 = format!("lc_session={bob_web_tok_2}");
    let me_relogged: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &bob_cookie_2)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        me_relogged["authenticated"], true,
        "clamped_iat session minted after revoke #1 must be accepted"
    );

    let _ = lifecontext::revoke_user_sessions(&context_pool, Some(&env.bob_role)).await?;
    let me_after_second_revoke: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &bob_cookie_2)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        me_after_second_revoke["authenticated"], false,
        "same-second re-revocation must invalidate clamped_iat session token"
    );

    // Alice's sessions remain unaffected!
    let (is_err, alice_orient, _) = env.call_tool(alice_jwt, "orient", json!({})).await?;
    assert!(!is_err);
    assert_eq!(alice_orient["db_user"], env.alice_role);

    // Disable & re-enable guest user cleanly.
    let _ = lifecontext::disable_user(&context_pool, &guest_user).await?;
    assert!(!env.pools.is_user_enabled(&guest_user).await?);
    lifecontext::enable_user(&context_pool, &guest_user).await?;
    assert!(env.pools.is_user_enabled(&guest_user).await?);

    context_pool.close().await;
    Ok(())
}

async fn run_flow_13_on_demand_email(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    dossier_id: &str,
    exhibit_id: &str,
) -> Result<()> {
    // Mint a fresh web session for Alice (Flow 9 logged out the earlier browser session)
    let alice_web_tok2 = env
        .oauth
        .mint_web_session_token(env.alice_id, "rauthy-sub-alice")?;
    let alice_session_cookie2 = format!("lc_session={alice_web_tok2}");
    let alice_me2: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_session_cookie2)
        .send()
        .await?
        .json()
        .await?;
    let alice_csrf2 = alice_me2["csrf_token"]
        .as_str()
        .context("missing csrf_token on alice_me2")?
        .to_string();

    // Create source omitting `sync_mode` -> defaults to `"manual"` (zero automatic background sync!)
    let manual_create_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/sources",
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({
                "name": "Alice On-Demand Gmail",
                "host": "imap.gmail.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "super-secret-app-pw",
                "folders": ["INBOX"],
                "default_tags": ["email", "immigration"],
                "sender_rules_text": "",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 25,
                "poll_interval_secs": 300,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(manual_create_resp.status(), StatusCode::CREATED);
    let manual_created: Value = manual_create_resp.json().await?;
    assert_eq!(manual_created["source"]["sync_mode"], "manual");
    let manual_source_id = manual_created["source"]["id"]
        .as_str()
        .context("missing source id on manual_created")?
        .to_string();

    // Confirm background scheduler `list_due_sources` skips `manual` sources completely!
    let due_sources = list_due_sources(env.pools.main_pool()).await?;
    assert!(
        due_sources.is_empty(),
        "list_due_sources must skip sync_mode = 'manual' sources, got {due_sources:?}"
    );

    // `orient` reports `sync_mode: "manual"`, `imported_count: 0`
    let (is_err, ls_before, _) = env.call_tool(alice_jwt, "orient", json!({})).await?;
    assert!(!is_err, "orient failed: {ls_before}");
    let manual_src_summary = ls_before["sources"]
        .as_array()
        .context("missing sources array in ls_before")?
        .iter()
        .find(|s| s["id"] == manual_source_id)
        .context("manual source must appear in orient.sources")?;
    assert_eq!(manual_src_summary["sync_mode"], "manual");
    assert_eq!(manual_src_summary["imported_count"], 0);

    let items_before_search: i64 = sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.items")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;

    // 13.1 `search_sources` returns matching header with `import_status: "new"` and ZERO DB writes!
    let (is_err, searched, _) = env
        .call_tool(
            alice_jwt,
            "search_sources",
            json!({
                "source_id": manual_source_id,
                "query": "I-485"
            }),
        )
        .await?;
    assert!(!is_err, "search_sources failed: {searched}");
    assert_eq!(searched["folder"], "INBOX");
    assert_eq!(searched["uidvalidity"], 9001);
    assert_eq!(searched["total_matches"], 1);
    assert_eq!(searched["returned"], 1);
    let hit0 = &searched["items"][0];
    assert_eq!(hit0["source_id"], manual_source_id);
    assert_eq!(hit0["kind"], "imap");
    assert_eq!(hit0["folder"], "INBOX");
    assert_eq!(hit0["uidvalidity"], 9001);
    assert_eq!(hit0["uid"], 202);
    assert_eq!(hit0["subject"], "I-485 Receipt Notice");
    assert_eq!(hit0["has_attachments"], true);
    assert_eq!(hit0["import_status"], "new");
    assert!(hit0.get("existing_item_id").is_none());
    let imap_ext_key = hit0["external_key"]
        .as_str()
        .context("IMAP search hit must carry external_key")?
        .to_string();
    assert_eq!(searched["sources"][0]["source_id"], manual_source_id);
    assert_eq!(searched["sources"][0]["hit_count"], 1);
    assert_eq!(searched["sources"][0]["new_count"], 1);

    // 13.1b `manage_source(dismiss / undismiss)` on IMAP email + cross-user NOT_FOUND!
    let (is_err, bob_dis_err, _) = env
        .call_tool(
            bob_jwt,
            "manage_source",
            json!({
                "action": "dismiss",
                "source_id": manual_source_id,
                "external_key": imap_ext_key
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_dis_err["error"]["code"], "NOT_FOUND");

    let (is_err, dis_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "dismiss",
                "source_id": manual_source_id,
                "external_key": imap_ext_key
            }),
        )
        .await?;
    assert!(!is_err, "manage_source(dismiss) failed: {dis_res}");
    assert_eq!(dis_res["action"], "dismiss");
    assert_eq!(dis_res["import_status"], "dismissed");

    let (is_err, undis_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "undismiss",
                "source_id": manual_source_id,
                "external_key": imap_ext_key
            }),
        )
        .await?;
    assert!(!is_err, "manage_source(undismiss) failed: {undis_res}");
    assert_eq!(undis_res["action"], "undismiss");
    assert_eq!(undis_res["import_status"], "new");

    // 13.2 `get_source_item` reads full body + attachment summary (`import_status: "new"`) with ZERO DB writes!
    let (is_err, got_email, _) = env
        .call_tool(
            alice_jwt,
            "get_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001
            }),
        )
        .await?;
    assert!(!is_err, "get_source_item failed: {got_email}");
    assert_eq!(got_email["kind"], "imap");
    assert_eq!(got_email["uid"], 202);
    assert_eq!(got_email["uidvalidity"], 9001);
    assert_eq!(got_email["subject"], "I-485 Receipt Notice");
    assert_eq!(got_email["import_status"], "new");
    assert!(got_email.get("existing_item_id").is_none());
    assert!(
        got_email["body"]
            .as_str()
            .context("missing body in get_source_item response")?
            .contains("Form I-485 receipt notice")
    );
    let email_atts = got_email["attachments"]
        .as_array()
        .context("missing attachments array in get_source_item response")?;
    assert_eq!(email_atts.len(), 1);
    assert_eq!(email_atts[0]["filename"], "receipt-i485.pdf");
    assert_eq!(email_atts[0]["mime_type"], "application/pdf");
    assert_eq!(email_atts[0]["importable"], true);

    // Confirm search_sources + get_source_item performed ZERO context.items writes!
    let items_after_preview: i64 = sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.items")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(
        items_after_preview, items_before_search,
        "search_sources and get_source_item must be strictly read-only"
    );

    // 13.3 `import_source_item` imports email + PDF attachment + links `evidence_for` -> `dossier_id`
    let (is_err, imp1, _) = env
        .call_tool(
            alice_jwt,
            "import_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "tags": ["uscis"],
                "link_to_id": dossier_id,
                "link_relation": "evidence_for",
                "link_note": "USCIS I-485 receipt",
                "reason": "import USCIS receipt notice for I-485 dossier"
            }),
        )
        .await?;
    assert!(!is_err, "import_source_item failed: {imp1}");
    assert_eq!(imp1["kind"], "imap");
    assert_eq!(imp1["outcome"], "created");
    assert_eq!(imp1["space"], env.alice_space);
    assert_eq!(imp1["attachments_saved"], 1);
    assert_eq!(imp1["link_added"], true);
    let imported_email_item_id = imp1["item_id"]
        .as_str()
        .context("missing item_id in import_source_item response")?
        .to_string();

    // Verify get_item shows PDF attachment + outgoing `evidence_for` link to dossier_id
    let (is_err, imp_got, _) = env
        .call_tool(
            alice_jwt,
            "get_item",
            json!({ "id": imported_email_item_id }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(
        imp_got["files"]
            .as_array()
            .context("missing files array on imp_got")?
            .len(),
        1
    );
    assert_eq!(imp_got["files"][0]["filename"], "receipt-i485.pdf");
    let imp_out_links = imp_got["links"]["outgoing"]
        .as_array()
        .context("missing outgoing links on imp_got")?;
    assert_eq!(imp_out_links.len(), 1);
    assert_eq!(imp_out_links[0]["item_id"], dossier_id);
    assert_eq!(imp_out_links[0]["relation"], "evidence_for");
    assert_eq!(imp_out_links[0]["note"], "USCIS I-485 receipt");

    // Verify orient.sources now shows imported_count: 1
    let (is_err, ls_after, _) = env.call_tool(alice_jwt, "orient", json!({})).await?;
    assert!(!is_err);
    let src_after = ls_after["sources"]
        .as_array()
        .context("missing sources array in ls_after")?
        .iter()
        .find(|s| s["id"] == manual_source_id)
        .context("manual source missing from ls_after")?;
    assert_eq!(src_after["imported_count"], 1);

    // 13.3b `import_source_item(thread_messages: [...])` imports a multi-message IMAP thread as one item!
    let (is_err, imp_thread, _) = env
        .call_tool(
            alice_jwt,
            "import_source_item",
            json!({
                "source_id": manual_source_id,
                "thread_messages": [
                    { "folder": "INBOX", "uid": 202, "uidvalidity": 9001 },
                    { "folder": "INBOX", "uid": 203, "uidvalidity": 9001 }
                ],
                "tags": ["thread-test"],
                "reason": "import I-485 email thread"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "import_source_item(thread_messages) failed: {imp_thread}"
    );
    assert_eq!(imp_thread["kind"], "imap");
    assert_eq!(imp_thread["outcome"], "created");
    assert_eq!(imp_thread["messages_imported"], 2);
    assert!(
        imp_thread["external_key"]
            .as_str()
            .unwrap_or_default()
            .starts_with("thread:")
    );

    // 13.4 Idempotent re-import: search_sources reports `imported` + existing_item_id;
    //      calling import_source_item again with a second link returns `existing`, attachments_saved: 0, link_added: true!
    let (is_err, searched2, _) = env
        .call_tool(
            alice_jwt,
            "search_sources",
            json!({
                "source_id": manual_source_id,
                "query": "I-485"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(searched2["items"][0]["import_status"], "imported");
    assert_eq!(
        searched2["items"][0]["existing_item_id"],
        imported_email_item_id
    );
    assert_eq!(searched2["items"][0]["existing_space"], env.alice_space);

    let (is_err, imp2, _) = env
        .call_tool(
            alice_jwt,
            "import_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "link_to_id": exhibit_id,
                "link_relation": "related_to",
                "link_note": "Secondary reference",
                "reason": "idempotent re-import adding second link"
            }),
        )
        .await?;
    assert!(!is_err, "idempotent re-import failed: {imp2}");
    assert_eq!(imp2["outcome"], "existing");
    assert_eq!(imp2["item_id"], imported_email_item_id);
    assert_eq!(imp2["attachments_saved"], 0);
    assert_eq!(imp2["link_added"], true);

    let (_, imp_got2, _) = env
        .call_tool(
            alice_jwt,
            "get_item",
            json!({ "id": imported_email_item_id }),
        )
        .await?;
    assert_eq!(
        imp_got2["version"], 1,
        "re-import must not overwrite existing item"
    );
    assert_eq!(
        imp_got2["files"]
            .as_array()
            .context("missing files array on imp_got2")?
            .len(),
        1
    );
    assert_eq!(
        imp_got2["links"]["outgoing"]
            .as_array()
            .context("missing outgoing links on imp_got2")?
            .len(),
        2
    );

    // 13.5 Archived skip: archive the imported item -> search_sources reports `archived`,
    //      import_source_item returns `archived_skip` (zero zombie re-import!)
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "id": imported_email_item_id,
                "expected_version": 1,
                "reason": "archive imported email"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, searched_arch, _) = env
        .call_tool(
            alice_jwt,
            "search_sources",
            json!({
                "source_id": manual_source_id,
                "query": "I-485"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(searched_arch["items"][0]["import_status"], "archived");

    let (is_err, imp_arch, _) = env
        .call_tool(
            alice_jwt,
            "import_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "reason": "archived email must not zombie re-import"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "archived_skip import_source_item failed: {imp_arch}"
    );
    assert_eq!(imp_arch["outcome"], "archived_skip");
    assert_eq!(imp_arch["item_id"], imported_email_item_id);
    assert_eq!(imp_arch["attachments_saved"], 0);

    // 13.6 UIDVALIDITY mismatch returns clean conflict error without writing anything
    let (is_err, bad_uv_get, _) = env
        .call_tool(
            alice_jwt,
            "get_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9999
            }),
        )
        .await?;
    assert!(is_err, "UIDVALIDITY mismatch on get_source_item must fail");
    assert_eq!(bad_uv_get["error"]["code"], "EXTERNAL_KEY_CONFLICT");
    assert!(
        bad_uv_get["error"]["message"]
            .as_str()
            .context("missing error message on bad UIDVALIDITY get_source_item")?
            .contains("UIDVALIDITY")
    );

    let (is_err, bad_uv_imp, _) = env
        .call_tool(
            alice_jwt,
            "import_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9999,
                "reason": "mismatched uidvalidity must fail"
            }),
        )
        .await?;
    assert!(
        is_err,
        "UIDVALIDITY mismatch on import_source_item must fail"
    );
    assert_eq!(bad_uv_imp["error"]["code"], "EXTERNAL_KEY_CONFLICT");

    // 13.7 Cross-user isolation: Bob gets NOT_FOUND on Alice's source across all 3 tools
    let (is_err, bob_search_err, _) = env
        .call_tool(
            bob_jwt,
            "search_sources",
            json!({
                "source_id": manual_source_id,
                "query": "I-485"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_search_err["error"]["code"], "NOT_FOUND");

    let (is_err, bob_get_err, _) = env
        .call_tool(
            bob_jwt,
            "get_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_get_err["error"]["code"], "NOT_FOUND");

    let (is_err, bob_imp_err, _) = env
        .call_tool(
            bob_jwt,
            "import_source_item",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "reason": "cross-user import must fail"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_imp_err["error"]["code"], "NOT_FOUND");

    // 13.7b Paperless-ngx MCP E2E (`setup_link`, `search_sources`, `get_source_item`, `import_source_item`, `manage_source(update/dismiss/undismiss)`)
    let (is_err, pl_setup_link, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "setup_link",
                "kind": "paperless",
                "name": "Home Paperless",
                "host_or_url": "https://paperless.example.com"
            }),
        )
        .await?;
    assert!(!is_err, "Paperless setup_link failed: {pl_setup_link}");
    assert_eq!(pl_setup_link["action"], "setup_link");
    assert!(
        pl_setup_link["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("API token")
    );

    let pl_create_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/sources",
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({
                "kind": "paperless",
                "name": "Home Paperless",
                "base_url": "https://paperless.example.com",
                "api_token": "pl-test-token-secret",
                "default_tags": ["paperless"],
                "save_pdf": false,
                "sync_mode": "manual",
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(pl_create_resp.status(), StatusCode::CREATED);
    let pl_created: Value = pl_create_resp.json().await?;
    let pl_source_id = pl_created["source"]["id"]
        .as_str()
        .context("missing Paperless source id")?
        .to_string();

    // Paperless rejects IMAP-only filters on `search_sources`
    let (is_err, pl_imap_filter_err, _) = env
        .call_tool(
            alice_jwt,
            "search_sources",
            json!({ "kind": "paperless", "folder": "INBOX" }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(pl_imap_filter_err["error"]["code"], "INVALID_INPUT");

    // Paperless `search_sources` finds doc 418
    let (is_err, pl_searched, _) = env
        .call_tool(
            alice_jwt,
            "search_sources",
            json!({ "kind": "paperless", "query": "Lease" }),
        )
        .await?;
    assert!(!is_err, "Paperless search_sources failed: {pl_searched}");
    assert_eq!(pl_searched["returned"], 1);
    let pl_hit = &pl_searched["items"][0];
    assert_eq!(pl_hit["kind"], "paperless");
    assert_eq!(pl_hit["document_id"], 418);
    assert_eq!(pl_hit["title"], "2026 Lease Agreement");
    assert_eq!(pl_hit["correspondent"], "Oakwood Realty");
    assert_eq!(pl_hit["import_status"], "new");
    let pl_ext_key = pl_hit["external_key"]
        .as_str()
        .context("Paperless hit must include external_key")?
        .to_string();

    // Paperless `manage_source(dismiss / undismiss)` + `update` (name ok, sync_mode=auto refused)
    let (is_err, pl_dis, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "dismiss",
                "source_id": pl_source_id,
                "external_key": pl_ext_key
            }),
        )
        .await?;
    assert!(!is_err, "Paperless dismiss failed: {pl_dis}");
    assert_eq!(pl_dis["import_status"], "dismissed");

    let (is_err, pl_undis, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "undismiss",
                "source_id": pl_source_id,
                "external_key": pl_ext_key
            }),
        )
        .await?;
    assert!(!is_err, "Paperless undismiss failed: {pl_undis}");
    assert_eq!(pl_undis["import_status"], "new");

    let (is_err, pl_auto_err, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "update",
                "source_id": pl_source_id,
                "sync_mode": "auto"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(pl_auto_err["error"]["code"], "INVALID_INPUT");

    let (is_err, pl_renamed, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "update",
                "source_id": pl_source_id,
                "name": "Home Paperless Vault"
            }),
        )
        .await?;
    assert!(!is_err, "Paperless update name failed: {pl_renamed}");
    assert_eq!(pl_renamed["name"], "Home Paperless Vault");

    // Paperless `get_source_item(document_id: 418)`
    let (is_err, pl_preview, _) = env
        .call_tool(
            alice_jwt,
            "get_source_item",
            json!({
                "source_id": pl_source_id,
                "document_id": 418
            }),
        )
        .await?;
    assert!(!is_err, "Paperless get_source_item failed: {pl_preview}");
    assert_eq!(pl_preview["kind"], "paperless");
    assert_eq!(pl_preview["document_id"], 418);
    assert_eq!(pl_preview["title"], "2026 Lease Agreement");
    assert!(
        pl_preview["body"]
            .as_str()
            .unwrap_or_default()
            .contains("123 Main St")
    );

    // Paperless `import_source_item(document_id: 418, save_attachments: true, link_to_id: dossier_id)`
    let (is_err, pl_imp, _) = env
        .call_tool(
            alice_jwt,
            "import_source_item",
            json!({
                "source_id": pl_source_id,
                "document_id": 418,
                "tags": ["lease"],
                "save_attachments": true,
                "link_to_id": dossier_id,
                "link_relation": "evidence_for",
                "link_note": "Lease PDF from Paperless",
                "reason": "import 2026 lease from Paperless"
            }),
        )
        .await?;
    assert!(!is_err, "Paperless import_source_item failed: {pl_imp}");
    assert_eq!(pl_imp["kind"], "paperless");
    assert_eq!(pl_imp["outcome"], "created");
    assert_eq!(pl_imp["pdf_saved"], true);
    assert_eq!(pl_imp["external_uri"], "paperless:doc/418");
    assert_eq!(pl_imp["link_added"], true);

    // Pause Paperless source via `manage_source(update, enabled: false)` so subsequent IMAP-only feed counts stay clean
    let (is_err, pl_paused, _) = env
        .call_tool(
            alice_jwt,
            "manage_source",
            json!({
                "action": "update",
                "source_id": pl_source_id,
                "enabled": false
            }),
        )
        .await?;
    assert!(!is_err, "Paperless pause failed: {pl_paused}");
    assert_eq!(pl_paused["enabled"], false);

    // 13.8 Console HTTP Selective Email API (`/api/sources/{id}/emails/{search,preview,import}`)
    let bob_web_tok = env
        .oauth
        .mint_web_session_token(env.bob_id, "rauthy-sub-bob")?;
    let bob_session_cookie = format!("lc_session={bob_web_tok}");
    let bob_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &bob_session_cookie)
        .send()
        .await?
        .json()
        .await?;
    let bob_csrf = bob_me["csrf_token"]
        .as_str()
        .context("expected bob csrf_token")?
        .to_string();

    // Create a fresh manual source for Alice so this Console HTTP lifecycle starts at `new`
    let console_src_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/sources",
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({
                "name": "Alice Console Selective Gmail",
                "host": "imap.gmail.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "super-secret-app-pw",
                "folders": ["INBOX"],
                "default_tags": ["email"],
                "sender_rules_text": "",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 25,
                "poll_interval_secs": 300,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(console_src_resp.status(), StatusCode::CREATED);
    let console_src_json: Value = console_src_resp.json().await?;
    let console_source_id = console_src_json["source"]["id"]
        .as_str()
        .context("expected console source id")?
        .to_string();

    let search_path = format!("/api/sources/{console_source_id}/emails/search");
    let preview_path = format!("/api/sources/{console_source_id}/emails/preview");
    let import_path = format!("/api/sources/{console_source_id}/emails/import");
    let dismiss_path = format!("/api/sources/{console_source_id}/emails/dismiss");
    let undismiss_path = format!("/api/sources/{console_source_id}/emails/undismiss");
    let feed_path = "/api/sources/feed".to_string();

    // Auth enforcement: unauthenticated -> 401 on all email routes (including feed + triage)
    for (path, body) in [
        (&feed_path, json!({ "limit": 30 })),
        (&search_path, json!({ "query": "I-485" })),
        (
            &preview_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &import_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &dismiss_path,
            json!({ "external_key": "email:00000000000000000000000000000000:0123456789abcdef01234567" }),
        ),
        (
            &undismiss_path,
            json!({ "external_key": "email:00000000000000000000000000000000:0123456789abcdef01234567" }),
        ),
    ] {
        let unauth_resp = env
            .sources_api(reqwest::Method::POST, path, None, None, Some(body.clone()))
            .await?;
        assert_eq!(
            unauth_resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated POST {path} must return 401"
        );

        // Missing CSRF token -> 403 on all 3 routes
        let no_csrf_resp = env
            .sources_api(
                reqwest::Method::POST,
                path,
                Some(&alice_session_cookie2),
                None,
                Some(body),
            )
            .await?;
        assert_eq!(
            no_csrf_resp.status(),
            StatusCode::FORBIDDEN,
            "missing CSRF on POST {path} must return 403"
        );
    }

    // Cross-origin -> 403 even with valid session + CSRF
    let bad_origin_resp = env
        .http
        .post(format!("{}{search_path}", env.base_url))
        .header(header::ORIGIN, "https://evil.example")
        .header(header::COOKIE, &alice_session_cookie2)
        .header("x-csrf-token", &alice_csrf2)
        .json(&json!({ "query": "I-485" }))
        .send()
        .await?;
    assert_eq!(bad_origin_resp.status(), StatusCode::FORBIDDEN);

    // Invalid payloads -> 400
    let invalid_cases = [
        (
            "/api/sources/not-a-uuid/emails/search".to_string(),
            json!({}),
        ),
        (search_path.clone(), json!({ "query": "x".repeat(201) })),
        (search_path.clone(), json!({ "since": "not-a-date" })),
        (
            search_path.clone(),
            json!({ "since": "2026-12-10", "before": "2026-12-01" }),
        ),
        (
            preview_path.clone(),
            json!({ "folder": "INBOX", "uid": 0, "uidvalidity": 9001 }),
        ),
        (
            preview_path.clone(),
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 0 }),
        ),
        (
            import_path.clone(),
            json!({ "folder": "   ", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            import_path.clone(),
            json!({
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "link_relation": "evidence_for"
            }),
        ),
    ];
    for (path, bad_body) in invalid_cases {
        let bad_resp = env
            .sources_api(
                reqwest::Method::POST,
                &path,
                Some(&alice_session_cookie2),
                Some(&alice_csrf2),
                Some(bad_body),
            )
            .await?;
        assert_eq!(
            bad_resp.status(),
            StatusCode::BAD_REQUEST,
            "invalid payload for {path} must return 400"
        );
    }

    // Cross-user isolation: Bob calling Alice's source returns uniform 404 on all routes
    for (path, body) in [
        (&feed_path, json!({ "source_id": console_source_id })),
        (&search_path, json!({ "query": "I-485" })),
        (
            &preview_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &import_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &dismiss_path,
            json!({ "external_key": "raw-should-still-be-404-for-bob" }),
        ),
        (
            &undismiss_path,
            json!({ "external_key": "raw-should-still-be-404-for-bob" }),
        ),
    ] {
        let bob_resp = env
            .sources_api(
                reqwest::Method::POST,
                path,
                Some(&bob_session_cookie),
                Some(&bob_csrf),
                Some(body),
            )
            .await?;
        assert_eq!(
            bob_resp.status(),
            StatusCode::NOT_FOUND,
            "Bob calling Alice's {path} must return uniform 404"
        );
    }

    // Alice search + preview via Console HTTP -> 200 and ZERO DB writes!
    let items_before_http_preview: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.items")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;

    let http_search_resp = env
        .sources_api(
            reqwest::Method::POST,
            &search_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "query": "I-485", "limit": 20 })),
        )
        .await?;
    assert_eq!(http_search_resp.status(), StatusCode::OK);
    let http_search: Value = http_search_resp.json().await?;
    assert_eq!(http_search["source_id"], console_source_id);
    assert_eq!(http_search["folder"], "INBOX");
    assert_eq!(http_search["uidvalidity"], 9001);
    assert_eq!(http_search["total_matches"], 1);
    assert_eq!(http_search["messages"][0]["uid"], 202);
    assert_eq!(http_search["messages"][0]["import_status"], "new");

    let http_preview_resp = env
        .sources_api(
            reqwest::Method::POST,
            &preview_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "max_body_chars": 20000
            })),
        )
        .await?;
    assert_eq!(http_preview_resp.status(), StatusCode::OK);
    let http_preview: Value = http_preview_resp.json().await?;
    assert_eq!(http_preview["uid"], 202);
    assert_eq!(http_preview["uidvalidity"], 9001);
    assert_eq!(http_preview["import_status"], "new");
    assert!(
        http_preview["body"]
            .as_str()
            .context("expected preview body string")?
            .contains("Form I-485 receipt notice")
    );
    assert_eq!(
        http_preview["attachments"][0]["filename"],
        "receipt-i485.pdf"
    );

    let items_after_http_preview: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.items")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        items_after_http_preview, items_before_http_preview,
        "Console HTTP search + preview must perform ZERO context.items writes"
    );

    // Unified Live Email Feed + TTL Cache + Persistent Hash-Only Dismiss/Undismiss Triage
    let feed_first_resp = env
        .sources_api(
            reqwest::Method::POST,
            &feed_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "source_id": console_source_id, "limit": 30 })),
        )
        .await?;
    assert_eq!(feed_first_resp.status(), StatusCode::OK);
    let feed_first: Value = feed_first_resp.json().await?;
    assert_eq!(feed_first["cached"], false);
    assert_eq!(
        feed_first["sources"]
            .as_array()
            .context("feed_first.sources must be array")?
            .len(),
        1
    );
    assert_eq!(feed_first["sources"][0]["ok"], true);
    assert_eq!(feed_first["sources"][0]["hit_count"], 1);
    assert_eq!(feed_first["sources"][0]["new_count"], 1);
    assert_eq!(feed_first["counts"]["new"], 1);
    assert_eq!(feed_first["counts"]["dismissed"], 0);
    assert_eq!(feed_first["counts"]["total"], 1);
    assert_eq!(feed_first["messages"][0]["import_status"], "new");
    let feed_ext_key = feed_first["messages"][0]["external_key"]
        .as_str()
        .context("feed hit must carry source-bound external_key")?
        .to_string();

    // Cross-mailbox MCP `search_sources` with `source_id` omitted across BOTH enabled sources:
    // `manual_source_id` (1 archived hit, new_count=0) + `console_source_id` (1 new hit, new_count=1).
    let (is_err, unified_all, _) = env
        .call_tool(alice_jwt, "search_sources", json!({ "query": "I-485" }))
        .await?;
    assert!(
        !is_err,
        "unified cross-mailbox search_sources failed: {unified_all}"
    );
    assert!(unified_all.get("source_id").is_none());
    assert_eq!(unified_all["returned"], 2);
    let unified_sources = unified_all["sources"]
        .as_array()
        .context("unified_all.sources must be array")?;
    assert_eq!(unified_sources.len(), 2);
    let unified_manual_src = unified_sources
        .iter()
        .find(|s| s["source_id"] == manual_source_id)
        .context("manual_source_id must appear in unified sources")?;
    assert_eq!(unified_manual_src["ok"], true);
    assert_eq!(unified_manual_src["hit_count"], 1);
    assert_eq!(unified_manual_src["new_count"], 0);
    let unified_console_src = unified_sources
        .iter()
        .find(|s| s["source_id"] == console_source_id)
        .context("console_source_id must appear in unified sources")?;
    assert_eq!(unified_console_src["ok"], true);
    assert_eq!(unified_console_src["hit_count"], 1);
    assert_eq!(unified_console_src["new_count"], 1);
    for hit in unified_all["items"]
        .as_array()
        .context("unified_all.items must be array")?
    {
        assert!(hit["source_id"].is_string());
        assert!(hit["source_name"].is_string());
        assert_eq!(hit["folder"], "INBOX");
        assert_eq!(hit["uidvalidity"], 9001);
    }

    // Cross-mailbox MCP `search_sources` with `status: "new"` returns ONLY the un-imported hit
    let (is_err, unified_new, _) = env
        .call_tool(
            alice_jwt,
            "search_sources",
            json!({ "query": "I-485", "status": "new" }),
        )
        .await?;
    assert!(
        !is_err,
        "unified search_sources(status=new) failed: {unified_new}"
    );
    assert_eq!(unified_new["returned"], 1);
    let new_hit = &unified_new["items"][0];
    assert_eq!(new_hit["source_id"], console_source_id);
    assert_eq!(new_hit["import_status"], "new");
    assert_eq!(new_hit["folder"], "INBOX");
    assert_eq!(new_hit["uidvalidity"], 9001);
    assert_eq!(
        unified_new["sources"]
            .as_array()
            .context("unified_new.sources must be array")?
            .len(),
        2
    );

    // Invalid `status` on `search_sources` returns INVALID_INPUT
    let (is_err, bad_status_res, _) = env
        .call_tool(
            alice_jwt,
            "search_sources",
            json!({ "status": "unknown_status" }),
        )
        .await?;
    assert!(is_err, "invalid status filter must fail");
    assert_eq!(bad_status_res["error"]["code"], "INVALID_INPUT");

    // Second identical feed call hits raw-header TTL cache (`cached: true`)
    let feed_cached: Value = env
        .sources_api(
            reqwest::Method::POST,
            &feed_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "source_id": console_source_id, "limit": 30 })),
        )
        .await?
        .json()
        .await?;
    assert_eq!(feed_cached["cached"], true);
    assert_eq!(feed_cached["messages"][0]["import_status"], "new");

    // Invalid / cross-source external_key on /dismiss -> 400 Bad Request
    for bad_key in [
        "Subject: I-485 Receipt Notice",
        "email:00000000000000000000000000000000:0123456789abcdef01234567",
    ] {
        let bad_dismiss = env
            .sources_api(
                reqwest::Method::POST,
                &dismiss_path,
                Some(&alice_session_cookie2),
                Some(&alice_csrf2),
                Some(json!({ "external_key": bad_key })),
            )
            .await?;
        assert_eq!(
            bad_dismiss.status(),
            StatusCode::BAD_REQUEST,
            "invalid external_key {bad_key:?} must return 400"
        );
    }

    // Dismiss email -> 200 `{ source_id, external_key, import_status: "dismissed" }` + hash-only audit
    let dismiss_resp = env
        .sources_api(
            reqwest::Method::POST,
            &dismiss_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "external_key": feed_ext_key })),
        )
        .await?;
    assert_eq!(dismiss_resp.status(), StatusCode::OK);
    let dismiss_json: Value = dismiss_resp.json().await?;
    assert_eq!(dismiss_json["source_id"], console_source_id);
    assert_eq!(dismiss_json["external_key"], feed_ext_key);
    assert_eq!(dismiss_json["import_status"], "dismissed");

    // Verify `ingest.audit_log` recorded `email.dismissed` with ONLY `external_key`
    let dismiss_audit_details: Value = sqlx::query_scalar(
        "SELECT details
         FROM ingest.audit_log
         WHERE source_id = $1::uuid AND action = 'email.dismissed'
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(&console_source_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        dismiss_audit_details,
        json!({ "external_key": feed_ext_key })
    );

    // Even on a cache hit (`cached: true`), /api/sources/feed re-annotates fresh DB status -> `dismissed`!
    let feed_after_dismiss: Value = env
        .sources_api(
            reqwest::Method::POST,
            &feed_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "source_id": console_source_id, "limit": 30 })),
        )
        .await?
        .json()
        .await?;
    assert_eq!(feed_after_dismiss["cached"], true);
    assert_eq!(feed_after_dismiss["counts"]["dismissed"], 1);
    assert_eq!(feed_after_dismiss["counts"]["new"], 0);
    assert_eq!(feed_after_dismiss["sources"][0]["new_count"], 0);
    assert_eq!(
        feed_after_dismiss["messages"][0]["import_status"],
        "dismissed"
    );

    // `search_source_emails` & `get_source_email` also reflect `dismissed`
    let search_dismissed: Value = env
        .sources_api(
            reqwest::Method::POST,
            &search_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "query": "I-485" })),
        )
        .await?
        .json()
        .await?;
    assert_eq!(
        search_dismissed["messages"][0]["import_status"],
        "dismissed"
    );

    let preview_dismissed: Value = env
        .sources_api(
            reqwest::Method::POST,
            &preview_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 })),
        )
        .await?
        .json()
        .await?;
    assert_eq!(preview_dismissed["import_status"], "dismissed");

    // Undismiss -> returns `new` and logs `email.undismissed` with ONLY `external_key`
    let undismiss_resp = env
        .sources_api(
            reqwest::Method::POST,
            &undismiss_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "external_key": feed_ext_key })),
        )
        .await?;
    assert_eq!(undismiss_resp.status(), StatusCode::OK);
    let undismiss_json: Value = undismiss_resp.json().await?;
    assert_eq!(undismiss_json["import_status"], "new");

    let undismiss_audit_details: Value = sqlx::query_scalar(
        "SELECT details
         FROM ingest.audit_log
         WHERE source_id = $1::uuid AND action = 'email.undismissed'
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(&console_source_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        undismiss_audit_details,
        json!({ "external_key": feed_ext_key })
    );

    // Re-dismiss before importing so we prove import auto-clears `ingest.email_triage`!
    let redismiss_resp = env
        .sources_api(
            reqwest::Method::POST,
            &dismiss_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "external_key": feed_ext_key })),
        )
        .await?;
    assert_eq!(redismiss_resp.status(), StatusCode::OK);

    // `refresh: true` bypasses cache (`cached: false`)
    let feed_refreshed: Value = env
        .sources_api(
            reqwest::Method::POST,
            &feed_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "source_id": console_source_id, "limit": 30, "refresh": true })),
        )
        .await?
        .json()
        .await?;
    assert_eq!(feed_refreshed["cached"], false);
    assert_eq!(feed_refreshed["messages"][0]["import_status"], "dismissed");

    // UIDVALIDITY mismatch -> 409 Conflict on both preview & import
    let bad_uv_preview_resp = env
        .sources_api(
            reqwest::Method::POST,
            &preview_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9999 })),
        )
        .await?;
    assert_eq!(bad_uv_preview_resp.status(), StatusCode::CONFLICT);

    let bad_uv_import_resp = env
        .sources_api(
            reqwest::Method::POST,
            &import_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9999 })),
        )
        .await?;
    assert_eq!(bad_uv_import_resp.status(), StatusCode::CONFLICT);

    // Selective import via Console HTTP -> 200 created + PDF + link + UI audit row
    let http_import_resp = env
        .sources_api(
            reqwest::Method::POST,
            &import_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "tags": ["console-import"],
                "save_attachments": true,
                "link_to_id": dossier_id,
                "link_relation": "evidence_for",
                "link_note": "Imported from web console"
            })),
        )
        .await?;
    assert_eq!(http_import_resp.status(), StatusCode::OK);
    let http_import: Value = http_import_resp.json().await?;
    assert_eq!(http_import["outcome"], "created");
    assert_eq!(http_import["space"], env.alice_space);
    assert_eq!(http_import["attachments_saved"], 1);
    assert_eq!(http_import["link_added"], true);
    let console_imported_id = http_import["item_id"]
        .as_str()
        .context("expected imported item_id")?
        .to_string();

    // Confirm `ingest.audit_log` recorded UI actor + session_jti + auth_key_id
    let (audit_actor, audit_jti, audit_kid): (String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT actor, session_jti, auth_key_id
             FROM ingest.audit_log
             WHERE source_id = $1::uuid AND action = 'import_email'
             ORDER BY id DESC
             LIMIT 1",
        )
        .bind(&console_source_id)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(audit_actor, "sources-ui");
    assert!(audit_jti.as_deref().is_some_and(|s| !s.is_empty()));
    assert!(audit_kid.as_deref().is_some_and(|s| !s.is_empty()));

    // Confirm `ingest.email_triage` row was auto-cleared on import (`Created`)
    let triage_after_import: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM ingest.email_triage
         WHERE source_id = $1::uuid AND external_key = $2",
    )
    .bind(&console_source_id)
    .bind(&feed_ext_key)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        triage_after_import, 0,
        "import_source_email must auto-delete matching ingest.email_triage row on Created"
    );

    // Precedence check: `Imported > Dismissed` even if someone inserts a triage row for an imported email,
    // AND re-importing (`Existing`) auto-clears the triage row again.
    let dismiss_imported: Value = env
        .sources_api(
            reqwest::Method::POST,
            &dismiss_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "external_key": feed_ext_key })),
        )
        .await?
        .json()
        .await?;
    assert_eq!(
        dismiss_imported["import_status"], "imported",
        "Imported must take precedence over Dismissed"
    );

    let feed_imported_prec: Value = env
        .sources_api(
            reqwest::Method::POST,
            &feed_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({ "source_id": console_source_id, "limit": 30 })),
        )
        .await?
        .json()
        .await?;
    assert_eq!(feed_imported_prec["counts"]["imported"], 1);
    assert_eq!(feed_imported_prec["counts"]["dismissed"], 0);
    assert_eq!(
        feed_imported_prec["messages"][0]["import_status"],
        "imported"
    );

    // Idempotent re-import via Console HTTP -> `existing`, 0 new attachments, auto-clears triage row
    let http_reimport_resp = env
        .sources_api(
            reqwest::Method::POST,
            &import_path,
            Some(&alice_session_cookie2),
            Some(&alice_csrf2),
            Some(json!({
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001
            })),
        )
        .await?;
    assert_eq!(http_reimport_resp.status(), StatusCode::OK);
    let http_reimport: Value = http_reimport_resp.json().await?;
    assert_eq!(http_reimport["outcome"], "existing");
    assert_eq!(http_reimport["item_id"], console_imported_id);
    assert_eq!(http_reimport["attachments_saved"], 0);
    assert_eq!(http_reimport["link_added"], false);

    let triage_after_reimport: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM ingest.email_triage
         WHERE source_id = $1::uuid AND external_key = $2",
    )
    .bind(&console_source_id)
    .bind(&feed_ext_key)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        triage_after_reimport, 0,
        "import_source_email must auto-delete matching ingest.email_triage row on Existing"
    );

    Ok(())
}

async fn run_flow_14_archive_restore(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
    // Fresh web sessions + CSRF tokens for Alice & Bob
    let alice_tok = env
        .oauth
        .mint_web_session_token(env.alice_id, "rauthy-sub-alice")?;
    let alice_cookie = format!("lc_session={alice_tok}");
    let alice_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    let alice_csrf = alice_me["csrf_token"]
        .as_str()
        .context("missing csrf_token on alice_me")?
        .to_string();

    let bob_tok = env
        .oauth
        .mint_web_session_token(env.bob_id, "rauthy-sub-bob")?;
    let bob_cookie = format!("lc_session={bob_tok}");
    let bob_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    let bob_csrf = bob_me["csrf_token"]
        .as_str()
        .context("missing csrf_token on bob_me")?
        .to_string();

    // Seed items for Web Content API & MCP tests
    let (is_err, web_item, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "title": "Flow 14 Web Archive Target",
                "body": "Owned by Alice, shared with Bob for archive/restore testing.",
                "tags": ["flow14"],
                "external_key": "f14-web-key",
                "reason": "create web archive test item"
            }),
        )
        .await?;
    assert!(!is_err, "create web_item failed: {web_item}");
    let web_item_id = web_item["id"]
        .as_str()
        .context("missing id on web_item")?
        .to_string();

    // Share web_item directly with Bob as `read` first
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item_access",
            json!({
                "id": web_item_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "reason": "share web_item read-only with bob"
            }),
        )
        .await?;
    assert!(!is_err);

    // 14.1 Web Content API CSRF & Origin guards -> 403
    let bad_csrf_arch = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/archive"),
            Some(&alice_cookie),
            Some("forged-csrf-token"),
            Some(json!({ "expected_version": 1 })),
        )
        .await?;
    assert_eq!(bad_csrf_arch.status(), StatusCode::FORBIDDEN);

    let missing_csrf_arch = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/archive"),
            Some(&alice_cookie),
            None,
            Some(json!({ "expected_version": 1 })),
        )
        .await?;
    assert_eq!(missing_csrf_arch.status(), StatusCode::FORBIDDEN);

    let bad_origin_arch = env
        .http
        .post(format!(
            "{}/api/content/items/{web_item_id}/archive",
            env.base_url
        ))
        .header(header::ORIGIN, "https://evil.example")
        .header(header::COOKIE, &alice_cookie)
        .header("x-csrf-token", &alice_csrf)
        .json(&json!({ "expected_version": 1 }))
        .send()
        .await?;
    assert_eq!(bad_origin_arch.status(), StatusCode::FORBIDDEN);

    let bad_csrf_restore = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/restore"),
            Some(&alice_cookie),
            Some("forged-csrf-token"),
            Some(json!({ "expected_version": 1 })),
        )
        .await?;
    assert_eq!(bad_csrf_restore.status(), StatusCode::FORBIDDEN);

    let bad_csrf_bulk = env
        .sources_api(
            reqwest::Method::POST,
            "/api/content/items/bulk-archive",
            Some(&alice_cookie),
            Some("forged-csrf-token"),
            Some(json!({ "ids": [web_item_id] })),
        )
        .await?;
    assert_eq!(bad_csrf_bulk.status(), StatusCode::FORBIDDEN);

    // 14.2 Web Content API archive & restore: non-owner (`read` & `write`) -> 403,
    //      owner -> 200, version conflict -> 409, idempotency -> 200, duplicate external_key -> 409
    let bob_ro_arch = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/archive"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "expected_version": 1 })),
        )
        .await?;
    assert_eq!(
        bob_ro_arch.status(),
        StatusCode::FORBIDDEN,
        "read-only member must get 403 on web archive"
    );

    // Promote Bob to `write` non-owner -> still 403 on archive
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item_access",
            json!({
                "id": web_item_id,
                "action": "set_member_role",
                "member": env.bob_role,
                "role": "write",
                "reason": "test write non-owner archive block"
            }),
        )
        .await?;
    assert!(!is_err);

    let bob_wr_arch = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/archive"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "expected_version": 1 })),
        )
        .await?;
    assert_eq!(
        bob_wr_arch.status(),
        StatusCode::FORBIDDEN,
        "write non-owner must get 403 on web archive"
    );

    // Owner stale version -> 409 Conflict
    let stale_web_arch = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/archive"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": 99 })),
        )
        .await?;
    assert_eq!(stale_web_arch.status(), StatusCode::CONFLICT);

    // Owner valid archive -> 200 OK, changed: true
    let ok_web_arch = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/archive"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": 1, "reason": "web archive test" })),
        )
        .await?;
    assert_eq!(ok_web_arch.status(), StatusCode::OK);
    let arch_json: Value = ok_web_arch.json().await?;
    assert_eq!(arch_json["id"], web_item_id);
    assert_eq!(arch_json["changed"], true);
    assert!(arch_json["archived_at"].is_string());
    let web_archived_ver = arch_json["version"]
        .as_i64()
        .context("missing version on arch_json")?;

    // Idempotent re-archive -> 200 OK, changed: false
    let idem_web_arch = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/archive"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": 1 })),
        )
        .await?;
    assert_eq!(idem_web_arch.status(), StatusCode::OK);
    let idem_arch_json: Value = idem_web_arch.json().await?;
    assert_eq!(idem_arch_json["changed"], false);

    // Write non-owner & read non-owner -> 403 on restore
    let bob_wr_restore = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/restore"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "expected_version": web_archived_ver })),
        )
        .await?;
    assert_eq!(bob_wr_restore.status(), StatusCode::FORBIDDEN);

    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item_access",
            json!({
                "id": web_item_id,
                "action": "set_member_role",
                "member": env.bob_role,
                "role": "read",
                "reason": "test read non-owner restore block"
            }),
        )
        .await?;
    assert!(!is_err);

    let bob_ro_restore = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/restore"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "expected_version": web_archived_ver })),
        )
        .await?;
    assert_eq!(
        bob_ro_restore.status(),
        StatusCode::FORBIDDEN,
        "read-only member must get 403 on web restore"
    );

    // Owner stale version -> 409 Conflict on restore
    let stale_web_restore = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/restore"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": 99 })),
        )
        .await?;
    assert_eq!(stale_web_restore.status(), StatusCode::CONFLICT);

    // Active duplicate (space, external_key) -> 409 Conflict on web restore
    let (is_err, dup_web, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "title": "Active Duplicate Key Item",
                "body": "Occupies f14-web-key while web_item is archived.",
                "tags": ["flow14"],
                "external_key": "f14-web-key",
                "reason": "occupy external_key for restore conflict check"
            }),
        )
        .await?;
    assert!(!is_err);
    let dup_web_id = dup_web["id"]
        .as_str()
        .context("missing id on dup_web")?
        .to_string();

    let dup_web_restore = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/restore"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": web_archived_ver })),
        )
        .await?;
    assert_eq!(
        dup_web_restore.status(),
        StatusCode::CONFLICT,
        "web restore with duplicate active external_key must return 409"
    );

    // Archive duplicate, then restore web_item -> 200 OK, changed: true
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "id": dup_web_id, "expected_version": 1, "reason": "clear duplicate key" }),
        )
        .await?;
    assert!(!is_err);

    let ok_web_restore = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/restore"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": web_archived_ver, "reason": "web restore test" })),
        )
        .await?;
    assert_eq!(ok_web_restore.status(), StatusCode::OK);
    let res_json: Value = ok_web_restore.json().await?;
    assert_eq!(res_json["id"], web_item_id);
    assert_eq!(res_json["changed"], true);
    assert!(res_json["archived_at"].is_null());

    // Idempotent re-restore -> 200 OK, changed: false
    let idem_web_restore = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{web_item_id}/restore"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": web_archived_ver })),
        )
        .await?;
    assert_eq!(idem_web_restore.status(), StatusCode::OK);
    let idem_res_json: Value = idem_web_restore.json().await?;
    assert_eq!(idem_res_json["changed"], false);

    // 14.3 Web Content API `POST /api/content/items/bulk-archive` (zero existence oracle)
    let (_, bulk_a, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({ "title": "Web Bulk A", "body": "a", "tags": ["flow14"], "reason": "bulk a" }),
        )
        .await?;
    let (_, bulk_b, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({ "title": "Web Bulk B", "body": "b", "tags": ["flow14"], "reason": "bulk b" }),
        )
        .await?;
    let (_, bob_priv, _) = env
        .call_tool(
            bob_jwt,
            "save_item",
            json!({ "title": "Bob Private Bulk", "body": "priv", "tags": ["flow14"], "reason": "bob priv" }),
        )
        .await?;
    let (_, bob_shared_ro, _) = env
        .call_tool(
            bob_jwt,
            "save_item",
            json!({ "title": "Bob Shared Read Bulk", "body": "ro", "tags": ["flow14"], "reason": "bob shared ro" }),
        )
        .await?;
    let bulk_a_id = bulk_a["id"]
        .as_str()
        .context("missing id on bulk_a")?
        .to_string();
    let bulk_b_id = bulk_b["id"]
        .as_str()
        .context("missing id on bulk_b")?
        .to_string();
    let bob_priv_id = bob_priv["id"]
        .as_str()
        .context("missing id on bob_priv")?
        .to_string();
    let bob_shared_ro_id = bob_shared_ro["id"]
        .as_str()
        .context("missing id on bob_shared_ro")?
        .to_string();
    let (is_err, _, _) = env
        .call_tool(
            bob_jwt,
            "manage_item_access",
            json!({
                "id": bob_shared_ro_id,
                "action": "add_member",
                "member": env.alice_role,
                "role": "read",
                "reason": "share read-only with alice"
            }),
        )
        .await?;
    assert!(!is_err);
    let nonexistent_id = Uuid::now_v7().to_string();

    let web_bulk_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/content/items/bulk-archive",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "ids": [
                    bulk_a_id,
                    bulk_b_id,
                    bulk_a_id, // duplicate should deduplicate cleanly
                    dup_web_id, // already archived by alice
                    bob_shared_ro_id, // visible non-owner -> skipped
                    bob_priv_id, // inaccessible -> skipped
                    nonexistent_id // nonexistent -> skipped
                ],
                "reason": "web bulk archive"
            })),
        )
        .await?;
    assert_eq!(web_bulk_resp.status(), StatusCode::OK);
    let wb: Value = web_bulk_resp.json().await?;
    let wb_archived: Vec<&str> = wb["archived_ids"]
        .as_array()
        .context("missing archived_ids in web bulk archive response")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let wb_already: Vec<&str> = wb["already_archived_ids"]
        .as_array()
        .context("missing already_archived_ids in web bulk archive response")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let wb_skipped: Vec<&str> = wb["skipped_ids"]
        .as_array()
        .context("missing skipped_ids in web bulk archive response")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(wb_archived.len(), 2);
    assert!(wb_archived.contains(&bulk_a_id.as_str()));
    assert!(wb_archived.contains(&bulk_b_id.as_str()));
    assert_eq!(wb_already, vec![dup_web_id.as_str()]);
    assert_eq!(wb_skipped.len(), 3);
    assert!(wb_skipped.contains(&bob_shared_ro_id.as_str()));
    assert!(wb_skipped.contains(&bob_priv_id.as_str()));
    assert!(wb_skipped.contains(&nonexistent_id.as_str()));

    // 14.4 MCP `archive_item(ids: [...])` bulk mode
    let (_, mb1, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({ "title": "MCP Bulk 1", "body": "1", "tags": ["flow14"], "reason": "mb1" }),
        )
        .await?;
    let (_, mb2, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({ "title": "MCP Bulk 2", "body": "2", "tags": ["flow14"], "reason": "mb2" }),
        )
        .await?;
    let mb1_id = mb1["id"].as_str().context("missing id on mb1")?.to_string();
    let mb2_id = mb2["id"].as_str().context("missing id on mb2")?.to_string();

    let (is_err, mcp_bulk, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "ids": [mb1_id, mb2_id, bulk_a_id, bob_shared_ro_id, bob_priv_id],
                "reason": "mcp bulk archive"
            }),
        )
        .await?;
    assert!(!is_err, "MCP bulk manage_item(archive) failed: {mcp_bulk}");
    assert_eq!(mcp_bulk["outcome"], "bulk_archived");
    assert_eq!(
        mcp_bulk["archived_ids"]
            .as_array()
            .context("missing archived_ids in mcp_bulk")?
            .len(),
        2
    );
    assert_eq!(mcp_bulk["already_archived_ids"], json!([bulk_a_id]));
    assert_eq!(
        mcp_bulk["skipped_ids"]
            .as_array()
            .context("missing skipped_ids in mcp_bulk")?
            .len(),
        2
    );

    // 14.5 MCP `restore_item` (item mode: owner-only, VersionConflict, ExternalKeyConflict, idempotent)
    let (_, mcp_res_created, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "title": "MCP Restore Item",
                "body": "Item for MCP restore_item tests.",
                "tags": ["flow14"],
                "external_key": "f14-mcp-key",
                "reason": "create mcp restore target"
            }),
        )
        .await?;
    let mcp_res_id = mcp_res_created["id"]
        .as_str()
        .context("missing id on mcp_res_created")?
        .to_string();

    // Share with Bob (write) and Kid (write via family link? Direct write is simpler + tests kid vault denial below)
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item_access",
            json!({
                "id": mcp_res_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "write",
                "reason": "share write with bob"
            }),
        )
        .await?;
    assert!(!is_err);
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item_access",
            json!({
                "id": mcp_res_id,
                "action": "add_member",
                "member": env.kid_role,
                "role": "write",
                "reason": "share write with non-vault kid"
            }),
        )
        .await?;
    assert!(!is_err);

    // Attach a PDF before archiving so we can also test file restore below
    let f14_pdf = b"%PDF-1.4\n%flow14-file-restore-unique-payload\n%%EOF\n";
    let (is_err, f14_up, _) = env
        .call_tool(
            alice_jwt,
            "upload_file",
            json!({
                "item_id": mcp_res_id,
                "filename": "f14-scan.pdf",
                "content_base64": B64_STD.encode(f14_pdf),
                "reason": "attach pdf for restore_item(file_id)"
            }),
        )
        .await?;
    assert!(!is_err, "f14 upload_file failed: {f14_up}");
    let f14_file_id = f14_up["id"]
        .as_str()
        .context("missing id on f14_up")?
        .to_string();

    // Archive item
    let (is_err, mcp_arch_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "id": mcp_res_id,
                "expected_version": 1,
                "reason": "archive for restore test"
            }),
        )
        .await?;
    assert!(!is_err);
    let mcp_arch_ver = mcp_arch_res["version"]
        .as_i64()
        .context("missing version on mcp_arch_res")?;

    // Write non-owner (`bob`) -> OWNER_ACCESS_REQUIRED
    let (is_err, bob_wr_mcp_res, _) = env
        .call_tool(
            bob_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_version": mcp_arch_ver,
                "reason": "non-owner cannot restore"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_wr_mcp_res["error"]["code"], "OWNER_ACCESS_REQUIRED");

    // Demote Bob to `read` -> still OWNER_ACCESS_REQUIRED
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item_access",
            json!({
                "id": mcp_res_id,
                "action": "set_member_role",
                "member": env.bob_role,
                "role": "read",
                "reason": "demote bob to read"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, bob_ro_mcp_res, _) = env
        .call_tool(
            bob_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_version": mcp_arch_ver,
                "reason": "readonly non-owner cannot restore"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_ro_mcp_res["error"]["code"], "OWNER_ACCESS_REQUIRED");

    // Stale expected_version -> VERSION_CONFLICT
    let (is_err, stale_mcp_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_version": 99,
                "reason": "stale version"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(stale_mcp_res["error"]["code"], "VERSION_CONFLICT");

    // Duplicate active (space, external_key) -> EXTERNAL_KEY_CONFLICT
    let (_, mcp_dup, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "title": "MCP Duplicate Key",
                "body": "Occupies f14-mcp-key.",
                "tags": ["flow14"],
                "external_key": "f14-mcp-key",
                "reason": "occupy f14-mcp-key"
            }),
        )
        .await?;
    let mcp_dup_id = mcp_dup["id"]
        .as_str()
        .context("missing id on mcp_dup")?
        .to_string();

    let (is_err, dup_mcp_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_version": mcp_arch_ver,
                "reason": "should conflict on external_key"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(dup_mcp_res["error"]["code"], "EXTERNAL_KEY_CONFLICT");

    // Archive duplicate, then restore -> succeeds (archived: false, changed: true)
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "id": mcp_dup_id, "expected_version": 1, "reason": "clear duplicate" }),
        )
        .await?;
    assert!(!is_err);

    // 14.6 MCP `manage_item(restore)` (file mode) - first test ITEM_ARCHIVED while parent is archived!
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "file_id": f14_file_id, "reason": "archive file before restore checks" }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, file_res_parent_arch, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "cannot restore file on archived parent item"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(file_res_parent_arch["error"]["code"], "ITEM_ARCHIVED");

    // Now restore parent item
    let (is_err, restored_item, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_version": mcp_arch_ver,
                "reason": "restore mcp_res_item"
            }),
        )
        .await?;
    assert!(!is_err, "manage_item(restore, id) failed: {restored_item}");
    assert_eq!(restored_item["target"], "item");
    assert_eq!(restored_item["archived"], false);
    assert_eq!(restored_item["changed"], true);

    // Idempotent item restore -> changed: false
    let (is_err, restored_item_idem, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_version": mcp_arch_ver,
                "reason": "idempotent restore"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(restored_item_idem["archived"], false);
    assert_eq!(restored_item_idem["changed"], false);

    // File restore permission checks: read-only bob -> WRITE_ACCESS_DENIED, non-vault kid -> VAULT_ACCESS_DENIED
    let (is_err, bob_ro_file_res, _) = env
        .call_tool(
            bob_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "readonly cannot restore file"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bob_ro_file_res["error"]["code"], "WRITE_ACCESS_DENIED");

    let (is_err, kid_novault_file_res, _) = env
        .call_tool(
            kid_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "non-vault cannot restore file"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(kid_novault_file_res["error"]["code"], "VAULT_ACCESS_DENIED");

    // Duplicate active (item_id, external_uri) on file restore -> EXTERNAL_KEY_CONFLICT
    let (is_err, dup_f14_up, _) = env
        .call_tool(
            alice_jwt,
            "upload_file",
            json!({
                "item_id": mcp_res_id,
                "filename": "f14-scan-dup.pdf",
                "content_base64": B64_STD.encode(f14_pdf),
                "reason": "attach duplicate blob uri"
            }),
        )
        .await?;
    assert!(!is_err);
    let dup_f14_file_id = dup_f14_up["id"]
        .as_str()
        .context("missing id on dup_f14_up")?
        .to_string();

    let (is_err, dup_file_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "duplicate active uri should conflict"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(dup_file_res["error"]["code"], "EXTERNAL_KEY_CONFLICT");

    // Archive duplicate file, then restore original file -> succeeds (changed: true), idempotent retry -> changed: false
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "file_id": dup_f14_file_id, "reason": "clear duplicate file uri" }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, file_restored, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "restore archived file"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "manage_item(restore, file_id) failed: {file_restored}"
    );
    assert_eq!(file_restored["target"], "file");
    assert_eq!(file_restored["archived"], false);
    assert_eq!(file_restored["changed"], true);

    let (is_err, file_restored_idem, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "idempotent file restore"
            }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(file_restored_idem["archived"], false);
    assert_eq!(file_restored_idem["changed"], false);

    Ok(())
}

async fn run_flow_15_circles_and_access_ui(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
    // Mint web sessions + CSRF tokens for Alice, Bob, and Kid
    let mint_session = |user_id: UserId, sub: &str| -> Result<String> {
        let tok = env.oauth.mint_web_session_token(user_id, sub)?;
        Ok(format!("lc_session={tok}"))
    };
    let alice_cookie = mint_session(env.alice_id, "rauthy-sub-alice")?;
    let bob_cookie = mint_session(env.bob_id, "rauthy-sub-bob")?;
    let kid_cookie = mint_session(env.kid_id, "rauthy-sub-kid")?;

    let fetch_csrf = |cookie: String| async move {
        let me: Value = env
            .http
            .get(format!("{}/api/me", env.base_url))
            .header(header::COOKIE, &cookie)
            .send()
            .await?
            .json()
            .await?;
        let csrf = me["csrf_token"]
            .as_str()
            .context("missing csrf_token on /api/me")?
            .to_string();
        Ok::<String, anyhow::Error>(csrf)
    };
    let alice_csrf = fetch_csrf(alice_cookie.clone()).await?;
    let bob_csrf = fetch_csrf(bob_cookie.clone()).await?;
    let kid_csrf = fetch_csrf(kid_cookie.clone()).await?;

    let circle_name = "flow15-circle";

    Box::pin(run_flow_15a_circles_api(
        env,
        alice_jwt,
        bob_jwt,
        kid_jwt,
        alice_cookie.clone(),
        alice_csrf.clone(),
        bob_cookie.clone(),
        bob_csrf.clone(),
        kid_cookie.clone(),
        kid_csrf.clone(),
        circle_name,
    ))
    .await?;

    let sec_item_id = Box::pin(run_flow_15b_document_access(
        env,
        alice_jwt,
        alice_cookie.clone(),
        alice_csrf.clone(),
        bob_cookie.clone(),
        bob_csrf.clone(),
        kid_cookie.clone(),
        kid_csrf.clone(),
        circle_name,
    ))
    .await?;

    Box::pin(run_flow_15c_secret_reveal(
        env,
        alice_jwt,
        alice_cookie.clone(),
        alice_csrf.clone(),
        kid_cookie.clone(),
        kid_csrf.clone(),
        &sec_item_id,
    ))
    .await?;

    Box::pin(run_flow_15d_secret_manage_and_space_move(
        env,
        alice_jwt,
        alice_cookie.clone(),
        alice_csrf.clone(),
        bob_cookie.clone(),
        bob_csrf.clone(),
        kid_cookie,
        kid_csrf,
        circle_name,
        &sec_item_id,
    ))
    .await?;

    Box::pin(run_flow_15e_item_links_api(
        env,
        alice_jwt,
        bob_jwt,
        alice_cookie,
        alice_csrf,
        bob_cookie,
        bob_csrf,
    ))
    .await?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_15a_circles_api(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
    alice_cookie: String,
    alice_csrf: String,
    bob_cookie: String,
    bob_csrf: String,
    kid_cookie: String,
    kid_csrf: String,
    circle_name: &str,
) -> Result<()> {
    let mut expected_known_users = vec![
        env.alice_role.clone(),
        env.bob_role.clone(),
        env.kid_role.clone(),
    ];
    expected_known_users.sort();

    // -------------------------------------------------------------------------
    // 15.1 Unauthenticated + CSRF / Origin guards on Circles API
    // -------------------------------------------------------------------------
    let unauth_circles = env
        .http
        .get(format!("{}/api/circles", env.base_url))
        .send()
        .await?;
    assert_eq!(unauth_circles.status(), StatusCode::UNAUTHORIZED);

    let missing_csrf = env
        .sources_api(
            reqwest::Method::POST,
            "/api/circles",
            Some(&alice_cookie),
            None,
            Some(json!({ "name": "flow15-blocked" })),
        )
        .await?;
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    let bad_csrf = env
        .sources_api(
            reqwest::Method::POST,
            "/api/circles",
            Some(&alice_cookie),
            Some("forged-csrf-token"),
            Some(json!({ "name": "flow15-blocked" })),
        )
        .await?;
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    let bad_origin = env
        .http
        .post(format!("{}/api/circles", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, "https://evil.example")
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({ "name": "flow15-blocked" }))
        .send()
        .await?;
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // -------------------------------------------------------------------------
    // 15.2 Web Console Circles API (`/api/circles/*`)
    // -------------------------------------------------------------------------
    let list_initial_resp = env
        .http
        .get(format!(
            "{}/api/circles?include_archived=true",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(list_initial_resp.status(), StatusCode::OK);
    let list_initial: Value = list_initial_resp.json().await?;
    let web_known_users: Vec<String> = list_initial["known_users"]
        .as_array()
        .context("missing known_users in GET /api/circles")?
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert_eq!(web_known_users, expected_known_users);
    assert!(
        list_initial["circles"]
            .as_array()
            .context("missing circles in GET /api/circles")?
            .iter()
            .any(|c| c["name"] == "family"),
        "expected default family circle in GET /api/circles: {list_initial}"
    );

    // Create circle (`POST /api/circles` -> 201 Created)
    let create_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/circles",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "name": circle_name,
                "description": "Initial Flow 15 circle",
                "auto_co_own": false,
                "reason": "e2e create flow15 circle"
            })),
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_body: Value = create_resp.json().await?;
    assert_eq!(created_body["circle"]["name"], circle_name);
    assert_eq!(
        created_body["circle"]["description"],
        "Initial Flow 15 circle"
    );
    assert_eq!(created_body["circle"]["auto_co_own"], false);
    assert_eq!(created_body["circle"]["my_role"], "owner");
    assert_eq!(created_body["circle"]["item_count"], 0);
    assert!(created_body["circle"]["archived_at"].is_null());

    // Update circle (`PUT /api/circles/{name}` -> 200 OK)
    let update_resp = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/circles/{circle_name}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "description": "Updated Flow 15 circle",
                "auto_co_own": true,
                "reason": "e2e update flow15 circle"
            })),
        )
        .await?;
    assert_eq!(update_resp.status(), StatusCode::OK);
    let updated_body: Value = update_resp.json().await?;
    assert_eq!(
        updated_body["circle"]["description"],
        "Updated Flow 15 circle"
    );
    assert_eq!(updated_body["circle"]["auto_co_own"], true);

    // Invite Bob (`read`) and Kid (`write`) -> 201 Created
    let invite_bob = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/circles/{circle_name}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.bob_role,
                "role": "read",
                "reason": "invite bob as read"
            })),
        )
        .await?;
    assert_eq!(invite_bob.status(), StatusCode::CREATED);

    let invite_kid = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/circles/{circle_name}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.kid_role,
                "role": "write",
                "reason": "invite kid as write"
            })),
        )
        .await?;
    assert_eq!(invite_kid.status(), StatusCode::CREATED);

    // Non-owner (Bob as `read`) gets 403 (`owner_access_required`), NOT 404 from UPDATE RLS
    let bob_update = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/circles/{circle_name}"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "description": "Bob unauthorized edit" })),
        )
        .await?;
    assert_eq!(bob_update.status(), StatusCode::FORBIDDEN);
    let bob_update_json: Value = bob_update.json().await?;
    assert_eq!(bob_update_json["code"], "owner_access_required");

    let bob_archive = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/circles/{circle_name}/archive"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "reason": "bob tries to archive" })),
        )
        .await?;
    assert_eq!(bob_archive.status(), StatusCode::FORBIDDEN);
    let bob_archive_json: Value = bob_archive.json().await?;
    assert_eq!(bob_archive_json["code"], "owner_access_required");

    // Promote Bob to `owner` via `PUT /api/circles/{name}/members/{member}`
    let promote_bob = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/circles/{circle_name}/members/{}", env.bob_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "role": "owner", "reason": "promote bob to co-owner" })),
        )
        .await?;
    assert_eq!(promote_bob.status(), StatusCode::OK);
    let promote_bob_json: Value = promote_bob.json().await?;
    assert!(
        promote_bob_json["circle"]["members"]
            .as_array()
            .context("missing members in promote_bob_json")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "owner")
    );

    // Co-owner protection: Alice cannot demote or remove co-owner Bob (`403 cannot_modify_co_owner`)
    let demote_co_owner = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/circles/{circle_name}/members/{}", env.bob_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "role": "write", "reason": "try demote co-owner" })),
        )
        .await?;
    assert_eq!(demote_co_owner.status(), StatusCode::FORBIDDEN);
    let demote_co_owner_json: Value = demote_co_owner.json().await?;
    assert_eq!(demote_co_owner_json["code"], "cannot_modify_co_owner");

    let remove_co_owner = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/circles/{circle_name}/members/{}", env.bob_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "try remove co-owner" })),
        )
        .await?;
    assert_eq!(remove_co_owner.status(), StatusCode::FORBIDDEN);
    let remove_co_owner_json: Value = remove_co_owner.json().await?;
    assert_eq!(remove_co_owner_json["code"], "cannot_modify_co_owner");

    // Seed an item owned solely by Kid and linked to `flow15-circle` so removing Kid detaches 1 item
    let (is_err, kid_item, _) = env
        .call_tool(
            kid_jwt,
            "save_item",
            json!({
                "title": "Flow 15 Kid Linked Note",
                "body": "Owned solely by kid and linked to flow15-circle.",
                "tags": ["flow15"],
                "reason": "seed kid item for detach count"
            }),
        )
        .await?;
    assert!(!is_err, "kid save_item failed: {kid_item}");
    let kid_item_id = kid_item["id"]
        .as_str()
        .context("missing id on kid_item")?
        .to_string();

    let kid_link_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{kid_item_id}/circles"),
            Some(&kid_cookie),
            Some(&kid_csrf),
            Some(json!({
                "circle": circle_name,
                "access": "read",
                "reason": "kid links own item to flow15-circle"
            })),
        )
        .await?;
    assert_eq!(kid_link_resp.status(), StatusCode::CREATED);

    // Remove non-owner Kid -> `200 OK`, `removed: true`, `detached_item_count: 1`
    let remove_kid = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/circles/{circle_name}/members/{}", env.kid_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "remove non-owner kid" })),
        )
        .await?;
    assert_eq!(remove_kid.status(), StatusCode::OK);
    let remove_kid_json: Value = remove_kid.json().await?;
    assert_eq!(remove_kid_json["removed"], true);
    assert_eq!(remove_kid_json["detached_item_count"], 1);
    assert!(remove_kid_json["circle"].is_object());

    // Self-leave by co-owner Bob -> `200 OK`, `removed: true`, `circle` omitted
    let bob_leave = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/circles/{circle_name}/members/{}", env.bob_role),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "reason": "bob self-leaves circle" })),
        )
        .await?;
    assert_eq!(bob_leave.status(), StatusCode::OK);
    let bob_leave_json: Value = bob_leave.json().await?;
    assert_eq!(bob_leave_json["removed"], true);
    assert!(bob_leave_json["circle"].is_null());

    // Last-owner protection on circle: Alice (now sole owner) cannot self-demote or self-leave (`409 last_owner_protected`)
    let alice_demote_self = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/circles/{circle_name}/members/{}", env.alice_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "role": "write", "reason": "last owner self-demote must fail" })),
        )
        .await?;
    assert_eq!(alice_demote_self.status(), StatusCode::CONFLICT);
    let alice_demote_self_json: Value = alice_demote_self.json().await?;
    assert_eq!(alice_demote_self_json["code"], "last_owner_protected");

    let alice_leave_self = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/circles/{circle_name}/members/{}", env.alice_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "last owner self-leave must fail" })),
        )
        .await?;
    assert_eq!(alice_leave_self.status(), StatusCode::CONFLICT);
    let alice_leave_self_json: Value = alice_leave_self.json().await?;
    assert_eq!(alice_leave_self_json["code"], "last_owner_protected");

    // Archive circle (`POST /api/circles/{name}/archive`)
    let archive_circle = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/circles/{circle_name}/archive"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "archive flow15 circle" })),
        )
        .await?;
    assert_eq!(archive_circle.status(), StatusCode::OK);
    let archive_circle_json: Value = archive_circle.json().await?;
    assert!(archive_circle_json["circle"]["archived_at"].is_string());

    // Verify `GET /api/circles` respects `include_archived=false` vs `include_archived=true`
    let web_active_only: Value = env
        .http
        .get(format!(
            "{}/api/circles?include_archived=false",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        !web_active_only["circles"]
            .as_array()
            .context("missing circles in web_active_only")?
            .iter()
            .any(|c| c["name"] == circle_name),
        "include_archived=false must hide archived circle"
    );

    let web_with_archived: Value = env
        .http
        .get(format!(
            "{}/api/circles?include_archived=true",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        web_with_archived["circles"]
            .as_array()
            .context("missing circles in web_with_archived")?
            .iter()
            .any(|c| c["name"] == circle_name && c["archived_at"].is_string()),
        "include_archived=true must include owner's archived circle"
    );

    // -------------------------------------------------------------------------
    // 15.3 MCP `manage_circle(action: "list")` (active + archived + known_users + validation)
    // -------------------------------------------------------------------------
    // Default (`include_archived` omitted -> true) returns active + archived circles + `known_users`
    let (is_err, mcp_list_default, _) = env
        .call_tool(alice_jwt, "manage_circle", json!({ "action": "list" }))
        .await?;
    assert!(!is_err, "manage_circle(list) failed: {mcp_list_default}");
    assert_eq!(mcp_list_default["action"], "list");
    let mcp_known_users: Vec<String> = mcp_list_default["known_users"]
        .as_array()
        .context("missing known_users in manage_circle(list)")?
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert_eq!(mcp_known_users, expected_known_users);
    let mcp_circles_default = mcp_list_default["circles"]
        .as_array()
        .context("missing circles in manage_circle(list)")?;
    assert!(
        mcp_circles_default
            .iter()
            .any(|c| c["name"] == "family" && c["archived_at"].is_null())
    );
    assert!(
        mcp_circles_default
            .iter()
            .any(|c| c["name"] == circle_name && c["archived_at"].is_string()),
        "default manage_circle(list) must include archived owned circle: {mcp_circles_default:?}"
    );

    // `include_archived: false` excludes archived circle
    let (is_err, mcp_list_active, _) = env
        .call_tool(
            alice_jwt,
            "manage_circle",
            json!({ "action": "list", "include_archived": false }),
        )
        .await?;
    assert!(
        !is_err,
        "manage_circle(list, false) failed: {mcp_list_active}"
    );
    assert!(
        !mcp_list_active["circles"]
            .as_array()
            .context("missing circles in mcp_list_active")?
            .iter()
            .any(|c| c["name"] == circle_name),
        "include_archived: false must exclude archived circle"
    );

    // Non-member Bob must not see Alice's archived circle even with `include_archived: true`
    let (is_err, bob_mcp_list, _) = env
        .call_tool(
            bob_jwt,
            "manage_circle",
            json!({ "action": "list", "include_archived": true }),
        )
        .await?;
    assert!(!is_err, "bob manage_circle(list) failed: {bob_mcp_list}");
    assert!(
        !bob_mcp_list["circles"]
            .as_array()
            .context("missing circles in bob_mcp_list")?
            .iter()
            .any(|c| c["name"] == circle_name),
        "non-owner/non-member bob must not see archived circle"
    );

    // `manage_circle(list)` rejects mutating fields (`circle`, `description`, `auto_co_own`, `member`, `role`)
    for bad_args in [
        json!({ "action": "list", "circle": circle_name }),
        json!({ "action": "list", "description": "nope" }),
        json!({ "action": "list", "auto_co_own": true }),
        json!({ "action": "list", "member": env.bob_role }),
        json!({ "action": "list", "role": "read" }),
    ] {
        let (is_err, bad_res, _) = env.call_tool(alice_jwt, "manage_circle", bad_args).await?;
        assert!(is_err, "mutating field on list must fail: {bad_res}");
        assert_eq!(bad_res["error"]["code"], "INVALID_INPUT");
    }

    // Mutating action rejects `include_archived`
    let (is_err, bad_mut_incl, _) = env
        .call_tool(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "restore",
                "circle": circle_name,
                "include_archived": true,
                "reason": "invalid param"
            }),
        )
        .await?;
    assert!(is_err);
    assert_eq!(bad_mut_incl["error"]["code"], "INVALID_INPUT");

    // Restore circle via Web Console (`POST /api/circles/{name}/restore`)
    let restore_circle = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/circles/{circle_name}/restore"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "restore flow15 circle" })),
        )
        .await?;
    assert_eq!(restore_circle.status(), StatusCode::OK);
    let restore_circle_json: Value = restore_circle.json().await?;
    assert!(restore_circle_json["circle"]["archived_at"].is_null());

    // Re-invite Bob as `owner` and Kid as `read` on `flow15-circle` for Document Access circle-unlink tests below
    let reinvite_bob = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/circles/{circle_name}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.bob_role,
                "role": "owner",
                "reason": "re-invite bob as circle owner"
            })),
        )
        .await?;
    assert_eq!(reinvite_bob.status(), StatusCode::CREATED);

    let reinvite_kid = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/circles/{circle_name}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.kid_role,
                "role": "read",
                "reason": "re-invite kid as circle read"
            })),
        )
        .await?;
    assert_eq!(reinvite_kid.status(), StatusCode::CREATED);

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_15b_document_access(
    env: &E2eEnv,
    alice_jwt: &str,
    alice_cookie: String,
    alice_csrf: String,
    bob_cookie: String,
    bob_csrf: String,
    kid_cookie: String,
    kid_csrf: String,
    circle_name: &str,
) -> Result<String> {
    // -------------------------------------------------------------------------
    // 15.4 Web Console Document Access API (`/api/content/items/{id}/{members,circles}*`)
    // -------------------------------------------------------------------------
    // Create a secret-bearing item owned by Alice
    let (is_err, sec_item, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "title": "Flow 15 Secret Sharing Target",
                "body": "Contains a vault secret for testing share confirmation.",
                "tags": ["flow15", "secret-share"],
                "reason": "create flow15 secret item"
            }),
        )
        .await?;
    assert!(!is_err, "create sec_item failed: {sec_item}");
    let sec_item_id = sec_item["id"]
        .as_str()
        .context("missing id on sec_item")?
        .to_string();

    let (is_err, set_sec_res, _) = env
        .call_tool(
            alice_jwt,
            "set_secret",
            json!({
                "id": sec_item_id,
                "secret": { "passport_number": "FLOW15-SECRET-9999" },
                "reason": "attach vault secret for share gate test"
            }),
        )
        .await?;
    assert!(!is_err, "set_secret failed: {set_sec_res}");

    // `GET /api/content/items/{id}` returns `my_access`, `has_secret`, `members`, and `circles`
    let detail_resp = env
        .http
        .get(format!("{}/api/content/items/{sec_item_id}", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail: Value = detail_resp.json().await?;
    assert_eq!(detail["my_access"], "owner");
    assert_eq!(detail["has_secret"], true);
    let detail_members = detail["members"]
        .as_array()
        .context("missing members on GET /api/content/items/{id}")?;
    assert_eq!(detail_members.len(), 1);
    assert_eq!(detail_members[0]["member"], env.alice_role);
    assert_eq!(detail_members[0]["role"], "owner");
    assert_eq!(detail_members[0]["from_version"], 1);
    assert_eq!(
        detail["circles"]
            .as_array()
            .context("missing circles on GET /api/content/items/{id}")?
            .len(),
        0
    );

    // CSRF + bad Origin guard on `/api/content/items/{id}/members`
    let doc_missing_csrf = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/members"),
            Some(&alice_cookie),
            None,
            Some(json!({ "member": env.bob_role, "role": "read" })),
        )
        .await?;
    assert_eq!(doc_missing_csrf.status(), StatusCode::FORBIDDEN);

    let doc_bad_origin = env
        .http
        .post(format!(
            "{}/api/content/items/{sec_item_id}/members",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, "https://evil.example")
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({ "member": env.bob_role, "role": "read" }))
        .send()
        .await?;
    assert_eq!(doc_bad_origin.status(), StatusCode::FORBIDDEN);

    // `POST /members` on secret-bearing item WITHOUT `confirm_share_secret: true` -> 409 `secret_share_confirmation_required`
    let share_no_confirm = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.bob_role,
                "role": "read",
                "reason": "attempt unconfirmed secret share"
            })),
        )
        .await?;
    assert_eq!(share_no_confirm.status(), StatusCode::CONFLICT);
    let share_no_confirm_json: Value = share_no_confirm.json().await?;
    assert_eq!(
        share_no_confirm_json["code"],
        "secret_share_confirmation_required"
    );
    assert_eq!(
        share_no_confirm_json["error"]["code"],
        "secret_share_confirmation_required"
    );

    // `POST /members` WITH `confirm_share_secret: true` -> 201 Created
    let share_confirmed = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.bob_role,
                "role": "read",
                "confirm_share_secret": true,
                "reason": "confirmed secret share with bob"
            })),
        )
        .await?;
    assert_eq!(share_confirmed.status(), StatusCode::CREATED);
    let share_confirmed_json: Value = share_confirmed.json().await?;
    assert_eq!(share_confirmed_json["has_secret"], true);
    assert!(
        share_confirmed_json["members"]
            .as_array()
            .context("missing members in share_confirmed_json")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "read")
    );

    // Non-owner Bob cannot mutate item ACL (`403 owner_access_required`, NOT 404)
    let bob_add_member = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/members"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({
                "member": env.kid_role,
                "role": "read",
                "confirm_share_secret": true
            })),
        )
        .await?;
    assert_eq!(bob_add_member.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bob_add_member.json::<Value>().await?["code"],
        "owner_access_required"
    );

    let bob_set_role = env
        .sources_api(
            reqwest::Method::PUT,
            &format!(
                "/api/content/items/{sec_item_id}/members/{}",
                env.alice_role
            ),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "role": "read" })),
        )
        .await?;
    assert_eq!(bob_set_role.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bob_set_role.json::<Value>().await?["code"],
        "owner_access_required"
    );

    // Alice promotes Bob to `owner` on item -> 200 OK
    let item_promote_bob = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{sec_item_id}/members/{}", env.bob_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "role": "owner", "reason": "make bob co-owner" })),
        )
        .await?;
    assert_eq!(item_promote_bob.status(), StatusCode::OK);

    // Co-owner protection on item (`403 cannot_modify_co_owner`)
    let item_demote_co_owner = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{sec_item_id}/members/{}", env.bob_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "role": "write" })),
        )
        .await?;
    assert_eq!(item_demote_co_owner.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        item_demote_co_owner.json::<Value>().await?["code"],
        "cannot_modify_co_owner"
    );

    let item_remove_co_owner = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{sec_item_id}/members/{}", env.bob_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "cannot remove co-owner" })),
        )
        .await?;
    assert_eq!(item_remove_co_owner.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        item_remove_co_owner.json::<Value>().await?["code"],
        "cannot_modify_co_owner"
    );

    // Bob self-leaves item (`DELETE /api/content/items/{id}/members/{bob}` -> 200 OK, `my_access: null`)
    let bob_leave_item = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{sec_item_id}/members/{}", env.bob_role),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "reason": "bob leaves item" })),
        )
        .await?;
    assert_eq!(bob_leave_item.status(), StatusCode::OK);
    let bob_leave_item_json: Value = bob_leave_item.json().await?;
    assert!(bob_leave_item_json["my_access"].is_null());

    // Last-owner protection on item (`409 last_owner_protected`)
    let item_last_owner_demote = env
        .sources_api(
            reqwest::Method::PUT,
            &format!(
                "/api/content/items/{sec_item_id}/members/{}",
                env.alice_role
            ),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "role": "write" })),
        )
        .await?;
    assert_eq!(item_last_owner_demote.status(), StatusCode::CONFLICT);
    assert_eq!(
        item_last_owner_demote.json::<Value>().await?["code"],
        "last_owner_protected"
    );

    let item_last_owner_leave = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!(
                "/api/content/items/{sec_item_id}/members/{}",
                env.alice_role
            ),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "last owner cannot leave" })),
        )
        .await?;
    assert_eq!(item_last_owner_leave.status(), StatusCode::CONFLICT);
    assert_eq!(
        item_last_owner_leave.json::<Value>().await?["code"],
        "last_owner_protected"
    );

    // `POST /circles` on secret-bearing item WITHOUT `confirm_share_secret: true` -> 409 `secret_share_confirmation_required`
    let link_no_confirm = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/circles"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "circle": circle_name,
                "access": "read",
                "reason": "attempt unconfirmed secret circle link"
            })),
        )
        .await?;
    assert_eq!(link_no_confirm.status(), StatusCode::CONFLICT);
    assert_eq!(
        link_no_confirm.json::<Value>().await?["code"],
        "secret_share_confirmation_required"
    );

    // `POST /circles` WITH `confirm_share_secret: true` -> 201 Created (`access: "read"`)
    let link_confirmed = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/circles"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "circle": circle_name,
                "access": "read",
                "confirm_share_secret": true,
                "reason": "confirmed link to flow15-circle"
            })),
        )
        .await?;
    assert_eq!(link_confirmed.status(), StatusCode::CREATED);
    let link_confirmed_json: Value = link_confirmed.json().await?;
    assert!(
        link_confirmed_json["circles"]
            .as_array()
            .context("missing circles in link_confirmed_json")?
            .iter()
            .any(|c| c["circle"] == circle_name && c["access"] == "read")
    );

    // `PUT /circles/{circle}` toggle cap `read` -> `write` by item owner Alice -> 200 OK
    let cap_write = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{sec_item_id}/circles/{circle_name}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "access": "write", "reason": "raise circle cap to write" })),
        )
        .await?;
    assert_eq!(cap_write.status(), StatusCode::OK);
    let cap_write_json: Value = cap_write.json().await?;
    assert!(
        cap_write_json["circles"]
            .as_array()
            .context("missing circles in cap_write_json")?
            .iter()
            .any(|c| c["circle"] == circle_name && c["access"] == "write")
    );

    // Non-owner (Kid, who has `read` in `flow15-circle`) cannot toggle cap or unlink -> `403 owner_access_required`
    let kid_cap = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{sec_item_id}/circles/{circle_name}"),
            Some(&kid_cookie),
            Some(&kid_csrf),
            Some(json!({ "access": "read" })),
        )
        .await?;
    assert_eq!(kid_cap.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        kid_cap.json::<Value>().await?["code"],
        "owner_access_required"
    );

    let kid_unlink = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{sec_item_id}/circles/{circle_name}"),
            Some(&kid_cookie),
            Some(&kid_csrf),
            Some(json!({ "reason": "non-owner unlink must fail" })),
        )
        .await?;
    assert_eq!(kid_unlink.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        kid_unlink.json::<Value>().await?["code"],
        "owner_access_required"
    );

    // Circle owner (Bob is `owner` of `flow15-circle`, NOT owner of `sec_item_id`) CAN unlink -> 200 OK
    let bob_circle_owner_unlink = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{sec_item_id}/circles/{circle_name}"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "reason": "circle owner unlinks item" })),
        )
        .await?;
    assert_eq!(bob_circle_owner_unlink.status(), StatusCode::OK);
    let bob_unlink_json: Value = bob_circle_owner_unlink.json().await?;
    assert!(bob_unlink_json["my_access"].is_null());

    // Re-link and verify item owner (Alice) can also unlink -> 200 OK
    let relink = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/circles"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "circle": circle_name,
                "access": "write",
                "confirm_share_secret": true,
                "reason": "re-link for item owner unlink test"
            })),
        )
        .await?;
    assert_eq!(relink.status(), StatusCode::CREATED);

    let alice_unlink = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{sec_item_id}/circles/{circle_name}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "item owner unlinks circle" })),
        )
        .await?;
    assert_eq!(alice_unlink.status(), StatusCode::OK);
    let alice_unlink_json: Value = alice_unlink.json().await?;
    assert_eq!(
        alice_unlink_json["circles"]
            .as_array()
            .context("missing circles in alice_unlink_json")?
            .len(),
        0
    );

    // Archived item share rejected (`409 item_archived`) for both `/members` and `/circles`
    let (is_err, arch_item, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "title": "Flow 15 Archived Share Guard",
                "body": "Archived items must reject sharing.",
                "tags": ["flow15"],
                "reason": "create archived item share test"
            }),
        )
        .await?;
    assert!(!is_err, "create arch_item failed: {arch_item}");
    let arch_item_id = arch_item["id"]
        .as_str()
        .context("missing id on arch_item")?
        .to_string();

    let (is_err, arch_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "id": arch_item_id, "expected_version": 1, "reason": "archive before share" }),
        )
        .await?;
    assert!(!is_err, "manage_item(archive) failed: {arch_res}");

    let share_archived_member = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{arch_item_id}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "member": env.bob_role, "role": "read" })),
        )
        .await?;
    assert_eq!(share_archived_member.status(), StatusCode::CONFLICT);
    assert_eq!(
        share_archived_member.json::<Value>().await?["code"],
        "item_archived"
    );

    let share_archived_circle = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{arch_item_id}/circles"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "circle": circle_name, "access": "read" })),
        )
        .await?;
    assert_eq!(share_archived_circle.status(), StatusCode::CONFLICT);
    assert_eq!(
        share_archived_circle.json::<Value>().await?["code"],
        "item_archived"
    );

    Ok(sec_item_id)
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_15c_secret_reveal(
    env: &E2eEnv,
    alice_jwt: &str,
    alice_cookie: String,
    alice_csrf: String,
    kid_cookie: String,
    kid_csrf: String,
    sec_item_id: &str,
) -> Result<()> {
    // 1. `GET /api/content/items/{id}` remains strictly existence-only (`has_secret: true`, zero values/keys)
    let item_detail_resp = env
        .http
        .get(format!("{}/api/content/items/{sec_item_id}", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(item_detail_resp.status(), StatusCode::OK);
    let item_detail_txt = item_detail_resp.text().await?;
    assert!(
        !item_detail_txt.contains("FLOW15-SECRET-9999"),
        "GET /api/content/items/{{id}} MUST NEVER leak secret values"
    );
    assert!(
        !item_detail_txt.contains("passport_number"),
        "GET /api/content/items/{{id}} MUST NEVER leak secret key names"
    );
    let item_detail_json: Value = serde_json::from_str(&item_detail_txt)?;
    assert_eq!(item_detail_json["has_secret"], true);

    // 2. Unauthenticated, missing CSRF, and bad Origin -> 401 / 403
    let unauth_reveal = env
        .http
        .post(format!(
            "{}/api/content/items/{sec_item_id}/secret/reveal",
            env.base_url
        ))
        .send()
        .await?;
    assert_eq!(unauth_reveal.status(), StatusCode::UNAUTHORIZED);

    let missing_csrf_reveal = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/secret/reveal"),
            Some(&alice_cookie),
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(missing_csrf_reveal.status(), StatusCode::FORBIDDEN);

    let bad_origin_reveal = env
        .http
        .post(format!(
            "{}/api/content/items/{sec_item_id}/secret/reveal",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .header(header::ORIGIN, "https://evil.example")
        .header("x-csrf-token", &alice_csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(bad_origin_reveal.status(), StatusCode::FORBIDDEN);

    // 3. Non-vault user (Kid) gets `403 vault_access_denied` even when granted read access to the item
    let share_kid_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.kid_role,
                "role": "read",
                "confirm_share_secret": true,
                "reason": "grant non-vault kid read access for reveal denial test"
            })),
        )
        .await?;
    assert_eq!(share_kid_resp.status(), StatusCode::CREATED);

    let kid_reveal = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/secret/reveal"),
            Some(&kid_cookie),
            Some(&kid_csrf),
            Some(json!({ "reason": "non-vault reveal must be denied" })),
        )
        .await?;
    assert_eq!(kid_reveal.status(), StatusCode::FORBIDDEN);
    let kid_reveal_json: Value = kid_reveal.json().await?;
    assert_eq!(kid_reveal_json["code"], "vault_access_denied");

    // 4. Vault-enabled owner (Alice) reveals current secret -> 200 OK + security headers + audited READ row
    let reveal_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/secret/reveal"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "reason": "e2e web console secret reveal" })),
        )
        .await?;
    assert_eq!(reveal_resp.status(), StatusCode::OK);
    let cc = reveal_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        cc.contains("no-store"),
        "secret reveal must return Cache-Control: no-store, got: {cc}"
    );
    assert_eq!(
        reveal_resp
            .headers()
            .get(header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        reveal_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let reveal_json: Value = reveal_resp.json().await?;
    assert_eq!(reveal_json["item_id"], sec_item_id);
    assert_eq!(reveal_json["version"], 1);
    assert_eq!(reveal_json["latest_version"], 1);
    assert_eq!(reveal_json["is_historical"], false);
    assert_eq!(reveal_json["data"]["passport_number"], "FLOW15-SECRET-9999");

    // Verify atomic READ audit row in `context.audit_log` (actor_app = AUDIT_ACTOR_UI, key names only, zero values)
    let sec_uuid = Uuid::parse_str(sec_item_id)?;
    let audit_row = sqlx::query(
        "SELECT changed_by, actor_app, change_reason, changed_fields,
                COALESCE(old_data::text, '') AS old_txt,
                COALESCE(new_data::text, '') AS new_txt
         FROM context.audit_log
         WHERE item_id = $1::uuid
           AND table_name = 'vault.secrets'
           AND action = 'READ'
           AND actor_app = $2
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(sec_uuid)
    .bind(lifecontext_mcp::sources::store::AUDIT_ACTOR_UI)
    .fetch_optional(&env.ephemeral_admin_pool)
    .await?
    .context("expected READ audit_log row with web console actor_app after secret reveal")?;
    let changed_by: String = sqlx::Row::get(&audit_row, "changed_by");
    let actor_app: String = sqlx::Row::get(&audit_row, "actor_app");
    let change_reason: Option<String> = sqlx::Row::get(&audit_row, "change_reason");
    let changed_fields: Option<Vec<String>> = sqlx::Row::get(&audit_row, "changed_fields");
    let old_txt: String = sqlx::Row::get(&audit_row, "old_txt");
    let new_txt: String = sqlx::Row::get(&audit_row, "new_txt");
    assert_eq!(changed_by, env.alice_role);
    assert_eq!(actor_app, lifecontext_mcp::sources::store::AUDIT_ACTOR_UI);
    assert_eq!(
        change_reason.as_deref(),
        Some("e2e web console secret reveal")
    );
    assert_eq!(changed_fields, Some(vec!["passport_number".to_string()]));
    assert!(
        !old_txt.contains("FLOW15-SECRET-9999") && !new_txt.contains("FLOW15-SECRET-9999"),
        "audit_log MUST NEVER store raw secret values"
    );

    // 5. Historical secret version reveal (`version: 1` after updating secret to v2)
    let (is_err, upd_sec, _) = env
        .call_tool(
            alice_jwt,
            "set_secret",
            json!({
                "id": sec_item_id,
                "secret": { "passport_number": "FLOW15-SECRET-V2" },
                "reason": "rotate secret to v2 for historical reveal test"
            }),
        )
        .await?;
    assert!(!is_err, "set_secret v2 failed: {upd_sec}");

    let hist_reveal = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{sec_item_id}/secret/reveal"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "version": 1, "reason": "inspect v1 historical secret" })),
        )
        .await?;
    assert_eq!(hist_reveal.status(), StatusCode::OK);
    let hist_json: Value = hist_reveal.json().await?;
    assert_eq!(hist_json["version"], 1);
    assert_eq!(hist_json["latest_version"], 2);
    assert_eq!(hist_json["is_historical"], true);
    assert_eq!(hist_json["data"]["passport_number"], "FLOW15-SECRET-9999");

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_15d_secret_manage_and_space_move(
    env: &E2eEnv,
    alice_jwt: &str,
    alice_cookie: String,
    alice_csrf: String,
    bob_cookie: String,
    bob_csrf: String,
    kid_cookie: String,
    kid_csrf: String,
    circle_name: &str,
    sec_item_id: &str,
) -> Result<()> {
    // 1. Enriched GET /api/content/items/{id} metadata (secret_version, can_reveal_secret, can_manage_secret)
    let alice_detail_resp = env
        .http
        .get(format!("{}/api/content/items/{sec_item_id}", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(alice_detail_resp.status(), StatusCode::OK);
    let alice_detail_txt = alice_detail_resp.text().await?;
    assert!(!alice_detail_txt.contains("FLOW15-SECRET-V2"));
    assert!(!alice_detail_txt.contains("passport_number"));
    let alice_detail: Value = serde_json::from_str(&alice_detail_txt)?;
    assert_eq!(alice_detail["has_secret"], true);
    assert_eq!(alice_detail["secret_version"], 2);
    assert_eq!(alice_detail["can_reveal_secret"], true);
    assert_eq!(alice_detail["can_manage_secret"], true);

    let kid_detail_resp = env
        .http
        .get(format!("{}/api/content/items/{sec_item_id}", env.base_url))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?;
    assert_eq!(kid_detail_resp.status(), StatusCode::OK);
    let kid_detail: Value = kid_detail_resp.json().await?;
    assert_eq!(kid_detail["has_secret"], false);
    assert!(kid_detail["secret_version"].is_null());
    assert_eq!(kid_detail["can_reveal_secret"], false);
    assert_eq!(kid_detail["can_manage_secret"], false);

    // 2. GET /api/content/items/{id}/secret/versions (metadata only; 403 for non-vault; 404 for unknown)
    let ver_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{sec_item_id}/secret/versions",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(ver_resp.status(), StatusCode::OK);
    let ver_cc = ver_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(ver_cc.contains("no-store"));
    let ver_txt = ver_resp.text().await?;
    assert!(!ver_txt.contains("FLOW15-SECRET"));
    assert!(!ver_txt.contains("passport_number"));
    let ver_json: Value = serde_json::from_str(&ver_txt)?;
    assert_eq!(ver_json["item_id"], sec_item_id);
    assert_eq!(ver_json["latest_version"], 2);
    let versions = ver_json["versions"]
        .as_array()
        .context("missing versions array")?;
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0]["version"], 2);
    assert_eq!(versions[1]["version"], 1);
    assert!(versions[0].get("data").is_none());

    let kid_ver_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{sec_item_id}/secret/versions",
            env.base_url
        ))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?;
    assert_eq!(kid_ver_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        kid_ver_resp.json::<Value>().await?["code"],
        "vault_access_denied"
    );

    let missing_ver_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{}/secret/versions",
            env.base_url,
            Uuid::now_v7()
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?;
    assert_eq!(missing_ver_resp.status(), StatusCode::NOT_FOUND);

    // 3. Create fresh item for PUT /secret and PUT /space lifecycle
    let (is_err, new_item, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "title": "Flow 15d Secret & Space Move Target",
                "body": "Testing web console secret CRUD and space move.",
                "tags": ["flow15d"],
                "reason": "create flow15d item"
            }),
        )
        .await?;
    assert!(!is_err, "create flow15d item failed: {new_item}");
    let item_id = new_item["id"]
        .as_str()
        .context("missing id on flow15d item")?
        .to_string();

    // Empty secret state: can_manage_secret=true, can_reveal_secret=false, secret_version=null
    let empty_detail: Value = env
        .http
        .get(format!("{}/api/content/items/{item_id}", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(empty_detail["has_secret"], false);
    assert!(empty_detail["secret_version"].is_null());
    assert_eq!(empty_detail["can_reveal_secret"], false);
    assert_eq!(empty_detail["can_manage_secret"], true);

    let empty_vers: Value = env
        .http
        .get(format!(
            "{}/api/content/items/{item_id}/secret/versions",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert!(empty_vers["latest_version"].is_null());
    assert_eq!(
        empty_vers["versions"]
            .as_array()
            .context("missing empty versions array")?
            .len(),
        0
    );

    // CSRF guard on PUT /secret
    let put_no_csrf = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/secret"),
            Some(&alice_cookie),
            None,
            Some(json!({ "data": { "api_key": "TOP-SECRET-123" } })),
        )
        .await?;
    assert_eq!(put_no_csrf.status(), StatusCode::FORBIDDEN);

    // Create secret with expected_version: 0 -> 200 OK (v1, metadata only, no-store/no-cache)
    let put_v1 = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/secret"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "data": { "api_key": "TOP-SECRET-123", "retries": 3 },
                "expected_version": 0,
                "reason": "initial web console secret"
            })),
        )
        .await?;
    assert_eq!(put_v1.status(), StatusCode::OK);
    assert!(
        put_v1
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .contains("no-store")
    );
    assert_eq!(
        put_v1
            .headers()
            .get(header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    let put_v1_txt = put_v1.text().await?;
    assert!(!put_v1_txt.contains("TOP-SECRET-123"));
    assert!(!put_v1_txt.contains("api_key"));
    let put_v1_json: Value = serde_json::from_str(&put_v1_txt)?;
    assert_eq!(put_v1_json["item_id"], item_id);
    assert_eq!(put_v1_json["version"], 1);
    assert_eq!(put_v1_json["updated_by"], env.alice_role);

    // Stale expected_version -> 409 version_conflict
    let put_stale = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/secret"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "data": { "api_key": "STALE-WRITE" },
                "expected_version": 0
            })),
        )
        .await?;
    assert_eq!(put_stale.status(), StatusCode::CONFLICT);
    assert_eq!(put_stale.json::<Value>().await?["code"], "version_conflict");

    // Matching expected_version: 1 -> 200 OK (v2)
    let put_v2 = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/secret"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "data": { "api_key": "ROTATED-SECRET-456" },
                "expected_version": 1,
                "reason": "rotate web console secret"
            })),
        )
        .await?;
    assert_eq!(put_v2.status(), StatusCode::OK);
    assert_eq!(put_v2.json::<Value>().await?["version"], 2);

    // Share item with Bob as `read` -> Bob can reveal but cannot manage secret (403 write_access_denied)
    let share_bob = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{item_id}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "member": env.bob_role,
                "role": "read",
                "confirm_share_secret": true
            })),
        )
        .await?;
    assert_eq!(share_bob.status(), StatusCode::CREATED);

    let bob_detail: Value = env
        .http
        .get(format!("{}/api/content/items/{item_id}", env.base_url))
        .header(header::COOKIE, &bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(bob_detail["has_secret"], true);
    assert_eq!(bob_detail["secret_version"], 2);
    assert_eq!(bob_detail["can_reveal_secret"], true);
    assert_eq!(bob_detail["can_manage_secret"], false);

    let bob_put_sec = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/secret"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "data": { "api_key": "BOB-HACK" } })),
        )
        .await?;
    assert_eq!(bob_put_sec.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bob_put_sec.json::<Value>().await?["code"],
        "write_access_denied"
    );

    // Non-vault Kid -> 403 vault_access_denied
    let kid_put_sec = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/secret"),
            Some(&kid_cookie),
            Some(&kid_csrf),
            Some(json!({ "data": { "api_key": "KID-HACK" } })),
        )
        .await?;
    assert_eq!(kid_put_sec.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        kid_put_sec.json::<Value>().await?["code"],
        "vault_access_denied"
    );

    // 4. PUT /api/content/items/{id}/space
    // Non-owner Bob -> 403 owner_access_required
    let bob_move = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/space"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "space": circle_name, "confirm_share_secret": true })),
        )
        .await?;
    assert_eq!(bob_move.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bob_move.json::<Value>().await?["code"],
        "owner_access_required"
    );

    // Owner Alice moving secret-bearing item to circle WITHOUT confirm_share_secret -> 409 secret_share_confirmation_required
    let move_no_confirm = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/space"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "space": circle_name })),
        )
        .await?;
    assert_eq!(move_no_confirm.status(), StatusCode::CONFLICT);
    let move_no_confirm_json: Value = move_no_confirm.json().await?;
    assert_eq!(
        move_no_confirm_json["code"],
        "secret_share_confirmation_required"
    );
    assert_eq!(move_no_confirm_json["error"]["details"]["has_secret"], true);

    // Owner Alice moving with confirm_share_secret: true -> 200 OK with reloaded circles & members
    let move_to_circle = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/space"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "space": circle_name,
                "confirm_share_secret": true,
                "reason": "move to flow15 circle"
            })),
        )
        .await?;
    assert_eq!(move_to_circle.status(), StatusCode::OK);
    let moved_json: Value = move_to_circle.json().await?;
    assert_eq!(moved_json["item_id"], item_id);
    assert_eq!(moved_json["space"], circle_name);
    assert_eq!(moved_json["has_secret"], true);
    assert_eq!(moved_json["my_access"], "owner");
    assert!(
        moved_json["circles"]
            .as_array()
            .context("missing circles on space move response")?
            .iter()
            .any(|c| c["circle"] == circle_name)
    );
    let moved_ver = moved_json["version"]
        .as_i64()
        .context("missing version on space move response")?;

    // Moving to invalid/non-member circle -> 403 space_access_denied
    let move_invalid = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/space"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "space": "nonexistent-circle-xyz",
                "confirm_share_secret": true
            })),
        )
        .await?;
    assert_eq!(move_invalid.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        move_invalid.json::<Value>().await?["code"],
        "space_access_denied"
    );

    // Moving back to personal space does NOT require confirm_share_secret
    let move_back_personal = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/space"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "space": env.alice_role })),
        )
        .await?;
    assert_eq!(move_back_personal.status(), StatusCode::OK);
    let back_json: Value = move_back_personal.json().await?;
    assert_eq!(back_json["space"], env.alice_role);
    let back_ver = back_json["version"]
        .as_i64()
        .context("missing version after move back")?;
    assert!(back_ver > moved_ver);
    assert!(
        !back_json["circles"]
            .as_array()
            .context("missing circles after move back")?
            .iter()
            .any(|c| c["circle"] == circle_name)
    );

    // Archive item -> can_manage_secret=false, PUT /secret & PUT /space return 409 item_archived
    let arch_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{item_id}/archive"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": back_ver })),
        )
        .await?;
    assert_eq!(arch_resp.status(), StatusCode::OK);

    let arch_detail: Value = env
        .http
        .get(format!(
            "{}/api/content/items/{item_id}?include_archived=true",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(arch_detail["can_reveal_secret"], true);
    assert_eq!(arch_detail["can_manage_secret"], false);

    let arch_put_sec = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/secret"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "data": { "api_key": "ARCHIVED-EDIT" } })),
        )
        .await?;
    assert_eq!(arch_put_sec.status(), StatusCode::CONFLICT);
    assert_eq!(arch_put_sec.json::<Value>().await?["code"], "item_archived");

    let arch_move = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/content/items/{item_id}/space"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "space": circle_name, "confirm_share_secret": true })),
        )
        .await?;
    assert_eq!(arch_move.status(), StatusCode::CONFLICT);
    assert_eq!(arch_move.json::<Value>().await?["code"], "item_archived");

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_15e_item_links_api(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    alice_cookie: String,
    alice_csrf: String,
    bob_cookie: String,
    bob_csrf: String,
) -> Result<()> {
    // 1. Seed source, target, archived, Alice-private, and Bob-personal items.
    let save_item = |jwt: String, title: &'static str, space: String| async move {
        let (is_err, res, _) = env
            .call_tool(
                &jwt,
                "save_item",
                json!({
                    "space": space,
                    "title": title,
                    "body": format!("Summary for {title}."),
                    "tags": ["flow15e"],
                    "reason": "seed item for console item_links E2E"
                }),
            )
            .await?;
        assert!(!is_err, "save_item({title}) failed: {res}");
        let id = res["id"]
            .as_str()
            .context("missing id on save_item")?
            .to_string();
        Ok::<String, anyhow::Error>(id)
    };

    let src_id = save_item(
        alice_jwt.to_string(),
        "Flow15e Source Doc",
        env.alice_space.clone(),
    )
    .await?;
    let dst_id = save_item(
        alice_jwt.to_string(),
        "Flow15e Target Doc",
        env.alice_space.clone(),
    )
    .await?;
    let arch_id = save_item(
        alice_jwt.to_string(),
        "Flow15e Archived Doc",
        env.alice_space.clone(),
    )
    .await?;
    let priv_id = save_item(
        alice_jwt.to_string(),
        "Flow15e Alice Private Doc",
        env.alice_space.clone(),
    )
    .await?;
    let bob_id = save_item(
        bob_jwt.to_string(),
        "Flow15e Bob Personal Doc",
        env.bob_role.clone(),
    )
    .await?;

    // Share src_id & dst_id with Bob as read-only; archive arch_id.
    for shared_id in [&src_id, &dst_id] {
        let share_resp = env
            .sources_api(
                reqwest::Method::POST,
                &format!("/api/content/items/{shared_id}/members"),
                Some(&alice_cookie),
                Some(&alice_csrf),
                Some(json!({ "member": env.bob_role, "role": "read" })),
            )
            .await?;
        assert_eq!(share_resp.status(), StatusCode::CREATED);
    }
    let arch_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{arch_id}/archive"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "expected_version": 1 })),
        )
        .await?;
    assert_eq!(arch_resp.status(), StatusCode::OK);

    // 2. Unauthenticated 401 & missing-CSRF 403 guards.
    for method in [reqwest::Method::POST, reqwest::Method::DELETE] {
        let unauth = env
            .sources_api(
                method.clone(),
                &format!("/api/content/items/{src_id}/links"),
                None,
                None,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            )
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let no_csrf = env
            .sources_api(
                method,
                &format!("/api/content/items/{src_id}/links"),
                Some(&alice_cookie),
                None,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            )
            .await?;
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    }

    // 3. Validation 400 checks (self-link, bad relation, control-char note, unknown field).
    for bad_body in [
        json!({ "to_id": src_id, "relation": "related_to" }),
        json!({ "to_id": dst_id, "relation": "bad-slug" }),
        json!({ "to_id": dst_id, "relation": "part_of", "note": "bad\nline" }),
        json!({ "to_id": dst_id, "relation": "part_of", "extra": true }),
    ] {
        let bad = env
            .sources_api(
                reqwest::Method::POST,
                &format!("/api/content/items/{src_id}/links"),
                Some(&alice_cookie),
                Some(&alice_csrf),
                Some(bad_body),
            )
            .await?;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    }

    // 4. Create link -> 200 OK & visible in /relations.
    let created_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{src_id}/links"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "to_id": dst_id,
                "relation": "Evidence_For",
                "note": "  Initial exhibit note  "
            })),
        )
        .await?;
    assert_eq!(created_resp.status(), StatusCode::OK);
    let created_json: Value = created_resp.json().await?;
    assert_eq!(created_json["from_id"], src_id);
    assert_eq!(created_json["to_id"], dst_id);
    assert_eq!(created_json["relation"], "evidence_for");
    assert_eq!(created_json["note"], "Initial exhibit note");
    assert_eq!(created_json["created_by"], env.alice_role);
    assert!(
        created_json["created_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 5. Upsert note on same (from_id, to_id, relation) -> 200 OK with updated note.
    let upsert_resp = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{src_id}/links"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "to_id": dst_id,
                "relation": "evidence_for",
                "note": "Updated exhibit note"
            })),
        )
        .await?;
    assert_eq!(upsert_resp.status(), StatusCode::OK);
    let upsert_json: Value = upsert_resp.json().await?;
    assert_eq!(upsert_json["note"], "Updated exhibit note");

    let rel_after_upsert: Value = env
        .http
        .get(format!(
            "{}/api/content/items/{src_id}/relations",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    let rel_links = rel_after_upsert["links"]
        .as_array()
        .context("missing links array after upsert")?;
    assert!(rel_links.iter().any(|l| {
        l["direction"] == "outgoing"
            && l["relation"] == "evidence_for"
            && l["note"] == "Updated exhibit note"
            && l["item"]["id"] == dst_id
    }));

    // 6. Read-only denial (403 write_access_denied) on both POST and DELETE.
    let ro_post = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{src_id}/links"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "to_id": dst_id, "relation": "related_to" })),
        )
        .await?;
    assert_eq!(ro_post.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ro_post.json::<Value>().await?["code"],
        "write_access_denied"
    );

    let ro_del = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{src_id}/links"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
        )
        .await?;
    assert_eq!(ro_del.status(), StatusCode::FORBIDDEN);
    assert_eq!(ro_del.json::<Value>().await?["code"], "write_access_denied");

    // 7. Archived source item -> 409 item_archived; hidden target -> 404 not_found.
    let arch_post = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{arch_id}/links"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "to_id": dst_id, "relation": "related_to" })),
        )
        .await?;
    assert_eq!(arch_post.status(), StatusCode::CONFLICT);
    assert_eq!(arch_post.json::<Value>().await?["code"], "item_archived");

    let hidden_target_post = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{bob_id}/links"),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "to_id": priv_id, "relation": "related_to" })),
        )
        .await?;
    assert_eq!(hidden_target_post.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        hidden_target_post.json::<Value>().await?["code"],
        "not_found"
    );

    // 8. Delete outgoing link (default direction) -> 200 { deleted: true }, repeat -> 404.
    let del_out = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{src_id}/links"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
        )
        .await?;
    assert_eq!(del_out.status(), StatusCode::OK);
    assert_eq!(del_out.json::<Value>().await?["deleted"], true);

    let del_missing = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{src_id}/links"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
        )
        .await?;
    assert_eq!(del_missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(del_missing.json::<Value>().await?["code"], "not_found");

    // 9. Create + delete via explicit `direction: "incoming"` from target item URL.
    let create_part = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{src_id}/links"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "to_id": dst_id, "relation": "part_of" })),
        )
        .await?;
    assert_eq!(create_part.status(), StatusCode::OK);

    let del_in = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{dst_id}/links"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "to_id": src_id,
                "relation": "part_of",
                "direction": "incoming"
            })),
        )
        .await?;
    assert_eq!(del_in.status(), StatusCode::OK);
    assert_eq!(del_in.json::<Value>().await?["deleted"], true);

    let rel_after_del: Value = env
        .http
        .get(format!(
            "{}/api/content/items/{src_id}/relations",
            env.base_url
        ))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        rel_after_del["links"]
            .as_array()
            .context("missing links array after delete")?
            .len(),
        0
    );

    Ok(())
}

async fn verify_content_preview_api(
    env: &E2eEnv,
    alice_cookie: &str,
    bob_cookie: &str,
    alice_jwt: &str,
    alice_private_email_id: &str,
) -> Result<()> {
    // 1. Unauthenticated requests to all content endpoints must return 401 + no-store
    let random_file_id = Uuid::now_v7();
    for path in [
        "/api/content/overview",
        "/api/content/items",
        &format!("/api/content/items/{alice_private_email_id}"),
        &format!("/api/content/items/{alice_private_email_id}/versions"),
        &format!("/api/content/items/{alice_private_email_id}/versions/1"),
        &format!("/api/content/items/{alice_private_email_id}/relations"),
        &format!("/api/content/files/{random_file_id}"),
        &format!("/api/content/files/{random_file_id}/text"),
    ] {
        let resp = env
            .http
            .get(format!("{}{path}", env.base_url))
            .send()
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for {path}"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .context("missing Cache-Control on unauthenticated content endpoint")?,
            "no-store"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .context("missing X-Content-Type-Options on unauthenticated content endpoint")?,
            "nosniff"
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .context("missing Referrer-Policy on unauthenticated content endpoint")?,
            "no-referrer"
        );
    }

    // Seed dedicated fixtures via Alice's MCP tools + direct SQL (as alice_role):
    // (a) Family expiring document with long body (>2500 chars), vault.secrets, legacy inline BYTEA, and Paperless ref
    let secret_key_name = "super_sensitive_passport_field_key";
    let secret_value = "TOP-SECRET-PASSPORT-99887766";
    let long_body_lead =
        "Family passport renewal dossier with **important** checklist and bilingual заметка.\n\n";
    let long_body_filler = "Section line for paginated markdown preview testing. ".repeat(60);
    let long_body = format!("{long_body_lead}{long_body_filler}END_MARKER_PAGINATION");
    let total_expected_chars = long_body.chars().count() as i64;
    let expiry_date = (chrono::Utc::now() + chrono::Duration::days(20))
        .format("%Y-%m-%d")
        .to_string();

    let (is_err, fam_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "space": "family",
                "title": "Content Preview Expiring Dossier",
                "body": long_body,
                "tags": ["preview-test", "passport-renewal"],
                "ends_on": expiry_date,
                "external_key": "content-preview-family-dossier",
                "reason": "Seed content preview E2E fixture"
            }),
        )
        .await?;
    assert!(!is_err, "failed saving family preview fixture: {fam_saved}");
    let fam_item_id = Uuid::parse_str(
        fam_saved["id"]
            .as_str()
            .context("missing id on fam_saved")?,
    )?;

    let (is_err, sec_res, _) = env
        .call_tool(
            alice_jwt,
            "set_secret",
            json!({
                "id": fam_item_id.to_string(),
                "secret": { secret_key_name: secret_value },
                "reason": "Seed secret for non-leakage E2E check"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "failed setting secret on family fixture: {sec_res}"
    );

    // Attach 1 legacy inline BYTEA PDF + 1 external Paperless reference to the family item
    let inline_pdf_bytes = b"%PDF-1.4\n%Legacy inline preview bytes\n%%EOF\n";
    let inline_file_id: Uuid = {
        let mut tx = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'lifecontext_vault', true),
               pg_catalog.set_config('lifecontext.user_id', $1, true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
        let fid: Uuid = sqlx::query_scalar(
            "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
             VALUES ($1, 'family-dossier.pdf', 'Legacy inline scan', 'application/pdf', $2)
             RETURNING id",
        )
        .bind(fam_item_id)
        .bind(inline_pdf_bytes.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        fid
    };
    let paperless_file_id: Uuid = {
        let mut tx = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'lifecontext_vault', true),
               pg_catalog.set_config('lifecontext.user_id', $1, true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
        let fid: Uuid = sqlx::query_scalar(
            "INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, checksum)
             VALUES ($1, 'paperless-archive.pdf', 'External Paperless ref', 'application/pdf', 'paperless:doc/999', 'd41d8cd98f00b204e9800998ecf8427e')
             RETURNING id",
        )
        .bind(fam_item_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        fid
    };

    // (b) Alice private archived item (must return 404 by default, visible only with include_archived=true)
    let (is_err, arch_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Archived Preview Fixture",
                "body": "Hidden unless archived filter is enabled.",
                "tags": ["preview-archived"],
                "reason": "Seed archived fixture"
            }),
        )
        .await?;
    assert!(!is_err, "failed saving archived fixture: {arch_saved}");
    let archived_item_id = Uuid::parse_str(
        arch_saved["id"]
            .as_str()
            .context("missing id on arch_saved")?,
    )?;
    let (is_err, arch_res, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "id": archived_item_id.to_string(),
                "expected_version": 1,
                "reason": "Archive for preview test"
            }),
        )
        .await?;
    assert!(!is_err, "failed archiving fixture: {arch_res}");

    // Mint web session cookie for non-vault role `kid` (`family` circle + own private space, NO vault USAGE)
    let kid_web_tok = env
        .oauth
        .mint_web_session_token(env.kid_id, "rauthy-sub-kid")?;
    let kid_cookie = format!("lc_session={kid_web_tok}");

    // 2. GET /api/content/overview (Alice, Bob, Kid + ?space= filter)
    let alice_ov_resp = env
        .http
        .get(format!("{}/api/content/overview", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(alice_ov_resp.status(), StatusCode::OK);
    assert_eq!(
        alice_ov_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on alice overview")?,
        "no-store"
    );
    let alice_ov: Value = alice_ov_resp.json().await?;
    assert_eq!(alice_ov["can_access_vault"], true);
    let alice_spaces: Vec<&str> = alice_ov["allowed_spaces"]
        .as_array()
        .context("missing allowed_spaces in alice_ov")?
        .iter()
        .map(|v| v.as_str().context("non-string in alice_ov allowed_spaces"))
        .collect::<Result<_>>()?;
    assert!(alice_spaces.contains(&"family"));
    assert!(alice_spaces.contains(&env.alice_space.as_str()));
    assert!(!alice_spaces.contains(&env.bob_role.as_str()));
    assert!(
        alice_ov["total_items"]
            .as_i64()
            .context("missing total_items in alice_ov")?
            >= 2
    );
    assert!(
        alice_ov["email_count"]
            .as_i64()
            .context("missing email_count in alice_ov")?
            >= 1
    );
    assert!(
        alice_ov["archived_count"]
            .as_i64()
            .context("missing archived_count in alice_ov")?
            >= 1
    );
    assert!(
        alice_ov["expiring_soon_count"]
            .as_i64()
            .context("missing expiring_soon_count in alice_ov")?
            >= 1
    );
    let alice_circles = alice_ov["circles"]
        .as_array()
        .context("missing circles array in alice_ov")?;
    let fam_circle = alice_circles
        .iter()
        .find(|c| c["circle"] == "family")
        .context("expected family circle in overview.circles")?;
    assert!(
        fam_circle["member_count"]
            .as_i64()
            .context("missing member_count on family circle")?
            >= 2
    );
    assert!(
        fam_circle["item_count"]
            .as_i64()
            .context("missing item_count on family circle")?
            >= 1
    );
    assert!(
        alice_ov["tags"]
            .as_array()
            .context("missing tags array in alice_ov")?
            .iter()
            .any(|t| t["tag"] == "passport-renewal")
    );
    assert!(
        !alice_ov["tags"]
            .as_array()
            .context("missing tags array in alice_ov")?
            .iter()
            .any(|t| t["tag"] == "(untagged)"),
        "overview tags must omit synthetic '(untagged)' bucket"
    );

    // Space filter on overview narrows tags while preserving all allowed spaces in `spaces`
    let alice_ov_private: Value = env
        .http
        .get(format!(
            "{}/api/content/overview?space={}",
            env.base_url, env.alice_space
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        alice_ov_private["spaces"]
            .as_array()
            .context("missing spaces array in alice_ov_private")?
            .len(),
        alice_spaces.len()
    );
    assert!(
        !alice_ov_private["tags"]
            .as_array()
            .context("missing tags array in alice_ov_private")?
            .iter()
            .any(|t| t["tag"] == "passport-renewal"),
        "family-only tag must not appear when overview is filtered to alice's private space"
    );

    // Kid (non-vault role) gets overview cleanly with can_access_vault: false & own space + family
    let kid_ov_resp = env
        .http
        .get(format!("{}/api/content/overview", env.base_url))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?;
    assert_eq!(kid_ov_resp.status(), StatusCode::OK);
    let kid_ov: Value = kid_ov_resp.json().await?;
    assert_eq!(kid_ov["can_access_vault"], false);
    let kid_spaces: Vec<&str> = kid_ov["allowed_spaces"]
        .as_array()
        .context("missing allowed_spaces in kid_ov")?
        .iter()
        .map(|v| v.as_str().context("non-string in kid_ov allowed_spaces"))
        .collect::<Result<_>>()?;
    assert!(kid_spaces.contains(&"family"));
    assert!(kid_spaces.contains(&env.kid_role.as_str()));
    assert!(!kid_spaces.contains(&env.alice_space.as_str()));
    assert!(!kid_spaces.contains(&env.bob_role.as_str()));
    assert!(
        kid_ov["total_items"]
            .as_i64()
            .context("missing total_items in kid_ov")?
            >= 1
    );

    // 3. GET /api/content/items - browse, tag, space, search, expiring, pagination, RLS, non-vault
    // Empty query param values (?q=&space=&tag=&expiring_days=) must be accepted cleanly
    let alice_browse_resp = env
        .http
        .get(format!(
            "{}/api/content/items?q=&space=&tag=preview-test&expiring_days=&include_archived=false&limit=30&offset=0",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(alice_browse_resp.status(), StatusCode::OK);
    let alice_browse_text = alice_browse_resp.text().await?;
    assert!(
        !alice_browse_text.contains(secret_value) && !alice_browse_text.contains(secret_key_name),
        "items list MUST NEVER leak vault.secrets values or key names"
    );
    let alice_browse: Value = serde_json::from_str(&alice_browse_text)?;
    assert_eq!(alice_browse["mode"], "browse");
    assert_eq!(alice_browse["sort"], "updated");
    assert_eq!(alice_browse["has_more"], false);
    assert!(alice_browse["next_offset"].is_null());
    let browse_items = alice_browse["items"]
        .as_array()
        .context("missing items array in alice_browse")?;
    assert_eq!(browse_items.len(), 1);
    assert_eq!(browse_items[0]["id"], fam_item_id.to_string());
    assert_eq!(browse_items[0]["has_secret"], true);
    assert_eq!(browse_items[0]["file_count"], 2);
    assert!(
        browse_items[0]["days_left"]
            .as_i64()
            .context("missing days_left on browse_items[0]")?
            <= 21
    );
    assert!(browse_items[0]["snippet_segments"].is_null());

    // Search mode returns structured snippet_segments with highlight: true and strips `**` from snippet
    let search_resp = env
        .http
        .get(format!(
            "{}/api/content/items?q=dossier+checklist&space=family",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(search_resp.status(), StatusCode::OK);
    let search_body: Value = search_resp.json().await?;
    assert_eq!(search_body["mode"], "search");
    assert_eq!(search_body["sort"], "relevance");
    let search_items = search_body["items"]
        .as_array()
        .context("missing items array in search_body")?;
    let dossier_hit = search_items
        .iter()
        .find(|i| i["id"] == fam_item_id.to_string())
        .context("expected family dossier in search results")?;
    assert!(dossier_hit["score"].as_f64().is_some());
    assert!(dossier_hit["match_type"].as_str().is_some());
    assert!(
        !dossier_hit["snippet"]
            .as_str()
            .context("missing snippet on dossier_hit")?
            .contains("**"),
        "plain snippet must strip ts_headline `**` markers"
    );
    let segments = dossier_hit["snippet_segments"]
        .as_array()
        .context("search hit must include snippet_segments")?;
    assert!(
        segments.iter().any(|s| s["highlight"] == true),
        "expected at least one highlighted snippet segment, got {segments:?}"
    );

    // Oversized search query (>500 chars) rejected with 400 JSON error
    let long_q = "x".repeat(501);
    let bad_q_resp = env
        .http
        .get(format!("{}/api/content/items?q={long_q}", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(bad_q_resp.status(), StatusCode::BAD_REQUEST);

    // Expiring mode
    let exp_resp: Value = env
        .http
        .get(format!(
            "{}/api/content/items?expiring_days=45&tag=preview-test",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(exp_resp["mode"], "expiring");
    assert_eq!(exp_resp["sort"], "expiring");
    let exp_items = exp_resp["items"]
        .as_array()
        .context("missing items array in exp_resp")?;
    assert_eq!(exp_items.len(), 1);
    assert_eq!(exp_items[0]["id"], fam_item_id.to_string());
    assert_eq!(exp_items[0]["has_secret"], true);

    // Pagination (limit=1, offset=0 -> has_more=true, next_offset=1)
    let page1: Value = env
        .http
        .get(format!(
            "{}/api/content/items?limit=1&offset=0",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        page1["items"]
            .as_array()
            .context("missing items array in page1")?
            .len(),
        1
    );
    assert_eq!(page1["has_more"], true);
    assert_eq!(page1["next_offset"], 1);
    let page2: Value = env
        .http
        .get(format!(
            "{}/api/content/items?limit=1&offset=1",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        page2["items"]
            .as_array()
            .context("missing items array in page2")?
            .len(),
        1
    );
    assert_ne!(page1["items"][0]["id"], page2["items"][0]["id"]);

    // RLS isolation: Bob sees family item but NEVER Alice's private synced email or private space
    let bob_alice_space: Value = env
        .http
        .get(format!(
            "{}/api/content/items?space={}",
            env.base_url, env.alice_space
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        bob_alice_space["items"]
            .as_array()
            .context("missing items array in bob_alice_space")?
            .len(),
        0
    );

    let bob_search_private: Value = env
        .http
        .get(format!(
            "{}/api/content/items?q=Field+Trip+Permission",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        bob_search_private["items"]
            .as_array()
            .context("missing items array in bob_search_private")?
            .len(),
        0
    );

    // Non-vault role `kid` lists family items cleanly without 42501; file_count=0, has_secret=false
    let kid_items_resp = env
        .http
        .get(format!(
            "{}/api/content/items?tag=preview-test",
            env.base_url
        ))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?;
    assert_eq!(kid_items_resp.status(), StatusCode::OK);
    let kid_items: Value = kid_items_resp.json().await?;
    assert_eq!(
        kid_items["items"]
            .as_array()
            .context("missing items array in kid_items")?
            .len(),
        1
    );
    assert_eq!(kid_items["items"][0]["file_count"], 0);
    assert_eq!(kid_items["items"][0]["has_secret"], false);

    // 4. GET /api/content/items/{id} - detail, body pagination, file metadata, uniform 404
    let bad_uuid_resp = env
        .http
        .get(format!("{}/api/content/items/not-a-uuid", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(bad_uuid_resp.status(), StatusCode::BAD_REQUEST);

    // Paginated body read on family item
    let chunk1_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{fam_item_id}?body_offset=0&max_body_chars=1000",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(chunk1_resp.status(), StatusCode::OK);
    let chunk1_text = chunk1_resp.text().await?;
    assert!(
        !chunk1_text.contains(secret_value) && !chunk1_text.contains(secret_key_name),
        "item detail MUST NEVER leak vault.secrets values or key names"
    );
    let chunk1: Value = serde_json::from_str(&chunk1_text)?;
    assert_eq!(chunk1["id"], fam_item_id.to_string());
    assert_eq!(chunk1["has_secret"], true);
    assert_eq!(chunk1["body_offset"], 0);
    assert_eq!(chunk1["body_total_chars"], total_expected_chars);
    assert_eq!(chunk1["body_truncated"], true);
    assert_eq!(chunk1["next_body_offset"], 1000);
    assert_eq!(
        chunk1["body"]
            .as_str()
            .context("missing body in chunk1")?
            .chars()
            .count(),
        1000
    );

    let files = chunk1["files"]
        .as_array()
        .context("missing files array in chunk1")?;
    assert_eq!(files.len(), 2);
    let inline_f = files
        .iter()
        .find(|f| f["id"] == inline_file_id.to_string())
        .context("expected inline file in item detail")?;
    assert_eq!(inline_f["downloadable"], true);
    assert_eq!(inline_f["preview_kind"], "pdf");
    assert!(inline_f["external_uri"].is_null());
    assert_eq!(inline_f["size_bytes"], inline_pdf_bytes.len() as u64);

    let paperless_f = files
        .iter()
        .find(|f| f["id"] == paperless_file_id.to_string())
        .context("expected paperless ref in item detail")?;
    assert_eq!(paperless_f["downloadable"], false);
    assert!(paperless_f["preview_kind"].is_null());
    assert_eq!(paperless_f["external_uri"], "paperless:doc/999");

    // Read remaining body chunk cleanly
    let chunk2: Value = env
        .http
        .get(format!(
            "{}/api/content/items/{fam_item_id}?body_offset=1000&max_body_chars=10000",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(chunk2["body_offset"], 1000);
    assert_eq!(chunk2["body_truncated"], false);
    assert!(chunk2["next_body_offset"].is_null());
    let reconstructed = format!(
        "{}{}",
        chunk1["body"].as_str().context("missing body in chunk1")?,
        chunk2["body"].as_str().context("missing body in chunk2")?
    );
    assert_eq!(reconstructed, long_body);

    // Alice's private synced email detail exposes blob attachment with downloadable=true, external_uri=null, size_bytes>0
    let alice_email_detail: Value = env
        .http
        .get(format!(
            "{}/api/content/items/{alice_private_email_id}",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    let blob_files = alice_email_detail["files"]
        .as_array()
        .context("missing files array in alice_email_detail")?;
    assert_eq!(blob_files.len(), 1);
    assert_eq!(blob_files[0]["filename"], "permission.pdf");
    assert_eq!(blob_files[0]["downloadable"], true);
    assert!(
        blob_files[0]["external_uri"].is_null(),
        "blob:sha256/* URI must be hidden from JSON external_uri"
    );
    let blob_size = blob_files[0]["size_bytes"]
        .as_u64()
        .context("blob size_bytes must be resolved via BlobStore::stat")?;
    assert!(blob_size > 0);
    let alice_blob_file_id = blob_files[0]["id"]
        .as_str()
        .context("missing id on alice blob file")?;

    // Non-vault role `kid` reading family item detail gets 200 with has_secret: false and files: []
    let kid_detail_resp = env
        .http
        .get(format!("{}/api/content/items/{fam_item_id}", env.base_url))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?;
    assert_eq!(kid_detail_resp.status(), StatusCode::OK);
    let kid_detail: Value = kid_detail_resp.json().await?;
    assert_eq!(kid_detail["has_secret"], false);
    assert_eq!(
        kid_detail["files"]
            .as_array()
            .context("missing files array in kid_detail")?
            .len(),
        0
    );

    // Uniform 404 across nonexistent UUID, archived item (default), and Bob reading Alice's private item
    let nonexistent_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{}",
            env.base_url,
            Uuid::now_v7()
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(nonexistent_resp.status(), StatusCode::NOT_FOUND);
    let nonexistent_body: Value = nonexistent_resp.json().await?;

    let bob_private_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{alice_private_email_id}",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(bob_private_resp.status(), StatusCode::NOT_FOUND);
    let bob_private_body: Value = bob_private_resp.json().await?;
    assert_eq!(bob_private_body, nonexistent_body);

    let archived_default_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{archived_item_id}",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(archived_default_resp.status(), StatusCode::NOT_FOUND);
    let archived_default_body: Value = archived_default_resp.json().await?;
    assert_eq!(archived_default_body, nonexistent_body);

    // 5. GET /api/content/files/{id} - blob download, Range, legacy BYTEA, RLS 404, non-vault 404
    let blob_dl = env
        .http
        .get(format!(
            "{}/api/content/files/{alice_blob_file_id}",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(blob_dl.status(), StatusCode::OK);
    assert_eq!(
        blob_dl
            .headers()
            .get(header::CONTENT_TYPE)
            .context("missing Content-Type on blob_dl")?,
        "application/pdf"
    );
    assert!(
        blob_dl
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .context("missing Content-Disposition on blob_dl")?
            .to_str()?
            .starts_with("attachment; "),
        "content file download must force Content-Disposition: attachment"
    );
    assert_eq!(
        blob_dl
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing X-Content-Type-Options on blob_dl")?,
        "nosniff"
    );
    assert_eq!(
        blob_dl
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing CSP on blob_dl")?,
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    assert_eq!(
        blob_dl
            .headers()
            .get(header::CACHE_CONTROL)
            .context("missing Cache-Control on blob_dl")?,
        "private, no-store"
    );
    assert_eq!(
        blob_dl
            .headers()
            .get(header::REFERRER_POLICY)
            .context("missing Referrer-Policy on blob_dl")?,
        "no-referrer"
    );
    assert_eq!(
        blob_dl
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .context("missing X-Frame-Options on blob_dl")?,
        "DENY"
    );
    assert_eq!(
        blob_dl
            .headers()
            .get("cross-origin-resource-policy")
            .context("missing Cross-Origin-Resource-Policy on blob_dl")?,
        "same-origin"
    );
    assert_eq!(
        blob_dl
            .headers()
            .get(header::ACCEPT_RANGES)
            .context("missing Accept-Ranges on blob_dl")?,
        "bytes"
    );
    let blob_bytes = blob_dl.bytes().await?;
    assert_eq!(blob_bytes.len() as u64, blob_size);
    assert!(blob_bytes.starts_with(b"%PDF-"));

    // Byte range download on blob file
    let range_dl = env
        .http
        .get(format!(
            "{}/api/content/files/{alice_blob_file_id}",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .header(header::RANGE, "bytes=0-4")
        .send()
        .await?;
    assert_eq!(range_dl.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_dl
            .headers()
            .get(header::CONTENT_RANGE)
            .context("missing Content-Range on range_dl")?,
        &format!("bytes 0-4/{blob_size}")
    );
    assert_eq!(range_dl.bytes().await?.as_ref(), b"%PDF-");

    // Legacy inline BYTEA download via dedicated `file` pool (omits Accept-Ranges)
    let inline_dl = env
        .http
        .get(format!(
            "{}/api/content/files/{inline_file_id}",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(inline_dl.status(), StatusCode::OK);
    assert_eq!(
        inline_dl
            .headers()
            .get(header::CONTENT_TYPE)
            .context("missing Content-Type on inline_dl")?,
        "application/pdf"
    );
    assert!(
        inline_dl
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .context("missing Content-Disposition on inline_dl")?
            .to_str()?
            .starts_with("attachment; ")
    );
    assert_eq!(
        inline_dl
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing CSP on inline_dl")?,
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    assert!(
        inline_dl.headers().get(header::ACCEPT_RANGES).is_none(),
        "legacy inline BYTEA downloads must omit Accept-Ranges"
    );
    assert_eq!(
        inline_dl.bytes().await?.as_ref(),
        inline_pdf_bytes.as_slice()
    );

    // External Paperless reference is non-downloadable -> uniform 404
    let ext_dl = env
        .http
        .get(format!(
            "{}/api/content/files/{paperless_file_id}",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(ext_dl.status(), StatusCode::NOT_FOUND);
    let ext_dl_body: Value = ext_dl.json().await?;

    // Bob CANNOT download Alice's private file -> uniform 404
    let bob_dl = env
        .http
        .get(format!(
            "{}/api/content/files/{alice_blob_file_id}",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(bob_dl.status(), StatusCode::NOT_FOUND);
    assert_eq!(bob_dl.json::<Value>().await?, ext_dl_body);

    // Non-vault role `kid` CANNOT download family file -> uniform 404 (no 42501)
    let kid_dl = env
        .http
        .get(format!(
            "{}/api/content/files/{inline_file_id}",
            env.base_url
        ))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?;
    assert_eq!(kid_dl.status(), StatusCode::NOT_FOUND);
    assert_eq!(kid_dl.json::<Value>().await?, ext_dl_body);

    // 5b. Inline attachment previews (?inline=1 magic-byte defense-in-depth + /text preview)
    // Valid PDF (?inline=1) on blob AND legacy BYTEA -> inline + object-src 'self' + SAMEORIGIN
    for pdf_id in [alice_blob_file_id.to_string(), inline_file_id.to_string()] {
        let pdf_inline = env
            .http
            .get(format!(
                "{}/api/content/files/{pdf_id}?inline=1",
                env.base_url
            ))
            .header(header::COOKIE, alice_cookie)
            .send()
            .await?;
        assert_eq!(pdf_inline.status(), StatusCode::OK);
        assert_eq!(
            pdf_inline
                .headers()
                .get(header::CONTENT_TYPE)
                .context("missing Content-Type on pdf_inline")?,
            "application/pdf"
        );
        assert!(
            pdf_inline
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .context("missing Content-Disposition on pdf_inline")?
                .to_str()?
                .starts_with("inline; "),
            "verified PDF ?inline=1 must serve inline"
        );
        assert_eq!(
            pdf_inline
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .context("missing CSP on pdf_inline")?,
            "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
        );
        assert_eq!(
            pdf_inline
                .headers()
                .get(header::X_FRAME_OPTIONS)
                .context("missing X-Frame-Options on pdf_inline")?,
            "SAMEORIGIN"
        );
        assert_eq!(
            pdf_inline
                .headers()
                .get("cross-origin-resource-policy")
                .context("missing Cross-Origin-Resource-Policy on pdf_inline")?,
            "same-origin"
        );
    }

    // Seed spoofed HTML-as-PDF, valid PNG, oversized text (>64 KiB), and binary-NUL text file
    let spoof_html_pdf_id: Uuid;
    let valid_png_id: Uuid;
    let big_text_id: Uuid;
    let nul_text_id: Uuid;
    let png_bytes: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01";
    let big_text_bytes: Vec<u8> = b"Line of preview text.\n".repeat(3_200); // 70,400 bytes > 65,536
    {
        let mut tx = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'lifecontext_vault', true),
               pg_catalog.set_config('lifecontext.user_id', $1, true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
        spoof_html_pdf_id = sqlx::query_scalar(
            "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
             VALUES ($1, 'spoof.pdf', 'HTML disguised as PDF', 'application/pdf', $2)
             RETURNING id",
        )
        .bind(fam_item_id)
        .bind(b"<!DOCTYPE html><html><script>alert(1)</script></html>".as_slice())
        .fetch_one(&mut *tx)
        .await?;
        valid_png_id = sqlx::query_scalar(
            "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
             VALUES ($1, 'photo.png', 'Valid PNG scan', 'image/png', $2)
             RETURNING id",
        )
        .bind(fam_item_id)
        .bind(png_bytes)
        .fetch_one(&mut *tx)
        .await?;
        big_text_id = sqlx::query_scalar(
            "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
             VALUES ($1, 'notes.txt', 'Oversized text log', 'text/plain', $2)
             RETURNING id",
        )
        .bind(fam_item_id)
        .bind(big_text_bytes.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        nul_text_id = sqlx::query_scalar(
            "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
             VALUES ($1, 'binary.txt', 'Binary NUL guard', 'text/plain', $2)
             RETURNING id",
        )
        .bind(fam_item_id)
        .bind(b"hello\x00world".as_slice())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // HTML disguised as application/pdf with ?inline=1 MUST fail closed to attachment + octet-stream + DENY
    let spoof_resp = env
        .http
        .get(format!(
            "{}/api/content/files/{spoof_html_pdf_id}?inline=1",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(spoof_resp.status(), StatusCode::OK);
    assert_eq!(
        spoof_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .context("missing Content-Type on spoof_resp")?,
        "application/octet-stream"
    );
    assert!(
        spoof_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .context("missing Content-Disposition on spoof_resp")?
            .to_str()?
            .starts_with("attachment; "),
        "spoofed HTML-as-PDF MUST fail closed to attachment"
    );
    assert_eq!(
        spoof_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing CSP on spoof_resp")?,
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    assert_eq!(
        spoof_resp
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .context("missing X-Frame-Options on spoof_resp")?,
        "DENY"
    );
    assert_eq!(
        spoof_resp
            .headers()
            .get("cross-origin-resource-policy")
            .context("missing Cross-Origin-Resource-Policy on spoof_resp")?,
        "same-origin"
    );

    // Valid PNG ?inline=1 -> inline + image/png + sandbox CSP + DENY
    let png_resp = env
        .http
        .get(format!(
            "{}/api/content/files/{valid_png_id}?inline=1",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(png_resp.status(), StatusCode::OK);
    assert_eq!(
        png_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .context("missing Content-Type on png_resp")?,
        "image/png"
    );
    assert!(
        png_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .context("missing Content-Disposition on png_resp")?
            .to_str()?
            .starts_with("inline; ")
    );
    assert_eq!(
        png_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing CSP on png_resp")?,
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    assert_eq!(
        png_resp
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .context("missing X-Frame-Options on png_resp")?,
        "DENY"
    );

    // GET /api/content/files/{id}/text: 64 KiB cap + NUL binary guard + 415 on PDF + uniform 404 for kid
    let big_txt_resp = env
        .http
        .get(format!(
            "{}/api/content/files/{big_text_id}/text",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(big_txt_resp.status(), StatusCode::OK);
    let big_txt: Value = big_txt_resp.json().await?;
    assert_eq!(big_txt["id"], big_text_id.to_string());
    assert_eq!(big_txt["filename"], "notes.txt");
    assert_eq!(big_txt["mime_type"], "text/plain");
    assert_eq!(big_txt["truncated"], true);
    assert_eq!(big_txt["total_bytes"], big_text_bytes.len() as u64);
    assert_eq!(
        big_txt["text"]
            .as_str()
            .context("missing text in big_txt")?
            .len(),
        65_536
    );

    let nul_txt_resp = env
        .http
        .get(format!(
            "{}/api/content/files/{nul_text_id}/text",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(nul_txt_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let pdf_txt_resp = env
        .http
        .get(format!(
            "{}/api/content/files/{inline_file_id}/text",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(pdf_txt_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let kid_txt_resp = env
        .http
        .get(format!(
            "{}/api/content/files/{big_text_id}/text",
            env.base_url
        ))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?;
    assert_eq!(kid_txt_resp.status(), StatusCode::NOT_FOUND);

    // 5c. Hierarchy: multi-tag facets, related_tags, origin=email|note, source_prefix, circle-aware space filter
    let facet_resp: Value = env
        .http
        .get(format!(
            "{}/api/content/items?tags=preview-test",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    let related_tags = facet_resp["related_tags"]
        .as_array()
        .context("missing related_tags array in facet_resp")?;
    assert!(
        related_tags
            .iter()
            .any(|t| t["tag"] == "passport-renewal" && t["item_count"] == 1),
        "expected co-occurring passport-renewal tag in related_tags: {related_tags:?}"
    );
    assert!(
        !related_tags.iter().any(|t| t["tag"] == "preview-test"),
        "selected tag must be excluded from related_tags"
    );

    let origin_email: Value = env
        .http
        .get(format!("{}/api/content/items?origin=email", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    let email_items = origin_email["items"]
        .as_array()
        .context("missing items array in origin_email")?;
    assert!(!email_items.is_empty());
    assert!(
        email_items.iter().all(|i| {
            i["external_key"]
                .as_str()
                .is_some_and(|k| k.starts_with("email:"))
        }),
        "origin=email must return only email:* items"
    );

    let bad_origin = env
        .http
        .get(format!("{}/api/content/items?origin=invalid", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(bad_origin.status(), StatusCode::BAD_REQUEST);

    let bad_prefix = env
        .http
        .get(format!(
            "{}/api/content/items?source_prefix=not-hex",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(bad_prefix.status(), StatusCode::BAD_REQUEST);

    // 5d. Versioning (/versions + /versions/{ver}) with `from_version` pre-share redaction
    let pre_share_secret_draft = "PRIVATE_PRE_SHARE_V1_DRAFT_DO_NOT_LEAK";
    let (is_err, ver_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Shared Roadmap Draft",
                "body": format!("Version 1 private draft: {pre_share_secret_draft}"),
                "tags": ["roadmap", "rel-test"],
                "external_key": "shared-roadmap-key",
                "reason": "Initial private draft"
            }),
        )
        .await?;
    assert!(!is_err, "failed creating versioned item: {ver_saved}");
    let ver_item_id = Uuid::parse_str(
        ver_saved["id"]
            .as_str()
            .context("missing id on ver_saved")?,
    )?;

    // Edit to v2
    let (is_err, v2_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "id": ver_item_id.to_string(),
                "expected_version": 1,
                "title": "Shared Roadmap v2",
                "body": "Version 2 cleaned up for sharing with Bob.",
                "tags": ["roadmap", "rel-test"],
                "reason": "Cleaned for sharing"
            }),
        )
        .await?;
    assert!(!is_err, "failed updating to v2: {v2_saved}");

    // Directly share Alice's personal-space doc with Bob (from_version = 2) and link to `family` circle
    {
        let mut tx = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'lifecontext_vault', true),
               pg_catalog.set_config('lifecontext.user_id', $1, true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO context.item_members (item_id, user_id, role, from_version)
             VALUES ($1, $2, 'read', 2)",
        )
        .bind(ver_item_id)
        .bind(env.bob_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO context.item_circles (item_id, circle, access, from_version)
             VALUES ($1, 'family', 'read', 2)",
        )
        .bind(ver_item_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Circle-aware space filter: `ver_item_id` has primary space = alice, linked to `family` circle -> visible under `?space=family`!
    let fam_circle_items: Value = env
        .http
        .get(format!(
            "{}/api/content/items?space=family&tags=roadmap,rel-test",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        fam_circle_items["items"]
            .as_array()
            .context("missing items array in fam_circle_items")?
            .iter()
            .any(|i| i["id"] == ver_item_id.to_string()),
        "circle-linked item must appear under ?space=family for circle members"
    );

    // Edit to v3 (referencing fam_item_id in body so outgoing reference is exercised)
    let (is_err, v3_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "id": ver_item_id.to_string(),
                "expected_version": 2,
                "title": "Shared Roadmap v3",
                "body": format!("Version 3 post-share revision. See related dossier {fam_item_id}."),
                "tags": ["roadmap", "rel-test"],
                "reason": "Post-share update"
            }),
        )
        .await?;
    assert!(!is_err, "failed updating to v3: {v3_saved}");

    // Alice sees all 3 versions with hidden_earlier_versions=false and zero `changed_from`
    let alice_vers_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{ver_item_id}/versions",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(alice_vers_resp.status(), StatusCode::OK);
    let alice_vers_txt = alice_vers_resp.text().await?;
    assert!(!alice_vers_txt.contains("changed_from"));
    let alice_vers: Value = serde_json::from_str(&alice_vers_txt)?;
    assert_eq!(alice_vers["current_version"], 3);
    assert_eq!(alice_vers["hidden_earlier_versions"], false);
    assert_eq!(
        alice_vers["versions"]
            .as_array()
            .context("missing versions array in alice_vers")?
            .len(),
        3
    );
    assert!(alice_vers["versions"][0].get("body").is_none());
    assert!(
        alice_vers["versions"][0]["body_chars"]
            .as_i64()
            .context("missing body_chars in alice_vers")?
            > 0
    );

    // Bob (shared at v2) gets hidden_earlier_versions=true, never sees v1 or draft text, and uniform 404 for v1
    let bob_vers_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{ver_item_id}/versions",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(bob_vers_resp.status(), StatusCode::OK);
    let bob_vers_txt = bob_vers_resp.text().await?;
    assert!(
        !bob_vers_txt.contains(pre_share_secret_draft),
        "pre-share draft text MUST NEVER leak to Bob"
    );
    let bob_vers: Value = serde_json::from_str(&bob_vers_txt)?;
    assert_eq!(bob_vers["current_version"], 3);
    assert_eq!(bob_vers["hidden_earlier_versions"], true);
    assert!(
        !bob_vers["versions"]
            .as_array()
            .context("missing versions array in bob_vers")?
            .iter()
            .any(|v| v["version"] == 1),
        "v1 must be hidden from Bob by from_version=2"
    );

    let bob_v1_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{ver_item_id}/versions/1",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(bob_v1_resp.status(), StatusCode::NOT_FOUND);
    let bob_v1_body: Value = bob_v1_resp.json().await?;

    let bob_missing_ver_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{}/versions/1",
            env.base_url,
            Uuid::now_v7()
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(bob_missing_ver_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        bob_v1_body,
        bob_missing_ver_resp.json::<Value>().await?,
        "hidden pre-share version 404 must be uniform with missing item 404"
    );

    // Bob CAN read v3 detail cleanly (without changed_from)
    let bob_v3_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{ver_item_id}/versions/3?body_offset=0&max_body_chars=1000",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(bob_v3_resp.status(), StatusCode::OK);
    let bob_v3_txt = bob_v3_resp.text().await?;
    assert!(!bob_v3_txt.contains("changed_from"));
    let bob_v3: Value = serde_json::from_str(&bob_v3_txt)?;
    assert_eq!(bob_v3["version"], 3);
    assert!(
        bob_v3["body"]
            .as_str()
            .context("missing body in bob_v3")?
            .contains("Version 3 post-share revision")
    );

    // 5e. Relations (/relations): access (no from_secret_version), predecessor, outgoing/incoming refs, shared_tags
    // Create archived predecessor with same external_key + incoming-ref item + shared-tag item
    let (is_err, pred_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "space": "family",
                "title": "Old Roadmap Predecessor",
                "body": "Superseded roadmap doc.",
                "tags": ["roadmap"],
                "external_key": "shared-roadmap-key",
                "reason": "Seed predecessor"
            }),
        )
        .await?;
    assert!(!is_err, "failed saving predecessor: {pred_saved}");
    let pred_item_id = Uuid::parse_str(
        pred_saved["id"]
            .as_str()
            .context("missing id on pred_saved")?,
    )?;
    let (is_err, _, _) = env
        .call_tool(
            alice_jwt,
            "manage_item",
            json!({
                "action": "archive",
                "id": pred_item_id.to_string(),
                "expected_version": 1,
                "reason": "Archive predecessor"
            }),
        )
        .await?;
    assert!(!is_err);

    let (is_err, incoming_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "space": "family",
                "title": "Meeting Notes Mentioning Roadmap",
                "body": format!("Follow up on roadmap {ver_item_id} next Tuesday."),
                "tags": ["notes"],
                "reason": "Seed incoming reference"
            }),
        )
        .await?;
    assert!(!is_err, "failed saving incoming ref item: {incoming_saved}");
    let incoming_item_id = Uuid::parse_str(
        incoming_saved["id"]
            .as_str()
            .context("missing id on incoming_saved")?,
    )?;

    let (is_err, shared_tag_saved, _) = env
        .call_tool(
            alice_jwt,
            "save_item",
            json!({
                "space": "family",
                "title": "Related Roadmap Checklist",
                "body": "Independent checklist sharing tags.",
                "tags": ["roadmap", "rel-test"],
                "reason": "Seed shared tag item"
            }),
        )
        .await?;
    assert!(!is_err, "failed saving shared tag item: {shared_tag_saved}");
    let shared_tag_item_id = Uuid::parse_str(
        shared_tag_saved["id"]
            .as_str()
            .context("missing id on shared_tag_saved")?,
    )?;

    // Seed explicit typed `context.item_links` (`supersedes`, `part_of`, `evidence_for`, `related_to`)
    // plus cross-privacy links between shared `family` item (`fam_item_id`) and Alice's private item.
    for (from_id, to_id, relation, note) in [
        (
            ver_item_id.to_string(),
            pred_item_id.to_string(),
            "supersedes",
            Some("Replaced v1 roadmap"),
        ),
        (
            ver_item_id.to_string(),
            fam_item_id.to_string(),
            "part_of",
            Some("Family passport roadmap track"),
        ),
        (
            incoming_item_id.to_string(),
            ver_item_id.to_string(),
            "evidence_for",
            Some("Meeting notes exhibit"),
        ),
        (
            shared_tag_item_id.to_string(),
            ver_item_id.to_string(),
            "related_to",
            None,
        ),
        (
            fam_item_id.to_string(),
            alice_private_email_id.to_string(),
            "evidence_for",
            Some("PRIVATE-ONLY-ALICE-LINK-NOTE"),
        ),
        (
            alice_private_email_id.to_string(),
            fam_item_id.to_string(),
            "part_of",
            Some("PRIVATE-INCOMING-ALICE-NOTE"),
        ),
    ] {
        let mut args = json!({
            "action": "link",
            "from_id": from_id,
            "to_id": to_id,
            "relation": relation,
            "reason": "Seed explicit item_links for /relations E2E"
        });
        if let Some(n) = note {
            args["note"] = json!(n);
        }
        let (is_err, link_res, _) = env.call_tool(alice_jwt, "manage_item_links", args).await?;
        assert!(!is_err, "failed seeding item_link ({relation}): {link_res}");
    }

    let rel_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{ver_item_id}/relations",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(rel_resp.status(), StatusCode::OK);
    let rel_txt = rel_resp.text().await?;
    assert!(
        !rel_txt.contains("from_secret_version"),
        "/relations MUST NEVER expose from_secret_version"
    );
    let rel: Value = serde_json::from_str(&rel_txt)?;
    assert_eq!(rel["item_id"], ver_item_id.to_string());
    let members = rel["access"]["members"]
        .as_array()
        .context("missing access.members in rel")?;
    assert!(
        members
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "read" && m["from_version"] == 2)
    );
    let circles = rel["access"]["circles"]
        .as_array()
        .context("missing access.circles in rel")?;
    assert!(
        circles
            .iter()
            .any(|c| c["circle"] == "family" && c["access"] == "read" && c["from_version"] == 2)
    );
    // Explicit `context.item_links` assertions (`outgoing` + `incoming`, archived target, empty note -> `""`)
    let links = rel["links"]
        .as_array()
        .context("missing links array in rel")?;
    assert_eq!(
        links.len(),
        4,
        "expected 2 outgoing + 2 incoming explicit links on ver_item_id: {links:?}"
    );
    let supersedes_link = links
        .iter()
        .find(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "supersedes"
                && l["item"]["id"] == pred_item_id.to_string()
        })
        .context("expected outgoing supersedes link to archived pred_item_id")?;
    assert_eq!(supersedes_link["note"], "Replaced v1 roadmap");
    assert_eq!(supersedes_link["created_by"], env.alice_role);
    assert!(
        supersedes_link["created_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(supersedes_link["item"]["space"], "family");
    assert_eq!(supersedes_link["item"]["title"], "Old Roadmap Predecessor");
    assert_eq!(
        supersedes_link["item"]["external_key"],
        "shared-roadmap-key"
    );
    assert!(
        supersedes_link["item"]["version"]
            .as_i64()
            .context("missing version on supersedes_link item")?
            >= 1
    );
    assert!(
        supersedes_link["item"]["updated_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        supersedes_link["item"]["archived_at"].is_string(),
        "archived target must expose non-null archived_at"
    );

    let part_of_link = links
        .iter()
        .find(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "part_of"
                && l["item"]["id"] == fam_item_id.to_string()
        })
        .context("expected outgoing part_of link to fam_item_id")?;
    assert_eq!(part_of_link["note"], "Family passport roadmap track");
    assert_eq!(part_of_link["created_by"], env.alice_role);
    assert_eq!(part_of_link["item"]["space"], "family");
    assert!(part_of_link["item"]["archived_at"].is_null());

    let evidence_link = links
        .iter()
        .find(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "evidence_for"
                && l["item"]["id"] == incoming_item_id.to_string()
        })
        .context("expected incoming evidence_for link from incoming_item_id")?;
    assert_eq!(evidence_link["note"], "Meeting notes exhibit");
    assert_eq!(evidence_link["created_by"], env.alice_role);
    assert_eq!(
        evidence_link["item"]["title"],
        "Meeting Notes Mentioning Roadmap"
    );
    assert!(evidence_link["item"]["archived_at"].is_null());

    let empty_note_link = links
        .iter()
        .find(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "related_to"
                && l["item"]["id"] == shared_tag_item_id.to_string()
        })
        .context("expected incoming related_to link from shared_tag_item_id")?;
    assert_eq!(
        empty_note_link["note"], "",
        "omitted note must serialize as empty string matching NOT NULL DEFAULT ''"
    );

    // Two-sided privacy-safe RLS on `context.item_links`:
    // Links between shared `family` item (`fam_item_id`) and Alice's private item are visible to Alice
    // (both outgoing & incoming) and completely hidden from Bob with zero leakage.
    let alice_fam_rel: Value = env
        .http
        .get(format!(
            "{}/api/content/items/{fam_item_id}/relations",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    let alice_fam_links = alice_fam_rel["links"]
        .as_array()
        .context("missing links array in alice_fam_rel")?;
    assert!(
        alice_fam_links.iter().any(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "evidence_for"
                && l["note"] == "PRIVATE-ONLY-ALICE-LINK-NOTE"
                && l["item"]["id"] == alice_private_email_id
                && l["item"]["space"] == env.alice_space
        }),
        "Alice must see outgoing link from family item to her private item: {alice_fam_links:?}"
    );
    assert!(
        alice_fam_links.iter().any(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "part_of"
                && l["note"] == "PRIVATE-INCOMING-ALICE-NOTE"
                && l["item"]["id"] == alice_private_email_id
                && l["item"]["space"] == env.alice_space
        }),
        "Alice must see incoming link from her private item to family item: {alice_fam_links:?}"
    );

    let bob_fam_rel_resp = env
        .http
        .get(format!(
            "{}/api/content/items/{fam_item_id}/relations",
            env.base_url
        ))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?;
    assert_eq!(bob_fam_rel_resp.status(), StatusCode::OK);
    let bob_fam_rel_txt = bob_fam_rel_resp.text().await?;
    assert!(
        !bob_fam_rel_txt.contains(alice_private_email_id),
        "Bob MUST NOT see Alice's private item ID in /relations"
    );
    assert!(
        !bob_fam_rel_txt.contains("PRIVATE-ONLY-ALICE-LINK-NOTE")
            && !bob_fam_rel_txt.contains("PRIVATE-INCOMING-ALICE-NOTE"),
        "Bob MUST NOT see link notes pointing to/from Alice's private item"
    );
    let bob_fam_rel: Value = serde_json::from_str(&bob_fam_rel_txt)?;
    let bob_fam_links = bob_fam_rel["links"]
        .as_array()
        .context("missing links array in bob_fam_rel")?;
    assert_eq!(
        bob_fam_links.len(),
        1,
        "Bob should only see the shared incoming part_of link on fam_item_id: {bob_fam_links:?}"
    );
    assert_eq!(bob_fam_links[0]["direction"], "incoming");
    assert_eq!(bob_fam_links[0]["relation"], "part_of");
    assert_eq!(bob_fam_links[0]["item"]["id"], ver_item_id.to_string());

    let related = rel["related"]
        .as_array()
        .context("missing related array in rel")?;
    assert!(
        related
            .iter()
            .any(|r| r["id"] == pred_item_id.to_string() && r["relation_kind"] == "predecessor"),
        "expected archived predecessor in related: {related:?}"
    );
    assert!(
        related.iter().any(|r| {
            r["id"] == fam_item_id.to_string()
                && r["relation_kind"] == "reference"
                && r["direction"] == "outgoing"
        }),
        "expected outgoing UUID reference in related: {related:?}"
    );
    assert!(
        related.iter().any(|r| {
            r["id"] == incoming_item_id.to_string()
                && r["relation_kind"] == "reference"
                && r["direction"] == "incoming"
        }),
        "expected incoming UUID reference in related: {related:?}"
    );
    let shared_hit = related
        .iter()
        .find(|r| r["id"] == shared_tag_item_id.to_string() && r["relation_kind"] == "shared_tags")
        .context("expected shared_tags relation")?;
    let overlap: Vec<&str> = shared_hit["shared_tags"]
        .as_array()
        .context("missing shared_tags array on shared_hit")?
        .iter()
        .map(|v| v.as_str().context("non-string in shared_tags"))
        .collect::<Result<_>>()?;
    assert_eq!(overlap, vec!["rel-test", "roadmap"]);

    // Bob's overview now includes Alice's space because `ver_item_id` (space = alice) is shared directly with Bob
    let bob_ov_after: Value = env
        .http
        .get(format!("{}/api/content/overview", env.base_url))
        .header(header::COOKIE, bob_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        bob_ov_after["spaces"]
            .as_array()
            .context("missing spaces array in bob_ov_after")?
            .iter()
            .any(|s| s["space"] == env.alice_space),
        "overview.spaces must include extra space from directly shared active item"
    );

    // 5e. Sorting (`?sort=title|version|expiring|created|updated|relevance` + 400 on invalid)
    let sort_title: Value = env
        .http
        .get(format!("{}/api/content/items?sort=title", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_title["mode"], "browse");
    assert_eq!(sort_title["sort"], "title");
    let title_items = sort_title["items"]
        .as_array()
        .context("missing items array in sort_title")?;
    assert!(title_items.len() >= 3);
    let titles_lower: Vec<String> = title_items
        .iter()
        .map(|i| {
            i["title"]
                .as_str()
                .context("missing title in sort_title items")
                .map(str::to_lowercase)
        })
        .collect::<Result<_>>()?;
    let mut expected_titles = titles_lower.clone();
    expected_titles.sort();
    assert_eq!(
        titles_lower, expected_titles,
        "?sort=title must order items by lower(title) ASC"
    );

    let sort_version: Value = env
        .http
        .get(format!("{}/api/content/items?sort=version", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_version["mode"], "browse");
    assert_eq!(sort_version["sort"], "version");
    let version_items = sort_version["items"]
        .as_array()
        .context("missing items array in sort_version")?;
    assert!(version_items.len() >= 3);
    assert!(
        version_items[0]["version"]
            .as_i64()
            .context("missing version on version_items[0]")?
            >= 3
    );
    for pair in version_items.windows(2) {
        assert!(
            pair[0]["version"]
                .as_i64()
                .context("missing version in sort_version pair[0]")?
                >= pair[1]["version"]
                    .as_i64()
                    .context("missing version in sort_version pair[1]")?,
            "?sort=version must return versions in non-increasing order"
        );
    }

    // Scoped to `tags=rel-test` (only `ver_item_id` v3 and `shared_tag_item_id` v1)
    let sort_version_scoped: Value = env
        .http
        .get(format!(
            "{}/api/content/items?tags=rel-test&sort=version",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_version_scoped["sort"], "version");
    let scoped_ver_items = sort_version_scoped["items"]
        .as_array()
        .context("missing items array in sort_version_scoped")?;
    assert_eq!(scoped_ver_items.len(), 2);
    assert_eq!(scoped_ver_items[0]["id"], ver_item_id.to_string());
    assert_eq!(scoped_ver_items[0]["version"], 3);
    assert_eq!(scoped_ver_items[1]["id"], shared_tag_item_id.to_string());
    assert_eq!(scoped_ver_items[1]["version"], 1);

    let sort_expiring: Value = env
        .http
        .get(format!("{}/api/content/items?sort=expiring", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_expiring["mode"], "browse");
    assert_eq!(sort_expiring["sort"], "expiring");
    let expiring_items = sort_expiring["items"]
        .as_array()
        .context("missing items array in sort_expiring")?;
    assert!(expiring_items.len() >= 3);
    assert!(
        expiring_items
            .iter()
            .take_while(|i| !i["ends_on"].is_null())
            .any(|i| i["id"] == fam_item_id.to_string()),
        "?sort=expiring must place fam_item_id among non-null ends_on items before NULLs"
    );
    let mut prev_ends: Option<&str> = None;
    let mut seen_null_ends = false;
    for item in expiring_items {
        if let Some(ends) = item["ends_on"].as_str() {
            assert!(
                !seen_null_ends,
                "?sort=expiring must order ends_on NULLS LAST"
            );
            if let Some(prev) = prev_ends {
                assert!(
                    prev <= ends,
                    "?sort=expiring must order non-null ends_on ascending ({prev} <= {ends})"
                );
            }
            prev_ends = Some(ends);
        } else {
            seen_null_ends = true;
        }
    }
    assert!(
        seen_null_ends,
        "expected at least one NULL ends_on item to exercise NULLS LAST"
    );

    let sort_created: Value = env
        .http
        .get(format!("{}/api/content/items?sort=created", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_created["sort"], "created");
    assert!(
        !sort_created["items"]
            .as_array()
            .context("missing items array in sort_created")?
            .is_empty()
    );

    let sort_relevance_browse: Value = env
        .http
        .get(format!("{}/api/content/items?sort=relevance", env.base_url))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_relevance_browse["mode"], "browse");
    assert_eq!(sort_relevance_browse["sort"], "updated");

    let sort_search_title: Value = env
        .http
        .get(format!(
            "{}/api/content/items?q=roadmap&sort=title",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_search_title["mode"], "search");
    assert_eq!(sort_search_title["sort"], "title");
    let search_titles: Vec<String> = sort_search_title["items"]
        .as_array()
        .context("missing items array in sort_search_title")?
        .iter()
        .map(|i| {
            i["title"]
                .as_str()
                .context("missing title in sort_search_title items")
                .map(str::to_lowercase)
        })
        .collect::<Result<_>>()?;
    let mut expected_search_titles = search_titles.clone();
    expected_search_titles.sort();
    assert_eq!(search_titles, expected_search_titles);

    let sort_expiring_mode_title: Value = env
        .http
        .get(format!(
            "{}/api/content/items?expiring_days=45&sort=title",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sort_expiring_mode_title["mode"], "expiring");
    assert_eq!(sort_expiring_mode_title["sort"], "title");

    let bad_sort_resp = env
        .http
        .get(format!(
            "{}/api/content/items?sort=drop_table",
            env.base_url
        ))
        .header(header::COOKIE, alice_cookie)
        .send()
        .await?;
    assert_eq!(bad_sort_resp.status(), StatusCode::BAD_REQUEST);
    let bad_sort_body: Value = bad_sort_resp.json().await?;
    assert_eq!(bad_sort_body["error"]["message"], "Invalid sort parameter.");

    // 6. Verify root Console `/` + `/api/content/*` + `/api/auth` work cleanly when `[sources] enabled = false`
    {
        use axum::body::{Body, to_bytes};
        use tower::ServiceExt as _;

        let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(env.blob_dir.clone())?);
        let caps: Arc<dyn CapabilityStore> =
            Arc::new(InMemoryCapabilityStore::from_config(&env.config.files));
        let files = Arc::new(FilesState::new(
            env.config.clone(),
            env.pools.clone(),
            caps.clone(),
            blobs.clone(),
        ));
        let disabled_app = build_app(ServerComponents {
            config: env.config.clone(),
            pools: env.pools.clone(),
            oauth: env.oauth.clone(),
            files,
            caps,
            blobs,
            sources: None,
        })?;

        let root_resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(root_resp.status(), StatusCode::OK);

        let me_resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/me")
                    .header(header::COOKIE, alice_cookie)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_json: Value = serde_json::from_slice(&to_bytes(me_resp.into_body(), 16384).await?)?;
        assert_eq!(me_json["authenticated"], true);
        assert_eq!(me_json["sources_enabled"], false);
        assert!(me_json["defaults"].is_null());
        assert_eq!(
            me_json["sources"]
                .as_array()
                .context("missing sources array in me_json")?
                .len(),
            0
        );

        let auth_resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/auth")
                    .header(header::COOKIE, alice_cookie)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_json: Value =
            serde_json::from_slice(&to_bytes(auth_resp.into_body(), 16384).await?)?;
        assert!(
            auth_json["keys"]["jwt_kid"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(auth_json["keys"]["enc_key_id"].is_null());
        assert!(auth_json["keys"]["enc_alg"].is_null());
        assert_eq!(
            auth_json["audit_log"]
                .as_array()
                .context("missing audit_log array in auth_json")?
                .len(),
            0
        );

        let ov_resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/content/overview")
                    .header(header::COOKIE, alice_cookie)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(ov_resp.status(), StatusCode::OK);
        let ov_json: Value = serde_json::from_slice(&to_bytes(ov_resp.into_body(), 16384).await?)?;
        assert!(
            ov_json["total_items"]
                .as_i64()
                .context("missing total_items in ov_json")?
                >= 2
        );

        let src_disabled = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/api/sources")
                    .header(header::COOKIE, alice_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(src_disabled.status(), StatusCode::NOT_FOUND);

        let dummy_source_id = Uuid::now_v7();
        let disabled_feed_resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/api/sources/feed")
                    .header(header::COOKIE, alice_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            disabled_feed_resp.status(),
            StatusCode::NOT_FOUND,
            "disabled sources must return 404 for /api/sources/feed"
        );

        for email_subpath in ["search", "preview", "import", "dismiss", "undismiss"] {
            let disabled_email_resp = disabled_app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(axum::http::Method::POST)
                        .uri(format!(
                            "/api/sources/{dummy_source_id}/emails/{email_subpath}"
                        ))
                        .header(header::COOKIE, alice_cookie)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))?,
                )
                .await?;
            assert_eq!(
                disabled_email_resp.status(),
                StatusCode::NOT_FOUND,
                "disabled sources must return 404 for /emails/{email_subpath}"
            );
        }

        for pl_subpath in ["preview", "import", "dismiss", "undismiss"] {
            let disabled_pl_resp = disabled_app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(axum::http::Method::POST)
                        .uri(format!(
                            "/api/sources/{dummy_source_id}/paperless/{pl_subpath}"
                        ))
                        .header(header::COOKIE, alice_cookie)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))?,
                )
                .await?;
            assert_eq!(
                disabled_pl_resp.status(),
                StatusCode::NOT_FOUND,
                "disabled sources must return 404 for /paperless/{pl_subpath}"
            );
        }

        // Verify Paperless triage CHECK constraint (MIGRATION_11) accepts valid source-bound
        // `paperless:<src32>:<doc_id>` keys and rejects cross-source / malformed keys.
        let pl_source_id = Uuid::now_v7();
        let other_source_id = Uuid::now_v7();
        let valid_pl_key = format!("paperless:{}:418", pl_source_id.simple());
        let cross_pl_key = format!("paperless:{}:418", other_source_id.simple());
        let bad_pl_key = format!("paperless:{}:notanumber", pl_source_id.simple());
        sqlx::query(
            "INSERT INTO ingest.sources (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
             VALUES ($1, $2, $3, 'E2E Paperless Triage Check', 'paperless', '{\"base_url\":\"https://paperless.example.com\"}'::jsonb, $4, $5, 2)",
        )
        .bind(pl_source_id)
        .bind(env.alice_id.as_uuid())
        .bind(env.alice_id.to_string())
        .bind(b"cipher".as_slice())
        .bind([1u8; 12].as_slice())
        .execute(&env.ephemeral_admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
             VALUES ($1, $2, $3)",
        )
        .bind(env.alice_id.as_uuid())
        .bind(pl_source_id)
        .bind(&valid_pl_key)
        .execute(&env.ephemeral_admin_pool)
        .await?;

        assert!(
            sqlx::query(
                "INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
                 VALUES ($1, $2, $3)",
            )
            .bind(env.alice_id.as_uuid())
            .bind(pl_source_id)
            .bind(&cross_pl_key)
            .execute(&env.ephemeral_admin_pool)
            .await
            .is_err(),
            "cross-source paperless key must be rejected by chk_ingest_triage_external_key"
        );
        assert!(
            sqlx::query(
                "INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
                 VALUES ($1, $2, $3)",
            )
            .bind(env.alice_id.as_uuid())
            .bind(pl_source_id)
            .bind(&bad_pl_key)
            .execute(&env.ephemeral_admin_pool)
            .await
            .is_err(),
            "malformed paperless key must be rejected by chk_ingest_triage_external_key"
        );
        sqlx::query("DELETE FROM ingest.sources WHERE id = $1")
            .bind(pl_source_id)
            .execute(&env.ephemeral_admin_pool)
            .await?;
    }

    Ok(())
}

/// Live PG 18.7 E2E test covering:
/// 1. OIDC Discovery + ES256 ID token login alongside EdDSA.
/// 2. Full `/invite/{token}` -> `POST /invite/accept` CSRF rejection (403 without consuming invite).
/// 3. Cross-user `23505` conflict rollback when an already-linked OIDC subject attempts to redeem
///    another user's invite (invite MUST stay unconsumed in `mcp.user_invites`).
/// 4. Happy-path invite redemption via `mcp.redeem_invite` with ES256 ID token, setting session
///    cookie, redirecting `303 /`, applying starter circle `family`, verifying `/api/me`, and
///    single-use consumption (`404` on second `GET /invite/{token}`).
#[tokio::test]
async fn e2e_oidc_discovery_es256_and_invite_flow() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED e2e_oidc_discovery_es256_and_invite_flow (LIFECONTEXT_TEST_ADMIN_URL not set)"
        );
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        return Ok(());
    }

    let env = E2eEnv::setup(&admin_url).await?;
    let outcome = AssertUnwindSafe(run_oidc_and_invite_e2e(&env))
        .catch_unwind()
        .await;
    env.teardown().await;

    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

async fn run_oidc_and_invite_e2e(env: &E2eEnv) -> Result<()> {
    // 1. Verify OIDC Discovery + ES256 login works for existing user Alice.
    {
        let mut id = env.rauthy.next_identity.lock().await;
        id.sub = "rauthy-sub-alice".to_string();
        id.email = "alice@example.com".to_string();
        id.use_es256 = true;
    }
    let login_resp = env
        .http
        .get(format!("{}/login", env.base_url))
        .send()
        .await?;
    assert_eq!(login_resp.status(), StatusCode::FOUND);
    let login_cookie = login_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_web_login="))
        .context("missing lc_web_login cookie")?
        .split(';')
        .next()
        .context("lc_web_login pair")?
        .to_string();
    let auth_loc = Url::parse(
        login_resp
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
    )?;
    let qp: HashMap<_, _> = auth_loc.query_pairs().into_owned().collect();
    let st = qp.get("state").context("state")?.clone();
    *env.rauthy.captured_nonce.lock().await = qp.get("nonce").context("nonce")?.clone();

    let cb_resp = env
        .http
        .get(format!(
            "{}/oauth/callback?code=es256-alice&state={st}",
            env.base_url
        ))
        .header(header::COOKIE, &login_cookie)
        .send()
        .await?;
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        cb_resp
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
        "/"
    );

    // 2. Create a brand-new SQL user + single-use invite with starter circle `family` as `context`.
    let guest_username = format!("e2e_guest_{}", &Uuid::now_v7().simple().to_string()[22..]);
    let raw_invite_token = format!("inv_{}", Uuid::now_v7().simple());
    let token_hash = hash_token(&raw_invite_token);
    let guest_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    {
        let mut conn = env.ephemeral_admin_pool.acquire().await?;
        conn.execute("SET ROLE context").await?;
        sqlx::query(
            "INSERT INTO context.users (id, username, display_name, can_access_vault, is_admin, enabled)
             VALUES ($1, $2, 'New Guest', FALSE, FALSE, TRUE)",
        )
        .bind(guest_user_id.as_uuid())
        .bind(&guest_username)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO mcp.user_invites (token_hash, user_id, created_by, starter_circles, expires_at)
             VALUES ($1, $2, 'context', ARRAY['family'], now() + interval '1 hour')",
        )
        .bind(token_hash.as_slice())
        .bind(guest_user_id.as_uuid())
        .execute(&mut *conn)
        .await?;
        conn.execute("RESET ROLE").await?;
    }

    // 3. GET /invite/{token} returns confirmation HTML + lc_invite_csrf cookie (Path=/).
    let get_inv = env
        .http
        .get(format!("{}/invite/{raw_invite_token}", env.base_url))
        .send()
        .await?;
    assert_eq!(get_inv.status(), StatusCode::OK);
    assert_eq!(
        get_inv
            .headers()
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let invite_csrf_cookie = get_inv
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_invite_csrf="))
        .context("missing lc_invite_csrf cookie")?
        .to_string();
    assert!(
        invite_csrf_cookie.contains("HttpOnly; SameSite=Lax; Path=/; Max-Age=600"),
        "unexpected invite CSRF cookie: {invite_csrf_cookie}"
    );
    let invite_csrf_pair = invite_csrf_cookie
        .split(';')
        .next()
        .context("csrf pair")?
        .to_string();
    let inv_html = get_inv.text().await?;
    assert!(inv_html.contains("New Guest"));
    let marker = r#"name="invite_csrf" value=""#;
    let start = inv_html.find(marker).context("missing invite_csrf")? + marker.len();
    let end = inv_html[start..].find('"').context("closing quote")? + start;
    let csrf_val = inv_html[start..end].to_string();

    // 4. POST /invite/accept with mismatched CSRF cookie -> 403 Forbidden (invite NOT consumed).
    let bad_csrf_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &raw_invite_token)
        .append_pair("invite_csrf", &csrf_val)
        .finish();
    let bad_csrf_resp = env
        .http
        .post(format!("{}/invite/accept", env.base_url))
        .header(header::COOKIE, "lc_invite_csrf=forged-csrf")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(bad_csrf_body.clone())
        .send()
        .await?;
    assert_eq!(bad_csrf_resp.status(), StatusCode::FORBIDDEN);

    // 5. Cross-user 23505 conflict rollback: Alice (already linked!) tries to redeem guest's invite.
    {
        let mut id = env.rauthy.next_identity.lock().await;
        id.sub = "rauthy-sub-alice".to_string();
        id.email = "alice@example.com".to_string();
        id.use_es256 = true;
    }
    let accept_conflict = env
        .http
        .post(format!("{}/invite/accept", env.base_url))
        .header(header::COOKIE, &invite_csrf_pair)
        .header(header::ORIGIN, &env.base_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(bad_csrf_body)
        .send()
        .await?;
    assert_eq!(accept_conflict.status(), StatusCode::SEE_OTHER);
    let conflict_web_cookie = accept_conflict
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_web_login=") && !c.contains("Max-Age=0"))
        .context("missing lc_web_login on invite accept")?
        .split(';')
        .next()
        .context("web_login pair")?
        .to_string();
    let conflict_loc = Url::parse(
        accept_conflict
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
    )?;
    let cqp: HashMap<_, _> = conflict_loc.query_pairs().into_owned().collect();
    let conflict_st = cqp.get("state").context("state")?.clone();
    *env.rauthy.captured_nonce.lock().await = cqp.get("nonce").context("nonce")?.clone();

    let conflict_cb = env
        .http
        .get(format!(
            "{}/oauth/callback?code=conflict-code&state={conflict_st}",
            env.base_url
        ))
        .header(header::COOKIE, &conflict_web_cookie)
        .send()
        .await?;
    assert_eq!(conflict_cb.status(), StatusCode::SEE_OTHER);
    let conflict_redir = conflict_cb
        .headers()
        .get(header::LOCATION)
        .context("Location")?
        .to_str()?;
    assert!(
        conflict_redir.starts_with("/?err=") && conflict_redir.contains("already+linked"),
        "expected cross-user conflict error redirect, got: {conflict_redir}"
    );
    // Invite MUST still be unconsumed (`redeemed_at IS NULL`) in PostgreSQL!
    let still_pending: bool = sqlx::query_scalar(
        "SELECT redeemed_at IS NULL FROM mcp.user_invites WHERE token_hash = $1",
    )
    .bind(token_hash.as_slice())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(
        still_pending,
        "23505 cross-user conflict MUST roll back without consuming the invite"
    );

    // 6. Happy path: legitimate guest redeems the exact same invite with an ES256 ID token.
    let get_inv2 = env
        .http
        .get(format!("{}/invite/{raw_invite_token}", env.base_url))
        .send()
        .await?;
    assert_eq!(get_inv2.status(), StatusCode::OK);
    let csrf_pair2 = get_inv2
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_invite_csrf="))
        .context("missing lc_invite_csrf cookie on retry")?
        .split(';')
        .next()
        .context("csrf pair 2")?
        .to_string();
    let inv_html2 = get_inv2.text().await?;
    let s2 = inv_html2.find(marker).context("missing invite_csrf 2")? + marker.len();
    let e2 = inv_html2[s2..].find('"').context("closing quote 2")? + s2;
    let csrf_val2 = inv_html2[s2..e2].to_string();

    {
        let mut id = env.rauthy.next_identity.lock().await;
        id.sub = "oidc-sub-new-guest".to_string();
        id.email = "guest@example.com".to_string();
        id.use_es256 = true;
    }
    let accept_body2 = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &raw_invite_token)
        .append_pair("invite_csrf", &csrf_val2)
        .finish();
    let accept_ok = env
        .http
        .post(format!("{}/invite/accept", env.base_url))
        .header(header::COOKIE, &csrf_pair2)
        .header(header::ORIGIN, &env.base_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_body2)
        .send()
        .await?;
    assert_eq!(accept_ok.status(), StatusCode::SEE_OTHER);
    let guest_web_cookie = accept_ok
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_web_login=") && !c.contains("Max-Age=0"))
        .context("missing lc_web_login on happy accept")?
        .split(';')
        .next()
        .context("web_login pair")?
        .to_string();
    let ok_loc = Url::parse(
        accept_ok
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
    )?;
    let oqp: HashMap<_, _> = ok_loc.query_pairs().into_owned().collect();
    let ok_st = oqp.get("state").context("state")?.clone();
    *env.rauthy.captured_nonce.lock().await = oqp.get("nonce").context("nonce")?.clone();

    let ok_cb = env
        .http
        .get(format!(
            "{}/oauth/callback?code=guest-code&state={ok_st}",
            env.base_url
        ))
        .header(header::COOKIE, &guest_web_cookie)
        .send()
        .await?;
    assert_eq!(ok_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        ok_cb
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
        "/"
    );
    let guest_session_cookie = ok_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_session=") && !c.contains("Max-Age=0"))
        .context("missing lc_session cookie after invite redemption")?
        .split(';')
        .next()
        .context("guest session pair")?
        .to_string();

    // 7. Verify guest is signed in on /api/me, added to starter circle `family`, and invite is consumed.
    let me_resp = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &guest_session_cookie)
        .send()
        .await?;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json: Value = me_resp.json().await?;
    assert_eq!(me_json["authenticated"], true);
    assert_eq!(me_json["user"], guest_username);

    let in_family: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM context.circle_members
           WHERE circle = 'family' AND user_id = $1 AND role = 'write'
         )",
    )
    .bind(guest_user_id.as_uuid())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(
        in_family,
        "redeem_invite must add invitee to starter circle `family`"
    );

    let replay_get = env
        .http
        .get(format!("{}/invite/{raw_invite_token}", env.base_url))
        .send()
        .await?;
    assert_eq!(
        replay_get.status(),
        StatusCode::NOT_FOUND,
        "consumed invite must return 404 on subsequent GET"
    );

    Ok(())
}

/// Phase 3B live PG 18.7 Console Admin (`Settings -> People`) E2E test:
/// - `/api/me` exposes `is_admin`, `can_access_vault`, `admin_ui_enabled`, `display_name`, `oidc_display_name`
/// - `/api/auth` exposes `oidc_subject`, `oidc_issuer`
/// - Non-admin 403 (`admin_access_required`) on every `/api/admin/*` endpoint + CSRF 403
/// - Admin user create (with invite), update, instant `can_access_vault` toggle, disable & re-enable
/// - Starter circle ownership boundary (`403 owner_access_required` on non-owned circle)
/// - Iron Admin rules (`409 last_admin_protected`, `403 cannot_modify_co_admin`, valid self-demotion)
/// - Invite create (both `/api/admin/users/{u}/invites` and `/api/admin/invites`), list (no `token_hash`),
///   revoke (`DELETE /api/admin/invites/{id}`), and full `/invite/<tok>` redemption
/// - `POST /api/admin/users/{u}/revoke-sessions` invalidates active JWT + web session + refresh tokens
/// - `DELETE /api/admin/users/{u}/identities` unlinks OIDC identity
/// - `[admin] web_ui_enabled = false` returns `404` on `/api/admin/*` and `admin_ui_enabled: false` on `/api/me`
#[tokio::test]
async fn e2e_console_admin_people_api() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!("SKIPPED e2e_console_admin_people_api (LIFECONTEXT_TEST_ADMIN_URL not set)");
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        return Ok(());
    }

    let env = E2eEnv::setup(&admin_url).await?;
    let outcome = AssertUnwindSafe(run_console_admin_e2e(&env))
        .catch_unwind()
        .await;
    env.teardown().await;

    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

async fn run_console_admin_e2e(env: &E2eEnv) -> Result<()> {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    // Helper: mint web session cookie + fetch CSRF token from /api/me
    async fn web_session_for(
        env: &E2eEnv,
        user_id: UserId,
        sub: &str,
    ) -> Result<(String, String, Value)> {
        let tok = env.oauth.mint_web_session_token(user_id, sub)?;
        let cookie = format!("lc_session={tok}");
        let resp = env
            .http
            .get(format!("{}/api/me", env.base_url))
            .header(header::COOKIE, &cookie)
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let me: Value = resp.json().await?;
        assert_eq!(me["authenticated"], true);
        let csrf = me["csrf_token"]
            .as_str()
            .context("missing csrf_token on /api/me")?
            .to_string();
        Ok((cookie, csrf, me))
    }

    // 1. Signed-out /api/me exposes oidc_display_name
    let signed_out_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(signed_out_me["authenticated"], false);
    assert_eq!(signed_out_me["oidc_display_name"], "SSO");

    // 2. Signed-in /api/me and /api/auth fields for admin Alice and non-admin Bob
    let (alice_cookie, alice_csrf, alice_me) =
        web_session_for(env, env.alice_id, "rauthy-sub-alice").await?;
    assert_eq!(alice_me["user"], env.alice_role);
    assert_eq!(alice_me["display_name"], "Alice");
    assert_eq!(alice_me["is_admin"], true);
    assert_eq!(alice_me["can_access_vault"], true);
    assert_eq!(alice_me["admin_ui_enabled"], true);
    assert_eq!(alice_me["oidc_display_name"], "SSO");

    let alice_auth: Value = env
        .http
        .get(format!("{}/api/auth", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(alice_auth["oidc_subject"], "rauthy-sub-alice");
    assert_eq!(alice_auth["oidc_issuer"], TEST_OIDC_ISSUER);

    let (bob_cookie, bob_csrf, bob_me) = web_session_for(env, env.bob_id, "rauthy-sub-bob").await?;
    assert_eq!(bob_me["is_admin"], false);
    assert_eq!(bob_me["can_access_vault"], true);
    assert_eq!(bob_me["admin_ui_enabled"], true);

    // 3. Non-admin (Bob) gets 403 admin_access_required on EVERY /api/admin/* endpoint
    let fake_invite_id = Uuid::now_v7();
    let bob_admin_calls = [
        (reqwest::Method::GET, "/api/admin/users".to_string(), None),
        (
            reqwest::Method::POST,
            "/api/admin/users".to_string(),
            Some(json!({ "username": "unauth_user" })),
        ),
        (
            reqwest::Method::PATCH,
            format!("/api/admin/users/{}", env.bob_role),
            Some(json!({ "display_name": "Hacked" })),
        ),
        (
            reqwest::Method::POST,
            format!("/api/admin/users/{}/revoke-sessions", env.bob_role),
            Some(json!({})),
        ),
        (
            reqwest::Method::POST,
            format!("/api/admin/users/{}/invites", env.bob_role),
            Some(json!({})),
        ),
        (
            reqwest::Method::POST,
            "/api/admin/invites".to_string(),
            Some(json!({ "username": env.bob_role })),
        ),
        (
            reqwest::Method::DELETE,
            format!("/api/admin/invites/{fake_invite_id}"),
            None,
        ),
        (
            reqwest::Method::DELETE,
            format!("/api/admin/users/{}/identities", env.bob_role),
            Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": "rauthy-sub-bob" })),
        ),
    ];
    for (method, path, body) in bob_admin_calls {
        let resp = env
            .sources_api(
                method.clone(),
                &path,
                Some(&bob_cookie),
                Some(&bob_csrf),
                body,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "non-admin Bob must get 403 on {method} {path}"
        );
        let j: Value = resp.json().await?;
        assert_eq!(j["code"], "admin_access_required");
    }

    // 4. CSRF guard on admin mutation
    let bad_csrf = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/users",
            Some(&alice_cookie),
            Some("wrong-csrf"),
            Some(json!({ "username": "csrf_blocked" })),
        )
        .await?;
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // 5. Admin GET /api/admin/users returns seeded users + owned_circles and NEVER leaks token_hash
    let list_resp = env
        .sources_api(
            reqwest::Method::GET,
            "/api/admin/users",
            Some(&alice_cookie),
            None,
            None,
        )
        .await?;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_text = list_resp.text().await?;
    assert!(
        !list_text.contains("token_hash"),
        "GET /api/admin/users must never expose token_hash"
    );
    let list_json: Value = serde_json::from_str(&list_text)?;
    assert_eq!(list_json["owned_circles"], json!(["family"]));
    assert!(
        list_json["users"]
            .as_array()
            .context("users array")?
            .iter()
            .any(|u| u["username"] == env.alice_role && u["is_admin"] == true)
    );

    // 6. Admin POST /api/admin/users creates `charlie` + one-time invite with starter circle `family`
    let charlie_username = format!("charlie_{}", &Uuid::now_v7().simple().to_string()[24..]);
    let create_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/users",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "username": charlie_username,
                "display_name": "Charlie Guest",
                "can_access_vault": false,
                "is_admin": false,
                "create_invite": true,
                "starter_circles": ["family"],
                "ttl_hours": 24
            })),
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_json: Value = create_resp.json().await?;
    let charlie_user_id = UserId::parse(
        created_json["user"]["user_id"]
            .as_str()
            .context("missing user_id on created charlie")?,
    )?;
    assert_eq!(created_json["user"]["username"], charlie_username);
    assert_eq!(created_json["user"]["display_name"], "Charlie Guest");
    assert_eq!(created_json["user"]["can_access_vault"], false);
    assert_eq!(created_json["user"]["is_admin"], false);
    assert_eq!(created_json["user"]["enabled"], true);
    assert_eq!(
        created_json["user"]["active_invites"]
            .as_array()
            .context("active_invites")?
            .len(),
        1
    );
    let charlie_invite_url = created_json["invite"]["invite_url"]
        .as_str()
        .context("missing invite_url")?
        .to_string();
    assert!(
        charlie_invite_url.starts_with(&format!("{}/invite/", env.base_url)),
        "unexpected invite_url: {charlie_invite_url}"
    );

    // 7. Starter circle ownership boundary (Iron Admin Rule 4):
    // Bob creates a circle `bob_only`; Alice (admin, NOT owner of `bob_only`) cannot issue an invite for it.
    let bob_circle_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/circles",
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "name": "bob_only", "description": "Bob private circle" })),
        )
        .await?;
    assert_eq!(bob_circle_resp.status(), StatusCode::CREATED);

    let sneak_invite = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/admin/users/{charlie_username}/invites"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "starter_circles": ["bob_only"], "ttl_hours": 1 })),
        )
        .await?;
    assert_eq!(sneak_invite.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        sneak_invite.json::<Value>().await?["code"],
        "owner_access_required"
    );

    // 8. Create an extra invite via POST /api/admin/invites, verify listed, revoke via DELETE /api/admin/invites/{id}
    let extra_inv_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/invites",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "username": charlie_username, "ttl_hours": 1 })),
        )
        .await?;
    assert_eq!(extra_inv_resp.status(), StatusCode::CREATED);
    let extra_inv_json: Value = extra_inv_resp.json().await?;
    let extra_inv_id = extra_inv_json["invite"]["id"]
        .as_str()
        .context("extra invite id")?
        .to_string();
    let extra_inv_url = extra_inv_json["invite"]["invite_url"]
        .as_str()
        .context("extra invite url")?
        .to_string();

    let revoke_inv_resp = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/admin/invites/{extra_inv_id}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            None,
        )
        .await?;
    assert_eq!(revoke_inv_resp.status(), StatusCode::OK);
    assert_eq!(revoke_inv_resp.json::<Value>().await?["revoked"], true);

    // Revoked invite returns 404 on GET /invite/<tok> and 404 on second DELETE
    let revoked_get = env.http.get(&extra_inv_url).send().await?;
    assert_eq!(revoked_get.status(), StatusCode::NOT_FOUND);
    let revoke_again = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/admin/invites/{extra_inv_id}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            None,
        )
        .await?;
    assert_eq!(revoke_again.status(), StatusCode::NOT_FOUND);

    // 9. Redeem Charlie's first invite through full /invite/<tok> -> /invite/accept -> /oauth/callback flow
    let charlie_raw_tok = charlie_invite_url
        .rsplit('/')
        .next()
        .context("token segment")?
        .to_string();
    let get_inv = env.http.get(&charlie_invite_url).send().await?;
    assert_eq!(get_inv.status(), StatusCode::OK);
    let inv_csrf_cookie = get_inv
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_invite_csrf="))
        .context("lc_invite_csrf")?
        .split(';')
        .next()
        .context("csrf cookie pair")?
        .to_string();
    let inv_html = get_inv.text().await?;
    let marker = r#"name="invite_csrf" value=""#;
    let s = inv_html.find(marker).context("invite_csrf input")? + marker.len();
    let e = inv_html[s..].find('"').context("closing quote")? + s;
    let inv_csrf_val = inv_html[s..e].to_string();

    let charlie_sub = format!("oidc-sub-{charlie_username}");
    {
        let mut id = env.rauthy.next_identity.lock().await;
        id.sub = charlie_sub.clone();
        id.email = "charlie@example.com".to_string();
        id.use_es256 = false;
    }
    let accept_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &charlie_raw_tok)
        .append_pair("invite_csrf", &inv_csrf_val)
        .finish();
    let accept_resp = env
        .http
        .post(format!("{}/invite/accept", env.base_url))
        .header(header::COOKIE, &inv_csrf_cookie)
        .header(header::ORIGIN, &env.base_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_body)
        .send()
        .await?;
    assert_eq!(accept_resp.status(), StatusCode::SEE_OTHER);
    let web_login_cookie = accept_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_web_login=") && !c.contains("Max-Age=0"))
        .context("lc_web_login")?
        .split(';')
        .next()
        .context("web_login pair")?
        .to_string();
    let loc = Url::parse(
        accept_resp
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
    )?;
    let qp: HashMap<_, _> = loc.query_pairs().into_owned().collect();
    let st = qp.get("state").context("state")?.clone();
    *env.rauthy.captured_nonce.lock().await = qp.get("nonce").context("nonce")?.clone();

    let cb = env
        .http
        .get(format!(
            "{}/oauth/callback?code=charlie-invite-code&state={st}",
            env.base_url
        ))
        .header(header::COOKIE, &web_login_cookie)
        .send()
        .await?;
    assert_eq!(cb.status(), StatusCode::SEE_OTHER);
    let charlie_cookie = cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_session=") && !c.contains("Max-Age=0"))
        .context("charlie lc_session")?
        .split(';')
        .next()
        .context("charlie session pair")?
        .to_string();

    let charlie_me_before: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &charlie_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(charlie_me_before["authenticated"], true);
    assert_eq!(charlie_me_before["user"], charlie_username);
    assert_eq!(charlie_me_before["can_access_vault"], false);

    // 10. Instant can_access_vault toggle + display_name update
    let toggle_vault_on = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{charlie_username}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "can_access_vault": true, "display_name": "Charlie Vault" })),
        )
        .await?;
    assert_eq!(toggle_vault_on.status(), StatusCode::OK);
    let toggled_json: Value = toggle_vault_on.json().await?;
    assert_eq!(toggled_json["user"]["can_access_vault"], true);
    assert_eq!(toggled_json["user"]["display_name"], "Charlie Vault");

    let charlie_me_after: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &charlie_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(charlie_me_after["can_access_vault"], true);
    assert_eq!(charlie_me_after["display_name"], "Charlie Vault");

    // 11. Iron Admin Rules:
    // 11a. Last enabled admin (Alice) cannot self-demote or self-disable -> 409 last_admin_protected
    let last_admin_demote = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "is_admin": false })),
        )
        .await?;
    assert_eq!(last_admin_demote.status(), StatusCode::CONFLICT);
    assert_eq!(
        last_admin_demote.json::<Value>().await?["code"],
        "last_admin_protected"
    );

    let last_admin_disable = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "enabled": false })),
        )
        .await?;
    assert_eq!(last_admin_disable.status(), StatusCode::CONFLICT);
    assert_eq!(
        last_admin_disable.json::<Value>().await?["code"],
        "last_admin_protected"
    );

    // 11b. Promote Bob to co-admin -> Bob CANNOT demote/disable/unlink Alice (403 cannot_modify_co_admin)
    let promote_bob = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.bob_role),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "is_admin": true })),
        )
        .await?;
    assert_eq!(promote_bob.status(), StatusCode::OK);

    let peer_demote = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_role),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "is_admin": false })),
        )
        .await?;
    assert_eq!(peer_demote.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        peer_demote.json::<Value>().await?["code"],
        "cannot_modify_co_admin"
    );

    let peer_disable = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_role),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "enabled": false })),
        )
        .await?;
    assert_eq!(peer_disable.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        peer_disable.json::<Value>().await?["code"],
        "cannot_modify_co_admin"
    );

    let peer_unlink = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/admin/users/{}/identities", env.alice_role),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": "rauthy-sub-alice" })),
        )
        .await?;
    assert_eq!(peer_unlink.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        peer_unlink.json::<Value>().await?["code"],
        "cannot_modify_co_admin"
    );

    // 11c. Valid self-demotion by Bob (Alice remains enabled admin)
    let bob_self_demote = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.bob_role),
            Some(&bob_cookie),
            Some(&bob_csrf),
            Some(json!({ "is_admin": false })),
        )
        .await?;
    assert_eq!(bob_self_demote.status(), StatusCode::OK);
    assert_eq!(
        bob_self_demote.json::<Value>().await?["user"]["is_admin"],
        false
    );

    let bob_after_demote = env
        .sources_api(
            reqwest::Method::GET,
            "/api/admin/users",
            Some(&bob_cookie),
            None,
            None,
        )
        .await?;
    assert_eq!(bob_after_demote.status(), StatusCode::FORBIDDEN);

    // 12. Admin revoke-sessions invalidates Charlie's active MCP JWT + web session + refresh tokens
    let charlie_jwt = env.oauth.mint_access_token(
        charlie_user_id,
        &charlie_sub,
        "claude-lifecontext",
        "lifecontext",
    )?;
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days')",
    )
    .bind(hash_token("charlie-admin-revoke-rt").as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(&charlie_sub)
    .bind(charlie_user_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let (is_err, _, _) = env.call_tool(&charlie_jwt, "orient", json!({})).await?;
    assert!(!is_err, "charlie JWT should work before revoke-sessions");

    let revoke_charlie = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/admin/users/{charlie_username}/revoke-sessions"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(revoke_charlie.status(), StatusCode::OK);
    let revoke_body: Value = revoke_charlie.json().await?;
    assert_eq!(revoke_body["revoked_refresh_tokens"], 1);
    assert!(
        revoke_body["tokens_valid_after"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let charlie_me_revoked: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &charlie_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        charlie_me_revoked["authenticated"], false,
        "revoke-sessions must immediately invalidate active web session"
    );
    let charlie_mcp_revoked = env
        .http
        .post(format!("{}/mcp", env.base_url))
        .header(header::AUTHORIZATION, format!("Bearer {charlie_jwt}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 911,
            "method": "tools/call",
            "params": { "name": "orient", "arguments": {} }
        }))
        .send()
        .await?;
    assert_eq!(
        charlie_mcp_revoked.status(),
        StatusCode::UNAUTHORIZED,
        "revoke-sessions must immediately invalidate active MCP Bearer JWT"
    );

    // 13. Disable & re-enable Charlie
    let disable_charlie = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{charlie_username}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "enabled": false })),
        )
        .await?;
    assert_eq!(disable_charlie.status(), StatusCode::OK);
    assert_eq!(
        disable_charlie.json::<Value>().await?["user"]["enabled"],
        false
    );

    // Creating an invite for a disabled user must fail with 403 user_disabled
    let disabled_inv = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/admin/users/{charlie_username}/invites"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(disabled_inv.status(), StatusCode::FORBIDDEN);
    assert_eq!(disabled_inv.json::<Value>().await?["code"], "user_disabled");

    let reenable_charlie = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{charlie_username}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "enabled": true })),
        )
        .await?;
    assert_eq!(reenable_charlie.status(), StatusCode::OK);
    assert_eq!(
        reenable_charlie.json::<Value>().await?["user"]["enabled"],
        true
    );

    // 14. Unlink Charlie's OIDC identity
    let unlink_resp = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/admin/users/{charlie_username}/identities"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": charlie_sub })),
        )
        .await?;
    assert_eq!(unlink_resp.status(), StatusCode::OK);
    assert_eq!(unlink_resp.json::<Value>().await?["unlinked"], true);

    let unlink_again = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/admin/users/{charlie_username}/identities"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "issuer": TEST_OIDC_ISSUER, "subject": charlie_sub })),
        )
        .await?;
    assert_eq!(unlink_again.status(), StatusCode::NOT_FOUND);

    // 15. [admin] web_ui_enabled = false escape hatch returns 404 on /api/admin/* and admin_ui_enabled: false on /api/me
    let mut disabled_admin_cfg = (*env.config).clone();
    disabled_admin_cfg.admin.web_ui_enabled = false;
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(env.blob_dir.clone())?);
    let disabled_admin_app = lifecontext_console::router(Arc::new(SourcesState {
        config: Arc::new(disabled_admin_cfg),
        pools: env.pools.clone(),
        oauth: env.oauth.clone(),
        sync: None,
        drafts: None,
        blobs,
        transfer_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
    }));

    let disabled_me = disabled_admin_app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/me")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(disabled_me.status(), StatusCode::OK);
    let disabled_me_json: Value =
        serde_json::from_slice(&to_bytes(disabled_me.into_body(), 16384).await?)?;
    assert_eq!(disabled_me_json["is_admin"], true);
    assert_eq!(disabled_me_json["admin_ui_enabled"], false);

    let disabled_users = disabled_admin_app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/admin/users")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(disabled_users.status(), StatusCode::NOT_FOUND);

    Ok(())
}

/// Live PG 18.7 E2E test for Multi-Provider OIDC + Per-Provider JIT Auto-Registration:
/// - 2 live mock OIDC providers:
///   - Provider A (`alpha`): `auto_provision = true`, `auto_provision_vault = false`,
///     `auto_provision_circles = ["family"]`, `allowed_email_domains = ["example.com"]`
///   - Provider B (`beta`): `auto_provision = false`
/// - Covers:
///   0. `GET /api/auth/providers`, `/login` & `/oauth/authorize` chooser + unknown `?provider=` 400
///   1. Auto-registration via Provider A with verified `@example.com` (`is_admin = false`,
///      `can_access_vault = false`, joins `family`, reads/writes own space + `family`, blocked from vault & `/api/admin/*`)
///   2. Disallowed email domain or `email_verified = false` on Provider A -> 403, 0 users created
///   3. Unregistered user on Provider B (`auto_provision = false`) -> 403, 0 users created
///   4. Existing user links Provider B via `/invite/{token}` -> can sign in via either A or B to same `username`
///   5. Disabled user logs in via Provider A (`auto_provision = true`) -> 403, NO duplicate account created
///   6. Username slug collision on Provider A -> allocates `<base>_2` cleanly
#[tokio::test]
async fn e2e_multi_provider_oidc_and_jit_provisioning() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED e2e_multi_provider_oidc_and_jit_provisioning (LIFECONTEXT_TEST_ADMIN_URL not set)"
        );
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        return Ok(());
    }

    let env = E2eEnv::setup(&admin_url).await?;
    let outcome = AssertUnwindSafe(run_multi_provider_jit_e2e(&env))
        .catch_unwind()
        .await;
    env.teardown().await;

    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

#[derive(Clone)]
struct MockProviderIdClaims {
    sub: String,
    email: Option<String>,
    email_verified: Option<bool>,
    preferred_username: Option<String>,
    name: Option<String>,
}

struct MockOidcProviderServer {
    issuer: String,
    captured_nonce: Arc<Mutex<String>>,
    next_claims: Arc<Mutex<MockProviderIdClaims>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockOidcProviderServer {
    async fn start(
        key_seed: [u8; 32],
        kid: &'static str,
        expected_client_id: &'static str,
        expected_client_secret: &'static str,
    ) -> Result<Self> {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&key_seed);
        let pub_x = B64_URL.encode(signing_key.verifying_key().as_bytes());
        let mut pkcs8 = [0u8; 48];
        pkcs8[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        pkcs8[16..].copy_from_slice(&signing_key.to_bytes());
        let enc_key = Arc::new(EncodingKey::from_ed_der(&pkcs8));

        let captured_nonce = Arc::new(Mutex::new(String::new()));
        let next_claims = Arc::new(Mutex::new(MockProviderIdClaims {
            sub: "default-sub".to_string(),
            email: Some("default@example.com".to_string()),
            email_verified: Some(true),
            preferred_username: Some("default".to_string()),
            name: Some("Default User".to_string()),
        }));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let issuer = format!("http://{addr}");

        let iss_disc = issuer.clone();
        let iss_tok = issuer.clone();
        let nonce_tok = captured_nonce.clone();
        let claims_tok = next_claims.clone();
        let expected_basic = format!(
            "Basic {}",
            B64_STD.encode(format!("{expected_client_id}:{expected_client_secret}"))
        );

        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let iss = iss_disc.clone();
                    async move {
                        Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/authorize"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks"),
                            "token_endpoint_auth_methods_supported": ["client_secret_basic"]
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                get(move || {
                    let x = pub_x.clone();
                    async move {
                        Json(json!({
                            "keys": [{
                                "kty": "OKP",
                                "crv": "Ed25519",
                                "alg": "EdDSA",
                                "use": "sig",
                                "kid": kid,
                                "x": x
                            }]
                        }))
                    }
                }),
            )
            .route(
                "/token",
                post(move |headers: HeaderMap, _body: String| {
                    let iss = iss_tok.clone();
                    let enc = enc_key.clone();
                    let nonce_lock = nonce_tok.clone();
                    let claims_lock = claims_tok.clone();
                    let expected_auth = expected_basic.clone();
                    async move {
                        let got_auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok());
                        if got_auth != Some(expected_auth.as_str()) {
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        let nonce = nonce_lock.lock().await.clone();
                        let c = claims_lock.lock().await.clone();
                        let now = chrono::Utc::now().timestamp();
                        let mut hdr = Header::new(Algorithm::EdDSA);
                        hdr.kid = Some(kid.to_string());
                        let mut payload = json!({
                            "iss": iss,
                            "sub": c.sub,
                            "aud": expected_client_id,
                            "exp": now + 300,
                            "iat": now,
                            "nonce": nonce,
                        });
                        if let Some(email) = c.email {
                            payload["email"] = Value::String(email);
                        }
                        if let Some(ev) = c.email_verified {
                            payload["email_verified"] = Value::Bool(ev);
                        }
                        if let Some(pu) = c.preferred_username {
                            payload["preferred_username"] = Value::String(pu);
                        }
                        if let Some(name) = c.name {
                            payload["name"] = Value::String(name);
                        }
                        let id_token = jsonwebtoken::encode(&hdr, &payload, &enc)
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                        Ok::<_, StatusCode>(Json(json!({
                            "access_token": "mock-idp-at",
                            "token_type": "Bearer",
                            "id_token": id_token
                        })))
                    }
                }),
            );

        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Self {
            issuer,
            captured_nonce,
            next_claims,
            task,
        })
    }
}

async fn run_multi_provider_jit_e2e(env: &E2eEnv) -> Result<()> {
    let provider_a =
        MockOidcProviderServer::start([11u8; 32], "alpha-ed-1", "alpha-client", "alpha-secret-xyz")
            .await?;
    let provider_b =
        MockOidcProviderServer::start([22u8; 32], "beta-ed-1", "beta-client", "beta-secret-999")
            .await?;
    let provider_c =
        MockOidcProviderServer::start([33u8; 32], "gamma-ed-1", "gamma-client", "gamma-secret-777")
            .await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let bind_addr = listener.local_addr()?;
    let base_url = format!("http://{bind_addr}");

    let broker_key = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
    let broker_pem = ed25519_pkcs8_pem(&broker_key);
    let toml = format!(
        r#"
[server]
bind_addr = "{bind_addr}"
public_base_url = "{base_url}"
db_max_connections = 6
db_file_pool_connections = 2

[auth]
allowed_origins = ["https://claude.ai", "{base_url}"]

[[auth.oidc.providers]]
id = "alpha"
display_name = "Alpha ID"
issuer = "{alpha_iss}"
client_id = "alpha-client"
auto_provision = true
auto_provision_vault = false
auto_provision_circles = ["family"]
allowed_email_domains = ["example.com"]
require_email_verified = true

[[auth.oidc.providers]]
id = "beta"
display_name = "Beta ID"
issuer = "{beta_iss}"
client_id = "beta-client"
auto_provision = false
require_email_verified = true

[[auth.oidc.providers]]
id = "gamma"
display_name = "Gamma Vault ID"
issuer = "{gamma_iss}"
client_id = "gamma-client"
auto_provision = true
auto_provision_vault = true
auto_provision_circles = ["family"]
allowed_emails = ["vip@vault.example"]
require_email_verified = true

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "{blob_dir}"

[sources]
enabled = false

[admin]
web_ui_enabled = true
"#,
        alpha_iss = provider_a.issuer,
        beta_iss = provider_b.issuer,
        gamma_iss = provider_c.issuer,
        blob_dir = env.blob_dir.display(),
    );

    let mut oidc_client_secrets = HashMap::new();
    oidc_client_secrets.insert(
        "alpha".to_string(),
        SecretString::from("alpha-secret-xyz".to_string()),
    );
    oidc_client_secrets.insert(
        "beta".to_string(),
        SecretString::from("beta-secret-999".to_string()),
    );
    oidc_client_secrets.insert(
        "gamma".to_string(),
        SecretString::from("gamma-secret-777".to_string()),
    );
    let secrets = RuntimeSecrets {
        db_url: SecretString::from(env.proxy_url.clone()),
        oauth_signing_key_pem: SecretString::from(broker_pem),
        oauth_signing_key_path: None,
        oidc_client_secret: None,
        oidc_client_secret_path: None,
        oidc_client_secrets,
        oidc_client_secret_paths: HashMap::new(),
        sources_key: None,
        sources_key_path: None,
    };
    let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
    let oauth = Arc::new(OAuthState::new(
        config.clone(),
        env.pools.clone(),
        broker_key,
    )?);
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(env.blob_dir.clone())?);
    let caps: Arc<dyn CapabilityStore> =
        Arc::new(InMemoryCapabilityStore::from_config(&config.files));
    let files = Arc::new(FilesState::new(
        config.clone(),
        env.pools.clone(),
        caps.clone(),
        blobs.clone(),
    ));
    let app = build_app(ServerComponents {
        config,
        pools: env.pools.clone(),
        oauth: oauth.clone(),
        files,
        caps,
        blobs,
        sources: None,
    })?;
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = Client::builder().redirect(Policy::none()).build()?;

    // Helper: execute GET /login?provider=<id> -> /oauth/callback and return the callback response.
    async fn run_web_login(
        http: &Client,
        base_url: &str,
        provider_id: &str,
        idp: &MockOidcProviderServer,
        claims: MockProviderIdClaims,
    ) -> Result<reqwest::Response> {
        *idp.next_claims.lock().await = claims;
        let login_resp = http
            .get(format!("{base_url}/login?provider={provider_id}"))
            .send()
            .await?;
        assert_eq!(login_resp.status(), StatusCode::FOUND);
        let login_cookie = login_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("lc_web_login=") && !c.contains("Max-Age=0"))
            .context("missing lc_web_login cookie")?
            .split(';')
            .next()
            .context("lc_web_login pair")?
            .to_string();
        let loc = Url::parse(
            login_resp
                .headers()
                .get(header::LOCATION)
                .context("missing Location")?
                .to_str()?,
        )?;
        let qp: HashMap<_, _> = loc.query_pairs().into_owned().collect();
        let st = qp.get("state").context("state")?.clone();
        *idp.captured_nonce.lock().await = qp.get("nonce").context("nonce")?.clone();
        let cb_resp = http
            .get(format!("{base_url}/oauth/callback?code=code-1&state={st}"))
            .header(header::COOKIE, &login_cookie)
            .send()
            .await?;
        Ok(cb_resp)
    }

    // 0. Public /api/auth/providers + multi-provider chooser + unknown provider 400
    let prov_resp = http
        .get(format!("{base_url}/api/auth/providers"))
        .send()
        .await?;
    assert_eq!(prov_resp.status(), StatusCode::OK);
    let prov_json: Value = prov_resp.json().await?;
    assert_eq!(
        prov_json,
        json!({
            "providers": [
                { "id": "alpha", "display_name": "Alpha ID", "auto_provision": true },
                { "id": "beta", "display_name": "Beta ID", "auto_provision": false },
                { "id": "gamma", "display_name": "Gamma Vault ID", "auto_provision": true }
            ]
        })
    );
    let login_chooser = http.get(format!("{base_url}/login")).send().await?;
    assert_eq!(login_chooser.status(), StatusCode::OK);
    let login_chooser_html = login_chooser.text().await?;
    assert!(login_chooser_html.contains("Continue with Alpha ID"));
    assert!(login_chooser_html.contains("Continue with Beta ID"));

    let bad_login = http
        .get(format!("{base_url}/login?provider=nonexistent"))
        .send()
        .await?;
    assert_eq!(bad_login.status(), StatusCode::BAD_REQUEST);

    // 1. Auto-registration via Provider A with verified @example.com
    let diana_cb = run_web_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        MockProviderIdClaims {
            sub: "alpha-sub-diana".to_string(),
            email: Some("diana@example.com".to_string()),
            email_verified: Some(true),
            preferred_username: Some("Diana".to_string()),
            name: Some("Diana Prince".to_string()),
        },
    )
    .await?;
    assert_eq!(diana_cb.status(), StatusCode::SEE_OTHER);
    let diana_cookie = diana_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_session=") && !c.contains("Max-Age=0"))
        .context("missing lc_session after JIT provisioning")?
        .split(';')
        .next()
        .context("diana lc_session pair")?
        .to_string();

    let diana_me: Value = http
        .get(format!("{base_url}/api/me"))
        .header(header::COOKIE, &diana_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(diana_me["authenticated"], true);
    let diana_user_id = UserId::parse(
        diana_me["user_id"]
            .as_str()
            .context("missing user_id on JIT-provisioned diana /api/me")?,
    )?;
    assert_eq!(diana_me["user"], "diana");
    assert_eq!(diana_me["display_name"], "Diana Prince");
    assert_eq!(diana_me["is_admin"], false);
    assert_eq!(diana_me["can_access_vault"], false);

    // Diana cannot access /api/admin/* (HTTP 403)
    let diana_admin = http
        .get(format!("{base_url}/api/admin/users"))
        .header(header::COOKIE, &diana_cookie)
        .send()
        .await?;
    assert_eq!(diana_admin.status(), StatusCode::FORBIDDEN);

    // Complete OAuth 2.1 PKCE MCP flow via Provider A for Diana to verify MCP spaces + vault denial
    let pkce_verifier = "jit_e2e_pkce_verifier_0123456789abcdef0123456789abcdef";
    let pkce_challenge = compute_pkce_s256(pkce_verifier);
    let auth_chooser = http
        .get(format!(
            "{base_url}/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&scope=lifecontext&code_challenge={pkce_challenge}&code_challenge_method=S256&state=jit-st"
        ))
        .send()
        .await?;
    assert_eq!(auth_chooser.status(), StatusCode::OK);
    let auth_chooser_html = auth_chooser.text().await?;
    assert!(auth_chooser_html.contains("provider=alpha"));
    assert!(auth_chooser_html.contains("provider=beta"));

    let auth_resp = http
        .get(format!(
            "{base_url}/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&scope=lifecontext&code_challenge={pkce_challenge}&code_challenge_method=S256&state=jit-st&provider=alpha"
        ))
        .send()
        .await?;
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let oauth_cookie = auth_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_oauth_login=") && !c.contains("Max-Age=0"))
        .context("missing lc_oauth_login")?
        .split(';')
        .next()
        .context("oauth login pair")?
        .to_string();
    let auth_loc = Url::parse(
        auth_resp
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
    )?;
    let auth_qp: HashMap<_, _> = auth_loc.query_pairs().into_owned().collect();
    let up_state = auth_qp.get("state").context("state")?.clone();
    *provider_a.captured_nonce.lock().await = auth_qp.get("nonce").context("nonce")?.clone();

    let consent_page = http
        .get(format!(
            "{base_url}/oauth/callback?code=mcp-code&state={up_state}"
        ))
        .header(header::COOKIE, &oauth_cookie)
        .send()
        .await?;
    assert_eq!(consent_page.status(), StatusCode::OK);
    let consent_cookie = consent_page
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_consent=") && !c.contains("Max-Age=0"))
        .context("lc_consent")?
        .split(';')
        .next()
        .context("lc_consent pair")?
        .to_string();
    let consent_html = consent_page.text().await?;
    let tok_marker = r#"name="consent_token" value=""#;
    let tok_start = consent_html.find(tok_marker).context("consent_token")? + tok_marker.len();
    let tok_end = consent_html[tok_start..].find('"').context("end quote")? + tok_start;
    let consent_token = consent_html[tok_start..tok_end].to_string();

    let approve_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("consent_token", consent_token.as_str())
        .append_pair("decision", "approve")
        .finish();
    let approve_resp = http
        .post(format!("{base_url}/oauth/consent"))
        .header(header::ORIGIN, &base_url)
        .header(header::COOKIE, &consent_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(approve_body)
        .send()
        .await?;
    assert_eq!(approve_resp.status(), StatusCode::FOUND);
    let client_cb_url = Url::parse(
        approve_resp
            .headers()
            .get(header::LOCATION)
            .context("client Location")?
            .to_str()?,
    )?;
    let mcp_code = client_cb_url
        .query_pairs()
        .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
        .context("missing code")?;

    let token_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", mcp_code.as_str())
        .append_pair("redirect_uri", "https://claude.ai/api/mcp/auth_callback")
        .append_pair("client_id", "claude-lifecontext")
        .append_pair("code_verifier", pkce_verifier)
        .finish();
    let token_resp = http
        .post(format!("{base_url}/oauth/token"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(token_body)
        .send()
        .await?;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json: Value = token_resp.json().await?;
    let diana_jwt = token_json["access_token"]
        .as_str()
        .context("missing access_token")?
        .to_string();

    // MCP helper against our multi-provider server
    let mcp_call = |id: u64, tool: &'static str, arguments: Value| {
        let http = http.clone();
        let base_url = base_url.clone();
        let jwt = diana_jwt.clone();
        async move {
            let resp = http
                .post(format!("{base_url}/mcp"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(header::CONTENT_TYPE, "application/json")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": arguments }
                }))
                .send()
                .await?;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.text().await?;
            let json_line = body
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .unwrap_or(body.as_str());
            let envelope: Value = serde_json::from_str(json_line)?;
            let is_error = envelope["result"]["isError"].as_bool().unwrap_or(false);
            let text = envelope["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("");
            let parsed: Value =
                serde_json::from_str(text).unwrap_or_else(|_| json!({ "raw": text }));
            Ok::<(bool, Value), anyhow::Error>((is_error, parsed))
        }
    };

    // Diana orient: sees personal space "diana" + starter circle "family", can_access_vault = false
    let (orient_err, orient_json) = mcp_call(1, "orient", json!({})).await?;
    assert!(!orient_err, "orient failed: {orient_json}");
    assert_eq!(orient_json["can_access_vault"], false);
    let spaces: Vec<&str> = orient_json["allowed_spaces"]
        .as_array()
        .context("allowed_spaces")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(spaces.contains(&"diana"), "missing own space: {spaces:?}");
    assert!(
        spaces.contains(&"family"),
        "missing starter circle family: {spaces:?}"
    );

    // Diana can write to own space "diana" and starter circle "family"
    let (own_err, own_saved) = mcp_call(
        2,
        "save_item",
        json!({
            "space": "diana",
            "title": "Diana Personal Note",
            "body": "Auto-provisioned personal note",
            "reason": "test own space"
        }),
    )
    .await?;
    assert!(!own_err, "own space write failed: {own_saved}");
    let own_item_id = own_saved["id"].as_str().context("own item id")?.to_string();

    let (fam_err, fam_saved) = mcp_call(
        3,
        "save_item",
        json!({
            "space": "family",
            "title": "Family Grocery List",
            "body": "Milk and apples",
            "reason": "test starter circle"
        }),
    )
    .await?;
    assert!(!fam_err, "family circle write failed: {fam_saved}");

    // Diana cannot access vault (set_secret fails)
    let (vault_err, _vault_val) = mcp_call(
        4,
        "set_secret",
        json!({
            "item_id": own_item_id,
            "secret": "should-fail",
            "reason": "test vault denied"
        }),
    )
    .await?;
    assert!(
        vault_err,
        "non-vault auto-provisioned user must be denied vault access"
    );

    // 2. Disallowed domain & email_verified = false on Provider A -> 403, 0 users created
    let count_before_denials: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM context.users")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;

    let wrong_domain = run_web_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        MockProviderIdClaims {
            sub: "alpha-sub-eve".to_string(),
            email: Some("eve@other.org".to_string()),
            email_verified: Some(true),
            preferred_username: Some("eve".to_string()),
            name: Some("Eve".to_string()),
        },
    )
    .await?;
    assert_eq!(wrong_domain.status(), StatusCode::FORBIDDEN);

    let unverified = run_web_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        MockProviderIdClaims {
            sub: "alpha-sub-unverified".to_string(),
            email: Some("unverified@example.com".to_string()),
            email_verified: Some(false),
            preferred_username: Some("unverified".to_string()),
            name: Some("Unverified".to_string()),
        },
    )
    .await?;
    assert_eq!(unverified.status(), StatusCode::FORBIDDEN);

    // 3. Unregistered user on Provider B (auto_provision = false) -> 403, 0 users created
    let beta_denied = run_web_login(
        &http,
        &base_url,
        "beta",
        &provider_b,
        MockProviderIdClaims {
            sub: "beta-sub-frank".to_string(),
            email: Some("frank@example.com".to_string()),
            email_verified: Some(true),
            preferred_username: Some("frank".to_string()),
            name: Some("Frank".to_string()),
        },
    )
    .await?;
    assert_eq!(beta_denied.status(), StatusCode::FORBIDDEN);

    let count_after_denials: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM context.users")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(
        count_after_denials, count_before_denials,
        "denied auto-registration attempts must create 0 users"
    );

    // 4. Existing user (diana) links Provider B via /invite/{token} -> signs in via either A or B to same username!
    let raw_link_token = "relink_diana_beta_token_1234567890abcdef";
    let link_token_hash = hash_token(raw_link_token);
    {
        let mut tx = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'lifecontext_vault', true),
               pg_catalog.set_config('lifecontext.user_id', $1, true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT * FROM context.admin_create_invite($1, $2, '{}'::text[], 3600)")
            .bind(link_token_hash.as_slice())
            .bind(diana_user_id.as_uuid())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let inv_get = http
        .get(format!("{base_url}/invite/{raw_link_token}"))
        .send()
        .await?;
    assert_eq!(inv_get.status(), StatusCode::OK);
    let inv_csrf_cookie = inv_get
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_invite_csrf="))
        .context("lc_invite_csrf")?
        .split(';')
        .next()
        .context("csrf cookie pair")?
        .to_string();
    let inv_html = inv_get.text().await?;
    assert!(inv_html.contains(r#"name="provider" value="alpha""#));
    assert!(inv_html.contains(r#"name="provider" value="beta""#));
    let csrf_marker = r#"name="invite_csrf" value=""#;
    let csrf_start = inv_html.find(csrf_marker).context("csrf input")? + csrf_marker.len();
    let csrf_end = inv_html[csrf_start..].find('"').context("csrf end")? + csrf_start;
    let inv_csrf_val = inv_html[csrf_start..csrf_end].to_string();

    *provider_b.next_claims.lock().await = MockProviderIdClaims {
        sub: "beta-sub-diana".to_string(),
        email: Some("diana@beta.example".to_string()),
        email_verified: Some(true),
        preferred_username: Some("diana_b".to_string()),
        name: Some("Diana Beta".to_string()),
    };
    let accept_beta_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", raw_link_token)
        .append_pair("invite_csrf", inv_csrf_val.as_str())
        .append_pair("provider", "beta")
        .finish();
    let accept_beta = http
        .post(format!("{base_url}/invite/accept"))
        .header(header::ORIGIN, &base_url)
        .header(header::COOKIE, &inv_csrf_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_beta_body)
        .send()
        .await?;
    assert_eq!(accept_beta.status(), StatusCode::SEE_OTHER);
    let inv_web_cookie = accept_beta
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_web_login=") && !c.contains("Max-Age=0"))
        .context("lc_web_login")?
        .split(';')
        .next()
        .context("lc_web_login pair")?
        .to_string();
    let inv_loc = Url::parse(
        accept_beta
            .headers()
            .get(header::LOCATION)
            .context("Location")?
            .to_str()?,
    )?;
    let inv_qp: HashMap<_, _> = inv_loc.query_pairs().into_owned().collect();
    let inv_st = inv_qp.get("state").context("state")?.clone();
    *provider_b.captured_nonce.lock().await = inv_qp.get("nonce").context("nonce")?.clone();

    let inv_cb = http
        .get(format!(
            "{base_url}/oauth/callback?code=inv-beta&state={inv_st}"
        ))
        .header(header::COOKIE, &inv_web_cookie)
        .send()
        .await?;
    assert_eq!(inv_cb.status(), StatusCode::SEE_OTHER);

    // Sign in directly via Provider B (non-invite!) -> resolves to existing "diana"
    let beta_login_cb = run_web_login(
        &http,
        &base_url,
        "beta",
        &provider_b,
        MockProviderIdClaims {
            sub: "beta-sub-diana".to_string(),
            email: Some("diana@beta.example".to_string()),
            email_verified: Some(true),
            preferred_username: Some("diana_b".to_string()),
            name: Some("Diana Beta".to_string()),
        },
    )
    .await?;
    assert_eq!(beta_login_cb.status(), StatusCode::SEE_OTHER);
    let diana_beta_cookie = beta_login_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_session=") && !c.contains("Max-Age=0"))
        .context("diana beta lc_session")?
        .split(';')
        .next()
        .context("diana beta cookie pair")?
        .to_string();
    let diana_beta_me: Value = http
        .get(format!("{base_url}/api/me"))
        .header(header::COOKIE, &diana_beta_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(diana_beta_me["authenticated"], true);
    assert_eq!(diana_beta_me["user_id"], diana_user_id.to_string());
    assert_eq!(diana_beta_me["user"], "diana");

    // /api/auth reports Provider B's actual issuer for this session!
    let diana_beta_auth: Value = http
        .get(format!("{base_url}/api/auth"))
        .header(header::COOKIE, &diana_beta_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(diana_beta_auth["oidc_issuer"], provider_b.issuer);
    assert_eq!(diana_beta_auth["oidc_subject"], "beta-sub-diana");

    // Sign in directly via Provider A again -> still resolves to "diana"
    let alpha_relogin = run_web_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        MockProviderIdClaims {
            sub: "alpha-sub-diana".to_string(),
            email: Some("diana@example.com".to_string()),
            email_verified: Some(true),
            preferred_username: Some("Diana".to_string()),
            name: Some("Diana Prince".to_string()),
        },
    )
    .await?;
    assert_eq!(alpha_relogin.status(), StatusCode::SEE_OTHER);

    // 5. Disabled user logs in via Provider A (auto_provision = true) -> 403, NO duplicate account!
    {
        let mut tx = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'lifecontext_vault', true),
               pg_catalog.set_config('lifecontext.user_id', $1, true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(env.alice_id.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT * FROM context.admin_update_user($1, NULL, NULL, NULL, FALSE)")
            .bind(diana_user_id.as_uuid())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let count_before_disabled_login: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM context.users")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    let disabled_cb = run_web_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        MockProviderIdClaims {
            sub: "alpha-sub-diana".to_string(),
            email: Some("diana@example.com".to_string()),
            email_verified: Some(true),
            preferred_username: Some("Diana".to_string()),
            name: Some("Diana Prince".to_string()),
        },
    )
    .await?;
    assert_eq!(disabled_cb.status(), StatusCode::FORBIDDEN);
    let count_after_disabled_login: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM context.users")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        count_after_disabled_login, count_before_disabled_login,
        "disabled user login via auto_provision=true MUST NOT create a duplicate account"
    );

    // 6. Username slug collision on Provider A -> allocates "diana_2" cleanly!
    let diana2_cb = run_web_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        MockProviderIdClaims {
            sub: "alpha-sub-diana-two".to_string(),
            email: Some("diana2@example.com".to_string()),
            email_verified: Some(true),
            preferred_username: Some("diana".to_string()),
            name: Some("Second Diana".to_string()),
        },
    )
    .await?;
    assert_eq!(diana2_cb.status(), StatusCode::SEE_OTHER);
    let diana2_cookie = diana2_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_session=") && !c.contains("Max-Age=0"))
        .context("diana2 lc_session")?
        .split(';')
        .next()
        .context("diana2 cookie pair")?
        .to_string();
    let diana2_me: Value = http
        .get(format!("{base_url}/api/me"))
        .header(header::COOKIE, &diana2_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(diana2_me["authenticated"], true);
    assert_eq!(diana2_me["user"], "diana_2");
    assert_eq!(diana2_me["is_admin"], false);
    assert_eq!(diana2_me["can_access_vault"], false);

    // 7. Provider C (gamma): `auto_provision_vault = true`, `auto_provision_circles = ["family"]`,
    //    `allowed_emails = ["vip@vault.example"]`.
    //    Non-allowlisted email -> 403; allowlisted email -> provisioned with vault=true + `family` circle!
    let gamma_denied_cb = run_web_login(
        &http,
        &base_url,
        "gamma",
        &provider_c,
        MockProviderIdClaims {
            sub: "gamma-sub-outsider".to_string(),
            email: Some("outsider@vault.example".to_string()),
            email_verified: Some(true),
            preferred_username: Some("outsider".to_string()),
            name: Some("Outsider".to_string()),
        },
    )
    .await?;
    assert_eq!(gamma_denied_cb.status(), StatusCode::FORBIDDEN);

    let vip_cb = run_web_login(
        &http,
        &base_url,
        "gamma",
        &provider_c,
        MockProviderIdClaims {
            sub: "gamma-sub-vip".to_string(),
            email: Some("vip@vault.example".to_string()),
            email_verified: Some(true),
            preferred_username: Some("vip_user".to_string()),
            name: Some("VIP Vault User".to_string()),
        },
    )
    .await?;
    assert_eq!(vip_cb.status(), StatusCode::SEE_OTHER);
    let vip_cookie = vip_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_session=") && !c.contains("Max-Age=0"))
        .context("vip lc_session")?
        .split(';')
        .next()
        .context("vip cookie pair")?
        .to_string();
    let vip_me: Value = http
        .get(format!("{base_url}/api/me"))
        .header(header::COOKIE, &vip_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(vip_me["authenticated"], true);
    let vip_user_id = UserId::parse(
        vip_me["user_id"]
            .as_str()
            .context("missing user_id on gamma JIT user")?,
    )?;
    assert_eq!(vip_me["user"], "vip_user");
    assert_eq!(vip_me["is_admin"], false);
    assert_eq!(
        vip_me["can_access_vault"], true,
        "gamma provider with auto_provision_vault=true must grant vault access"
    );

    // Complete full OAuth 2.1 PKCE MCP flow via Provider C (gamma) and verify `orient` end-to-end!
    let vip_pkce_verifier = "gamma_vip_pkce_verifier_0123456789abcdef0123456789abcdef";
    let vip_pkce_challenge = compute_pkce_s256(vip_pkce_verifier);
    let vip_auth_resp = http
        .get(format!(
            "{base_url}/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&scope=lifecontext&code_challenge={vip_pkce_challenge}&code_challenge_method=S256&state=vip-st&provider=gamma"
        ))
        .send()
        .await?;
    assert_eq!(vip_auth_resp.status(), StatusCode::FOUND);
    let vip_oauth_cookie = vip_auth_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_oauth_login=") && !c.contains("Max-Age=0"))
        .context("missing vip lc_oauth_login")?
        .split(';')
        .next()
        .context("vip oauth login pair")?
        .to_string();
    let vip_auth_loc = Url::parse(
        vip_auth_resp
            .headers()
            .get(header::LOCATION)
            .context("vip auth Location")?
            .to_str()?,
    )?;
    let vip_auth_qp: HashMap<_, _> = vip_auth_loc.query_pairs().into_owned().collect();
    let vip_up_state = vip_auth_qp.get("state").context("vip state")?.clone();
    *provider_c.captured_nonce.lock().await =
        vip_auth_qp.get("nonce").context("vip nonce")?.clone();

    let vip_consent_page = http
        .get(format!(
            "{base_url}/oauth/callback?code=vip-mcp-code&state={vip_up_state}"
        ))
        .header(header::COOKIE, &vip_oauth_cookie)
        .send()
        .await?;
    assert_eq!(vip_consent_page.status(), StatusCode::OK);
    let vip_consent_cookie = vip_consent_page
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_consent=") && !c.contains("Max-Age=0"))
        .context("vip lc_consent")?
        .split(';')
        .next()
        .context("vip lc_consent pair")?
        .to_string();
    let vip_consent_html = vip_consent_page.text().await?;
    let vip_tok_start = vip_consent_html
        .find(tok_marker)
        .context("vip consent_token")?
        + tok_marker.len();
    let vip_tok_end = vip_consent_html[vip_tok_start..]
        .find('"')
        .context("vip end quote")?
        + vip_tok_start;
    let vip_consent_token = vip_consent_html[vip_tok_start..vip_tok_end].to_string();

    let vip_approve_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("consent_token", vip_consent_token.as_str())
        .append_pair("decision", "approve")
        .finish();
    let vip_approve_resp = http
        .post(format!("{base_url}/oauth/consent"))
        .header(header::ORIGIN, &base_url)
        .header(header::COOKIE, &vip_consent_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(vip_approve_body)
        .send()
        .await?;
    assert_eq!(vip_approve_resp.status(), StatusCode::FOUND);
    let vip_client_cb_url = Url::parse(
        vip_approve_resp
            .headers()
            .get(header::LOCATION)
            .context("vip client Location")?
            .to_str()?,
    )?;
    let vip_mcp_code = vip_client_cb_url
        .query_pairs()
        .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
        .context("missing vip code")?;

    let vip_token_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", vip_mcp_code.as_str())
        .append_pair("redirect_uri", "https://claude.ai/api/mcp/auth_callback")
        .append_pair("client_id", "claude-lifecontext")
        .append_pair("code_verifier", vip_pkce_verifier)
        .finish();
    let vip_token_resp = http
        .post(format!("{base_url}/oauth/token"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(vip_token_body)
        .send()
        .await?;
    assert_eq!(vip_token_resp.status(), StatusCode::OK);
    let vip_token_json: Value = vip_token_resp.json().await?;
    let vip_jwt = vip_token_json["access_token"]
        .as_str()
        .context("missing vip access_token")?
        .to_string();
    let _ = vip_user_id;
    let vip_orient_resp = http
        .post(format!("{base_url}/mcp"))
        .header(header::AUTHORIZATION, format!("Bearer {vip_jwt}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": { "name": "orient", "arguments": {} }
        }))
        .send()
        .await?;
    assert_eq!(vip_orient_resp.status(), StatusCode::OK);
    let vip_orient_rpc: Value = vip_orient_resp.json().await?;
    let vip_orient_text = vip_orient_rpc["result"]["content"][0]["text"]
        .as_str()
        .context("missing orient content text for vip")?;
    let vip_orient: Value = serde_json::from_str(vip_orient_text)?;
    assert_eq!(vip_orient["db_user"], "vip_user");
    assert_eq!(vip_orient["can_access_vault"], true);
    let vip_spaces: Vec<&str> = vip_orient["allowed_spaces"]
        .as_array()
        .context("vip allowed_spaces")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(vip_spaces.contains(&"vip_user"));
    assert!(vip_spaces.contains(&"family"));
    assert!(
        vip_orient["circles"]
            .as_array()
            .context("vip circles")?
            .iter()
            .any(|c| c["name"] == "family" && c["my_role"] == "write"),
        "gamma provider must auto-join starter circle `family` with write role"
    );

    server_task.abort();
    provider_a.task.abort();
    provider_b.task.abort();
    provider_c.task.abort();
    Ok(())
}

/// Live PG 18.7 E2E test verifying immutable `user_id UUIDv7` across username renames:
/// - Renaming Alice (`PATCH /api/admin/users/{user_id}` with `new_username`) keeps her active
///   MCP Bearer JWT & Web Console session cookie valid immediately without re-login.
/// - `context.items.space` on personal items auto-syncs to the new username (even with attached
///   vault secrets!), and `context.item_members` + `context.circle_members` resolve cleanly under
///   the renamed slug via `context.user_directory`.
/// - `ingest.sources` preserves BOTH newly created UUID-`aad_owner` sources AND pre-migration
///   legacy-username-`aad_owner` sources with zero re-encryption, decrypting credentials cleanly
///   before and after rename (and preserving `aad_owner` on subsequent updates).
/// - CLI `lifecontext::update_user` with `--rename` renames Bob while keeping his active JWT
///   and direct item ACL membership valid.
#[tokio::test]
async fn e2e_user_rename_preserves_sessions_acls_and_sources() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED e2e_user_rename_preserves_sessions_acls_and_sources (LIFECONTEXT_TEST_ADMIN_URL not set)"
        );
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        return Ok(());
    }

    let env = E2eEnv::setup(&admin_url).await?;
    let outcome = AssertUnwindSafe(run_user_rename_e2e(&env))
        .catch_unwind()
        .await;
    env.teardown().await;

    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

async fn run_user_rename_e2e(env: &E2eEnv) -> Result<()> {
    // 1. Mint active MCP JWTs & Web Session for Alice and Bob BEFORE any rename.
    let alice_jwt = env.oauth.mint_access_token(
        env.alice_id,
        "rauthy-sub-alice",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let bob_jwt = env.oauth.mint_access_token(
        env.bob_id,
        "rauthy-sub-bob",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let alice_web_tok = env
        .oauth
        .mint_web_session_token(env.alice_id, "rauthy-sub-alice")?;
    let alice_cookie = format!("lc_session={alice_web_tok}");
    let alice_me_before: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(alice_me_before["authenticated"], true);
    assert_eq!(alice_me_before["user_id"], env.alice_id.to_string());
    assert_eq!(alice_me_before["user"], env.alice_role);
    let alice_csrf = alice_me_before["csrf_token"]
        .as_str()
        .context("missing csrf_token on alice /api/me")?
        .to_string();

    // 2. Alice creates a personal item with an attached vault secret and shares it with Bob.
    let (is_err, created_item, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_role,
                "title": "Alice Personal Passport",
                "body": "Personal document that must follow Alice's renamed personal space.",
                "tags": ["passport"],
                "reason": "Seed personal item before rename"
            }),
        )
        .await?;
    assert!(!is_err, "failed creating personal item: {created_item}");
    let item_id = created_item["id"]
        .as_str()
        .context("missing item id")?
        .to_string();

    let (is_err, set_sec, _) = env
        .call_tool(
            &alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "passport_number": "PASS-RENAME-998877" },
                "reason": "Attach secret before rename"
            }),
        )
        .await?;
    assert!(!is_err, "failed attaching secret: {set_sec}");

    let (is_err, share_res, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": item_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "confirm_share_secret": true,
                "reason": "Share item with Bob before rename"
            }),
        )
        .await?;
    assert!(!is_err, "failed sharing item with Bob: {share_res}");

    // 3. Create:
    //    (a) a new UUID-aad_owner IMAP source via Console API (matching MockImapTransport creds + auto mode),
    //    (b) a simulated pre-migration legacy-username-aad_owner IMAP source in DB,
    //    (c) a simulated pre-migration legacy-username-aad_owner Paperless source in DB,
    //    (d) a pre-rename OAuth 2.1 refresh_token for rotation across rename,
    //    (e) pre-rename file download (/f/<tok>) and upload (/u/<tok>/raw) capability URLs.
    let new_src_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/sources",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "name": "UUID AAD Mail",
                "host": "imap.example.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "super-secret-app-pw",
                "folders": ["INBOX"],
                "default_tags": ["email"],
                "sync_mode": "auto"
            })),
        )
        .await?;
    assert_eq!(new_src_resp.status(), StatusCode::CREATED);
    let new_src_json: Value = new_src_resp.json().await?;
    let uuid_source_id = Uuid::parse_str(
        new_src_json["source"]["id"]
            .as_str()
            .context("missing new source id")?,
    )?;

    let legacy_source_id = Uuid::now_v7();
    let cipher = SourceCipher::new(
        &*env
            .config
            .secrets
            .parse_sources_key()?
            .context("missing sources key")?,
    )?;
    let legacy_binding = EndpointBinding {
        owner_role: &env.alice_role,
        source_id: legacy_source_id,
        host: "imap.legacy.example.com",
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
    };
    let legacy_enc = cipher.encrypt_for_endpoint(
        &legacy_binding,
        &ImapCredentials {
            username: "alice-legacy@example.com".to_string(),
            password: "app-password-legacy-5678".to_string(),
        },
    )?;
    sqlx::query(
        "INSERT INTO ingest.sources
           (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         VALUES ($1, $2, $3, 'Legacy AAD Mail', 'imap', $4, $5, $6, 2)",
    )
    .bind(legacy_source_id)
    .bind(env.alice_id.as_uuid())
    .bind(&env.alice_role)
    .bind(json!({
        "host": "imap.legacy.example.com",
        "port": 993,
        "tls_mode": "implicit",
        "folders": ["INBOX"],
        "default_tags": ["email"],
        "sender_rules": [],
        "only_matching_rules": false,
        "save_attachments": true,
        "max_initial_messages": 50,
        "poll_interval_secs": 300,
        "sync_mode": "manual"
    }))
    .bind(legacy_enc.ciphertext.as_slice())
    .bind(legacy_enc.nonce.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    // (c) Simulated pre-migration legacy-username-aad_owner Paperless source
    let legacy_pl_id = Uuid::now_v7();
    let legacy_pl_binding = PaperlessEndpointBinding {
        owner_role: &env.alice_role,
        source_id: legacy_pl_id,
        base_url: "https://paperless.legacy.example.com",
    };
    let legacy_pl_enc = cipher.encrypt_paperless_for_endpoint(
        &legacy_pl_binding,
        &PaperlessCredentials {
            api_token: "legacy-paperless-secret-token-xyz".to_string(),
        },
    )?;
    sqlx::query(
        "INSERT INTO ingest.sources
           (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         VALUES ($1, $2, $3, 'Legacy Paperless', 'paperless', $4, $5, $6, 2)",
    )
    .bind(legacy_pl_id)
    .bind(env.alice_id.as_uuid())
    .bind(&env.alice_role)
    .bind(json!({
        "base_url": "https://paperless.legacy.example.com",
        "default_tags": ["paperless"],
        "include_tags": [],
        "save_pdf": true,
        "sync_mode": "manual"
    }))
    .bind(legacy_pl_enc.ciphertext.as_slice())
    .bind(legacy_pl_enc.nonce.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    // (d) Seed pre-rename OAuth 2.1 refresh token for Alice
    let pre_rename_rt = "e2e-rename-refresh-token-value-0123456789abcdef";
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-alice', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '7 days')",
    )
    .bind(hash_token(pre_rename_rt).as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.alice_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    // (e) Upload a file & mint BOTH `/f/<tok>` download URL and `/u/<tok>/raw` upload URL BEFORE rename
    let pre_rename_file_bytes = b"%PDF-1.4\n%Pre-rename capability bytes\n%%EOF\n";
    let (is_err, uploaded_pre, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "item_id": item_id,
                "filename": "pre-rename.pdf",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(pre_rename_file_bytes),
                "description": "Uploaded before rename",
                "reason": "Seed pre-rename file"
            }),
        )
        .await?;
    assert!(!is_err, "upload_file before rename failed: {uploaded_pre}");
    let pre_file_id = uploaded_pre["id"]
        .as_str()
        .context("missing id on pre-rename upload")?
        .to_string();
    let (is_err, got_pre_file, _) = env
        .call_tool(&alice_jwt, "get_file", json!({ "file_id": pre_file_id }))
        .await?;
    assert!(!is_err, "get_file before rename failed: {got_pre_file}");
    let pre_download_url = got_pre_file["download_url"]
        .as_str()
        .context("missing download_url before rename")?
        .to_string();

    let (is_err, pre_upload_link, _) = env
        .call_tool(
            &alice_jwt,
            "create_upload_link",
            json!({
                "item_id": item_id,
                "description": "Uploaded via pre-rename link",
                "reason": "Mint upload cap before rename"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "create_upload_link before rename failed: {pre_upload_link}"
    );
    let pre_raw_upload_url = pre_upload_link["raw_upload_url"]
        .as_str()
        .context("missing raw_upload_url before rename")?
        .to_string();

    // Confirm Alice already has ingest.audit_log entries (from POST /api/sources) BEFORE rename!
    let alice_auth_before: Value = env
        .http
        .get(format!("{}/api/auth", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        !alice_auth_before["audit_log"]
            .as_array()
            .context("audit_log before rename")?
            .is_empty(),
        "Alice must have >=1 ingest.audit_log row before rename"
    );

    // 4. Alice renames herself via PATCH /api/admin/users/{user_id} with `new_username`.
    let alice_renamed = format!("{}_new", env.alice_role);
    let rename_resp = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_id),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "new_username": alice_renamed,
                "reason": "E2E user rename test"
            })),
        )
        .await?;
    assert_eq!(rename_resp.status(), StatusCode::OK);
    let rename_json: Value = rename_resp.json().await?;
    assert_eq!(rename_json["user"]["user_id"], env.alice_id.to_string());
    assert_eq!(rename_json["user"]["username"], alice_renamed);

    // 5. Existing pre-rename Web Session cookie remains valid, returns new username + same user_id,
    //    preserves ingest.audit_log history, AND decrypts ALL 3 sources cleanly!
    let alice_me_after: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(alice_me_after["authenticated"], true);
    assert_eq!(alice_me_after["user_id"], env.alice_id.to_string());
    assert_eq!(alice_me_after["user"], alice_renamed);
    assert_eq!(alice_me_after["target_space"], alice_renamed);

    let sources = alice_me_after["sources"]
        .as_array()
        .context("missing sources array after rename")?;
    assert_eq!(sources.len(), 3);
    let uuid_src_view = sources
        .iter()
        .find(|s| s["id"] == uuid_source_id.to_string())
        .context("missing UUID AAD source after rename")?;
    assert_eq!(uuid_src_view["username"], "alice@gmail.com");
    let legacy_src_view = sources
        .iter()
        .find(|s| s["id"] == legacy_source_id.to_string())
        .context("missing legacy AAD source after rename")?;
    assert_eq!(legacy_src_view["username"], "alice-legacy@example.com");
    assert!(
        sources
            .iter()
            .any(|s| s["id"] == legacy_pl_id.to_string() && s["kind"] == "paperless"),
        "legacy Paperless source must remain visible after rename"
    );

    let alice_auth_after: Value = env
        .http
        .get(format!("{}/api/auth", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(alice_auth_after["user"], alice_renamed);
    assert!(
        !alice_auth_after["audit_log"]
            .as_array()
            .context("audit_log after rename")?
            .is_empty(),
        "renamed user must retain pre-rename ingest.audit_log history via owner_user_id"
    );

    // 5b. OAuth 2.1 refresh token minted BEFORE rename rotates cleanly AFTER rename,
    //     producing a fresh Bearer JWT bound to the same `user_id` and live `alice_renamed`!
    let rt_rotate_resp = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", pre_rename_rt),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await?;
    assert_eq!(rt_rotate_resp.status(), StatusCode::OK);
    let rt_rotate_json: Value = rt_rotate_resp.json().await?;
    let rotated_jwt = rt_rotate_json["access_token"]
        .as_str()
        .context("missing rotated access_token after rename")?;
    let (is_err, rotated_orient, _) = env.call_tool(rotated_jwt, "orient", json!({})).await?;
    assert!(
        !is_err,
        "rotated JWT orient failed after rename: {rotated_orient}"
    );
    assert_eq!(rotated_orient["db_user"], alice_renamed);

    // 5c. File capability URLs (`/f/<tok>` -> `/f/<tok>/raw` and `/u/<tok>/raw`) minted BEFORE rename work AFTER rename!
    let dl_post = env
        .http
        .post(&pre_download_url)
        .header(header::ORIGIN, &env.base_url)
        .send()
        .await?;
    assert_eq!(
        dl_post.status(),
        StatusCode::SEE_OTHER,
        "pre-rename POST /f/<tok> must succeed after user rename"
    );
    let raw_dl_loc = dl_post
        .headers()
        .get(header::LOCATION)
        .context("missing Location on POST /f/<tok>")?
        .to_str()?;
    let dl_cookie = dl_post
        .headers()
        .get(header::SET_COOKIE)
        .context("missing Set-Cookie on POST /f/<tok>")?
        .to_str()?
        .split(';')
        .next()
        .context("dl cookie pair")?;
    let dl_after = env
        .http
        .get(format!("{}{raw_dl_loc}", env.base_url))
        .header(header::COOKIE, dl_cookie)
        .send()
        .await?;
    assert_eq!(
        dl_after.status(),
        StatusCode::OK,
        "pre-rename GET /f/<tok>/raw download capability must succeed after user rename"
    );
    assert_eq!(dl_after.bytes().await?.as_ref(), pre_rename_file_bytes);

    let post_rename_upload_bytes = b"%PDF-1.4\n%Uploaded after rename\n%%EOF\n";
    let up_after = env
        .http
        .put(&pre_raw_upload_url)
        .header(header::CONTENT_TYPE, "application/pdf")
        .header("x-filename", "after-rename.pdf")
        .body(post_rename_upload_bytes.as_slice())
        .send()
        .await?;
    assert_eq!(
        up_after.status(),
        StatusCode::CREATED,
        "pre-rename /u/<tok>/raw upload capability must succeed after user rename"
    );

    // 6. Existing pre-rename MCP JWT remains valid immediately:
    //    - `orient` reflects renamed username, space, and `family` circle membership
    //    - `get_item` shows personal item's `space` auto-synced to `alice_renamed` + preserved members
    //    - `get_secret` still reads attached vault secret
    let (is_err, orient_after, _) = env.call_tool(&alice_jwt, "orient", json!({})).await?;
    assert!(!is_err, "pre-rename JWT orient failed: {orient_after}");
    assert_eq!(orient_after["db_user"], alice_renamed);
    let allowed_spaces: Vec<&str> = orient_after["allowed_spaces"]
        .as_array()
        .context("allowed_spaces")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(allowed_spaces.contains(&alice_renamed.as_str()));
    assert!(!allowed_spaces.contains(&env.alice_role.as_str()));
    assert!(allowed_spaces.contains(&"family"));

    let family_circle = orient_after["circles"]
        .as_array()
        .context("circles")?
        .iter()
        .find(|c| c["name"] == "family")
        .context("family circle missing after rename")?;
    assert!(
        family_circle["members"]
            .as_array()
            .context("family members")?
            .iter()
            .any(|m| m["member"] == alice_renamed && m["role"] == "owner"),
        "circle_members must reflect renamed username via user_directory"
    );

    let (is_err, item_after, _) = env
        .call_tool(&alice_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(!is_err, "get_item failed after rename: {item_after}");
    assert_eq!(
        item_after["space"], alice_renamed,
        "personal context.items.space must auto-sync on user rename"
    );
    assert!(
        item_after["members"]
            .as_array()
            .context("item members")?
            .iter()
            .any(|m| m["member"] == alice_renamed && m["role"] == "owner"),
        "item_members must reflect renamed owner via user_directory"
    );

    let (is_err, sec_after, _) = env
        .call_tool(
            &alice_jwt,
            "get_secret",
            json!({ "id": item_id, "reason": "Verify secret after rename" }),
        )
        .await?;
    assert!(!is_err, "get_secret failed after rename: {sec_after}");
    assert_eq!(sec_after["secret"]["passport_number"], "PASS-RENAME-998877");

    // 7. Updating BOTH legacy IMAP and legacy Paperless sources (keeping existing credentials)
    //    decrypts & re-encrypts cleanly while preserving `aad_owner` verbatim!
    let update_legacy_resp = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/sources/{legacy_source_id}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "name": "Legacy AAD Mail Renamed",
                "host": "imap.legacy.example.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice-legacy@example.com",
                "folders": ["INBOX", "Archive"],
                "default_tags": ["email"],
                "sync_mode": "manual"
            })),
        )
        .await?;
    assert_eq!(update_legacy_resp.status(), StatusCode::OK);
    let updated_legacy_json: Value = update_legacy_resp.json().await?;
    assert_eq!(
        updated_legacy_json["source"]["username"],
        "alice-legacy@example.com"
    );
    let stored_aad_owner: String =
        sqlx::query_scalar("SELECT aad_owner FROM ingest.sources WHERE id = $1")
            .bind(legacy_source_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        stored_aad_owner, env.alice_role,
        "updating a legacy IMAP source must preserve its original aad_owner verbatim"
    );

    let update_legacy_pl_resp = env
        .sources_api(
            reqwest::Method::PUT,
            &format!("/api/sources/{legacy_pl_id}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "kind": "paperless",
                "name": "Legacy Paperless Updated",
                "base_url": "https://paperless.legacy.example.com",
                "default_tags": ["paperless", "updated"],
                "include_tags": ["taxes"],
                "save_pdf": true,
                "sync_mode": "manual"
            })),
        )
        .await?;
    assert_eq!(update_legacy_pl_resp.status(), StatusCode::OK);
    let stored_pl_aad_owner: String =
        sqlx::query_scalar("SELECT aad_owner FROM ingest.sources WHERE id = $1")
            .bind(legacy_pl_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        stored_pl_aad_owner, env.alice_role,
        "updating a legacy Paperless source must preserve its original aad_owner verbatim"
    );

    // 7b. Running `SourceSyncEngine` sync AFTER owner rename imports emails into `space = alice_renamed`!
    let sync_after_rename = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/sources/{uuid_source_id}/sync"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(sync_after_rename.status(), StatusCode::OK);
    let sync_after_json: Value = sync_after_rename.json().await?;
    assert_eq!(sync_after_json["outcome"]["owner_role"], alice_renamed);
    assert!(
        sync_after_json["outcome"]["imported_items"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "post-rename sync must import >=1 email"
    );
    let (is_err, synced_items, _) = env
        .call_tool(
            &alice_jwt,
            "search_items",
            json!({ "space": alice_renamed, "tags": ["email"] }),
        )
        .await?;
    assert!(!is_err, "search_items after post-rename sync failed");
    assert!(
        !synced_items["items"]
            .as_array()
            .context("synced items")?
            .is_empty(),
        "post-rename SourceSyncEngine import must land in renamed personal space `{alice_renamed}`"
    );

    // 8. Username reuse isolation: create a brand-new user claiming Alice's freed old username!
    //    The new user must see ZERO items, ZERO context.audit_log rows, ZERO ingest.sources,
    //    and ZERO ingest.audit_log rows from original Alice!
    let create_reused_resp = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/users",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "username": env.alice_role,
                "display_name": "Reused Alice",
                "can_access_vault": true,
                "is_admin": false
            })),
        )
        .await?;
    assert_eq!(create_reused_resp.status(), StatusCode::CREATED);
    let reused_json: Value = create_reused_resp.json().await?;
    let reused_user_id = UserId::parse(
        reused_json["user"]["user_id"]
            .as_str()
            .context("missing user_id on reused alice")?,
    )?;
    assert_ne!(reused_user_id, env.alice_id);
    sqlx::query(
        "INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
         VALUES ($1, 'sub-reused-alice', $2, 'reused@example.com')",
    )
    .bind(TEST_OIDC_ISSUER)
    .bind(reused_user_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let reused_jwt = env.oauth.mint_access_token(
        reused_user_id,
        "sub-reused-alice",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let reused_web_tok = env
        .oauth
        .mint_web_session_token(reused_user_id, "sub-reused-alice")?;
    let reused_cookie = format!("lc_session={reused_web_tok}");

    let (is_err, reused_search, _) = env
        .call_tool(&reused_jwt, "search_items", json!({}))
        .await?;
    assert!(!is_err);
    assert_eq!(
        reused_search["items"]
            .as_array()
            .context("reused search items")?
            .len(),
        0,
        "reused username must see 0 items from original user"
    );

    let reused_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &reused_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(reused_me["sources"].as_array().context("sources")?.len(), 0);

    let reused_auth: Value = env
        .http
        .get(format!("{}/api/auth", env.base_url))
        .header(header::COOKIE, &reused_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        reused_auth["audit_log"]
            .as_array()
            .context("reused audit_log")?
            .len(),
        0,
        "reused username must see 0 ingest.audit_log rows from original user"
    );

    let reused_ctx_audit_cnt: i64 = {
        let mut tx = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'lifecontext_vault', true),
               pg_catalog.set_config('lifecontext.user_id', $1, true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(reused_user_id.to_string())
        .execute(&mut *tx)
        .await?;
        let cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint
             FROM context.audit_log
             WHERE item_id = $1::uuid
                OR (new_data->>'user_id') = $2
                OR (old_data->>'user_id') = $2",
        )
        .bind(&item_id)
        .bind(env.alice_id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        cnt
    };
    assert_eq!(
        reused_ctx_audit_cnt, 0,
        "reused username must see 0 context.audit_log rows from original user"
    );

    // 9. HTTP Admin API rename guards:
    //    (a) Duplicate user collision -> 409 external_key_conflict
    let dup_user_resp = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.bob_id),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "new_username": alice_renamed })),
        )
        .await?;
    assert_eq!(dup_user_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        dup_user_resp.json::<Value>().await?["code"],
        "external_key_conflict"
    );

    //    (b) Duplicate circle collision -> 409 external_key_conflict
    let dup_circle_resp = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.bob_id),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "new_username": "family" })),
        )
        .await?;
    assert_eq!(dup_circle_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        dup_circle_resp.json::<Value>().await?["code"],
        "external_key_conflict"
    );

    //    (c) Co-admin rename blocked -> 403 cannot_modify_co_admin, AND
    //    (d) Non-vault admin (`kid`) renaming a vaulted non-admin (`bob`) with vaulted personal items -> 200 OK + space synced!
    // First Bob creates a personal item with a vault secret.
    let (is_err, bob_priv_item, _) = env
        .call_tool(
            &bob_jwt,
            "save_item",
            json!({
                "space": env.bob_role,
                "title": "Bob Vaulted Personal Doc",
                "body": "Owned by Bob with a vault secret.",
                "tags": ["vault-test"],
                "reason": "Seed vaulted doc for non-vault admin rename test"
            }),
        )
        .await?;
    assert!(!is_err, "Bob save_item failed: {bob_priv_item}");
    let bob_item_id = bob_priv_item["id"]
        .as_str()
        .context("missing bob_item_id")?
        .to_string();
    let (is_err, bob_sec, _) = env
        .call_tool(
            &bob_jwt,
            "set_secret",
            json!({
                "id": bob_item_id,
                "secret": { "pin": "4321" },
                "reason": "Attach secret to Bob personal item"
            }),
        )
        .await?;
    assert!(!is_err, "Bob set_secret failed: {bob_sec}");

    // Promote non-vault `kid` to admin
    let promote_kid = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.kid_id),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "is_admin": true })),
        )
        .await?;
    assert_eq!(promote_kid.status(), StatusCode::OK);

    let kid_web_tok = env
        .oauth
        .mint_web_session_token(env.kid_id, "rauthy-sub-kid")?;
    let kid_cookie = format!("lc_session={kid_web_tok}");
    let kid_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &kid_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(kid_me["is_admin"], true);
    assert_eq!(kid_me["can_access_vault"], false);
    let kid_csrf = kid_me["csrf_token"]
        .as_str()
        .context("missing kid csrf_token")?
        .to_string();

    // Non-vault co-admin Kid CANNOT rename co-admin Alice -> 403 cannot_modify_co_admin
    let coadmin_rename_resp = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.alice_id),
            Some(&kid_cookie),
            Some(&kid_csrf),
            Some(json!({ "new_username": format!("{}_hijack", env.alice_role) })),
        )
        .await?;
    assert_eq!(coadmin_rename_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        coadmin_rename_resp.json::<Value>().await?["code"],
        "cannot_modify_co_admin"
    );

    // Non-vault admin Kid CAN rename vaulted non-admin Bob -> 200 OK + Bob's vaulted item space synced!
    let bob_http_renamed = format!("{}_http", env.bob_role);
    let nonvault_rename_bob = env
        .sources_api(
            reqwest::Method::PATCH,
            &format!("/api/admin/users/{}", env.bob_id),
            Some(&kid_cookie),
            Some(&kid_csrf),
            Some(json!({ "new_username": bob_http_renamed })),
        )
        .await?;
    assert_eq!(nonvault_rename_bob.status(), StatusCode::OK);
    let (is_err, bob_priv_after, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": bob_item_id }))
        .await?;
    assert!(!is_err, "Bob get_item failed after non-vault admin rename");
    assert_eq!(
        bob_priv_after["space"], bob_http_renamed,
        "non-vault admin rename must auto-sync vaulted personal item space without tripping vault guard"
    );

    // 10. CLI `users update --rename` renames Bob again while preserving Bob's active JWT & item ACL!
    let context_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&env.context_url)
        .await?;
    let bob_renamed = format!("{}_new", env.bob_role);
    lifecontext::update_user(
        &context_pool,
        &lifecontext::UsersUpdateArgs {
            username: bob_http_renamed,
            rename: Some(bob_renamed.clone()),
            display_name: None,
            vault: None,
            admin: None,
        },
    )
    .await?;
    context_pool.close().await;

    let (is_err, bob_item_after, _) = env
        .call_tool(&bob_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(
        !is_err,
        "Bob's pre-rename JWT must keep access to shared item after CLI rename: {bob_item_after}"
    );
    assert!(
        bob_item_after["members"]
            .as_array()
            .context("bob view item members")?
            .iter()
            .any(|m| m["member"] == bob_renamed && m["role"] == "read"),
        "item_members must show Bob's renamed username"
    );

    Ok(())
}

/// Live PG 18.7 E2E test covering UUID edge cases across Console Admin API, MCP/Console disabled-user
/// ACL cleanup, and `lifecontext-mcp` CLI UUID subcommands (`upsert-source`, `revoke`, `sync-sources`).
#[tokio::test]
async fn e2e_uuid_admin_disabled_cleanup_and_cli() -> Result<()> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED e2e_uuid_admin_disabled_cleanup_and_cli (LIFECONTEXT_TEST_ADMIN_URL not set)"
        );
        return Ok(());
    };
    if admin_url.trim().is_empty() {
        return Ok(());
    }

    let env = E2eEnv::setup(&admin_url).await?;
    let outcome = AssertUnwindSafe(run_uuid_admin_disabled_and_cli_e2e(&env))
        .catch_unwind()
        .await;
    env.teardown().await;

    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

async fn run_uuid_admin_disabled_and_cli_e2e(env: &E2eEnv) -> Result<()> {
    let alice_jwt = env.oauth.mint_access_token(
        env.alice_id,
        "rauthy-sub-alice",
        "claude-lifecontext",
        "lifecontext",
    )?;
    let alice_web_tok = env
        .oauth
        .mint_web_session_token(env.alice_id, "rauthy-sub-alice")?;
    let alice_cookie = format!("lc_session={alice_web_tok}");
    let alice_me: Value = env
        .http
        .get(format!("{}/api/me", env.base_url))
        .header(header::COOKIE, &alice_cookie)
        .send()
        .await?
        .json()
        .await?;
    let alice_csrf = alice_me["csrf_token"]
        .as_str()
        .context("missing csrf_token")?
        .to_string();

    // 1. `POST /api/admin/invites` matrix: user_id, username, both (400), neither (400)
    let inv_by_uid = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/invites",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "user_id": env.bob_id.to_string(), "ttl_hours": 1 })),
        )
        .await?;
    assert_eq!(inv_by_uid.status(), StatusCode::CREATED);
    let inv_by_uid_json: Value = inv_by_uid.json().await?;
    assert_eq!(inv_by_uid_json["invite"]["user_id"], env.bob_id.to_string());
    assert_eq!(inv_by_uid_json["invite"]["username"], env.bob_role);

    let inv_by_name = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/invites",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "username": env.bob_role, "ttl_hours": 1 })),
        )
        .await?;
    assert_eq!(inv_by_name.status(), StatusCode::CREATED);

    let inv_both = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/invites",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "user_id": env.bob_id.to_string(),
                "username": env.bob_role
            })),
        )
        .await?;
    assert_eq!(inv_both.status(), StatusCode::BAD_REQUEST);

    let inv_neither = env
        .sources_api(
            reqwest::Method::POST,
            "/api/admin/invites",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "ttl_hours": 1 })),
        )
        .await?;
    assert_eq!(inv_neither.status(), StatusCode::BAD_REQUEST);

    // 2. UUID path targets on `/api/admin/users/{user_id}/invites`, `revoke-sessions`, `identities`
    let inv_path_uid = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/admin/users/{}/invites", env.bob_id),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "ttl_hours": 1 })),
        )
        .await?;
    assert_eq!(inv_path_uid.status(), StatusCode::CREATED);

    let rev_path_uid = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/admin/users/{}/revoke-sessions", env.bob_id),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(rev_path_uid.status(), StatusCode::OK);

    let unlink_path_uid = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/admin/users/{}/identities", env.bob_id),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({
                "issuer": TEST_OIDC_ISSUER,
                "subject": "rauthy-sub-bob"
            })),
        )
        .await?;
    assert_eq!(unlink_path_uid.status(), StatusCode::OK);

    // 3. MCP & Console `manage_circle` + `manage_item_access` removing a disabled user:
    //    Create two temp users so we test BOTH MCP removal AND Console HTTP removal on disabled accounts!
    let mut temp_users = Vec::new();
    for idx in 1..=2 {
        let uname = format!(
            "disabled_cleanup_{idx}_{}",
            &Uuid::now_v7().simple().to_string()[24..]
        );
        let resp = env
            .sources_api(
                reqwest::Method::POST,
                "/api/admin/users",
                Some(&alice_cookie),
                Some(&alice_csrf),
                Some(json!({ "username": uname })),
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: Value = resp.json().await?;
        let uid = UserId::parse(body["user"]["user_id"].as_str().context("temp user_id")?)?;
        temp_users.push((uid, uname));
    }

    let (is_err, item_saved, _) = env
        .call_tool(
            &alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Disabled Member Cleanup Item",
                "body": "Testing removal of disabled members.",
                "tags": ["cleanup"],
                "reason": "Seed item for disabled member cleanup"
            }),
        )
        .await?;
    assert!(!is_err);
    let item_id = item_saved["id"].as_str().context("item_id")?.to_string();

    for (uid, uname) in &temp_users {
        let (is_err, inv_res, _) = env
            .call_tool(
                &alice_jwt,
                "manage_circle",
                json!({
                    "action": "invite",
                    "circle": "family",
                    "member": uname,
                    "role": "read",
                    "reason": "Add temp member before disable"
                }),
            )
            .await?;
        assert!(!is_err, "invite temp member failed: {inv_res}");

        let (is_err, add_res, _) = env
            .call_tool(
                &alice_jwt,
                "manage_item_access",
                json!({
                    "id": item_id,
                    "action": "add_member",
                    "member": uname,
                    "role": "read",
                    "reason": "Share item before disable"
                }),
            )
            .await?;
        assert!(!is_err, "add_member temp failed: {add_res}");

        let dis = env
            .sources_api(
                reqwest::Method::PATCH,
                &format!("/api/admin/users/{uid}"),
                Some(&alice_cookie),
                Some(&alice_csrf),
                Some(json!({ "enabled": false })),
            )
            .await?;
        assert_eq!(dis.status(), StatusCode::OK);
    }

    // (a) MCP remove succeeds on disabled user #1 via `context.user_directory`; re-add blocked via `resolve_user_id`!
    let (_, ref mcp_temp) = temp_users[0];
    let (is_err, mcp_rm_circle, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "remove",
                "circle": "family",
                "member": mcp_temp,
                "reason": "Remove disabled member via MCP"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "MCP manage_circle remove must allow removing disabled member: {mcp_rm_circle}"
    );
    let (is_err, mcp_reinvite, _) = env
        .call_tool(
            &alice_jwt,
            "manage_circle",
            json!({
                "action": "invite",
                "circle": "family",
                "member": mcp_temp,
                "role": "read",
                "reason": "Re-invite disabled member must fail"
            }),
        )
        .await?;
    assert!(is_err, "re-inviting disabled member must fail");
    assert_eq!(mcp_reinvite["error"]["code"], "INVALID_INPUT");

    let (is_err, mcp_rm_item, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": item_id,
                "action": "remove_member",
                "member": mcp_temp,
                "reason": "Remove disabled item member via MCP"
            }),
        )
        .await?;
    assert!(
        !is_err,
        "MCP manage_item_access remove_member must allow removing disabled member: {mcp_rm_item}"
    );
    let (is_err, mcp_readd_item, _) = env
        .call_tool(
            &alice_jwt,
            "manage_item_access",
            json!({
                "id": item_id,
                "action": "add_member",
                "member": mcp_temp,
                "role": "read",
                "reason": "Re-add disabled item member must fail"
            }),
        )
        .await?;
    assert!(is_err, "re-adding disabled member to item must fail");
    assert_eq!(mcp_readd_item["error"]["code"], "INVALID_INPUT");

    // (b) Console HTTP remove succeeds on disabled user #2; re-add returns 400!
    let (_, ref ui_temp) = temp_users[1];
    let ui_rm_circle = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/circles/family/members/{ui_temp}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(ui_rm_circle.status(), StatusCode::OK);
    let ui_readd_circle = env
        .sources_api(
            reqwest::Method::POST,
            "/api/circles/family/members",
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "member": ui_temp, "role": "read" })),
        )
        .await?;
    assert_eq!(ui_readd_circle.status(), StatusCode::BAD_REQUEST);

    let ui_rm_item = env
        .sources_api(
            reqwest::Method::DELETE,
            &format!("/api/content/items/{item_id}/members/{ui_temp}"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({})),
        )
        .await?;
    assert_eq!(ui_rm_item.status(), StatusCode::OK);
    let ui_readd_item = env
        .sources_api(
            reqwest::Method::POST,
            &format!("/api/content/items/{item_id}/members"),
            Some(&alice_cookie),
            Some(&alice_csrf),
            Some(json!({ "member": ui_temp, "role": "read" })),
        )
        .await?;
    assert_eq!(ui_readd_item.status(), StatusCode::BAD_REQUEST);

    // 4. Real `lifecontext-mcp` CLI binary subcommands with `--user <uuid>`:
    //    `upsert-source --user <uuid>`, `revoke --user <uuid>`, and `sync-sources --user <uuid>`!
    let cli_bin = env!("CARGO_BIN_EXE_lifecontext-mcp");
    let cfg_dir = std::env::temp_dir().join(format!("lc-cli-uuid-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&cfg_dir)?;
    let cfg_path = cfg_dir.join("mcp.toml");
    let key_path = cfg_dir.join("oauth_ed25519.pem");
    let cli_key = ed25519_dalek::SigningKey::from_bytes(&[88u8; 32]);
    std::fs::write(&key_path, ed25519_pkcs8_pem(&cli_key))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let sources_key_hex = "42".repeat(32);
    let cli_toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "{base_url}"

[auth]
allowed_origins = ["{base_url}"]

[auth.oidc]
issuer = "{TEST_OIDC_ISSUER}"
client_id = "lifecontext-mcp"

[files]
blob_dir = "{blob_dir}"

[sources]
enabled = true
"#,
        base_url = env.base_url,
        blob_dir = env.blob_dir.display(),
    );
    std::fs::write(&cfg_path, cli_toml)?;

    // (a) `upsert-source --user <bob_uuid> --password-stdin --no-test`
    let upsert_out = {
        let cli_bin = cli_bin.to_string();
        let bob_id_str = env.bob_id.to_string();
        let cfg_path = cfg_path.clone();
        let proxy_url = env.proxy_url.clone();
        let key_path = key_path.clone();
        let sources_key_hex = sources_key_hex.clone();
        tokio::task::spawn_blocking(move || -> Result<std::process::Output> {
            use std::io::Write as _;
            let mut child = std::process::Command::new(&cli_bin)
                .args([
                    "upsert-source",
                    "--user",
                    &bob_id_str,
                    "--name",
                    "CLI UUID Mail",
                    "--host",
                    "imap.example.com",
                    "--username",
                    "bob-cli@example.com",
                    "--password-stdin",
                    "--no-test",
                ])
                .env("LIFECONTEXT_MCP_CONFIG", &cfg_path)
                .env("LIFECONTEXT_DB_URL", &proxy_url)
                .env("LIFECONTEXT_OAUTH_SIGNING_KEY_FILE", &key_path)
                .env("LIFECONTEXT_SOURCES_KEY", &sources_key_hex)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(b"cli-uuid-imap-password\n")?;
            }
            Ok(child.wait_with_output()?)
        })
        .await??
    };
    assert!(
        upsert_out.status.success(),
        "CLI upsert-source --user <uuid> failed: {}",
        String::from_utf8_lossy(&upsert_out.stderr)
    );
    let upsert_json: Value = serde_json::from_slice(&upsert_out.stdout)?;
    assert_eq!(upsert_json["owner_user_id"], env.bob_id.to_string());
    assert_eq!(upsert_json["owner_role"], env.bob_role);
    assert_eq!(upsert_json["created"], true);

    // (b) `revoke --user <bob_uuid>` (both as proxy `lifecontext_mcp` and as owner `context`)
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-bob', $4, 'claude-lifecontext', 'lifecontext', now() + interval '7 days')",
    )
    .bind(hash_token("cli-uuid-revoke-rt").as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.bob_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let revoke_proxy_out = {
        let cli_bin = cli_bin.to_string();
        let bob_id_str = env.bob_id.to_string();
        let cfg_path = cfg_path.clone();
        let proxy_url = env.proxy_url.clone();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(&cli_bin)
                .args(["revoke", "--user", &bob_id_str])
                .env("LIFECONTEXT_MCP_CONFIG", &cfg_path)
                .env("LIFECONTEXT_DB_URL", &proxy_url)
                .output()
        })
        .await??
    };
    assert!(
        revoke_proxy_out.status.success(),
        "CLI revoke --user <uuid> (proxy) failed: {}",
        String::from_utf8_lossy(&revoke_proxy_out.stderr)
    );
    let active_bob_rts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM mcp.refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(env.bob_id.as_uuid())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(active_bob_rts, 0);

    let revoke_owner_out = {
        let cli_bin = cli_bin.to_string();
        let bob_id_str = env.bob_id.to_string();
        let cfg_path = cfg_path.clone();
        let context_url = env.context_url.clone();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(&cli_bin)
                .args(["revoke", "--user", &bob_id_str])
                .env("LIFECONTEXT_MCP_CONFIG", &cfg_path)
                .env("LIFECONTEXT_DB_URL", &context_url)
                .output()
        })
        .await??
    };
    assert!(
        revoke_owner_out.status.success(),
        "CLI revoke --user <uuid> (owner) failed: {}",
        String::from_utf8_lossy(&revoke_owner_out.stderr)
    );

    // (c) `sync-sources --user <kid_uuid>` (0 enabled sources -> resolves UUID cleanly and exits 0)
    let sync_uuid_out = {
        let cli_bin = cli_bin.to_string();
        let kid_id_str = env.kid_id.to_string();
        let cfg_path = cfg_path.clone();
        let proxy_url = env.proxy_url.clone();
        let key_path = key_path.clone();
        let sources_key_hex = sources_key_hex.clone();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(&cli_bin)
                .args(["sync-sources", "--user", &kid_id_str])
                .env("LIFECONTEXT_MCP_CONFIG", &cfg_path)
                .env("LIFECONTEXT_DB_URL", &proxy_url)
                .env("LIFECONTEXT_OAUTH_SIGNING_KEY_FILE", &key_path)
                .env("LIFECONTEXT_SOURCES_KEY", &sources_key_hex)
                .output()
        })
        .await??
    };
    assert!(
        sync_uuid_out.status.success(),
        "CLI sync-sources --user <uuid> failed: {}",
        String::from_utf8_lossy(&sync_uuid_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&sync_uuid_out.stdout).contains("No enabled email sources found")
    );

    let _ = std::fs::remove_dir_all(&cfg_dir);
    Ok(())
}
