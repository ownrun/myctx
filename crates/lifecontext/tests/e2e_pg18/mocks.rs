use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use http::{HeaderMap, StatusCode, header};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use lifecontext::error::AppError;
use lifecontext::sources::{
    FetchedMessage, FetchedSingleMessage, FolderFetchResult, ImapCredentials, ImapCursor,
    ImapSearchHit, ImapSearchRequest, ImapSearchResult, ImapSourceConfig, ImapTransport,
    PaperlessCredentials, PaperlessDocumentDetail, PaperlessDocumentSummary,
    PaperlessDownloadedPdf, PaperlessListResult, PaperlessSourceConfig, PaperlessTestResult,
    PaperlessTransport,
};
use lifecontext::types::BoxFuture;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

// Minimal valid 1x1 PNG bytes for `get_file(inline_image = true)` verification.
pub(crate) const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82,
];

// Ephemeral test-only P-256 (ES256) private key for E2E multi-algorithm OIDC tests.
pub(crate) const TEST_E2E_ES256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfPYM2W8hk5hhj8TU
YPjEvkW6eqPqNhPvdiHcVjOO4SKhRANCAAQ0CjVFKtx7h30TK9M+mzzDBkYYP5wE
6hqgWeZu/MXcHQsIRczj1vMLGt2aHAdu6BY4jmxrRS32HUkx0JEhpHTq
-----END PRIVATE KEY-----";

pub(crate) fn ed25519_pkcs8_der(key: &ed25519_dalek::SigningKey) -> [u8; 48] {
    let mut der = [0u8; 48];
    der[..16].copy_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der[16..].copy_from_slice(&key.to_bytes());
    der
}

pub(crate) fn ed25519_pkcs8_pem(key: &ed25519_dalek::SigningKey) -> String {
    let der = ed25519_pkcs8_der(key);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        B64_STD.encode(der)
    )
}

pub(crate) struct MockImapTransport;

fn check_mock_imap_creds(creds: &ImapCredentials) -> bool {
    creds.username == "alice@gmail.com" && creds.password == "super-secret-app-pw"
}

impl ImapTransport for MockImapTransport {
    fn test_and_list_folders<'a>(
        &'a self,
        _cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>>> {
        Box::pin(async move {
            anyhow::ensure!(
                check_mock_imap_creds(creds),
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
                check_mock_imap_creds(creds),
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
            if !check_mock_imap_creds(creds) {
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
            if !check_mock_imap_creds(creds) {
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
            let raw = match uid {
                202 => concat!(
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
                ),
                203 => concat!(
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
                ),
                _ => return Err(AppError::NotFound(format!("Message UID {uid} not found."))),
            };
            let raw_bytes = raw.as_bytes().to_vec();
            let size_bytes = raw_bytes.len();
            Ok(FetchedSingleMessage {
                folder: folder.to_string(),
                uid,
                uidvalidity: server_uidvalidity,
                size_bytes,
                raw_rfc822: raw_bytes,
            })
        })
    }
}

pub(crate) struct MockPaperlessTransport;

fn check_paperless_token(creds: &PaperlessCredentials) -> Result<(), AppError> {
    if creds.api_token != "pl-test-token-secret" {
        return Err(AppError::Unauthorized(
            "Invalid Paperless API token.".to_string(),
        ));
    }
    Ok(())
}

fn check_paperless_doc_id(doc_id: u64) -> Result<(), AppError> {
    if doc_id != 418 {
        return Err(AppError::NotFound(format!(
            "Paperless document {doc_id} not found."
        )));
    }
    Ok(())
}

impl PaperlessTransport for MockPaperlessTransport {
    fn test_connection<'a>(
        &'a self,
        _cfg: &'a PaperlessSourceConfig,
        creds: &'a PaperlessCredentials,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<PaperlessTestResult, AppError>> {
        Box::pin(async move {
            check_paperless_token(creds)?;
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
            check_paperless_token(creds)?;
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
            check_paperless_token(creds)?;
            check_paperless_doc_id(doc_id)?;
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
            check_paperless_token(creds)?;
            check_paperless_doc_id(doc_id)?;
            Ok(PaperlessDownloadedPdf {
                filename: "lease-2026.pdf".to_string(),
                bytes: b"%PDF-1.4\n%mock-paperless-lease-418\n%%EOF\n".to_vec(),
            })
        })
    }
}

pub(crate) struct MockRauthyIdentity {
    pub(crate) sub: String,
    pub(crate) email: String,
    pub(crate) use_es256: bool,
}

pub(crate) struct MockRauthy {
    pub(crate) addr: SocketAddr,
    pub(crate) captured_nonce: Arc<Mutex<String>>,
    pub(crate) next_identity: Arc<Mutex<MockRauthyIdentity>>,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

fn assert_rauthy_forwarded_headers(headers: &HeaderMap, endpoint: &str) {
    assert_eq!(
        headers.get(header::HOST).and_then(|v| v.to_str().ok()),
        Some("id.ts.example.com"),
        "broker must forward Host: id.ts.example.com to loopback Rauthy {endpoint}"
    );
    assert_eq!(
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok()),
        Some("https"),
        "broker must forward X-Forwarded-Proto: https to loopback Rauthy {endpoint}"
    );
}

impl MockRauthy {
    pub(crate) async fn start() -> Result<Self> {
        let rauthy_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let x_b64 = B64_URL.encode(rauthy_key.verifying_key().to_bytes());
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
                    assert_rauthy_forwarded_headers(&headers, "discovery");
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
                            assert_rauthy_forwarded_headers(&headers, "certs");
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
                            assert_rauthy_forwarded_headers(&headers, "token");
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

    pub(crate) async fn set_identity(&self, sub: &str, email: &str, use_es256: bool) {
        let mut id = self.next_identity.lock().await;
        id.sub = sub.to_string();
        id.email = email.to_string();
        id.use_es256 = use_es256;
    }
}

#[derive(Clone)]
pub(crate) struct MockProviderIdClaims {
    pub(crate) sub: String,
    pub(crate) email: Option<String>,
    pub(crate) email_verified: Option<bool>,
    pub(crate) preferred_username: Option<String>,
    pub(crate) name: Option<String>,
}

pub(crate) struct MockOidcProviderServer {
    pub(crate) issuer: String,
    pub(crate) captured_nonce: Arc<Mutex<String>>,
    pub(crate) next_claims: Arc<Mutex<MockProviderIdClaims>>,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

impl MockOidcProviderServer {
    pub(crate) async fn start(
        key_seed: [u8; 32],
        kid: &'static str,
        expected_client_id: &'static str,
        expected_client_secret: &'static str,
    ) -> Result<Self> {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&key_seed);
        let pub_x = B64_URL.encode(signing_key.verifying_key().as_bytes());
        let pkcs8 = ed25519_pkcs8_der(&signing_key);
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
