use anyhow::Context as _;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use chrono::{NaiveDate, Utc};
use myctx_core::config::{Config, DbRole, RuntimeSecrets};
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
use myctx_core::types::AuthAuditRow;
use myctx_core::validated::UserId;
use myctx_files::multipart::MultipartUploadService;
use myctx_oauth::{OAuthState, WebSessionUser};
use myctx_sources::draft::SourceDraftStore;
use myctx_sources::store::{
    ImapSourceConfig, ImapTlsMode, PaperlessSourceConfig, SourceConfig, SourceKind, SourceRecord,
    SyncMode, parse_sender_rules_lines,
};
use myctx_sources::sync::{ImportThreadMessageInput, SourceSyncEngine};
use secrecy::SecretString;
use serde_json::json;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::assets::*;
use super::auth::*;
use super::sources::*;
use super::*;

#[test]
fn activity_uses_document_keys_for_old_and_current_events() {
    let details = |action: &str, details| {
        AuthAuditEntryView::from(AuthAuditRow {
            id: 1,
            occurred_at: Utc::now(),
            user_id: None,
            action: action.into(),
            actor: "console".into(),
            provider_id: None,
            session_id: None,
            details,
        })
        .details
    };
    let id = Uuid::now_v7();
    let old = json!({"item_id": id, "key": "item_id"});
    let current = json!({"document_id": id, "key": "item_id"});
    assert_eq!(details("secret.request", old.clone()), current);
    assert_eq!(details("secret.read", current.clone()), current);
    assert_eq!(
        details("agent.access", json!({"items": [id], "circles": []})),
        json!({"documents": [id], "circles": []})
    );
    assert_eq!(
        details("secret.deny", json!({"item_id": "old", "document_id": id})),
        json!({"document_id": id})
    );
    assert_eq!(details("session.login", old.clone()), old);
}

fn test_config() -> anyhow::Result<Config> {
    let toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
internal_url = "http://127.0.0.1:8085"
client_id = "myctx-console"
registration = "group"
allowed_groups = ["myctx"]

[files]
blob_dir = "/tmp/myctx-routes-test-blobs"

[sources]
enabled = true
"#;
    let mut secrets = RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1/context");
    secrets.sources_key = Some(SecretString::from("0123456789abcdef".repeat(4)));
    Config::from_toml_and_secrets(toml, secrets)
}

fn sample_payload() -> SourcePayload {
    SourcePayload {
        kind: None,
        name: "Alice Private Inbox".to_string(),
        host: "IMAP.GMAIL.COM".to_string(),
        port: 993,
        tls_mode: "implicit".to_string(),
        username: "alice@gmail.com".to_string(),
        password: "super-secret-password".to_string(),
        folders: vec!["INBOX".to_string(), "receipts".to_string()],
        default_tags: vec!["email".to_string(), "personal".to_string()],
        sender_rules_text: "school-portal.example=school\n@school.edu|trip=kids,trip".to_string(),
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: Some(25),
        poll_interval_secs: Some(600),
        sync_mode: None,
        enabled: true,
        base_url: String::new(),
        api_token: String::new(),
        include_tags: Vec::new(),
        save_pdf: false,
    }
}

#[test]
fn source_payload_debug_redacts_password_and_api_token() {
    let mut payload = sample_payload();
    payload.api_token = "plx-super-secret-token".to_string();
    let dbg = format!("{payload:?}");
    assert!(!dbg.contains("super-secret-password"));
    assert!(!dbg.contains("plx-super-secret-token"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("Alice Private Inbox"));
}

#[test]
fn parse_source_payload_validates_fields_and_password_requirement() -> anyhow::Result<()> {
    let cfg = test_config()?;

    // Valid create payload (omitted sync_mode uses supplied default, e.g. SyncMode::Manual)
    let payload = sample_payload();
    let parsed = parse_source_payload(&payload, &cfg, true, SyncMode::Manual)?;
    assert_eq!(parsed.name, "Alice Private Inbox");
    let parsed_cfg = parsed.config.as_imap().context("expected IMAP config")?;
    assert_eq!(parsed_cfg.host, "imap.gmail.com");
    assert_eq!(parsed_cfg.port, 993);
    assert_eq!(parsed_cfg.tls_mode, ImapTlsMode::Implicit);
    assert_eq!(parsed_cfg.folders, vec!["INBOX", "receipts"]);
    assert_eq!(parsed_cfg.sender_rules.len(), 2);
    assert_eq!(parsed_cfg.max_initial_messages, 25);
    assert_eq!(parsed_cfg.poll_interval_secs, 600);
    assert_eq!(parsed_cfg.sync_mode, SyncMode::Manual);
    assert!(parsed_cfg.save_attachments);
    assert!(!parsed_cfg.only_matching_rules);
    assert!(parsed.enabled);
    let Some(ParsedSourceCredentials::Imap(creds)) = parsed.credentials else {
        anyhow::bail!("expected IMAP credentials");
    };
    assert_eq!(creds.username, "alice@gmail.com");
    assert_eq!(creds.password, "super-secret-password");

    // Explicit sync_mode overrides default; invalid value is rejected
    let mut auto_payload = sample_payload();
    auto_payload.sync_mode = Some("auto".to_string());
    let auto_parsed = parse_source_payload(&auto_payload, &cfg, true, SyncMode::Manual)?;
    assert_eq!(auto_parsed.config.sync_mode(), SyncMode::Auto);

    let mut bad_mode = sample_payload();
    bad_mode.sync_mode = Some("realtime".to_string());
    assert!(parse_source_payload(&bad_mode, &cfg, true, SyncMode::Manual).is_err());

    // Blank password rejected on create (require_secret = true), allowed on edit (require_secret = false)
    let mut blank_pw = sample_payload();
    blank_pw.password.clear();
    assert!(parse_source_payload(&blank_pw, &cfg, true, SyncMode::Manual).is_err());
    let edit_parsed = parse_source_payload(&blank_pw, &cfg, false, SyncMode::Manual)?;
    assert!(edit_parsed.credentials.is_none());

    // Port 0 rejected
    let mut bad_port = sample_payload();
    bad_port.port = 0;
    assert!(parse_source_payload(&bad_port, &cfg, true, SyncMode::Manual).is_err());

    // Invalid TLS mode rejected
    let mut bad_tls = sample_payload();
    bad_tls.tls_mode = "plaintext".to_string();
    assert!(parse_source_payload(&bad_tls, &cfg, true, SyncMode::Manual).is_err());

    // Paperless payload create/edit validation
    let pl_json = serde_json::json!({
        "kind": "paperless",
        "name": "Home Paperless",
        "base_url": "https://paperless.example.com/",
        "api_token": "tok-12345",
        "default_tags": ["Taxes"],
        "include_tags": ["Important"],
        "save_pdf": true
    });
    let pl_payload: SourcePayload = serde_json::from_value(pl_json)?;
    let pl_parsed = parse_source_payload(&pl_payload, &cfg, true, SyncMode::Manual)?;
    let pl_cfg = pl_parsed
        .config
        .as_paperless()
        .context("expected Paperless config")?;
    assert_eq!(pl_cfg.base_url, "https://paperless.example.com");
    assert_eq!(pl_cfg.default_tags, vec!["paperless", "taxes"]);
    assert_eq!(pl_cfg.include_tags, vec!["important"]);
    assert!(pl_cfg.save_pdf);
    let Some(ParsedSourceCredentials::Paperless(pl_creds)) = pl_parsed.credentials else {
        anyhow::bail!("expected Paperless credentials");
    };
    assert_eq!(pl_creds.api_token, "tok-12345");

    let mut pl_no_tok = pl_payload;
    pl_no_tok.api_token.clear();
    assert!(parse_source_payload(&pl_no_tok, &cfg, true, SyncMode::Manual).is_err());
    let pl_edit = parse_source_payload(&pl_no_tok, &cfg, false, SyncMode::Manual)?;
    assert!(pl_edit.credentials.is_none());
    Ok(())
}

#[rstest::rstest]
#[case::identical("imap.gmail.com", 993, ImapTlsMode::Implicit, false)]
#[case::host_changed("evil.example", 993, ImapTlsMode::Implicit, true)]
#[case::port_changed("imap.gmail.com", 1993, ImapTlsMode::Implicit, true)]
#[case::tls_mode_changed("imap.gmail.com", 993, ImapTlsMode::StartTls, true)]
fn connection_endpoint_changed_cases(
    #[case] next_host: &str,
    #[case] next_port: u16,
    #[case] next_tls: ImapTlsMode,
    #[case] expected: bool,
) {
    let base = ImapSourceConfig {
        host: "imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec!["INBOX".to_string()],
        default_tags: vec!["email".to_string()],
        sender_rules: vec![],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval_secs: 300,
        sync_mode: SyncMode::Auto,
    };
    let mut next = base.clone();
    next.host = next_host.to_string();
    next.port = next_port;
    next.tls_mode = next_tls;
    next.folders.push("Archive".to_string());
    next.poll_interval_secs = 600;
    assert_eq!(base.endpoint_changed(&next), expected);
}

#[rstest::rstest]
#[case::exact_match("token-abc-123", true)]
#[case::rejects_empty("", false)]
#[case::rejects_last_char_diff("token-abc-124", false)]
#[case::rejects_short("short", false)]
fn verify_csrf_cases(#[case] candidate: &str, #[case] expected: bool) -> anyhow::Result<()> {
    let now = Utc::now();
    let session = WebSessionUser {
        session_id: Uuid::now_v7(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: DbRole::parse("alice")?,
        display_name: "Alice".to_string(),
        provider_id: Some("rauthy".to_string()),
        oidc_issuer: "https://id.ts.example.com/auth/v1".to_string(),
        subject: "sub-alice".to_string(),
        csrf_token: "token-abc-123".to_string(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: now + chrono::Duration::days(7),
        absolute_expires_at: now + chrono::Duration::days(30),
    };
    assert_eq!(verify_csrf(&session, candidate), expected);
    Ok(())
}

#[tokio::test]
async fn require_fresh_auth_returns_403_reauth_json_when_stale() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use sqlx::postgres::PgPoolOptions;

    myctx_sources::imap::install_default_crypto_provider();
    let cfg = Arc::new(test_config()?);
    let lazy_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
    let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
    let sem = Arc::new(Semaphore::new(4));
    let state = SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth,
        sync: None,
        drafts: None,
        blobs: Arc::new(NoopBlobStore),
        transfer_semaphore: sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
    };

    let now = Utc::now();
    let fresh_session = WebSessionUser {
        session_id: Uuid::now_v7(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: DbRole::parse("alice")?,
        display_name: "Alice".to_string(),
        provider_id: Some("rauthy".to_string()),
        oidc_issuer: "https://id.ts.example.com/auth/v1".to_string(),
        subject: "sub-alice".to_string(),
        csrf_token: "tok".to_string(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: now + chrono::Duration::days(7),
        absolute_expires_at: now + chrono::Duration::days(30),
    };
    assert!(require_fresh_auth(&state, &fresh_session).is_ok());

    let mut stale_session = fresh_session;
    stale_session.authenticated_at = now - chrono::Duration::hours(2);
    let Err(resp) = require_fresh_auth(&state, &stale_session) else {
        anyhow::bail!("expected 403 fresh_auth_required");
    };
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(resp.into_body(), 4096).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(json["error"]["code"], "fresh_auth_required");
    assert_eq!(
        json["error"]["reauth_url"],
        "/login?provider=rauthy&fresh=1"
    );
    assert!(parse_fresh_flag(Some("1")));
    assert!(parse_fresh_flag(Some("true")));
    assert!(!parse_fresh_flag(Some("0")));
    assert!(!parse_fresh_flag(None));
    Ok(())
}

#[test]
fn embedded_svelte_ui_assets_are_non_empty_and_strict_csp_compliant() {
    assert!(UI_INDEX_HTML.contains("/assets/app.js"));
    assert!(UI_INDEX_HTML.contains("/assets/app.css"));
    assert!(!UI_INDEX_HTML.contains("<style"));
    assert!(!UI_CSP.contains("unsafe-inline"));
    assert!(UI_CSP.contains("frame-src 'self'"));
    assert!(!UI_CSP.contains("blob:"));
    assert!(!UI_CSP.contains("data:"));
    assert!(!UI_APP_JS.is_empty());
    assert!(!UI_APP_CSS.is_empty());
}

#[test]
fn source_view_serializes_expected_fields_without_credentials() -> anyhow::Result<()> {
    let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    let src = SourceRecord {
        id: Uuid::now_v7(),
        owner_user_id,
        aad_owner: owner_user_id.to_string(),
        kind: SourceKind::Imap,
        name: "Personal Gmail".to_string(),
        config: SourceConfig::Imap(ImapSourceConfig {
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string(), "personal".to_string()],
            sender_rules: parse_sender_rules_lines("school-portal.example=school")?,
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncMode::Manual,
        }),
        credentials_enc: b"ciphertext".to_vec(),
        credentials_nonce: b"123456789012".to_vec(),
        key_version: myctx_sources::crypto::CredentialKeyVersion::V1Legacy,
        enabled: true,
        last_sync_at: Some(Utc::now()),
        last_success_at: Some(Utc::now()),
        next_sync_at: Some(Utc::now()),
        last_sync_count: 3,
        consecutive_errors: 0,
        last_error: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    let view = SourceView::from_record(&src, "alice@gmail.com".to_string());
    let json = serde_json::to_value(&view)?;
    assert_eq!(json["name"], "Personal Gmail");
    assert_eq!(json["host"], "imap.gmail.com");
    assert_eq!(json["port"], 993);
    assert_eq!(json["tls_mode"], "implicit");
    assert_eq!(json["username"], "alice@gmail.com");
    assert_eq!(json["folders"], serde_json::json!(["INBOX"]));
    assert_eq!(
        json["default_tags"],
        serde_json::json!(["email", "personal"])
    );
    assert_eq!(json["sender_rules_text"], "school-portal.example=school");
    assert_eq!(json["only_matching_rules"], false);
    assert_eq!(json["save_attachments"], true);
    assert_eq!(json["max_initial_messages"], 50);
    assert_eq!(json["poll_interval_secs"], 300);
    assert_eq!(json["sync_mode"], "manual");
    assert_eq!(json["enabled"], true);
    assert_eq!(json["last_sync_count"], 3);
    assert_eq!(json["consecutive_errors"], 0);
    assert!(
        json["last_sync_at"]
            .as_str()
            .context("last_sync_at should be string")?
            .ends_with('Z')
    );
    assert!(
        json["last_success_at"]
            .as_str()
            .context("last_success_at should be string")?
            .ends_with('Z')
    );
    assert!(
        json["next_sync_at"]
            .as_str()
            .context("next_sync_at should be string")?
            .ends_with('Z')
    );
    assert!(json.get("password").is_none());
    assert!(json.get("credentials_enc").is_none());
    Ok(())
}

#[test]
fn email_search_payload_debug_redacts_query_from_subject() {
    let payload = EmailSearchPayload {
        folder: Some("INBOX".to_string()),
        query: Some("secret passport number".to_string()),
        from: Some("private-bank@example.com".to_string()),
        subject: Some("Confidential statement".to_string()),
        since: Some("2026-01-01".to_string()),
        before: Some("2026-12-31".to_string()),
        unseen_only: true,
        limit: Some(10),
    };
    let dbg = format!("{payload:?}");
    assert!(!dbg.contains("secret passport number"));
    assert!(!dbg.contains("private-bank@example.com"));
    assert!(!dbg.contains("Confidential statement"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("INBOX"));
}

#[test]
fn parse_email_search_payload_validates_clamps_and_rejects_bad_inputs() -> anyhow::Result<()> {
    // Defaults when empty JSON object is sent
    let empty: EmailSearchPayload = serde_json::from_str("{}")?;
    let req = parse_email_search_payload(&empty)?;
    assert_eq!(req.folder, "");
    assert!(req.query.is_none());
    assert!(req.from.is_none());
    assert!(req.subject.is_none());
    assert!(req.since.is_none());
    assert!(req.before.is_none());
    assert!(!req.unseen_only);
    assert_eq!(req.limit, 20);

    // Explicit valid values + limit clamping (0 -> 1, 999 -> 50)
    let clamped_low: EmailSearchPayload = serde_json::from_str(
        r#"{"folder":"  Receipts  ","query":"  airline ","from":"  ita@example.com ","subject":"  Flight ","since":"2026-05-01","before":"2026-06-01","unseen_only":true,"limit":0}"#,
    )?;
    let req_low = parse_email_search_payload(&clamped_low)?;
    assert_eq!(req_low.folder, "Receipts");
    assert_eq!(req_low.query.as_deref(), Some("airline"));
    assert_eq!(req_low.from.as_deref(), Some("ita@example.com"));
    assert_eq!(req_low.subject.as_deref(), Some("Flight"));
    assert_eq!(req_low.since, NaiveDate::from_ymd_opt(2026, 5, 1));
    assert_eq!(req_low.before, NaiveDate::from_ymd_opt(2026, 6, 1));
    assert!(req_low.unseen_only);
    assert_eq!(req_low.limit, 1);

    let clamped_high: EmailSearchPayload =
        serde_json::from_str(r#"{"limit":999,"unseen_only":null}"#)?;
    let req_high = parse_email_search_payload(&clamped_high)?;
    assert_eq!(req_high.limit, 50);
    assert!(!req_high.unseen_only);

    // Overlong query / from / subject (> 200 chars) -> 400
    let long_term = "a".repeat(201);
    for field in ["query", "from", "subject"] {
        let mut p = EmailSearchPayload::default();
        match field {
            "query" => p.query = Some(long_term.clone()),
            "from" => p.from = Some(long_term.clone()),
            "subject" => p.subject = Some(long_term.clone()),
            _ => unreachable!(),
        }
        let Err(err) = parse_email_search_payload(&p) else {
            anyhow::bail!("expected 400 for overlong {field}");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    // Control chars in query/folder -> 400
    let crlf_query = EmailSearchPayload {
        query: Some("ok\r\nLOGOUT".to_string()),
        ..Default::default()
    };
    let Err(err) = parse_email_search_payload(&crlf_query) else {
        anyhow::bail!("expected 400 for CRLF query");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    let crlf_folder = EmailSearchPayload {
        folder: Some("INBOX\nEXAMINE".to_string()),
        ..Default::default()
    };
    let Err(err) = parse_email_search_payload(&crlf_folder) else {
        anyhow::bail!("expected 400 for CRLF folder");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // Invalid date strings & inverted date range -> 400
    for bad_date in ["2026/01/01", "not-a-date", "2026-02-30"] {
        let p = EmailSearchPayload {
            since: Some(bad_date.to_string()),
            ..Default::default()
        };
        let Err(err) = parse_email_search_payload(&p) else {
            anyhow::bail!("expected 400 for invalid date {bad_date}");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    let inverted = EmailSearchPayload {
        since: Some("2026-06-01".to_string()),
        before: Some("2026-06-01".to_string()),
        ..Default::default()
    };
    let Err(err) = parse_email_search_payload(&inverted) else {
        anyhow::bail!("expected 400 for inverted date range");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // Unknown JSON field rejected
    assert!(serde_json::from_str::<EmailSearchPayload>(r#"{"bogus":1}"#).is_err());
    Ok(())
}

#[test]
fn email_feed_and_triage_payloads_validate_redact_and_reject_unknown_fields() -> anyhow::Result<()>
{
    // Custom Debug redacts `query`
    let feed_dbg = format!(
        "{:?}",
        EmailFeedPayload {
            source_id: None,
            kind: None,
            folder: Some("INBOX".to_string()),
            query: Some("super-secret-tax-id".to_string()),
            before: Some("2026-12-10".to_string()),
            limit: Some(25),
            refresh: true,
        }
    );
    assert!(!feed_dbg.contains("super-secret-tax-id"));
    assert!(feed_dbg.contains("[REDACTED]"));
    assert!(feed_dbg.contains("INBOX"));

    // Empty object defaults: limit = 30, refresh = false
    let empty: EmailFeedPayload = serde_json::from_str("{}")?;
    let parsed = parse_email_feed_payload(&empty)?;
    assert!(parsed.source_id.is_none());
    assert!(parsed.folder.is_none());
    assert!(parsed.query.is_none());
    assert!(parsed.before.is_none());
    assert_eq!(parsed.limit, 30);
    assert!(!parsed.refresh);

    // Limit clamps to 1..=100; null refresh defaults to false
    let low: EmailFeedPayload = serde_json::from_str(r#"{"limit":0,"refresh":null}"#)?;
    assert_eq!(parse_email_feed_payload(&low)?.limit, 1);
    let high: EmailFeedPayload = serde_json::from_str(r#"{"limit":500,"refresh":true}"#)?;
    let parsed_high = parse_email_feed_payload(&high)?;
    assert_eq!(parsed_high.limit, 100);
    assert!(parsed_high.refresh);

    // Reject > 200 char query, control chars, invalid before date, unknown fields
    let overlong = EmailFeedPayload {
        query: Some("x".repeat(201)),
        ..Default::default()
    };
    assert!(matches!(
        parse_email_feed_payload(&overlong),
        Err(err) if err.status_code() == StatusCode::BAD_REQUEST
    ));

    let bad_date = EmailFeedPayload {
        before: Some("2026-13-40".to_string()),
        ..Default::default()
    };
    assert!(matches!(
        parse_email_feed_payload(&bad_date),
        Err(err) if err.status_code() == StatusCode::BAD_REQUEST
    ));

    let crlf_folder = EmailFeedPayload {
        folder: Some("INBOX\r\nNOOP".to_string()),
        ..Default::default()
    };
    assert!(matches!(
        parse_email_feed_payload(&crlf_folder),
        Err(err) if err.status_code() == StatusCode::BAD_REQUEST
    ));

    assert!(serde_json::from_str::<EmailFeedPayload>(r#"{"extra":1}"#).is_err());
    assert!(
        serde_json::from_str::<EmailTriagePayload>(r#"{"external_key":"k","extra":1}"#).is_err()
    );
    Ok(())
}

#[test]
fn parse_email_preview_payload_validates_and_clamps() -> anyhow::Result<()> {
    let p = EmailPreviewPayload {
        folder: "  INBOX  ".to_string(),
        uid: 42,
        uidvalidity: 9001,
        max_body_chars: None,
    };
    let (message, max_chars) = parse_email_preview_payload(&p)?;
    assert_eq!(message.folder.as_str(), "INBOX");
    assert_eq!(message.uid.get(), 42);
    assert_eq!(message.uidvalidity.get(), 9001);
    assert_eq!(max_chars, 20_000);

    // Clamps below 100 and above 50_000
    let low = EmailPreviewPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        max_body_chars: Some(10),
    };
    assert_eq!(parse_email_preview_payload(&low)?.1, 100);

    let high = EmailPreviewPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        max_body_chars: Some(999_999),
    };
    assert_eq!(parse_email_preview_payload(&high)?.1, 50_000);

    // Empty folder, uid == 0, uidvalidity == 0 -> 400
    let empty_folder = EmailPreviewPayload {
        folder: "   ".to_string(),
        uid: 1,
        uidvalidity: 1,
        max_body_chars: None,
    };
    let Err(err) = parse_email_preview_payload(&empty_folder) else {
        anyhow::bail!("expected 400 for empty folder");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    let zero_uid = EmailPreviewPayload {
        folder: "INBOX".to_string(),
        uid: 0,
        uidvalidity: 1,
        max_body_chars: None,
    };
    let Err(err) = parse_email_preview_payload(&zero_uid) else {
        anyhow::bail!("expected 400 for zero uid");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    let zero_uv = EmailPreviewPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 0,
        max_body_chars: None,
    };
    let Err(err) = parse_email_preview_payload(&zero_uv) else {
        anyhow::bail!("expected 400 for zero uidvalidity");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[test]
fn parse_email_import_payload_validates_defaults_tags_and_links() -> anyhow::Result<()> {
    let source_id = Uuid::now_v7();
    let target_id = Uuid::now_v7();

    let mut minimal: EmailImportPayload =
        serde_json::from_str(r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"tags":null}"#)?;
    let req = parse_email_import_payload(source_id, &minimal)?;
    assert_eq!(req.source_id, source_id);
    assert_eq!(req.message.folder.as_str(), "INBOX");
    assert_eq!(req.message.uid.get(), 7);
    assert_eq!(req.message.uidvalidity.get(), 123);
    assert!(req.options.space.is_none());
    assert!(req.options.title.is_none());
    assert!(req.options.tags.is_empty());
    assert!(req.save_attachments.is_none());
    assert!(req.attachment_indices.is_none());
    assert!(req.options.link.is_none());
    minimal.title = Some(" \t ".into());
    assert!(
        parse_email_import_payload(source_id, &minimal)?
            .options
            .title
            .is_none()
    );
    minimal.title = Some("a\nb".into());
    assert!(parse_email_import_payload(source_id, &minimal).is_err());
    assert_eq!(
        req.options.reason.as_str(),
        "Selective email import via web console"
    );

    // Full payload with tag normalization, selective attachment_indices dedup, & link
    let full = EmailImportPayload {
        folder: "Receipts".to_string(),
        uid: 8,
        uidvalidity: 456,
        space: Some("  Family ".to_string()),
        title: Some("  Flight Confirmation ".to_string()),
        tags: vec![
            " Travel ".to_string(),
            "italy".to_string(),
            "travel".to_string(),
            "   ".to_string(),
        ],
        save_attachments: Some(false),
        attachment_indices: Some(vec![2, 0, 2, 1]),
        link_to_id: Some(target_id),
        link_relation: Some("Evidence_For".to_string()),
        link_note: Some("  Ticket PDF ".to_string()),
        reason: Some("  Import flight ticket ".to_string()),
    };
    let req_full = parse_email_import_payload(source_id, &full)?;
    assert_eq!(
        req_full.options.space.as_ref().map(|s| s.as_str()),
        Some("family")
    );
    assert_eq!(
        req_full.options.title.as_ref().map(|s| s.as_str()),
        Some("Flight Confirmation")
    );
    assert_eq!(req_full.options.tags, vec!["italy", "travel"]);
    assert_eq!(req_full.save_attachments, Some(false));
    assert_eq!(req_full.attachment_indices, Some(vec![0, 1, 2]));
    let link = req_full
        .options
        .link
        .as_ref()
        .context("missing import link")?;
    assert_eq!(link.to_id, target_id);
    assert_eq!(link.relation.as_str(), "evidence_for");
    assert_eq!(link.note.as_str(), "Ticket PDF");
    assert_eq!(req_full.options.reason.as_str(), "Import flight ticket");

    // Reject link_relation/link_note when link_to_id is absent
    let orphan_link = EmailImportPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        space: None,
        title: None,
        tags: vec![],
        save_attachments: None,
        attachment_indices: None,
        link_to_id: None,
        link_relation: Some("evidence_for".to_string()),
        link_note: None,
        reason: None,
    };
    let Err(err) = parse_email_import_payload(source_id, &orphan_link) else {
        anyhow::bail!("expected 400 for orphan link_relation");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // Reject invalid space, invalid link_relation, zero uid/uidvalidity, overlong reason
    let bad_space = EmailImportPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        space: Some("bad space!".to_string()),
        title: None,
        tags: vec![],
        save_attachments: None,
        attachment_indices: None,
        link_to_id: None,
        link_relation: None,
        link_note: None,
        reason: None,
    };
    let Err(err) = parse_email_import_payload(source_id, &bad_space) else {
        anyhow::bail!("expected 400 for invalid space");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    let bad_rel = EmailImportPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        space: None,
        title: None,
        tags: vec![],
        save_attachments: None,
        attachment_indices: None,
        link_to_id: Some(target_id),
        link_relation: Some("bad-dash".to_string()),
        link_note: None,
        reason: None,
    };
    let Err(err) = parse_email_import_payload(source_id, &bad_rel) else {
        anyhow::bail!("expected 400 for invalid link_relation");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    let long_reason = EmailImportPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        space: None,
        title: None,
        tags: vec![],
        save_attachments: None,
        attachment_indices: None,
        link_to_id: None,
        link_relation: None,
        link_note: None,
        reason: Some("r".repeat(201)),
    };
    let Err(err) = parse_email_import_payload(source_id, &long_reason) else {
        anyhow::bail!("expected 400 for overlong reason");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[test]
fn parse_email_import_payload_validates_attachment_indices_and_limit() -> anyhow::Result<()> {
    let source_id = Uuid::now_v7();

    // Explicit null deserializes to None (preserves save_attachments behavior)
    let null_indices: EmailImportPayload = serde_json::from_str(
        r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"attachment_indices":null}"#,
    )?;
    let req_null = parse_email_import_payload(source_id, &null_indices)?;
    assert!(req_null.attachment_indices.is_none());

    // Explicit empty array deserializes to Some(vec![])
    let empty_indices: EmailImportPayload = serde_json::from_str(
        r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"attachment_indices":[]}"#,
    )?;
    let req_empty = parse_email_import_payload(source_id, &empty_indices)?;
    assert_eq!(req_empty.attachment_indices, Some(vec![]));

    // Deduplicates indices in deterministic ascending order
    let dup_indices: EmailImportPayload = serde_json::from_str(
        r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"attachment_indices":[3,1,3,0,1]}"#,
    )?;
    let req_dup = parse_email_import_payload(source_id, &dup_indices)?;
    assert_eq!(req_dup.attachment_indices, Some(vec![0, 1, 3]));

    // Exactly 64 entries is accepted
    let at_limit = EmailImportPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        space: None,
        title: None,
        tags: vec![],
        save_attachments: None,
        attachment_indices: Some((0..64).collect()),
        link_to_id: None,
        link_relation: None,
        link_note: None,
        reason: None,
    };
    let req_limit = parse_email_import_payload(source_id, &at_limit)?;
    assert_eq!(
        req_limit.attachment_indices.as_ref().map(Vec::len),
        Some(64)
    );

    // > 64 entries is rejected with 400 Bad Request even if entries are duplicates
    let over_limit = EmailImportPayload {
        folder: "INBOX".to_string(),
        uid: 1,
        uidvalidity: 1,
        space: None,
        title: None,
        tags: vec![],
        save_attachments: None,
        attachment_indices: Some(vec![0; 65]),
        link_to_id: None,
        link_relation: None,
        link_note: None,
        reason: None,
    };
    let Err(err) = parse_email_import_payload(source_id, &over_limit) else {
        anyhow::bail!("expected 400 for > 64 attachment_indices");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn email_api_error_response_maps_statuses_without_leaking_internals() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use myctx_core::error::McpErrorCode;

    let cases = [
        (
            AppError::BadRequest("bad input".into()),
            StatusCode::BAD_REQUEST,
            "bad input",
        ),
        (
            AppError::tool(McpErrorCode::NotFound, "Email source not found."),
            StatusCode::NOT_FOUND,
            "Email source not found.",
        ),
        (
            AppError::Conflict("Mailbox UIDVALIDITY changed".into()),
            StatusCode::CONFLICT,
            "Mailbox UIDVALIDITY changed",
        ),
        (
            AppError::tool(McpErrorCode::SpaceAccessDenied, "Space denied"),
            StatusCode::FORBIDDEN,
            "Space denied",
        ),
        (
            AppError::ServiceUnavailable("IMAP connection failed: timed out".into()),
            StatusCode::BAD_GATEWAY,
            "IMAP connection failed: timed out",
        ),
        (
            AppError::Io(std::io::Error::other("secret internal stack detail")),
            StatusCode::INTERNAL_SERVER_ERROR,
            "An internal server error occurred.",
        ),
    ];

    for (err, expected_status, expected_msg) in cases {
        let resp = email_api_error_response(err);
        assert_eq!(resp.status(), expected_status);
        let bytes = to_bytes(resp.into_body(), 4096).await?;
        let json: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["error"]["message"], expected_msg);
        let msg = json["error"]["message"]
            .as_str()
            .context("expected error message string")?;
        assert!(!msg.contains("secret internal stack detail"));
    }
    Ok(())
}

struct NoopBlobStore;

impl BlobStore for NoopBlobStore {
    fn put(
        &self,
        _reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>,
        _max_bytes: u64,
    ) -> myctx_core::types::BoxFuture<
        '_,
        Result<myctx_core::types::BlobPutResult, myctx_core::types::BlobError>,
    > {
        Box::pin(async {
            Err(myctx_core::types::BlobError::Io(std::io::Error::other(
                "noop",
            )))
        })
    }

    fn open_range(
        &self,
        _blob_ref: &myctx_core::types::BlobRef,
        _start: u64,
        _end_inclusive: Option<u64>,
        _expected_external_size: Option<u64>,
        _expected_sha256: Option<&str>,
    ) -> myctx_core::types::BoxFuture<
        '_,
        Result<myctx_blobs::BlobRangeStream, myctx_core::types::BlobError>,
    > {
        Box::pin(async {
            Err(myctx_core::types::BlobError::Io(std::io::Error::other(
                "noop",
            )))
        })
    }

    fn stat(
        &self,
        _blob_ref: &myctx_core::types::BlobRef,
    ) -> myctx_core::types::BoxFuture<
        '_,
        Result<Option<myctx_core::types::BlobMeta>, myctx_core::types::BlobError>,
    > {
        Box::pin(async { Ok(None) })
    }

    fn delete(
        &self,
        _blob_ref: &myctx_core::types::BlobRef,
    ) -> myctx_core::types::BoxFuture<'_, Result<bool, myctx_core::types::BlobError>> {
        Box::pin(async { Ok(false) })
    }
}

#[tokio::test]
async fn email_routes_return_404_when_sources_disabled_and_401_when_signed_out()
-> anyhow::Result<()> {
    use axum::body::Body;
    use myctx_sources::crypto::SourceCipher;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    myctx_sources::imap::install_default_crypto_provider();

    let cfg = Arc::new(test_config()?);
    let lazy_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
    let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
    let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);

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
    let disabled_sem = Arc::new(Semaphore::new(4));
    let disabled_state = Arc::new(SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth: oauth.clone(),
        sync: None,
        drafts: None,
        blobs: blobs.clone(),
        transfer_semaphore: disabled_sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(
            cfg.clone(),
            pools.clone(),
            None,
            disabled_sem,
        )),
    });
    let disabled_app = router(disabled_state);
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
    let sync = Arc::new(SourceSyncEngine::new(
        cfg.clone(),
        pools.clone(),
        blobs.clone(),
        cipher,
    ));
    let enabled_sem = Arc::new(Semaphore::new(4));
    let enabled_state = Arc::new(SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth,
        sync: Some(sync),
        drafts: Some(Arc::new(SourceDraftStore::new())),
        blobs,
        transfer_semaphore: enabled_sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, enabled_sem)),
    });
    let enabled_app = router(enabled_state);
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
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    myctx_sources::imap::install_default_crypto_provider();

    let cfg = Arc::new(test_config()?);
    let lazy_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
    let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
    let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);

    let sem = Arc::new(Semaphore::new(4));
    let state = Arc::new(SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth,
        sync: None,
        drafts: None,
        blobs,
        transfer_semaphore: sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
    });
    let app = router(state);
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

#[test]
fn paperless_source_view_feed_kind_and_import_payload_validation() -> anyhow::Result<()> {
    let src_id = Uuid::now_v7();
    let target_id = Uuid::now_v7();
    let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    let pl_src = SourceRecord {
        id: src_id,
        owner_user_id,
        aad_owner: owner_user_id.to_string(),
        kind: SourceKind::Paperless,
        name: "Home Paperless".to_string(),
        config: SourceConfig::Paperless(PaperlessSourceConfig {
            base_url: "https://paperless.example.com".to_string(),
            default_tags: vec!["paperless".to_string(), "docs".to_string()],
            include_tags: vec!["taxes".to_string()],
            save_pdf: true,
            sync_mode: SyncMode::Manual,
        }),
        credentials_enc: b"ciphertext".to_vec(),
        credentials_nonce: b"123456789012".to_vec(),
        key_version: myctx_sources::crypto::CredentialKeyVersion::V2EndpointBound,
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    let view = SourceView::from_record(&pl_src, String::new());
    let view_json = serde_json::to_value(&view)?;
    assert_eq!(view_json["kind"], "paperless");
    assert_eq!(view_json["base_url"], "https://paperless.example.com");
    assert_eq!(view_json["include_tags"], serde_json::json!(["taxes"]));
    assert_eq!(view_json["save_pdf"], true);
    assert!(view_json.get("api_token").is_none());

    // Feed payload accepts optional `kind` ("imap", "paperless", omitted) and rejects unknown kinds
    let pl_feed: EmailFeedPayload = serde_json::from_str(r#"{"kind":"paperless","limit":15}"#)?;
    let req = parse_email_feed_payload(&pl_feed)?;
    assert_eq!(req.kind, Some(SourceKind::Paperless));
    assert_eq!(req.limit, 15);

    let bad_feed: EmailFeedPayload = serde_json::from_str(r#"{"kind":"dropbox"}"#)?;
    assert!(parse_email_feed_payload(&bad_feed).is_err());

    // Paperless import payload validation
    let imp: PaperlessImportPayload = serde_json::from_value(serde_json::json!({
        "doc_id": 418,
        "space": "family",
        "title": " 2025 Tax Return ",
        "tags": ["Taxes", "2025"],
        "save_pdf": true,
        "link_to_id": target_id,
        "link_relation": "evidence_for",
        "link_note": "Primary return"
    }))?;
    let parsed = parse_paperless_import_payload(src_id, &imp)?;
    assert_eq!(parsed.doc_id, 418);
    assert_eq!(
        parsed.options.space.as_ref().map(|s| s.as_str()),
        Some("family")
    );
    assert_eq!(
        parsed.options.title.as_ref().map(|s| s.as_str()),
        Some("2025 Tax Return")
    );
    assert_eq!(parsed.options.tags, vec!["2025", "taxes"]);
    assert_eq!(parsed.save_pdf, Some(true));
    let link = parsed
        .options
        .link
        .as_ref()
        .context("missing import link")?;
    assert_eq!(link.to_id, target_id);
    assert_eq!(link.relation.as_str(), "evidence_for");

    let bad_imp: PaperlessImportPayload = serde_json::from_str(r#"{"doc_id":0}"#)?;
    assert!(parse_paperless_import_payload(src_id, &bad_imp).is_err());

    // Upstream Paperless errors map to 502 Bad Gateway
    let resp = email_api_error_response(AppError::ServiceUnavailable(
        "Paperless-ngx rejected the API token (HTTP 401).".to_string(),
    ));
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    Ok(())
}

#[tokio::test]
async fn removed_admin_and_broker_routes_return_404_and_auth_routes_require_session()
-> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    myctx_sources::imap::install_default_crypto_provider();

    let mut cfg = test_config()?;
    cfg.auth.providers[0].display_name = "Pocket ID".to_string();
    let cfg = Arc::new(cfg);
    let lazy_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
    let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);
    let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
    let sem = Arc::new(Semaphore::new(4));
    let app = router(Arc::new(SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth,
        sync: None,
        drafts: None,
        blobs,
        transfer_semaphore: sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
    }));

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

#[test]
fn parse_email_thread_import_payload_validates_bounds_dedup_and_fields() -> anyhow::Result<()> {
    let source_id = Uuid::now_v7();
    let target_id = Uuid::now_v7();

    // 0 messages rejected with 400
    let empty: EmailThreadImportPayload = serde_json::from_str(r#"{"messages":[]}"#)?;
    let Err(err) = parse_email_thread_import_payload(source_id, &empty) else {
        anyhow::bail!("expected 400 for empty messages");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // > 25 messages rejected with 400
    let over = EmailThreadImportPayload {
        messages: (1..=26)
            .map(|uid| ImportThreadMessageInput {
                folder: "INBOX".to_string(),
                uid,
                uidvalidity: 9001,
            })
            .collect(),
        space: None,
        title: None,
        tags: vec![],
        save_attachments: None,
        link_to_id: None,
        link_relation: None,
        link_note: None,
        reason: None,
    };
    let Err(err) = parse_email_thread_import_payload(source_id, &over) else {
        anyhow::bail!("expected 400 for > 25 messages");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // Unknown fields rejected by deny_unknown_fields
    assert!(
        serde_json::from_str::<EmailThreadImportPayload>(
            r#"{"messages":[{"folder":"INBOX","uid":1,"uidvalidity":9}],"extra":true}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EmailThreadImportPayload>(
            r#"{"messages":[{"folder":"INBOX","uid":1,"uidvalidity":9,"bad":1}]}"#
        )
        .is_err()
    );

    // Valid payload with deduplication, space/tag normalization, and link
    let valid: EmailThreadImportPayload = serde_json::from_value(serde_json::json!({
        "messages": [
            {"folder": "inbox", "uid": 10, "uidvalidity": 9001},
            {"folder": "INBOX", "uid": 10, "uidvalidity": 9001},
            {"folder": "INBOX", "uid": 11, "uidvalidity": 9001}
        ],
        "space": " Family ",
        "title": " Pediatric Well-Visit ",
        "tags": ["Medical", "kids", "medical"],
        "save_attachments": true,
        "link_to_id": target_id,
        "link_relation": "Evidence_For",
        "link_note": "Clinic chain",
        "reason": "Import doctor thread"
    }))?;
    let parsed = parse_email_thread_import_payload(source_id, &valid)?;
    assert_eq!(parsed.source_id, source_id);
    assert_eq!(parsed.messages.as_slice().len(), 2);
    assert_eq!(parsed.messages.as_slice()[0].folder.as_str(), "INBOX");
    assert_eq!(parsed.messages.as_slice()[0].uid.get(), 10);
    assert_eq!(parsed.messages.as_slice()[1].uid.get(), 11);
    assert_eq!(
        parsed.options.space.as_ref().map(|s| s.as_str()),
        Some("family")
    );
    assert_eq!(
        parsed.options.title.as_ref().map(|s| s.as_str()),
        Some("Pediatric Well-Visit")
    );
    assert_eq!(parsed.options.tags, vec!["kids", "medical"]);
    assert_eq!(parsed.save_attachments, Some(true));
    let link = parsed
        .options
        .link
        .as_ref()
        .context("missing import link")?;
    assert_eq!(link.to_id, target_id);
    assert_eq!(link.relation.as_str(), "evidence_for");
    assert_eq!(link.note.as_str(), "Clinic chain");
    assert_eq!(parsed.options.reason.as_str(), "Import doctor thread");

    // Conflicting uidvalidity for same (folder, uid) rejected with 400
    let conflict: EmailThreadImportPayload = serde_json::from_value(serde_json::json!({
        "messages": [
            {"folder": "INBOX", "uid": 10, "uidvalidity": 9001},
            {"folder": "INBOX", "uid": 10, "uidvalidity": 9002}
        ]
    }))?;
    let Err(err) = parse_email_thread_import_payload(source_id, &conflict) else {
        anyhow::bail!("expected 400 for conflicting uidvalidity");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn api_auth_providers_and_login_multi_provider_chooser_and_validation() -> anyhow::Result<()>
{
    use axum::body::{Body, to_bytes};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    myctx_sources::imap::install_default_crypto_provider();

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
    let cfg = Arc::new(Config::from_toml_and_secrets(toml, secrets)?);
    let lazy_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
    let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
    let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);
    let sem = Arc::new(Semaphore::new(4));
    let app = router(Arc::new(SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth,
        sync: None,
        drafts: None,
        blobs,
        transfer_semaphore: sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
    }));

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
async fn single_shot_upload_route_auth_csrf_same_origin_and_capabilities() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use myctx_core::config::{
        EncryptionMode, LocalEncryptedConfig, RecipientPolicy, StoreConfig, StoreEncryptionConfig,
    };
    use myctx_core::validated::{StoreId, StoreName, Username};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    myctx_sources::imap::install_default_crypto_provider();

    let cfg = Arc::new(test_config()?);
    let lazy_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
    let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
    let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);
    let sem = Arc::new(Semaphore::new(4));
    let state = Arc::new(SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth: oauth.clone(),
        sync: None,
        drafts: None,
        blobs: blobs.clone(),
        transfer_semaphore: sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(
            cfg.clone(),
            pools.clone(),
            None,
            sem.clone(),
        )),
    });

    // 1. UploadCapabilitiesView reports single_shot_enabled = true on writable local store.
    let caps = build_upload_capabilities(&state);
    assert!(!caps.multipart_enabled);
    assert!(caps.single_shot_enabled);
    let caps_json = serde_json::to_value(&caps)?;
    assert_eq!(caps_json["multipart_enabled"], false);
    assert_eq!(caps_json["single_shot_enabled"], true);
    assert_eq!(caps_json["max_blob_bytes"], cfg.files.max_blob_bytes);

    // Read-only default store disables single_shot_enabled.
    let mut ro_cfg = (*cfg).clone();
    let ro_name = StoreName::try_new("local_ro")?;
    ro_cfg.files.default_store = ro_name.clone();
    ro_cfg.files.stores.insert(
        ro_name,
        StoreConfig::LocalEncrypted(Box::new(LocalEncryptedConfig {
            blob_dir: std::path::PathBuf::from("/tmp/lc-ro-store"),
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                recipient_policy: RecipientPolicy::LegacyReadOnly,
                recipients: vec![],
                store_id: Some(StoreId::now_v7()),
                active_gen: Some(1),
                min_next_gen: Some(2),
                generations: vec![],
            },
        })),
    );
    let ro_cfg = Arc::new(ro_cfg);
    let ro_state = Arc::new(SourcesState {
        config: ro_cfg.clone(),
        pools: pools.clone(),
        oauth,
        sync: None,
        drafts: None,
        blobs,
        transfer_semaphore: sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(ro_cfg, pools, None, sem)),
    });
    let ro_caps = build_upload_capabilities(&ro_state);
    assert!(!ro_caps.multipart_enabled);
    assert!(!ro_caps.single_shot_enabled);

    // 2. Unauthenticated POST /api/content/documents/{id}/files (with and without ?replace_file_id)
    //    fails fast with 401 + security headers + JSON error envelope.
    let app = router(state.clone());
    let document_id = Uuid::now_v7();
    let replace_id = Uuid::now_v7();
    for uri in [
        format!("/api/content/documents/{document_id}/files"),
        format!("/api/content/documents/{document_id}/files?replace_file_id={replace_id}"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(&uri)
                    .header(
                        header::CONTENT_TYPE,
                        "multipart/form-data; boundary=----unauth",
                    )
                    .body(Body::from("------unauth--\r\n"))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_no_store_headers(resp.headers());
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
        assert!(json["error"]["message"].as_str().is_some());
    }

    // 3. Same-origin & CSRF write guards used by POST /api/content/documents/{id}/files.
    let now = chrono::Utc::now();
    let fake_session = WebSessionUser {
        session_id: Uuid::now_v7(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: Username::try_new("alice")?,
        display_name: "Alice".to_string(),
        provider_id: Some("rauthy".to_string()),
        oidc_issuer: "https://id.example.com".to_string(),
        subject: "sub-alice".to_string(),
        csrf_token: "csrf-secret-token-123".to_string(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: now + chrono::Duration::days(7),
        absolute_expires_at: now + chrono::Duration::days(30),
    };

    // Cross-origin rejected with 403.
    let mut cross_headers = HeaderMap::new();
    cross_headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.example"),
    );
    cross_headers.insert(
        HEADER_CSRF_TOKEN,
        HeaderValue::from_static("csrf-secret-token-123"),
    );
    let Err(err_resp) = check_api_guards(&state, &cross_headers, &fake_session) else {
        anyhow::bail!("cross-origin request must be rejected");
    };
    assert_eq!(err_resp.status(), StatusCode::FORBIDDEN);

    // Same-origin with missing CSRF rejected with 403.
    let mut no_csrf_headers = HeaderMap::new();
    no_csrf_headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://ctx.example.com"),
    );
    let Err(err_resp) = check_api_guards(&state, &no_csrf_headers, &fake_session) else {
        anyhow::bail!("missing CSRF token must be rejected");
    };
    assert_eq!(err_resp.status(), StatusCode::FORBIDDEN);

    // Same-origin with valid CSRF accepted.
    let mut ok_headers = HeaderMap::new();
    ok_headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://ctx.example.com"),
    );
    ok_headers.insert(
        HEADER_CSRF_TOKEN,
        HeaderValue::from_static("csrf-secret-token-123"),
    );
    assert!(check_api_guards(&state, &ok_headers, &fake_session).is_ok());

    Ok(())
}

#[tokio::test]
async fn single_shot_upload_timeout_returns_console_json_error_envelope() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    async fn slow_upload_handler() -> Response {
        tokio::time::sleep(Duration::from_secs(5)).await;
        StatusCode::CREATED.into_response()
    }

    async fn fast_upload_handler() -> Response {
        api_json(StatusCode::CREATED, &serde_json::json!({ "ok": true }))
    }

    let app = Router::new()
        .route("/slow", post(slow_upload_handler))
        .route("/fast", post(fast_upload_handler))
        .layer(middleware::from_fn_with_state(
            Duration::from_millis(25),
            single_shot_timeout_middleware,
        ));

    let timeout_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/slow")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(timeout_resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_no_store_headers(timeout_resp.headers());
    assert!(
        timeout_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/json"))
    );

    let body_bytes = to_bytes(timeout_resp.into_body(), 4096).await?;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes)?;
    assert_eq!(json["code"], "request_timeout");
    assert_eq!(json["error"]["code"], "request_timeout");
    assert!(
        json["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "408 JSON envelope must include non-empty error.message"
    );

    let fast_resp = app
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/fast")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(fast_resp.status(), StatusCode::CREATED);

    Ok(())
}

#[tokio::test]
async fn patch_content_item_route_auth_csrf_same_origin_and_body_limit() -> anyhow::Result<()> {
    use axum::Json;
    use axum::body::{Body, to_bytes};
    use axum::extract::rejection::JsonRejection;
    use axum::routing::patch;
    use myctx_core::validated::Username;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    myctx_sources::imap::install_default_crypto_provider();

    let cfg = Arc::new(test_config()?);
    let lazy_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
    let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
    let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);
    let sem = Arc::new(Semaphore::new(4));
    let state = Arc::new(SourcesState {
        config: cfg.clone(),
        pools: pools.clone(),
        oauth,
        sync: None,
        drafts: None,
        blobs,
        transfer_semaphore: sem.clone(),
        multipart: Arc::new(MultipartUploadService::new(cfg.clone(), pools, None, sem)),
    });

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

    // 2. Same-origin + CSRF write guards used by PATCH /api/content/documents/{id}.
    let now = Utc::now();
    let fake_session = WebSessionUser {
        session_id: Uuid::now_v7(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: Username::try_new("alice")?,
        display_name: "Alice".to_string(),
        provider_id: Some("rauthy".to_string()),
        oidc_issuer: "https://id.example.com".to_string(),
        subject: "sub-alice".to_string(),
        csrf_token: "csrf-patch-token-456".to_string(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: now + chrono::Duration::days(7),
        absolute_expires_at: now + chrono::Duration::days(30),
    };

    let mut cross_headers = HeaderMap::new();
    cross_headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.example"),
    );
    cross_headers.insert(
        HEADER_CSRF_TOKEN,
        HeaderValue::from_static("csrf-patch-token-456"),
    );
    let Err(cross_resp) = check_api_guards(&state, &cross_headers, &fake_session) else {
        anyhow::bail!("cross-origin PATCH must be rejected");
    };
    assert_eq!(cross_resp.status(), StatusCode::FORBIDDEN);

    let mut bad_csrf_headers = HeaderMap::new();
    bad_csrf_headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://ctx.example.com"),
    );
    bad_csrf_headers.insert(HEADER_CSRF_TOKEN, HeaderValue::from_static("wrong-token"));
    let Err(csrf_resp) = check_api_guards(&state, &bad_csrf_headers, &fake_session) else {
        anyhow::bail!("wrong CSRF token on PATCH must be rejected");
    };
    assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);

    let mut ok_headers = HeaderMap::new();
    ok_headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://ctx.example.com"),
    );
    ok_headers.insert(
        HEADER_CSRF_TOKEN,
        HeaderValue::from_static("csrf-patch-token-456"),
    );
    assert!(check_api_guards(&state, &ok_headers, &fake_session).is_ok());

    // 3. Verify route-scoped DefaultBodyLimit override inside a 64 KiB outer router
    //    (matching auth_api's exact layering), plus 400 / 413 / 422 responses.
    async fn test_patch_handler(
        axum::extract::Path(raw_id): axum::extract::Path<String>,
        payload: Result<Json<content::UpdateContentDocumentRequest>, JsonRejection>,
    ) -> crate::circles::ApiResult {
        let _id = crate::circles::parse_document_id(&raw_id)?;
        let req = content::parse_patch_json(payload)?;
        let validated = content::validate_update_document_request(&req)
            .map_err(content::unprocessable_entity)?;
        Ok(api_json(
            StatusCode::OK,
            &serde_json::json!({
                "body_len": validated.body.as_deref().map(str::len).unwrap_or(0),
            }),
        ))
    }

    let inner_limit = 128 * 1024;
    let patch_router = Router::new()
        .route(
            "/api/content/documents/{id}",
            patch(test_patch_handler).layer(DefaultBodyLimit::max(inner_limit)),
        )
        .layer(DefaultBodyLimit::max(64 * 1024));

    // 3a. 90 KiB payload (> outer 64 KiB, < inner 128 KiB) succeeds.
    let body_90k = format!(
        r#"{{"expected_version":1,"body":"{}"}}"#,
        "b".repeat(90 * 1024)
    );
    let ok_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_90k))?,
        )
        .await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(ok_resp.into_body(), 4096).await?)?;
    assert_eq!(ok_json["body_len"], 90 * 1024);

    // 3b. 140 KiB payload (> inner 128 KiB limit) returns 413 payload_too_large.
    let body_140k = format!(
        r#"{{"expected_version":1,"body":"{}"}}"#,
        "c".repeat(140 * 1024)
    );
    let big_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_140k))?,
        )
        .await?;
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_no_store_headers(big_resp.headers());
    let big_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(big_resp.into_body(), 4096).await?)?;
    assert_eq!(big_json["code"], "payload_too_large");

    // 3c. Semantic validation failure returns 422 invalid_input.
    let bad_val_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"expected_version":1,"title":"   "}"#))?,
        )
        .await?;
    assert_eq!(bad_val_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_no_store_headers(bad_val_resp.headers());
    let bad_val_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(bad_val_resp.into_body(), 4096).await?)?;
    assert_eq!(bad_val_json["code"], "invalid_input");

    // 3d. Unknown JSON field returns 400 Bad Request.
    let unknown_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"expected_version":1,"title":"Ok","space":"evil"}"#,
                ))?,
        )
        .await?;
    assert_eq!(unknown_resp.status(), StatusCode::BAD_REQUEST);

    // 3e. Malformed UUID in path returns 400 Bad Request.
    let bad_id_resp = patch_router
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri("/api/content/documents/not-a-uuid")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"expected_version":1,"title":"Ok"}"#))?,
        )
        .await?;
    assert_eq!(bad_id_resp.status(), StatusCode::BAD_REQUEST);

    Ok(())
}
