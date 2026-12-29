use std::time::Duration;

use anyhow::Context as _;
use axum::http::StatusCode;
use jiff::civil::date;
use myctx_sources::store::{ImapSourceConfig, ImapTlsMode, SourceKind, SyncMode};
use myctx_types::{
    AuditReason, DocumentTitle, ImapFolder, ImapUid, ImapUidValidity, LinkRelation, RecordUuid,
    ShortDescription, SourceName, SpaceName, Tag,
};

use super::*;
use crate::error::HttpError as _;

fn sample_payload() -> anyhow::Result<SourcePayload> {
    let mut payload = SourcePayload::new(SourceName::try_new("Alice Private Inbox")?);
    payload.host = "IMAP.GMAIL.COM".to_string();
    payload.port = 993;
    payload.tls_mode = ImapTlsMode::Implicit;
    payload.username = "alice@gmail.com".to_string();
    payload.password = "super-secret-password".to_string();
    payload.folders = vec![
        ImapFolder::try_new("INBOX")?,
        ImapFolder::try_new("receipts")?,
    ];
    payload.default_tags = vec![Tag::try_new("email")?, Tag::try_new("personal")?];
    payload.sender_rules_text =
        "school-portal.example=school\n@school.edu|trip=kids,trip".to_string();
    payload.max_initial_messages = Some(25);
    payload.poll_interval = Some(Duration::from_secs(600));
    Ok(payload)
}

#[test]
fn source_payload_debug_redacts_password_and_api_token() -> anyhow::Result<()> {
    let mut payload = sample_payload()?;
    payload.api_token = "plx-super-secret-token".to_string();
    let dbg = format!("{payload:?}");
    assert!(!dbg.contains("super-secret-password"));
    assert!(!dbg.contains("plx-super-secret-token"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("Alice Private Inbox"));
    Ok(())
}

#[test]
fn parse_source_payload_validates_fields_and_password_requirement() -> anyhow::Result<()> {
    let defaults = SourceDefaults {
        max_initial_messages: 40,
        poll_interval: Duration::from_secs(420),
    };

    // Valid create payload (omitted sync_mode uses supplied default, e.g. SyncMode::Manual)
    let payload = sample_payload()?;
    let parsed = parse_source_payload(&payload, &defaults, true, SyncMode::Manual)?;
    assert_eq!(parsed.name, "Alice Private Inbox");
    let parsed_cfg = parsed.config.as_imap().context("expected IMAP config")?;
    assert_eq!(parsed_cfg.host, "imap.gmail.com");
    assert_eq!(parsed_cfg.port, 993);
    assert_eq!(parsed_cfg.tls_mode, ImapTlsMode::Implicit);
    assert_eq!(parsed_cfg.folders, vec!["INBOX", "receipts"]);
    assert_eq!(parsed_cfg.sender_rules.len(), 2);
    assert_eq!(parsed_cfg.max_initial_messages, 25);
    assert_eq!(
        parsed_cfg.poll_interval,
        std::time::Duration::from_secs(600)
    );
    assert_eq!(parsed_cfg.sync_mode, SyncMode::Manual);
    assert!(parsed_cfg.save_attachments);
    assert!(!parsed_cfg.only_matching_rules);
    assert!(parsed.enabled);
    let CredentialUpdate::Replace(creds) = parsed.credentials else {
        anyhow::bail!("expected IMAP credentials");
    };
    assert_eq!(creds.username, "alice@gmail.com");
    assert_eq!(creds.password, "super-secret-password");

    // Explicit sync_mode overrides default; invalid value is rejected at deserialization
    let mut auto_payload = sample_payload()?;
    auto_payload.sync_mode = Some(SyncMode::Auto);
    let auto_parsed = parse_source_payload(&auto_payload, &defaults, true, SyncMode::Manual)?;
    assert_eq!(auto_parsed.config.sync_mode(), SyncMode::Auto);

    // What the person leaves out comes from the settings, which also limit the first sync.
    let mut short = sample_payload()?;
    short.max_initial_messages = None;
    short.poll_interval = None;
    let short = parse_source_payload(&short, &defaults, true, SyncMode::Manual)?;
    let short = short.config.as_imap().context("expected IMAP config")?;
    assert_eq!(short.max_initial_messages, 40);
    assert_eq!(short.poll_interval, Duration::from_secs(420));
    let mut greedy = sample_payload()?;
    greedy.max_initial_messages = Some(41);
    let greedy = parse_source_payload(&greedy, &defaults, true, SyncMode::Manual)?;
    let greedy = greedy.config.as_imap().context("expected IMAP config")?;
    assert_eq!(greedy.max_initial_messages, 40);

    assert!(
        serde_json::from_value::<SourcePayload>(serde_json::json!({
            "name": "Bad",
            "sync_mode": "realtime"
        }))
        .is_err()
    );

    // Blank password rejected on create (require_secret = true), allowed on edit (require_secret = false)
    let mut blank_pw = sample_payload()?;
    blank_pw.password.clear();
    assert!(parse_source_payload(&blank_pw, &defaults, true, SyncMode::Manual).is_err());
    let edit_parsed = parse_source_payload(&blank_pw, &defaults, false, SyncMode::Manual)?;
    assert!(matches!(
        edit_parsed.credentials,
        CredentialUpdate::KeepExisting { .. }
    ));

    // Port 0 rejected
    let mut bad_port = sample_payload()?;
    bad_port.port = 0;
    assert!(parse_source_payload(&bad_port, &defaults, true, SyncMode::Manual).is_err());

    // Invalid TLS mode rejected at deserialization
    assert!(
        serde_json::from_value::<SourcePayload>(serde_json::json!({
            "name": "Bad TLS",
            "tls_mode": "plaintext"
        }))
        .is_err()
    );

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
    let pl_parsed = parse_source_payload(&pl_payload, &defaults, true, SyncMode::Manual)?;
    let pl_cfg = pl_parsed
        .config
        .as_paperless()
        .context("expected Paperless config")?;
    assert_eq!(pl_cfg.base_url, "https://paperless.example.com");
    assert_eq!(pl_cfg.default_tags, vec!["paperless", "taxes"]);
    assert_eq!(pl_cfg.include_tags, vec!["important"]);
    assert!(pl_cfg.save_pdf);
    let CredentialUpdate::ReplacePaperless(pl_creds) = pl_parsed.credentials else {
        anyhow::bail!("expected Paperless credentials");
    };
    assert_eq!(pl_creds.api_token, "tok-12345");

    let mut pl_no_tok = pl_payload;
    pl_no_tok.api_token.clear();
    assert!(parse_source_payload(&pl_no_tok, &defaults, true, SyncMode::Manual).is_err());
    let pl_edit = parse_source_payload(&pl_no_tok, &defaults, false, SyncMode::Manual)?;
    assert!(matches!(
        pl_edit.credentials,
        CredentialUpdate::KeepExistingPaperless
    ));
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
) -> anyhow::Result<()> {
    let base = ImapSourceConfig {
        host: "imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![ImapFolder::try_new("INBOX")?],
        default_tags: vec!["email".to_string()],
        sender_rules: vec![],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    let mut next = base.clone();
    next.host = next_host.to_string();
    next.port = next_port;
    next.tls_mode = next_tls;
    next.folders.push(ImapFolder::try_new("Archive")?);
    next.poll_interval = std::time::Duration::from_secs(600);
    assert_eq!(base.endpoint_changed(&next), expected);
    Ok(())
}

#[test]
fn email_search_payload_debug_redacts_query_from_subject() -> anyhow::Result<()> {
    let payload = EmailSearchPayload {
        folder: Some(ImapFolder::try_new("INBOX")?),
        query: Some("secret passport number".to_string()),
        from: Some("private-bank@example.com".to_string()),
        subject: Some("Confidential statement".to_string()),
        since: Some(date(2026, 1, 1)),
        before: Some(date(2026, 12, 31)),
        unseen_only: true,
        limit: Some(10),
    };
    let dbg = format!("{payload:?}");
    assert!(!dbg.contains("secret passport number"));
    assert!(!dbg.contains("private-bank@example.com"));
    assert!(!dbg.contains("Confidential statement"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("INBOX"));
    Ok(())
}

#[test]
fn parse_email_search_payload_validates_clamps_and_rejects_bad_inputs() -> anyhow::Result<()> {
    // Defaults when empty JSON object is sent
    let empty: EmailSearchPayload = serde_json::from_str("{}")?;
    let req = parse_email_search_payload(&empty)?;
    assert_eq!(req.folder, None);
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
    assert_eq!(req_low.folder, Some(ImapFolder::try_new("Receipts")?));
    assert_eq!(req_low.query.as_deref(), Some("airline"));
    assert_eq!(req_low.from.as_deref(), Some("ita@example.com"));
    assert_eq!(req_low.subject.as_deref(), Some("Flight"));
    assert_eq!(req_low.since, Some(date(2026, 5, 1)));
    assert_eq!(req_low.before, Some(date(2026, 6, 1)));
    assert!(req_low.unseen_only);
    assert_eq!(req_low.limit, 1);

    let clamped_high: EmailSearchPayload =
        serde_json::from_str(r#"{"limit":999,"unseen_only":null}"#)?;
    let req_high = parse_email_search_payload(&clamped_high)?;
    assert_eq!(req_high.limit, 50);
    assert!(!req_high.unseen_only);

    // Overlong query / from / subject (> 200 chars) -> 400
    let long_term = "a".repeat(201);
    ["query", "from", "subject"]
        .into_iter()
        .try_for_each(|field| {
            let mut p = EmailSearchPayload::default();
            match field {
                "query" => p.query = Some(long_term.clone()),
                "from" => p.from = Some(long_term.clone()),
                "subject" => p.subject = Some(long_term.clone()),
                _ => anyhow::bail!("unsupported search field {field}"),
            }
            let Err(err) = parse_email_search_payload(&p) else {
                anyhow::bail!("expected 400 for overlong {field}");
            };
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
            anyhow::Ok(())
        })?;

    // Control chars in query/folder -> 400
    let crlf_query = EmailSearchPayload {
        query: Some("ok\r\nLOGOUT".to_string()),
        ..Default::default()
    };
    let Err(err) = parse_email_search_payload(&crlf_query) else {
        anyhow::bail!("expected 400 for CRLF query");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    assert!(serde_json::from_str::<EmailSearchPayload>(r#"{"folder":"INBOX\nEXAMINE"}"#).is_err());

    // Invalid date strings rejected at JSON deserialization; inverted date range -> 400
    ["2026/01/01", "not-a-date", "2026-02-30"]
        .into_iter()
        .try_for_each(|bad_date| {
            let json = format!(r#"{{"since":"{bad_date}"}}"#);
            if serde_json::from_str::<EmailSearchPayload>(&json).is_ok() {
                anyhow::bail!("expected deserialization error for invalid date {bad_date}");
            }
            anyhow::Ok(())
        })?;

    let inverted = EmailSearchPayload {
        since: Some(date(2026, 6, 1)),
        before: Some(date(2026, 6, 1)),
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
            folder: Some(ImapFolder::try_new("INBOX")?),
            query: Some("super-secret-tax-id".to_string()),
            before: Some(date(2026, 12, 10)),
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

    assert!(serde_json::from_str::<EmailFeedPayload>(r#"{"before":"2026-13-40"}"#).is_err());

    assert!(serde_json::from_str::<EmailFeedPayload>(r#"{"folder":"INBOX\r\nNOOP"}"#).is_err());

    assert!(serde_json::from_str::<EmailFeedPayload>(r#"{"extra":1}"#).is_err());
    assert!(
        serde_json::from_str::<EmailTriagePayload>(r#"{"external_key":"k","extra":1}"#).is_err()
    );
    Ok(())
}

#[test]
fn parse_email_preview_payload_validates_and_clamps() -> anyhow::Result<()> {
    let p = EmailPreviewPayload {
        folder: ImapFolder::try_new("  INBOX  ")?,
        uid: ImapUid::try_new(42)?,
        uidvalidity: ImapUidValidity::try_new(9001)?,
        max_body_chars: None,
    };
    let (message, max_chars) = parse_email_preview_payload(&p)?;
    assert_eq!(message.folder.as_str(), "INBOX");
    assert_eq!(message.uid.get(), 42);
    assert_eq!(message.uidvalidity.get(), 9001);
    assert_eq!(max_chars, 20_000);

    // Clamps below 100 and above 50_000
    let low = EmailPreviewPayload {
        folder: ImapFolder::try_new("INBOX")?,
        uid: ImapUid::try_new(1)?,
        uidvalidity: ImapUidValidity::try_new(1)?,
        max_body_chars: Some(10),
    };
    assert_eq!(parse_email_preview_payload(&low)?.1, 100);

    let high = EmailPreviewPayload {
        folder: ImapFolder::try_new("INBOX")?,
        uid: ImapUid::try_new(1)?,
        uidvalidity: ImapUidValidity::try_new(1)?,
        max_body_chars: Some(999_999),
    };
    assert_eq!(parse_email_preview_payload(&high)?.1, 50_000);

    // Empty folder, uid == 0, and uidvalidity == 0 are rejected at JSON deserialization (HTTP 400)
    assert!(
        serde_json::from_str::<EmailPreviewPayload>(r#"{"folder":"   ","uid":1,"uidvalidity":1}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<EmailPreviewPayload>(
            r#"{"folder":"INBOX","uid":0,"uidvalidity":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EmailPreviewPayload>(
            r#"{"folder":"INBOX","uid":1,"uidvalidity":0}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn parse_email_import_payload_validates_defaults_tags_and_links() -> anyhow::Result<()> {
    let source_id = SourceUuid::now_v7();
    let target_id = RecordUuid::now_v7();

    let minimal: EmailImportPayload =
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
    let blank_title: EmailImportPayload =
        serde_json::from_str(r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"title":" \t "}"#)?;
    assert!(
        parse_email_import_payload(source_id, &blank_title)?
            .options
            .title
            .is_none()
    );
    assert!(
        serde_json::from_str::<EmailImportPayload>(
            r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"title":"a\nb"}"#
        )
        .is_err()
    );
    assert_eq!(
        req.options.reason.as_str(),
        "Selective email import via web console"
    );

    // Full payload with tag normalization, selective attachment_indices dedup, & link
    let full = EmailImportPayload {
        folder: ImapFolder::try_new("Receipts")?,
        uid: ImapUid::try_new(8)?,
        uidvalidity: ImapUidValidity::try_new(456)?,
        space: Some(SpaceName::try_new("  Family ")?),
        prefix: None,
        title: Some(DocumentTitle::try_new("  Flight Confirmation ")?),
        tags: vec![
            " Travel ".to_string(),
            "italy".to_string(),
            "travel".to_string(),
            "   ".to_string(),
        ],
        save_attachments: Some(false),
        attachment_indices: Some(vec![2, 0, 2, 1]),
        link_to_id: Some(target_id),
        link_relation: Some(LinkRelation::try_new("Evidence_For")?),
        link_note: Some(ShortDescription::try_new("  Ticket PDF ")?),
        reason: Some(AuditReason::try_new("  Import flight ticket ")?),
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
        folder: ImapFolder::try_new("INBOX")?,
        uid: ImapUid::try_new(1)?,
        uidvalidity: ImapUidValidity::try_new(1)?,
        space: None,
        prefix: None,
        title: None,
        tags: vec![],
        save_attachments: None,
        attachment_indices: None,
        link_to_id: None,
        link_relation: Some(LinkRelation::try_new("evidence_for")?),
        link_note: None,
        reason: None,
    };
    let Err(err) = parse_email_import_payload(source_id, &orphan_link) else {
        anyhow::bail!("expected 400 for orphan link_relation");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // Invalid space, invalid link_relation, overlong reason, and zero uid/uidvalidity are rejected at JSON deserialization (HTTP 400)
    assert!(
        serde_json::from_str::<EmailImportPayload>(
            r#"{"folder":"INBOX","uid":1,"uidvalidity":1,"space":"bad space!"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<EmailImportPayload>(serde_json::json!({
            "folder": "INBOX",
            "uid": 1,
            "uidvalidity": 1,
            "link_to_id": target_id,
            "link_relation": "bad-dash"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_str::<EmailImportPayload>(r#"{"folder":"INBOX","uid":0,"uidvalidity":1}"#)
            .is_err()
    );
    assert!(
        serde_json::from_value::<EmailImportPayload>(serde_json::json!({
            "folder": "INBOX",
            "uid": 1,
            "uidvalidity": 1,
            "reason": "r".repeat(AuditReason::MAX_CHARS + 1)
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn parse_email_import_payload_validates_attachment_indices_and_limit() -> anyhow::Result<()> {
    let source_id = SourceUuid::now_v7();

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
        folder: ImapFolder::try_new("INBOX")?,
        uid: ImapUid::try_new(1)?,
        uidvalidity: ImapUidValidity::try_new(1)?,
        space: None,
        prefix: None,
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
        folder: ImapFolder::try_new("INBOX")?,
        uid: ImapUid::try_new(1)?,
        uidvalidity: ImapUidValidity::try_new(1)?,
        space: None,
        prefix: None,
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

#[test]
fn paperless_feed_kind_and_import_payload_validation() -> anyhow::Result<()> {
    let src_id = SourceUuid::now_v7();
    let target_id = RecordUuid::now_v7();
    // Feed payload accepts optional `kind` ("imap", "paperless", omitted) and rejects unknown kinds
    let pl_feed: EmailFeedPayload = serde_json::from_str(r#"{"kind":"paperless","limit":15}"#)?;
    let req = parse_email_feed_payload(&pl_feed)?;
    assert_eq!(req.kind, Some(SourceKind::Paperless));
    assert_eq!(req.limit, 15);

    assert!(serde_json::from_str::<EmailFeedPayload>(r#"{"kind":"dropbox"}"#).is_err());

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
    assert_eq!(parsed.doc_id.get(), 418);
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

    assert!(serde_json::from_str::<PaperlessImportPayload>(r#"{"doc_id":0}"#).is_err());

    Ok(())
}

#[test]
fn parse_email_thread_import_payload_validates_bounds_dedup_and_fields() -> anyhow::Result<()> {
    let source_id = SourceUuid::now_v7();
    let target_id = RecordUuid::now_v7();

    // 0 messages rejected with 400
    let empty: EmailThreadImportPayload = serde_json::from_str(r#"{"messages":[]}"#)?;
    let Err(err) = parse_email_thread_import_payload(source_id, &empty) else {
        anyhow::bail!("expected 400 for empty messages");
    };
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // > 25 messages rejected with 400
    let inbox = ImapFolder::try_new("INBOX")?;
    let over = EmailThreadImportPayload {
        messages: (1..=26)
            .map(|uid| {
                Ok(ThreadMessageInput {
                    folder: inbox.clone(),
                    uid: ImapUid::try_new(uid)?,
                    uidvalidity: ImapUidValidity::try_new(9001)?,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?,
        space: None,
        prefix: None,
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
