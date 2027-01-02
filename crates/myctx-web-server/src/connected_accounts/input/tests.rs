use std::time::Duration;

use anyhow::Context as _;
use myctx_types::{
    AuditReason, ConnectedAccountName, EmailImportStatus, ImapFolder, ImapTlsMode, MailLogin,
    MailPassword, MailSettings, PaperlessLogin, PaperlessSettings, PaperlessToken, RecordUuid,
    SenderRule, SyncMode,
};

use super::*;
use crate::test_support::test_connections;

/// The settings as the checked JSON has them.
fn saved<T: serde::de::DeserializeOwned>(change: &ConnectedAccountChange) -> anyhow::Result<T> {
    Ok(serde_json::from_value(change.settings.saved.clone())?)
}

fn new_login(change: ConnectedAccountChange) -> anyhow::Result<serde_json::Value> {
    let LoginChange::New(login) = change.login else {
        anyhow::bail!("expected a new login");
    };
    Ok(serde_json::from_slice(login.as_json())?)
}

fn mailbox(
    password: &str,
    change: impl FnOnce(&mut MailSettings),
) -> anyhow::Result<ConnectedAccountPayload> {
    let mut settings = MailSettings {
        host: "IMAP.GMAIL.COM".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("receipts")?,
        ],
        default_tags: vec!["Email".to_string(), " ".to_string(), "personal".to_string()],
        sender_rules: vec![SenderRule {
            from_contains: "@School.edu".to_string(),
            subject_contains: Some("trip".to_string()),
            tags: vec!["Kids".to_string()],
        }],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 25,
        poll_interval: Duration::from_secs(600),
        sync_mode: SyncMode::Manual,
    };
    change(&mut settings);
    Ok(ConnectedAccountPayload {
        name: ConnectedAccountName::try_new("Alice Private Inbox")?,
        enabled: true,
        assistant_access: None,
        system: ConnectedAccountForm::Imap {
            settings,
            login: MailLogin {
                username: " alice@gmail.com ".to_string(),
                password: MailPassword::new(password.into()),
            },
        },
    })
}

fn paperless(api_token: &str) -> anyhow::Result<ConnectedAccountPayload> {
    Ok(ConnectedAccountPayload {
        name: ConnectedAccountName::try_new("Home Paperless")?,
        enabled: false,
        assistant_access: None,
        system: ConnectedAccountForm::Paperless {
            settings: PaperlessSettings {
                base_url: "https://paperless.example.com/".to_string(),
                default_tags: vec!["Taxes".to_string()],
                include_tags: vec!["Important".to_string()],
                save_pdf: true,
                sync_mode: SyncMode::Manual,
            },
            login: PaperlessLogin {
                api_token: PaperlessToken::new(api_token.into()),
            },
        },
    })
}

#[tokio::test]
async fn parse_connected_account_payload_validates_fields_and_password_requirement()
-> anyhow::Result<()> {
    let connections = test_connections()?;
    let defaults = ConnectedAccountDefaults {
        max_initial_messages: 40,
        poll_interval: Duration::from_secs(420),
    };
    let parse = |payload: anyhow::Result<ConnectedAccountPayload>, is_new: bool| {
        anyhow::Ok(parse_connected_account_payload(
            &connections,
            payload?,
            &defaults,
            is_new,
        )?)
    };

    let parsed = parse(mailbox(" secret password ", |_| ()), true)?;
    assert_eq!(parsed.name, "Alice Private Inbox");
    assert!(parsed.enabled);
    let mail: MailSettings = saved(&parsed)?;
    assert_eq!(mail.host, "imap.gmail.com");
    assert_eq!(mail.folders, vec!["INBOX", "receipts"]);
    assert_eq!(mail.default_tags, vec!["email", "personal"]);
    assert_eq!(mail.sender_rules[0].from_contains, "@school.edu");
    assert_eq!(mail.sender_rules[0].tags, vec!["kids"]);
    assert_eq!(mail.max_initial_messages, 25);
    assert_eq!(mail.poll_interval, Duration::from_secs(600));
    assert_eq!(parsed.settings.sync_mode, SyncMode::Manual);
    // Spaces may belong to a password.
    assert_eq!(
        new_login(parsed)?,
        serde_json::json!({ "username": "alice@gmail.com", "password": " secret password " })
    );

    let auto = parse(mailbox("pw", |mail| mail.sync_mode = SyncMode::Auto), true)?;
    assert_eq!(auto.settings.sync_mode, SyncMode::Auto);
    // The settings of the server limit the first sync.
    let greedy = parse(mailbox("pw", |mail| mail.max_initial_messages = 41), true)?;
    let greedy: MailSettings = saved(&greedy)?;
    assert_eq!(greedy.max_initial_messages, 40);
    assert!(parse(mailbox("pw", |mail| mail.port = 0), true).is_err());
    let bad_tag = mailbox("pw", |mail| {
        mail.default_tags = vec!["bad\ttag".to_string()]
    });
    assert!(parse(bad_tag, true).is_err());

    // Without a secret, only a connection that exists can be saved. It keeps its login.
    [mailbox("", |_| ()), paperless(" ")]
        .into_iter()
        .for_each(|payload| assert!(parse(payload, true).is_err()));
    let kept = |payload| match parse(payload, false)?.login {
        LoginChange::Keep { username } => Ok(username),
        LoginChange::New(_) => anyhow::bail!("expected the saved login"),
    };
    assert_eq!(
        kept(mailbox("", |_| ()))?.as_deref(),
        Some("alice@gmail.com")
    );
    assert_eq!(kept(paperless(" "))?, None);

    let parsed = parse(paperless(" tok-12345 "), true)?;
    assert!(!parsed.enabled);
    let server: PaperlessSettings = saved(&parsed)?;
    assert_eq!(server.base_url, "https://paperless.example.com");
    assert_eq!(server.default_tags, vec!["paperless", "taxes"]);
    assert_eq!(server.include_tags, vec!["important"]);
    assert!(server.save_pdf);
    assert_eq!(
        new_login(parsed)?,
        serde_json::json!({ "api_token": "tok-12345" })
    );
    Ok(())
}

#[test]
fn a_search_is_checked_and_kept_out_of_logs() -> anyhow::Result<()> {
    let search = |payload: serde_json::Value| {
        anyhow::Ok(parse_item_search(serde_json::from_value(payload)?)?)
    };
    let empty = search(serde_json::json!({}))?;
    assert!(
        empty.connected_account_id.is_none() && empty.folder.is_none() && empty.query.is_none()
    );
    assert_eq!((empty.limit, empty.refresh), (30, false));
    let full = search(serde_json::json!({
        "kind": "paperless", "query": "  lease ", "cursor": "WyJhIl0", "limit": 500,
        "refresh": true, "from": " Lee ", "since": "2026-12-01", "before": "2026-12-20",
        "status": "dismissed"
    }))?;
    assert_eq!(full.from, Some(SearchTerm::try_new("Lee")?));
    assert_eq!(full.since, Some(jiff::civil::date(2026, 12, 1)));
    assert_eq!(full.before, Some(jiff::civil::date(2026, 12, 20)));
    assert_eq!(full.status, Some(EmailImportStatus::Dismissed));
    assert_eq!(full.kind, Some(ConnectorKind::Paperless));
    assert_eq!(full.query, Some(SearchTerm::try_new("lease")?));
    assert_eq!(full.cursor.as_deref(), Some("WyJhIl0"));
    assert_eq!((full.limit, full.refresh), (100, true));
    assert_eq!(search(serde_json::json!({ "limit": 0 }))?.limit, 1);
    let longest = "x".repeat(500);
    search(serde_json::json!({ "query": longest, "from": longest }))?;

    [
        serde_json::json!({ "query": "x".repeat(501) }),
        serde_json::json!({ "from": "x".repeat(501) }),
        serde_json::json!({ "query": "ok\r\nLOGOUT" }),
        serde_json::json!({ "folder": "INBOX\r\nNOOP" }),
        serde_json::json!({ "from": "ok\r\nLOGOUT" }),
        serde_json::json!({ "since": "20.12.2026" }),
        serde_json::json!({ "kind": "dropbox" }),
        serde_json::json!({ "extra": 1 }),
    ]
    .into_iter()
    .for_each(|bad| assert!(search(bad.clone()).is_err(), "{bad}"));

    let secret = "super-secret-tax-id";
    let payload: ItemSearchPayload =
        serde_json::from_value(serde_json::json!({ "query": secret, "from": secret }))?;
    let logged = format!("{payload:?}");
    assert!(logged.contains("[REDACTED]") && !logged.contains("super-secret-tax-id"));
    Ok(())
}

#[test]
fn a_preview_has_a_limit() {
    assert_eq!(preview_limit(None), 20_000);
    assert_eq!(preview_limit(Some(10)), 100);
    assert_eq!(preview_limit(Some(999_999)), 50_000);
}

fn import(mut fields: serde_json::Value) -> anyhow::Result<ImportRequest> {
    fields["items"] = serde_json::json!(["WyJhIl0"]);
    Ok(parse_item_import(serde_json::from_value(fields)?)?)
}

#[test]
fn an_import_is_checked() -> anyhow::Result<()> {
    let minimal = import(serde_json::json!({ "tags": null, "title": " \t " }))?;
    assert_eq!(minimal.items.len(), 1);
    assert!(minimal.options.space.is_none() && minimal.options.title.is_none());
    assert!(minimal.options.tags.is_empty() && minimal.options.link.is_none());
    assert!(minimal.files.is_none() && minimal.only_files.is_none());
    assert_eq!(
        minimal.options.reason.as_str(),
        "Import from a connected account in the console"
    );

    let target = RecordUuid::now_v7();
    let full = import(serde_json::json!({
        "space": "  Family ", "title": "  Flight Confirmation ",
        "tags": [" Travel ", "italy", "travel", "   "],
        "save_files": false, "attachment_indices": [2, 0, 2, 1],
        "link_to_id": target, "link_relation": "Evidence_For", "link_note": "  Ticket PDF ",
        "reason": "  Import flight ticket "
    }))?;
    let options = &full.options;
    assert_eq!(options.space.as_ref().map(|s| s.as_str()), Some("family"));
    assert_eq!(
        options.title.as_ref().map(|s| s.as_str()),
        Some("Flight Confirmation")
    );
    assert_eq!(options.tags, ["italy", "travel"]);
    assert_eq!(options.reason.as_str(), "Import flight ticket");
    assert_eq!(full.files, Some(false));
    assert_eq!(full.only_files, Some(vec![0, 1, 2]));
    let link = options.link.as_ref().context("missing import link")?;
    assert_eq!(link.to_id, target);
    assert_eq!(link.relation.as_str(), "evidence_for");
    assert_eq!(link.note.as_str(), "Ticket PDF");

    let indices = |indices: Vec<usize>| {
        import(serde_json::json!({ "attachment_indices": indices })).map(|req| req.only_files)
    };
    assert_eq!(indices(vec![])?, Some(vec![]));
    assert_eq!(indices((0..64).collect())?.map(|all| all.len()), Some(64));
    assert!(indices(vec![0; 65]).is_err());

    [
        // A note or relation needs something to link to.
        serde_json::json!({ "link_relation": "evidence_for" }),
        serde_json::json!({ "link_to_id": target, "link_relation": "bad-dash" }),
        serde_json::json!({ "space": "bad space!" }),
        serde_json::json!({ "title": "a\nb" }),
        serde_json::json!({ "reason": "r".repeat(AuditReason::MAX_CHARS + 1) }),
        serde_json::json!({ "uid": 7 }),
    ]
    .into_iter()
    .for_each(|bad| assert!(import(bad.clone()).is_err(), "{bad}"));
    Ok(())
}
