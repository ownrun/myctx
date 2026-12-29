use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::Context as _;
use myctx_types::{
    AuditReason, EmailImportStatus, ImapFolder, ImapTlsMode, PluginName, RecordUuid, Tag,
};

use super::*;
use crate::test_support::test_connections;

/// The settings as the checked JSON has them.
fn saved<T: serde::de::DeserializeOwned>(change: &PluginChange) -> anyhow::Result<T> {
    Ok(serde_json::from_value(change.settings.saved.clone())?)
}

fn new_login(change: PluginChange) -> anyhow::Result<serde_json::Value> {
    let LoginChange::New(login) = change.login else {
        anyhow::bail!("expected a new login");
    };
    Ok(serde_json::from_slice(login.as_json())?)
}

fn sample_payload() -> anyhow::Result<PluginPayload> {
    let mut payload = PluginPayload::new(PluginName::try_new("Alice Private Inbox")?);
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
fn plugin_payload_debug_redacts_password_and_api_token() -> anyhow::Result<()> {
    let mut payload = sample_payload()?;
    payload.api_token = "plx-super-secret-token".to_string();
    let dbg = format!("{payload:?}");
    assert!(!dbg.contains("super-secret-password"));
    assert!(!dbg.contains("plx-super-secret-token"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("Alice Private Inbox"));
    Ok(())
}

#[tokio::test]
async fn parse_plugin_payload_validates_fields_and_password_requirement() -> anyhow::Result<()> {
    let connections = test_connections()?;
    let defaults = PluginDefaults {
        max_initial_messages: 40,
        poll_interval: Duration::from_secs(420),
    };

    // Valid create payload (omitted sync_mode uses supplied default, e.g. SyncMode::Manual)
    let payload = sample_payload()?;
    let parsed = parse_plugin_payload(&connections, &payload, &defaults, true, SyncMode::Manual)?;
    assert_eq!(parsed.name, "Alice Private Inbox");
    let parsed_cfg: MailSettings = saved(&parsed)?;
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
    assert_eq!(
        new_login(parsed)?,
        serde_json::json!({ "username": "alice@gmail.com", "password": "super-secret-password" })
    );

    // Explicit sync_mode overrides default; invalid value is rejected at deserialization
    let mut auto_payload = sample_payload()?;
    auto_payload.sync_mode = Some(SyncMode::Auto);
    let auto_parsed = parse_plugin_payload(
        &connections,
        &auto_payload,
        &defaults,
        true,
        SyncMode::Manual,
    )?;
    assert_eq!(auto_parsed.settings.sync_mode, SyncMode::Auto);

    // What the person leaves out comes from the settings, which also limit the first sync.
    let mut short = sample_payload()?;
    short.max_initial_messages = None;
    short.poll_interval = None;
    let short = parse_plugin_payload(&connections, &short, &defaults, true, SyncMode::Manual)?;
    let short: MailSettings = saved(&short)?;
    assert_eq!(short.max_initial_messages, 40);
    assert_eq!(short.poll_interval_secs, 420);
    let mut greedy = sample_payload()?;
    greedy.max_initial_messages = Some(41);
    let greedy = parse_plugin_payload(&connections, &greedy, &defaults, true, SyncMode::Manual)?;
    let greedy: MailSettings = saved(&greedy)?;
    assert_eq!(greedy.max_initial_messages, 40);

    assert!(
        serde_json::from_value::<PluginPayload>(serde_json::json!({
            "name": "Bad",
            "sync_mode": "realtime"
        }))
        .is_err()
    );

    // Blank password rejected on create (require_secret = true), allowed on edit (require_secret = false)
    let mut blank_pw = sample_payload()?;
    blank_pw.password.clear();
    assert!(
        parse_plugin_payload(&connections, &blank_pw, &defaults, true, SyncMode::Manual).is_err()
    );
    let edit_parsed =
        parse_plugin_payload(&connections, &blank_pw, &defaults, false, SyncMode::Manual)?;
    assert!(matches!(
        edit_parsed.login,
        LoginChange::Keep { account: Some(_) }
    ));

    // Port 0 rejected
    let mut bad_port = sample_payload()?;
    bad_port.port = 0;
    assert!(
        parse_plugin_payload(&connections, &bad_port, &defaults, true, SyncMode::Manual).is_err()
    );

    // Invalid TLS mode rejected at deserialization
    assert!(
        serde_json::from_value::<PluginPayload>(serde_json::json!({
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
    let pl_payload: PluginPayload = serde_json::from_value(pl_json)?;
    let pl_parsed =
        parse_plugin_payload(&connections, &pl_payload, &defaults, true, SyncMode::Manual)?;
    let pl_cfg: PaperlessSettings = saved(&pl_parsed)?;
    assert_eq!(pl_cfg.base_url, "https://paperless.example.com");
    assert_eq!(pl_cfg.default_tags, vec!["paperless", "taxes"]);
    assert_eq!(pl_cfg.include_tags, vec!["important"]);
    assert!(pl_cfg.save_pdf);
    assert_eq!(
        new_login(pl_parsed)?,
        serde_json::json!({ "api_token": "tok-12345" })
    );

    let mut pl_no_tok = pl_payload;
    pl_no_tok.api_token.clear();
    assert!(
        parse_plugin_payload(&connections, &pl_no_tok, &defaults, true, SyncMode::Manual).is_err()
    );
    let pl_edit =
        parse_plugin_payload(&connections, &pl_no_tok, &defaults, false, SyncMode::Manual)?;
    assert!(matches!(pl_edit.login, LoginChange::Keep { account: None }));
    Ok(())
}

#[test]
fn a_search_is_checked_and_kept_out_of_logs() -> anyhow::Result<()> {
    let search = |payload: serde_json::Value| {
        anyhow::Ok(parse_item_search(serde_json::from_value(payload)?)?)
    };
    let empty = search(serde_json::json!({}))?;
    assert!(empty.plugin_id.is_none() && empty.folder.is_none() && empty.query.is_none());
    assert_eq!((empty.limit, empty.refresh), (30, false));
    let full = search(serde_json::json!({
        "kind": "paperless", "query": "  lease ", "cursor": "WyJhIl0", "limit": 500,
        "refresh": true, "from": " Lee ", "since": "2026-12-01", "before": "2026-12-20",
        "status": "dismissed"
    }))?;
    assert_eq!(full.from.as_deref(), Some("Lee"));
    assert_eq!(full.since, Some(jiff::civil::date(2026, 12, 1)));
    assert_eq!(full.before, Some(jiff::civil::date(2026, 12, 20)));
    assert_eq!(full.status, Some(EmailImportStatus::Dismissed));
    assert_eq!(full.kind, Some(PluginKind::Paperless));
    assert_eq!(full.query.as_deref(), Some("lease"));
    assert_eq!(full.cursor.as_deref(), Some("WyJhIl0"));
    assert_eq!((full.limit, full.refresh), (100, true));
    assert_eq!(search(serde_json::json!({ "limit": 0 }))?.limit, 1);

    [
        serde_json::json!({ "query": "x".repeat(201) }),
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
        "Import from a plugin in the console"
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

/// A save replaces all settings, so one that is missing here would go back to its default.
#[tokio::test]
async fn a_save_keeps_every_setting_of_the_plugin() -> anyhow::Result<()> {
    fn names(settings: impl serde::Serialize) -> anyhow::Result<BTreeSet<String>> {
        let settings = serde_json::to_value(settings)?;
        let settings = settings.as_object().context("settings")?;
        Ok(settings.keys().cloned().collect())
    }
    let connections = test_connections()?;
    let defaults = PluginDefaults {
        max_initial_messages: 40,
        poll_interval: Duration::from_secs(420),
    };
    let parse = |payload: &PluginPayload| {
        parse_plugin_payload(&connections, payload, &defaults, true, SyncMode::Manual)
    };
    let mail = parse(&sample_payload()?)?;
    assert_eq!(
        names(saved::<MailSettings>(&mail)?)?,
        names(saved::<myctx_plugin_imap::ImapPluginConfig>(&mail)?)?
    );
    let mut scans = PluginPayload::new(PluginName::try_new("Scans")?);
    scans.kind = Some(PluginKind::Paperless);
    scans.base_url = "https://paperless.example.com".to_string();
    scans.api_token = "token".to_string();
    let scans = parse(&scans)?;
    assert_eq!(
        names(saved::<PaperlessSettings>(&scans)?)?,
        names(saved::<myctx_plugin_paperless::PaperlessPluginConfig>(
            &scans
        )?)?
    );
    Ok(())
}
