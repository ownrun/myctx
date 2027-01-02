use myctx_types::{ImapTlsMode, SyncMode};

use super::*;

#[test]
fn checked_settings_have_one_form() -> anyhow::Result<()> {
    let rule = |from: &str, subject: Option<&str>, tags: &[&str]| SenderRule {
        from_contains: from.to_string(),
        subject_contains: subject.map(str::to_string),
        tags: tags.iter().map(|tag| (*tag).to_string()).collect(),
    };
    let mut cfg = MailSettings {
        host: "IMAP.GMAIL.COM".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![
            ImapFolder::try_new(" INBOX ")?,
            ImapFolder::try_new("INBOX")?,
        ],
        default_tags: vec!["Personal".to_string()],
        sender_rules: vec![
            rule(" School-Portal.example ", Some(" "), &["School", "kids"]),
            rule("", None, &["ignored"]),
        ],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 999,
        poll_interval: std::time::Duration::from_secs(10),
        sync_mode: SyncMode::Auto,
    };
    validate_and_normalize(&mut cfg)?;
    assert_eq!(cfg.host, "imap.gmail.com");
    assert_eq!(cfg.folders, vec![ImapFolder::try_new("INBOX")?]);
    assert_eq!(cfg.default_tags, vec!["email", "personal"]);
    assert_eq!(cfg.max_initial_messages, 500);
    assert_eq!(cfg.poll_interval, std::time::Duration::from_secs(60));
    assert_eq!(
        cfg.sender_rules,
        [rule("school-portal.example", None, &["kids", "school"])]
    );
    Ok(())
}

#[test]
fn config_rejects_bad_host_and_empty_matching_rules() {
    let mut bad_host = MailSettings {
        host: "https://imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![],
        default_tags: vec![],
        sender_rules: vec![],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    assert!(validate_and_normalize(&mut bad_host).is_err());
    bad_host.host = "[mail.example]".to_string();
    assert!(validate_and_normalize(&mut bad_host).is_err());
    // An IPv6 address is saved as it was entered.
    bad_host.host = "[FD00::1]".to_string();
    assert!(validate_and_normalize(&mut bad_host).is_ok());
    assert_eq!(bad_host.host, "[fd00::1]");

    let mut bad_only = MailSettings {
        host: "imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![],
        default_tags: vec![],
        sender_rules: vec![],
        only_matching_rules: true,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    assert!(validate_and_normalize(&mut bad_only).is_err());
}

#[test]
fn config_deduplicates_inbox_case_insensitively_enforces_max_tags_and_folds_unicode()
-> anyhow::Result<()> {
    // 1. INBOX dedup + Cyrillic Unicode lowercasing
    let mut cfg = MailSettings {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![
            ImapFolder::try_new("inbox")?,
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("InBoX")?,
            ImapFolder::try_new("Archive")?,
            ImapFolder::try_new("archive")?,
            ImapFolder::try_new("Tax, receipts")?,
            ImapFolder::try_new("Archive")?,
        ],
        default_tags: vec!["Школа".to_string(), "школа".to_string()],
        sender_rules: vec![SenderRule {
            from_contains: "Отправитель".to_string(),
            subject_contains: Some("Расписание".to_string()),
            tags: vec!["Учёба".to_string()],
        }],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    validate_and_normalize(&mut cfg)?;
    assert_eq!(
        cfg.folders,
        vec![
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("Archive")?,
            ImapFolder::try_new("archive")?,
            ImapFolder::try_new("Tax, receipts")?,
        ]
    );
    assert_eq!(cfg.default_tags, vec!["email", "школа"]);
    assert_eq!(cfg.sender_rules[0].from_contains, "отправитель");
    assert_eq!(
        cfg.sender_rules[0].subject_contains.as_deref(),
        Some("расписание")
    );
    assert_eq!(cfg.sender_rules[0].tags, vec!["учёба"]);

    // 2. MAX_TAGS enforced AFTER ensuring "email" is included:
    //    20 distinct non-"email" tags + "email" = 21 -> rejected!
    let mut too_many = cfg.clone();
    too_many.default_tags = (0..MAX_TAGS).map(|i| format!("tag{i}")).collect();
    assert!(validate_and_normalize(&mut too_many).is_err());

    //    19 distinct non-"email" tags + "email" = 20 -> accepted!
    let mut exact_max = cfg;
    exact_max.default_tags = (0..(MAX_TAGS - 1)).map(|i| format!("tag{i}")).collect();
    validate_and_normalize(&mut exact_max)?;
    assert_eq!(exact_max.default_tags.len(), MAX_TAGS);
    assert!(exact_max.default_tags.contains(&"email".to_string()));
    Ok(())
}

#[test]
fn sync_mode_defaults_to_auto_and_roundtrips_manual_json() -> anyhow::Result<()> {
    // Legacy persisted JSON without `sync_mode` deserializes cleanly as `Auto`
    let legacy: MailSettings = serde_json::from_value(serde_json::json!({
        "host": "imap.gmail.com"
    }))?;
    assert_eq!(legacy.sync_mode, SyncMode::Auto);

    // Explicit `manual` round-trips cleanly
    let manual_json = serde_json::json!({
        "host": "mail.example.net",
        "sync_mode": "manual"
    });
    let manual: MailSettings = serde_json::from_value(manual_json)?;
    assert_eq!(manual.sync_mode, SyncMode::Manual);
    assert_eq!(
        serde_json::to_value(&manual)?["sync_mode"],
        serde_json::json!("manual")
    );

    assert_eq!("manual".parse::<SyncMode>()?, SyncMode::Manual);
    assert_eq!("AUTO".parse::<SyncMode>()?, SyncMode::Auto);
    assert!("hourly".parse::<SyncMode>().is_err());
    Ok(())
}

/// A saved login only opens for the server that it was saved for.
#[test]
fn only_the_server_changes_the_endpoint() -> anyhow::Result<()> {
    let base = serde_json::json!({ "host": "imap.gmail.com", "folders": ["INBOX"] });
    let endpoint = |changes: serde_json::Value| -> anyhow::Result<String> {
        let mut settings = base.clone();
        let fields = settings.as_object_mut().context("not an object")?;
        fields.extend(changes.as_object().context("not an object")?.clone());
        let mut config: MailSettings = serde_json::from_value(settings)?;
        validate_and_normalize(&mut config)?;
        Ok(settings_of(&config)?.endpoint.to_string())
    };
    let same = endpoint(serde_json::json!({}))?;
    assert_eq!(same, "imap:imap.gmail.com:993:implicit");
    let others = serde_json::json!({ "folders": ["INBOX", "Archive"], "poll_interval_secs": 600 });
    assert_eq!(endpoint(others)?, same);
    [
        serde_json::json!({ "host": "evil.example" }),
        serde_json::json!({ "port": 1993 }),
        serde_json::json!({ "tls_mode": "starttls" }),
    ]
    .into_iter()
    .try_for_each(|changes| {
        assert_ne!(endpoint(changes)?, same);
        Ok(())
    })
}

/// The migration to `ingest.sync_places` wrote this JSON.
#[test]
fn a_place_from_the_migration_can_be_read() -> anyhow::Result<()> {
    let migrated = serde_json::json!({ "last_uid": 12, "uidvalidity": 4294967295_u32 });
    let cursor: ImapCursor = serde_json::from_value(migrated.clone())?;
    assert_eq!(cursor.last_uid.map(ImapUid::get), Some(12));
    assert_eq!(cursor.uidvalidity.map(ImapUidValidity::get), Some(u32::MAX));
    assert_eq!(serde_json::to_value(cursor)?, migrated);
    Ok(())
}
