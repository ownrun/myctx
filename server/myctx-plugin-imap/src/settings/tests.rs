use super::*;

#[test]
fn parse_and_format_sender_rules_roundtrip() -> anyhow::Result<()> {
    let input = "\
# School newsletters
school-portal.example=school,kids
@school.edu|field trip=school,trip
teacher@school.edu
";
    let rules = parse_sender_rules_lines(input);
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].from_contains, "school-portal.example");
    assert_eq!(rules[0].subject_contains, None);
    assert_eq!(rules[0].tags, vec!["school", "kids"]);
    assert_eq!(rules[1].from_contains, "@school.edu");
    assert_eq!(rules[1].subject_contains.as_deref(), Some("field trip"));
    assert_eq!(rules[1].tags, vec!["school", "trip"]);
    assert_eq!(rules[2].from_contains, "teacher@school.edu");
    assert!(rules[2].tags.is_empty());

    let mut cfg = ImapSourceConfig {
        host: "IMAP.GMAIL.COM".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![
            ImapFolder::try_new(" INBOX ")?,
            ImapFolder::try_new("INBOX")?,
        ],
        default_tags: vec!["Personal".to_string()],
        sender_rules: rules,
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 999,
        poll_interval: std::time::Duration::from_secs(10),
        sync_mode: SyncMode::Auto,
    };
    cfg.validate_and_normalize(100)?;
    assert_eq!(cfg.host, "imap.gmail.com");
    assert_eq!(cfg.folders, vec![ImapFolder::try_new("INBOX")?]);
    assert_eq!(cfg.default_tags, vec!["email", "personal"]);
    assert_eq!(cfg.max_initial_messages, 100);
    assert_eq!(cfg.poll_interval, std::time::Duration::from_secs(60));
    assert!(
        cfg.format_rules_lines()
            .contains("school-portal.example=kids,school")
    );
    Ok(())
}

#[test]
fn config_rejects_bad_host_and_empty_matching_rules() {
    let mut bad_host = ImapSourceConfig {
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
    assert!(bad_host.validate_and_normalize(50).is_err());

    let mut bad_only = ImapSourceConfig {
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
    assert!(bad_only.validate_and_normalize(50).is_err());
}

#[test]
fn config_deduplicates_inbox_case_insensitively_enforces_max_tags_and_folds_unicode()
-> anyhow::Result<()> {
    // 1. INBOX dedup + Cyrillic Unicode lowercasing
    let mut cfg = ImapSourceConfig {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![
            ImapFolder::try_new("inbox")?,
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("InBoX")?,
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
    cfg.validate_and_normalize(50)?;
    assert_eq!(
        cfg.folders,
        vec![
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("Archive")?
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
    assert!(too_many.validate_and_normalize(50).is_err());

    //    19 distinct non-"email" tags + "email" = 20 -> accepted!
    let mut exact_max = cfg;
    exact_max.default_tags = (0..(MAX_TAGS - 1)).map(|i| format!("tag{i}")).collect();
    exact_max.validate_and_normalize(50)?;
    assert_eq!(exact_max.default_tags.len(), MAX_TAGS);
    assert!(exact_max.default_tags.contains(&"email".to_string()));
    Ok(())
}

#[test]
fn sync_mode_defaults_to_auto_and_roundtrips_manual_json() -> anyhow::Result<()> {
    // Legacy persisted JSON without `sync_mode` deserializes cleanly as `Auto`
    let legacy: ImapSourceConfig = serde_json::from_value(serde_json::json!({
        "host": "imap.gmail.com"
    }))?;
    assert_eq!(legacy.sync_mode, SyncMode::Auto);

    // Explicit `manual` round-trips cleanly
    let manual_json = serde_json::json!({
        "host": "mail.example.net",
        "sync_mode": "manual"
    });
    let manual: ImapSourceConfig = serde_json::from_value(manual_json)?;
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
