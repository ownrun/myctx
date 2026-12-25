use myctx_wire::sources::{ImapTlsModeWire, SourceDraftView};
use uuid::Uuid;

use super::*;

fn sample_source(id: SourceUuid, kind: SourceKindWire) -> SourceView {
    SourceView {
        id,
        kind,
        name: "Existing".to_string(),
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsModeWire::Implicit,
        username: "alice@example.com".to_string(),
        folders: vec!["INBOX".to_string()],
        default_tags: vec!["email".to_string()],
        sender_rules_text: String::new(),
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncModeWire::Manual,
        base_url: (kind == SourceKindWire::Paperless)
            .then(|| "https://paperless.example.com".to_string()),
        include_tags: (kind == SourceKindWire::Paperless).then(Vec::new),
        save_pdf: (kind == SourceKindWire::Paperless).then_some(false),
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
    }
}

#[test]
fn csv_presets_rules_and_url_helpers_work_cleanly() {
    assert_eq!(
        parse_csv_list(" Tax, medical, tax ,  ", true),
        vec!["tax".to_string(), "medical".to_string()]
    );
    assert_eq!(
        parse_csv_list("INBOX, Archive, inbox", false),
        vec!["INBOX".to_string(), "Archive".to_string()]
    );

    assert_eq!(
        detect_preset_from_email("alice@gmail.com"),
        Some(ImapPreset::Gmail)
    );
    assert_eq!(
        detect_preset_from_email("bob@fastmail.fm"),
        Some(ImapPreset::Fastmail)
    );
    assert_eq!(
        detect_preset_from_email("lee@icloud.com"),
        Some(ImapPreset::Icloud)
    );
    assert_eq!(detect_preset_from_email("harvey@example.com"), None);

    assert_eq!(
        suggest_name_from_email("harvey@example.com", ImapPreset::Custom),
        "Example Mail"
    );
    assert_eq!(
        detect_preset_from_host("IMAP.FASTMAIL.COM"),
        ImapPreset::Fastmail
    );

    // Round-trip server rule formats including matcher-only and subject-only lines.
    let rules_text = "# comment\n\
        billing@example.com=finance,receipts\n\
        clinic@example.com|Lab=medical\n\
        alerts@example.com\n\
        |Invoice\n\
        bank@example.com|Statement";
    let rows = parse_rules_text_to_rows(rules_text);
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[2].from, "alerts@example.com");
    assert_eq!(rows[2].tags, "");
    assert_eq!(rows[3].from, "");
    assert_eq!(rows[3].subject, "Invoice");
    assert_eq!(
        serialize_rule_rows(&rows),
        "billing@example.com=finance,receipts\n\
         clinic@example.com|Lab=medical\n\
         alerts@example.com\n\
         |Invoice\n\
         bank@example.com|Statement"
    );

    assert_eq!(
        validate_paperless_url("https://paperless.example.com///"),
        Ok("https://paperless.example.com".to_string())
    );
    assert_eq!(
        validate_paperless_url("ftp://paperless.example.com"),
        Err(SourceFormError::InvalidBaseUrlScheme)
    );
    assert_eq!(
        validate_paperless_url("https://user:pass@paperless.example.com"),
        Err(SourceFormError::InvalidBaseUrlHostOrCredentials)
    );
    assert_eq!(
        validate_paperless_url("not a url"),
        Err(SourceFormError::InvalidBaseUrlSyntax)
    );

    assert_eq!(
        noisy_selected_folders("INBOX, Junk Mail, Work, Trash"),
        vec!["Junk Mail".to_string(), "Trash".to_string()]
    );
}

#[test]
fn draft_binding_enforces_target_isolation_and_missing_source_errors() -> anyhow::Result<()> {
    let existing_id = SourceUuid::from_non_nil(Uuid::from_u128(10))?;
    let missing_id = SourceUuid::from_non_nil(Uuid::from_u128(99))?;
    let sources = vec![sample_source(existing_id, SourceKindWire::Imap)];

    // Creation draft binds to New.
    let create_draft = SourceDraftView {
        kind: Some(SourceKindWire::Paperless),
        ..SourceDraftView::default()
    };
    let b = bind_source_draft(create_draft, &sources)?;
    assert_eq!(b.target, SourceRouteTarget::New);
    assert_eq!(b.kind, SourceKindWire::Paperless);

    // Edit draft for missing source must fail instead of falling back to creation.
    let missing_draft = SourceDraftView {
        source_id: Some(missing_id),
        ..SourceDraftView::default()
    };
    assert_eq!(
        bind_source_draft(missing_draft, &sources),
        Err(SourceFormError::DraftSourceNotFound(missing_id))
    );

    // Edit draft with mismatched connector kind fails closed.
    let mismatch_draft = SourceDraftView {
        source_id: Some(existing_id),
        kind: Some(SourceKindWire::Paperless),
        ..SourceDraftView::default()
    };
    assert_eq!(
        bind_source_draft(mismatch_draft, &sources),
        Err(SourceFormError::DraftKindMismatch {
            expected: SourceKindWire::Paperless,
            actual: SourceKindWire::Imap,
        })
    );
    Ok(())
}

#[test]
fn imap_and_paperless_payload_builders_enforce_rules_and_redact_debug() -> anyhow::Result<()> {
    let valid_imap = ImapFormInput {
        is_edit: false,
        connection_changed: false,
        preset: ImapPreset::Gmail,
        name: String::new(),
        host: "imap.gmail.com".to_string(),
        port_raw: "993".to_string(),
        tls_mode: ImapTlsModeWire::Implicit,
        username: "alice@gmail.com".to_string(),
        password: "super-secret-app-password".to_string(),
        folders_csv: String::new(),
        default_tags_csv: "Email, Work".to_string(),
        rules: vec![
            RuleRow {
                id: 1,
                from: "bank@example.com".to_string(),
                subject: "Statement".to_string(),
                tags: "Finance".to_string(),
            },
            RuleRow {
                id: 2,
                from: "alerts@example.com".to_string(),
                subject: String::new(),
                tags: String::new(),
            },
        ],
        only_matching_rules: true,
        save_attachments: true,
        max_initial_raw: "50".to_string(),
        poll_interval_raw: "300".to_string(),
        sync_mode: SyncModeWire::Manual,
        enabled: true,
    };
    let imap_dbg = format!("{valid_imap:?}");
    assert!(!imap_dbg.contains("super-secret-app-password"));
    assert!(imap_dbg.contains("[REDACTED]"));

    let p = build_imap_payload(&valid_imap)?;
    assert_eq!(p.name, "Personal Gmail");
    assert_eq!(p.folders, vec!["INBOX".to_string()]);
    assert_eq!(
        p.default_tags,
        vec!["email".to_string(), "work".to_string()]
    );
    assert_eq!(
        p.sender_rules_text,
        "bank@example.com|Statement=finance\nalerts@example.com"
    );

    // Tag-only rule without matcher is rejected.
    let mut tag_only = valid_imap.clone();
    tag_only.rules.push(RuleRow {
        id: 3,
        from: String::new(),
        subject: String::new(),
        tags: "orphan".to_string(),
    });
    assert_eq!(
        build_imap_payload(&tag_only).err(),
        Some(SourceFormError::RuleMissingMatcher)
    );

    let mut missing_pw = valid_imap;
    missing_pw.password = String::new();
    assert_eq!(
        build_imap_payload(&missing_pw).err(),
        Some(SourceFormError::MissingPasswordForCreate)
    );

    // Edit without connection change permits blank password.
    let mut edit_keep_pw = missing_pw;
    edit_keep_pw.is_edit = true;
    assert!(build_imap_payload(&edit_keep_pw).is_ok());

    // Edit WITH connection change requires password.
    let mut edit_host_changed = edit_keep_pw;
    edit_host_changed.connection_changed = true;
    assert_eq!(
        build_imap_payload(&edit_host_changed).err(),
        Some(SourceFormError::MissingPasswordForConnectionChange)
    );

    let valid_pl = PaperlessFormInput {
        is_edit: false,
        existing_base_url: None,
        name: "Home Paperless".to_string(),
        base_url: "https://paperless.example.com/".to_string(),
        api_token: "super-secret-pl-token".to_string(),
        default_tags_csv: "Paperless".to_string(),
        include_tags_csv: "Tax, Medical".to_string(),
        save_pdf: true,
        enabled: true,
    };
    let pl_dbg = format!("{valid_pl:?}");
    assert!(!pl_dbg.contains("super-secret-pl-token"));
    assert!(pl_dbg.contains("[REDACTED]"));

    let p = build_paperless_payload(&valid_pl)?;
    assert_eq!(p.kind, Some(myctx_wire::sources::SourceKindWire::Paperless));
    assert_eq!(p.base_url, "https://paperless.example.com");
    assert_eq!(
        p.include_tags,
        vec!["tax".to_string(), "medical".to_string()]
    );
    assert!(p.save_pdf);

    // Paperless edit with URL change requires re-entering API token.
    let pl_url_changed = PaperlessFormInput {
        is_edit: true,
        existing_base_url: Some("https://old.example.com".to_string()),
        api_token: String::new(),
        ..valid_pl
    };
    assert_eq!(
        build_paperless_payload(&pl_url_changed).err(),
        Some(SourceFormError::MissingApiTokenForUrlChange)
    );
    Ok(())
}

#[test]
fn formats_paperless_and_imap_source_subtitles() -> anyhow::Result<()> {
    let id = SourceUuid::from_non_nil(Uuid::from_u128(1))?;

    // Paperless variants: PDF copy, reference only with port, empty/invalid base URL, paused, synced.
    let mut pl = sample_source(id, SourceKindWire::Paperless);
    pl.save_pdf = Some(true);
    assert_eq!(
        format_source_subtitle(&pl),
        "paperless.example.com \u{00B7} PDF copy"
    );

    pl.save_pdf = Some(false);
    pl.base_url = Some("https://paperless.example.com:8443/api".to_string());
    assert_eq!(
        format_source_subtitle(&pl),
        "paperless.example.com:8443 \u{00B7} Reference only"
    );

    pl.base_url = Some("   ".to_string());
    assert_eq!(
        format_source_subtitle(&pl),
        "Paperless-ngx \u{00B7} Reference only"
    );

    pl.base_url = Some("paperless.local".to_string());
    assert_eq!(
        format_source_subtitle(&pl),
        "paperless.local \u{00B7} Reference only"
    );

    pl.base_url = Some("https://paperless.example.com".to_string());
    pl.last_sync_at = Some("2026-01-05T10:05:00Z".parse()?);
    assert_eq!(
        format_source_subtitle(&pl),
        "paperless.example.com \u{00B7} Synced Jan 5, 2026"
    );

    pl.enabled = false;
    assert_eq!(
        format_source_subtitle(&pl),
        "paperless.example.com \u{00B7} Paused"
    );

    // IMAP variants: manual triage, 1/2/3+ folders, auto-import pending/synced, paused without user/folders.
    let mut imap = sample_source(id, SourceKindWire::Imap);
    assert_eq!(
        format_source_subtitle(&imap),
        "alice@example.com \u{00B7} INBOX \u{00B7} Triage in Feed"
    );

    imap.folders = vec!["INBOX".to_string(), "Receipts".to_string()];
    assert_eq!(
        format_source_subtitle(&imap),
        "alice@example.com \u{00B7} INBOX, Receipts \u{00B7} Triage in Feed"
    );

    imap.folders = vec![
        "INBOX".to_string(),
        "Receipts".to_string(),
        "Taxes".to_string(),
        "Medical".to_string(),
    ];
    assert_eq!(
        format_source_subtitle(&imap),
        "alice@example.com \u{00B7} INBOX, Receipts +2 \u{00B7} Triage in Feed"
    );

    imap.folders = vec!["INBOX".to_string()];
    imap.sync_mode = SyncModeWire::Auto;
    assert_eq!(
        format_source_subtitle(&imap),
        "alice@example.com \u{00B7} INBOX \u{00B7} Auto-import pending"
    );

    imap.last_sync_at = Some("2026-01-05T10:05:00Z".parse()?);
    assert_eq!(
        format_source_subtitle(&imap),
        "alice@example.com \u{00B7} INBOX \u{00B7} Synced Jan 5, 2026"
    );

    imap.username = String::new();
    imap.folders.clear();
    imap.enabled = false;
    assert_eq!(format_source_subtitle(&imap), "Paused");
    Ok(())
}
