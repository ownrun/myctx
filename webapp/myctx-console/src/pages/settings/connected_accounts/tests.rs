use std::time::Duration;

use myctx_console_api::connected_accounts::{
    ConnectedAccountDraftView, ConnectedAccountForm, ImapTlsModeWire, SyncModeWire,
};
use myctx_types::{ImapFolder, MailSettings, PaperlessSettings, SenderRule};
use uuid::Uuid;

use super::*;

fn subtitle(src: &ConnectedAccountView) -> String {
    (system(src.kind()).subtitle)(src)
}

fn connected(id: ConnectedAccountUuid, settings: ConnectorSettings) -> ConnectedAccountView {
    ConnectedAccountView {
        id,
        name: "Existing".to_string(),
        username: "alice@example.com".to_string(),
        settings,
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
        assistant_access: AccountAccess::Allow,
        changes_explained: true,
        assistants: Vec::new(),
    }
}

fn mailbox(folders: &[&str], sync_mode: SyncModeWire) -> anyhow::Result<ConnectorSettings> {
    Ok(ConnectorSettings::Imap(MailSettings {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsModeWire::Implicit,
        folders: folders
            .iter()
            .map(|folder| ImapFolder::try_new(*folder))
            .collect::<Result<_, _>>()?,
        default_tags: vec!["email".to_string()],
        sender_rules: Vec::new(),
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: Duration::from_secs(300),
        sync_mode,
    }))
}

fn paperless(base_url: &str, save_pdf: bool) -> ConnectorSettings {
    ConnectorSettings::Paperless(PaperlessSettings {
        base_url: base_url.to_string(),
        default_tags: Vec::new(),
        include_tags: Vec::new(),
        save_pdf,
        sync_mode: SyncModeWire::Manual,
    })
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

    assert_eq!(
        validate_paperless_url("https://paperless.example.com///"),
        Ok("https://paperless.example.com".to_string())
    );
    assert_eq!(
        validate_paperless_url("ftp://paperless.example.com"),
        Err(ConnectedAccountFormError::InvalidBaseUrlScheme)
    );
    assert_eq!(
        validate_paperless_url("https://user:pass@paperless.example.com"),
        Err(ConnectedAccountFormError::InvalidBaseUrlHostOrCredentials)
    );
    assert_eq!(
        validate_paperless_url("not a url"),
        Err(ConnectedAccountFormError::InvalidBaseUrlSyntax)
    );

    assert_eq!(
        noisy_selected_folders("INBOX, Junk Mail, Work, Trash"),
        vec!["Junk Mail".to_string(), "Trash".to_string()]
    );
}

#[test]
fn rules_become_rows_and_back() {
    let rule = |from: &str, subject: Option<&str>, tags: &[&str]| SenderRule {
        from_contains: from.to_string(),
        subject_contains: subject.map(str::to_string),
        tags: tags.iter().map(ToString::to_string).collect(),
    };
    let rules = [
        rule("billing@example.com", None, &["finance", "receipts"]),
        rule("clinic@example.com", Some("Lab"), &["medical"]),
        rule("alerts@example.com", None, &[]),
        rule("", Some("Invoice"), &[]),
        // The text of older versions could not hold these.
        rule("a=b|c@example.com", Some("1|2=3"), &["odd"]),
    ];
    let rows = rows_of(&rules);
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5]
    );
    assert_eq!(rules_of(&rows), rules);

    let row = |from: &str, subject: &str, tags: &str| RuleRow {
        id: 9,
        from: from.to_string(),
        subject: subject.to_string(),
        tags: tags.to_string(),
    };
    let typed = [
        row("  bank@example.com ", "  ", " Finance, , finance"),
        row(" ", "", ""),
    ];
    assert_eq!(
        rules_of(&typed),
        [rule("bank@example.com", None, &["finance"])]
    );
}

#[test]
fn draft_binding_enforces_target_isolation_and_missing_connected_account_errors()
-> anyhow::Result<()> {
    let existing_id = ConnectedAccountUuid::from_non_nil(Uuid::from_u128(10))?;
    let missing_id = ConnectedAccountUuid::from_non_nil(Uuid::from_u128(99))?;
    let connected_accounts = vec![connected(
        existing_id,
        mailbox(&["INBOX"], SyncModeWire::Manual)?,
    )];

    // Creation draft binds to New.
    let create_draft = ConnectedAccountDraftView {
        kind: Some(ConnectorKindWire::Paperless),
        ..ConnectedAccountDraftView::default()
    };
    let b = bind_connected_account_draft(create_draft, &connected_accounts)?;
    assert_eq!(b.target, ConnectedAccountRouteTarget::New);
    assert_eq!(b.kind, ConnectorKindWire::Paperless);

    // Edit draft for missing connected account must fail instead of falling back to creation.
    let missing_draft = ConnectedAccountDraftView {
        connected_account_id: Some(missing_id),
        ..ConnectedAccountDraftView::default()
    };
    assert_eq!(
        bind_connected_account_draft(missing_draft, &connected_accounts),
        Err(ConnectedAccountFormError::DraftConnectedAccountNotFound(
            missing_id
        ))
    );

    // Edit draft with mismatched connected account kind fails closed.
    let mismatch_draft = ConnectedAccountDraftView {
        connected_account_id: Some(existing_id),
        kind: Some(ConnectorKindWire::Paperless),
        ..ConnectedAccountDraftView::default()
    };
    assert_eq!(
        bind_connected_account_draft(mismatch_draft, &connected_accounts),
        Err(ConnectedAccountFormError::DraftKindMismatch {
            expected: ConnectorKindWire::Paperless,
            actual: ConnectorKindWire::Imap,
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
    let ConnectedAccountForm::Imap { settings, login } = p.system else {
        anyhow::bail!("expected a mailbox");
    };
    assert_eq!(settings.folders, vec!["INBOX"]);
    assert_eq!(settings.default_tags, vec!["email", "work"]);
    assert_eq!(settings.sender_rules, rules_of(&valid_imap.rules));
    assert_eq!(settings.sender_rules.len(), 2);
    assert!(settings.only_matching_rules && settings.save_attachments);
    assert_eq!(settings.max_initial_messages, 50);
    assert_eq!(settings.poll_interval, Duration::from_secs(300));
    assert_eq!(settings.sync_mode, SyncModeWire::Manual);
    assert_eq!(login.username, "alice@gmail.com");
    assert_eq!(
        login.password.as_ref().expose(),
        "super-secret-app-password"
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
        Some(ConnectedAccountFormError::RuleMissingMatcher)
    );

    let mut missing_pw = valid_imap;
    missing_pw.password = String::new();
    assert_eq!(
        build_imap_payload(&missing_pw).err(),
        Some(ConnectedAccountFormError::MissingPasswordForCreate)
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
        Some(ConnectedAccountFormError::MissingPasswordForConnectionChange)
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
    let ConnectedAccountForm::Paperless { settings, login } = p.system else {
        anyhow::bail!("expected a Paperless server");
    };
    assert_eq!(settings.base_url, "https://paperless.example.com");
    assert_eq!(settings.default_tags, vec!["paperless"]);
    assert_eq!(settings.include_tags, vec!["tax", "medical"]);
    assert!(settings.save_pdf);
    assert_eq!(login.api_token.as_ref().expose(), "super-secret-pl-token");

    // Paperless edit with URL change requires re-entering API token.
    let pl_url_changed = PaperlessFormInput {
        is_edit: true,
        existing_base_url: Some("https://old.example.com".to_string()),
        api_token: String::new(),
        ..valid_pl
    };
    assert_eq!(
        build_paperless_payload(&pl_url_changed).err(),
        Some(ConnectedAccountFormError::MissingApiTokenForUrlChange)
    );
    Ok(())
}

#[test]
fn formats_paperless_and_imap_connected_account_subtitles() -> anyhow::Result<()> {
    let id = ConnectedAccountUuid::from_non_nil(Uuid::from_u128(1))?;

    // Paperless variants: PDF copy, reference only with port, empty/invalid base URL, paused, synced.
    let mut pl = connected(id, paperless("https://paperless.example.com", true));
    assert_eq!(subtitle(&pl), "paperless.example.com \u{00B7} PDF copy");

    pl.settings = paperless("https://paperless.example.com:8443/api", false);
    assert_eq!(
        subtitle(&pl),
        "paperless.example.com:8443 \u{00B7} Reference only"
    );

    pl.settings = paperless("   ", false);
    assert_eq!(subtitle(&pl), "Paperless-ngx \u{00B7} Reference only");

    pl.settings = paperless("paperless.local", false);
    assert_eq!(subtitle(&pl), "paperless.local \u{00B7} Reference only");

    pl.settings = paperless("https://paperless.example.com", false);
    pl.last_sync_at = Some("2026-01-05T10:05:00Z".parse()?);
    assert_eq!(
        subtitle(&pl),
        "paperless.example.com \u{00B7} Synced Jan 5, 2026"
    );

    pl.enabled = false;
    assert_eq!(subtitle(&pl), "paperless.example.com \u{00B7} Paused");

    // IMAP variants: manual triage, 1/2/3+ folders, auto-import pending/synced, paused without user/folders.
    let mut imap = connected(id, mailbox(&["INBOX"], SyncModeWire::Manual)?);
    assert_eq!(
        subtitle(&imap),
        "alice@example.com \u{00B7} INBOX \u{00B7} Triage in Feed"
    );

    imap.settings = mailbox(&["INBOX", "Receipts"], SyncModeWire::Manual)?;
    assert_eq!(
        subtitle(&imap),
        "alice@example.com \u{00B7} INBOX, Receipts \u{00B7} Triage in Feed"
    );

    imap.settings = mailbox(
        &["INBOX", "Receipts", "Taxes", "Medical"],
        SyncModeWire::Manual,
    )?;
    assert_eq!(
        subtitle(&imap),
        "alice@example.com \u{00B7} INBOX, Receipts +2 \u{00B7} Triage in Feed"
    );

    imap.settings = mailbox(&["INBOX"], SyncModeWire::Auto)?;
    assert_eq!(
        subtitle(&imap),
        "alice@example.com \u{00B7} INBOX \u{00B7} Auto-import pending"
    );

    imap.last_sync_at = Some("2026-01-05T10:05:00Z".parse()?);
    assert_eq!(
        subtitle(&imap),
        "alice@example.com \u{00B7} INBOX \u{00B7} Synced Jan 5, 2026"
    );

    imap.username = String::new();
    imap.settings = mailbox(&[], SyncModeWire::Auto)?;
    imap.enabled = false;
    assert_eq!(subtitle(&imap), "Paused");

    let vault = ConnectorSettings::Bitwarden(myctx_types::BitwardenSettings {
        base_url: "https://vault.example.com".to_string(),
    });
    let mut vault = connected(id, vault);
    assert_eq!(subtitle(&vault), "alice@example.com");
    vault.enabled = false;
    assert_eq!(subtitle(&vault), "alice@example.com \u{00B7} Paused");
    Ok(())
}

#[test]
fn a_reload_keeps_what_the_person_changed_since() -> anyhow::Result<()> {
    let view = |n: u8, name: &str| -> anyhow::Result<ConnectedAccountView> {
        let id = ConnectedAccountUuid::parse(&format!("01950000-0000-7000-8000-0000000000{n:02}"))?;
        let settings = paperless("https://paperless.example.com", false);
        Ok(ConnectedAccountView {
            name: name.to_string(),
            ..connected(id, settings)
        })
    };
    let before = [
        view(1, "Old")?,
        view(2, "Changed")?,
        view(3, "Busy")?,
        view(4, "Deleted")?,
    ];
    let now = [
        view(1, "Old")?,
        view(2, "Now")?,
        view(3, "Busy")?,
        view(5, "Added")?,
    ];
    let fresh = vec![
        view(1, "New")?,
        view(2, "Changed")?,
        view(3, "New")?,
        view(4, "Deleted")?,
        view(6, "Elsewhere")?,
    ];
    let busy = view(3, "Busy")?.id;
    let names: Vec<String> = reloaded(&before, &now, fresh, |id| id == busy)
        .iter()
        .map(|one| one.name.clone())
        .collect();
    assert_eq!(names, ["New", "Now", "Busy", "Elsewhere", "Added"]);
    Ok(())
}
