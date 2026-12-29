use anyhow::Context as _;
use myctx_email::{EmailAttachment, ParsedEmail, parse_rfc5322, parse_rfc5322_header_preview};
use myctx_types::{
    DocumentTitle, ImapFolder, ImapTlsMode, ImapUid, SourceUuid, Tag, TagError, ValidationError,
};

use super::document::MAX_BODY_CHARS;
use super::thread::MAX_ATTACHMENTS_PER_THREAD;
use super::*;
use crate::settings::{ImapSourceConfig, SenderRule};

#[test]
fn prepares_plain_email_with_pdf_attachment_and_rules() -> anyhow::Result<()> {
    let raw = concat!(
        "From: Oakwood Elementary <notices@school-portal.example>\r\n",
        "Reply-To: Ms. Smith <smith@school.edu>\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Cc: Bob <bob@example.com>\r\n",
        "Subject: Field Trip Permission Slip\r\n",
        "Date: Fri, 11 Dec 2026 14:30:00 +0000\r\n",
        "Message-ID: <trip-123@school-portal.example>\r\n",
        "In-Reply-To: <thread-root@school.edu>\r\n",
        "References: <thread-root@school.edu> <prior-1@school.edu>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n",
        "\r\n",
        "--BOUND\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Please sign the attached form by Friday.\r\n",
        "--BOUND\r\n",
        "Content-Type: application/pdf; name=\"permission.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"permission.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0IHBkZgo=\r\n",
        "--BOUND--\r\n"
    );

    let parsed =
        parse_rfc5322(raw.as_bytes(), true, 10_000_000).context("expected parsed email")?;

    let cfg = ImapSourceConfig {
        host: "imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![ImapFolder::try_new("INBOX")?],
        default_tags: vec!["email".to_string(), "personal".to_string()],
        sender_rules: vec![SenderRule {
            from_contains: "school-portal.example".to_string(),
            subject_contains: None,
            tags: vec!["school".to_string()],
        }],
        only_matching_rules: true,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: myctx_types::SyncMode::Auto,
    };

    let src_id = SourceUuid::now_v7();
    let document = prepare_email_document(
        EmailSource {
            id: src_id,
            name: "Personal Gmail",
            account_username: "alice@example.com",
        },
        "INBOX",
        &cfg,
        parsed,
    )?
    .context("expected prepared email document")?;
    assert!(document.tags.contains(&"school".to_string()));
    assert!(document.tags.contains(&"email".to_string()));
    assert!(document.tags.contains(&"personal".to_string()));
    assert!(document.external_key.starts_with("email:"));
    assert!(document.body.contains("**Attachments:** 1"));
    assert!(!document.body.contains("permission.pdf"));
    assert!(
        document
            .body
            .contains("**Reply-To:** Ms. Smith <smith@school.edu>")
    );
    assert!(document.body.contains("**Cc:** Bob <bob@example.com>"));
    assert!(document.body.contains("**Account:** `alice@example.com`"));
    assert!(
        document
            .body
            .contains("**In-Reply-To:** `<thread-root@school.edu>`")
    );
    assert!(
        document
            .body
            .contains("**References:** `<thread-root@school.edu> <prior-1@school.edu>`")
    );
    Ok(())
}

#[test]
fn long_subjects_use_the_document_limit_without_changing_fallback_keys() -> anyhow::Result<()> {
    let subject = "a".repeat(DocumentTitle::MAX_CHARS + 10);
    let raw = format!("From: Lee <lee@example.com>\r\nSubject: {subject}\r\n\r\nHello");
    let parsed = parse_rfc5322(raw.as_bytes(), false, 1024).context("expected email")?;
    assert_eq!(parsed.subject, "a".repeat(DocumentTitle::MAX_CHARS));
    let mut previous = parsed.clone();
    previous.subject = "a".repeat(200);
    let id = SourceUuid::now_v7();
    assert_eq!(
        compute_external_key(id, &previous),
        compute_external_key(id, &parsed)
    );
    // The previous key included the space when the subject was cut between words.
    let prefix = format!("{} ", "a".repeat(199));
    let raw = format!("Subject: {prefix}next word\r\n\r\nHello");
    let current = parse_rfc5322(raw.as_bytes(), false, 1024).context("expected email")?;
    let mut old = current.clone();
    old.subject = prefix;
    assert_eq!(
        compute_external_key(id, &old),
        compute_external_key(id, &current)
    );

    let cfg: ImapSourceConfig = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    let saved = prepare_email_document(
        EmailSource {
            id,
            name: "Inbox",
            account_username: "lee",
        },
        "INBOX",
        &cfg,
        parsed.clone(),
    )?
    .context("expected import")?;
    assert_eq!(saved.title, parsed.subject);
    assert_eq!(
        saved.messages[0].own_id, None,
        "this mail has no Message-ID"
    );
    let thread = prepare_email_thread_document_for_import(
        EmailSource {
            id,
            name: "Inbox",
            account_username: "lee",
        },
        &cfg,
        vec![(ImapFolder::try_new("INBOX")?, ImapUid::try_new(1)?, parsed)],
        None,
        &[],
    )?;
    assert_eq!(thread.title, saved.title);
    Ok(())
}

#[test]
fn email_imports_reject_invalid_and_excess_merged_tags() -> anyhow::Result<()> {
    let mut cfg: ImapSourceConfig = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    let parsed =
        parse_rfc5322(b"Subject: Trip\r\n\r\nItinerary", false, 1024).context("expected email")?;
    let id = SourceUuid::now_v7();
    let sync = |config: &ImapSourceConfig| {
        prepare_email_document(
            EmailSource {
                id,
                name: "Inbox",
                account_username: "lee",
            },
            "INBOX",
            config,
            parsed.clone(),
        )
    };
    // Several individually valid rules can exceed the document limit together.
    let names: Vec<_> = (1..Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("tag{i}"))
        .collect();
    cfg.sender_rules = names
        .chunks(10)
        .map(|tags| SenderRule {
            from_contains: String::new(),
            subject_contains: Some("trip".into()),
            tags: tags.to_vec(),
        })
        .collect();
    cfg.validate_and_normalize()?;
    let doc = sync(&cfg)?.context("matching email should be imported")?;
    assert_eq!(doc.tags.len(), Tag::MAX_PER_DOCUMENT);

    let import = |tags: &[String]| {
        prepare_email_document_for_import(
            EmailSource {
                id,
                name: "Inbox",
                account_username: "lee",
            },
            "INBOX",
            &cfg,
            parsed.clone(),
            None,
            tags,
        )
    };
    assert_eq!(import(&[" EMAIL ".into()])?.tags, doc.tags);
    assert!(matches!(
        import(&["extra".into()]),
        Err(ValidationError::TooManyTags { .. })
    ));
    assert!(matches!(
        import(&["bad\ntag".into()]),
        Err(ValidationError::Tag(TagError::ControlCharacters))
    ));

    let inbox = ImapFolder::try_new("INBOX")?;
    let uid1 = ImapUid::try_new(1)?;
    let uid2 = ImapUid::try_new(2)?;
    let thread = |tags: &[String]| {
        prepare_email_thread_document_for_import(
            EmailSource {
                id,
                name: "Inbox",
                account_username: "lee",
            },
            &cfg,
            vec![
                (inbox.clone(), uid1, parsed.clone()),
                (inbox.clone(), uid2, parsed.clone()),
            ],
            None,
            tags,
        )
    };
    assert_eq!(thread(&[])?.tags, doc.tags);
    assert!(matches!(
        thread(&["extra".into()]),
        Err(ValidationError::TooManyTags { .. })
    ));

    cfg.sender_rules.push(SenderRule {
        from_contains: String::new(),
        subject_contains: Some("trip".into()),
        tags: vec!["extra".into()],
    });
    assert!(matches!(
        sync(&cfg),
        Err(ValidationError::TooManyTags { .. })
    ));
    Ok(())
}

#[test]
fn only_matching_rules_filters_out_non_matching_email() -> anyhow::Result<()> {
    let raw = concat!(
        "From: Promo <deals@shop.example>\r\n",
        "Subject: 50% off sale!\r\n",
        "\r\n",
        "Buy now.\r\n"
    );
    let parsed =
        parse_rfc5322(raw.as_bytes(), false, 1024).context("expected parsed promo email")?;
    let cfg = ImapSourceConfig {
        host: "imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![ImapFolder::try_new("INBOX")?],
        default_tags: vec!["email".to_string()],
        sender_rules: vec![SenderRule {
            from_contains: "school-portal.example".to_string(),
            subject_contains: None,
            tags: vec!["school".to_string()],
        }],
        only_matching_rules: true,
        save_attachments: false,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: myctx_types::SyncMode::Auto,
    };
    assert!(
        prepare_email_document(
            EmailSource {
                id: SourceUuid::now_v7(),
                name: "Gmail",
                account_username: "alice@example.com"
            },
            "INBOX",
            &cfg,
            parsed
        )?
        .is_none()
    );
    Ok(())
}

#[test]
fn external_key_fallback_and_distinct_for_close_uuidv7_sources() -> anyhow::Result<()> {
    let raw_no_mid = concat!(
        "From: alerts@bank.example\r\n",
        "Subject: Statement Ready\r\n",
        "Date: Fri, 11 Dec 2026 10:00:00 +0000\r\n",
        "\r\n",
        "Your monthly statement is ready.\r\n"
    );
    let parsed = parse_rfc5322(raw_no_mid.as_bytes(), false, 1024)
        .context("expected parsed email without Message-ID")?;
    assert!(parsed.message_id.is_none());

    // Two UUIDv7 source IDs created back-to-back share the top timestamp prefix.
    let src_a = SourceUuid::now_v7();
    let src_b = SourceUuid::now_v7();
    assert_ne!(src_a, src_b);

    let key_a1 = compute_external_key(src_a, &parsed);
    let key_a2 = compute_external_key(src_a, &parsed);
    let key_b = compute_external_key(src_b, &parsed);

    assert_eq!(key_a1, key_a2, "fallback key must be deterministic");
    assert_ne!(
        key_a1, key_b,
        "two UUIDv7 sources created milliseconds apart must not collide"
    );

    // Also check with Message-ID present
    let raw_with_mid = concat!(
        "From: alerts@bank.example\r\n",
        "Subject: Statement Ready\r\n",
        "Message-ID: <same-id@bank.example>\r\n",
        "\r\n",
        "Body.\r\n"
    );
    let parsed_mid = parse_rfc5322(raw_with_mid.as_bytes(), false, 1024)
        .context("expected parsed email with Message-ID")?;
    assert_ne!(
        compute_external_key(src_a, &parsed_mid),
        compute_external_key(src_b, &parsed_mid),
        "identical Message-ID across two UUIDv7 sources must yield distinct external_keys"
    );
    Ok(())
}

#[test]
fn matches_subject_only_cyrillic_and_list_id_rules() -> anyhow::Result<()> {
    let inbox = ImapFolder::try_new("INBOX")?;
    let base_cfg = |rules: Vec<SenderRule>| ImapSourceConfig {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![inbox.clone()],
        default_tags: vec!["email".to_string()],
        sender_rules: rules,
        only_matching_rules: true,
        save_attachments: false,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: myctx_types::SyncMode::Auto,
    };

    // 1. Subject-only rule (`|invoice=finance`)
    let raw_subj = concat!(
        "From: billing@vendor.example\r\n",
        "Subject: Monthly INVOICE #42\r\n",
        "\r\n",
        "Amount due.\r\n"
    );
    let parsed_subj =
        parse_rfc5322(raw_subj.as_bytes(), false, 1024).context("expected parsed subject email")?;
    let cfg_subj = base_cfg(vec![SenderRule {
        from_contains: String::new(),
        subject_contains: Some("invoice".to_string()),
        tags: vec!["finance".to_string()],
    }]);
    let document_subj = prepare_email_document(
        EmailSource {
            id: SourceUuid::now_v7(),
            name: "Work",
            account_username: "u@example.com",
        },
        "INBOX",
        &cfg_subj,
        parsed_subj,
    )?
    .context("subject-only rule should match")?;
    assert!(document_subj.tags.contains(&"finance".to_string()));

    // 2. Cyrillic case-insensitive sender + subject rule and Unicode tag
    let raw_cyr = concat!(
        "From: =?UTF-8?B?0KjQutC+0LvQsCDihJYx?= <news@school.ru>\r\n",
        "Subject: =?UTF-8?B?0KDQsNGB0L/QuNGB0LDQvdC40LUg0LfQsNC90Y/RgtC40Lk=?=\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Новое расписание.\r\n"
    );
    let parsed_cyr =
        parse_rfc5322(raw_cyr.as_bytes(), false, 1024).context("expected parsed Cyrillic email")?;
    let cfg_cyr = base_cfg(vec![SenderRule {
        from_contains: "школа".to_string(),
        subject_contains: Some("расписание".to_string()),
        tags: vec!["Школа".to_string()],
    }]);
    let document_cyr = prepare_email_document(
        EmailSource {
            id: SourceUuid::now_v7(),
            name: "Mail",
            account_username: "u@example.ru",
        },
        "INBOX",
        &cfg_cyr,
        parsed_cyr,
    )?
    .context("Cyrillic rule should match case-insensitively")?;
    assert!(document_cyr.tags.contains(&"школа".to_string()));

    // 3. List-Id matching
    let raw_list = concat!(
        "From: mailer@noreply.example\r\n",
        "List-Id: \"PTA Announcements\" <pta-news.school.example>\r\n",
        "Subject: Bake Sale\r\n",
        "\r\n",
        "Join us Friday.\r\n"
    );
    let parsed_list =
        parse_rfc5322(raw_list.as_bytes(), false, 1024).context("expected parsed List-Id email")?;
    assert!(parsed_list.list_id.is_some());
    let cfg_list = base_cfg(vec![SenderRule {
        from_contains: "pta-news.school.example".to_string(),
        subject_contains: None,
        tags: vec!["pta".to_string()],
    }]);
    let document_list = prepare_email_document(
        EmailSource {
            id: SourceUuid::now_v7(),
            name: "Personal",
            account_username: "u@example.com",
        },
        "INBOX",
        &cfg_list,
        parsed_list,
    )?
    .context("List-Id rule should match")?;
    assert!(document_list.tags.contains(&"pta".to_string()));

    // 4. Untrusted From display-name spoofing a trusted domain MUST NOT bypass domain rules.
    let raw_spoof = concat!(
        "From: \"school-portal.example\" <attacker@evil.example>\r\n",
        "Subject: Urgent action\r\n",
        "\r\n",
        "Phishing payload.\r\n"
    );
    let parsed_spoof =
        parse_rfc5322(raw_spoof.as_bytes(), false, 1024).context("expected parsed spoof email")?;
    let cfg_spoof = base_cfg(vec![SenderRule {
        from_contains: "school-portal.example".to_string(),
        subject_contains: None,
        tags: vec!["school".to_string()],
    }]);
    assert!(
        prepare_email_document(
            EmailSource {
                id: SourceUuid::now_v7(),
                name: "Personal",
                account_username: "u@example.com"
            },
            "INBOX",
            &cfg_spoof,
            parsed_spoof,
        )?
        .is_none(),
        "display-name domain spoofing must not match domain rule"
    );
    Ok(())
}

#[test]
fn truncates_80k_body() -> anyhow::Result<()> {
    let long_body = "x".repeat(90_000);
    let raw_long = format!(
        "From: a@example.com\r\nSubject: Huge Email\r\nContent-Type: text/plain\r\n\r\n{long_body}\r\n"
    );
    let parsed_long =
        parse_rfc5322(raw_long.as_bytes(), false, 1024).context("expected parsed long email")?;
    let cfg = ImapSourceConfig {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![ImapFolder::try_new("INBOX")?],
        default_tags: vec!["email".to_string()],
        sender_rules: vec![],
        only_matching_rules: false,
        save_attachments: false,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: myctx_types::SyncMode::Auto,
    };
    let document = prepare_email_document(
        EmailSource {
            id: SourceUuid::now_v7(),
            name: "Gmail",
            account_username: "a@example.com",
        },
        "INBOX",
        &cfg,
        parsed_long,
    )?
    .context("expected prepared long email document")?;
    assert!(document.body.ends_with("\n\n[... truncated ...]"));
    assert!(document.body.chars().count() <= MAX_BODY_CHARS);
    Ok(())
}

#[test]
fn external_key_from_message_id_matches_full_parse() -> anyhow::Result<()> {
    let raw = "Subject: Tax Docs\r\nMessage-ID: <Tax-2026@Example.COM>\r\n\r\nAttached.\r\n";
    let src_id = SourceUuid::now_v7();
    let parsed = parse_rfc5322(raw.as_bytes(), false, 1024).context("expected parsed email")?;
    assert_eq!(
        parse_rfc5322_header_preview(raw.as_bytes()).message_id,
        parsed.message_id
    );
    assert_eq!(
        compute_external_key_from_message_id(src_id, "<Tax-2026@Example.COM>")
            .context("expected external key for angle-bracketed Message-ID")?,
        compute_external_key(src_id, &parsed)
    );
    assert_eq!(
        compute_external_key_from_message_id(src_id, "tax-2026@example.com")
            .context("expected external key for bare Message-ID")?,
        compute_external_key(src_id, &parsed)
    );
    assert!(compute_external_key_from_message_id(src_id, "  <>  ").is_none());

    // Two back-to-back UUIDv7 sources created in the same millisecond/65s window must
    // produce distinct full 32-hex source prefixes (no 8-hex UUIDv7 timestamp collision).
    let src_a = SourceUuid::now_v7();
    let src_b = SourceUuid::now_v7();
    assert_ne!(src_a, src_b);
    let key_a = compute_external_key_from_message_id(src_a, "<same@example.com>")
        .context("expected external key for src_a")?;
    let key_b = compute_external_key_from_message_id(src_b, "<same@example.com>")
        .context("expected external key for src_b")?;
    let prefix_a = key_a
        .split(':')
        .nth(1)
        .context("expected source prefix in key_a")?;
    let prefix_b = key_b
        .split(':')
        .nth(1)
        .context("expected source prefix in key_b")?;
    assert_eq!(prefix_a.len(), 32);
    assert_eq!(prefix_b.len(), 32);
    assert_eq!(prefix_a, src_a.as_uuid().simple().to_string());
    assert_eq!(prefix_b, src_b.as_uuid().simple().to_string());
    assert_ne!(prefix_a, prefix_b);
    assert_eq!(key_a.len(), 6 + 32 + 1 + 24);
    Ok(())
}

#[test]
fn prepare_email_thread_composes_chronological_markdown_and_deduplicates_attachments()
-> anyhow::Result<()> {
    let src_id = SourceUuid::now_v7();
    let inbox = ImapFolder::try_new("INBOX")?;
    let cfg = ImapSourceConfig {
        host: "imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![inbox.clone()],
        default_tags: vec!["personal".to_string()],
        sender_rules: vec![SenderRule {
            from_contains: "clinic.example".to_string(),
            subject_contains: None,
            tags: vec!["medical".to_string()],
        }],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: myctx_types::SyncMode::Manual,
    };

    let make_msg = |from: &str,
                    subj: &str,
                    date: &str,
                    mid: &str,
                    irt: Option<&str>,
                    body: &str,
                    pdf_b64: Option<&str>,
                    fname: &str|
     -> anyhow::Result<ParsedEmail> {
        let irt_hdr = irt
            .map(|r| format!("In-Reply-To: <{r}>\r\nReferences: <root@clinic.example>\r\n"))
            .unwrap_or_default();
        let raw = if let Some(b64) = pdf_b64 {
            format!(
                "From: {from}\r\nTo: Alice <alice@example.com>\r\nSubject: {subj}\r\nDate: {date}\r\nMessage-ID: <{mid}>\r\n{irt_hdr}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n--B\r\nContent-Type: application/pdf; name=\"{fname}\"\r\nContent-Disposition: attachment; filename=\"{fname}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--B--\r\n"
            )
        } else {
            format!(
                "From: {from}\r\nTo: Alice <alice@example.com>\r\nSubject: {subj}\r\nDate: {date}\r\nMessage-ID: <{mid}>\r\n{irt_hdr}Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
            )
        };
        parse_rfc5322(raw.as_bytes(), true, 10_000_000).context("expected parsed email")
    };

    // Two replies carry the EXACT same PDF bytes -> must deduplicate by SHA-256!
    let pdf_a = "JVBERi0xLjQKJSB0ZXN0IHBkZgo=";
    let pdf_b = "JVBERi0xLjQKJSBzZWNvbmQgcGRmCg==";
    let m1 = make_msg(
        "Dr. Elena Rossi <elena@clinic.example>",
        "Annual Pediatric Well-Visit",
        "Thu, 10 Dec 2026 09:00:00 +0000",
        "root@clinic.example",
        None,
        "Visit summary attached.",
        Some(pdf_a),
        "summary.pdf",
    )?;
    let m2 = make_msg(
        "Lee <lee@example.com>",
        "Re: Annual Pediatric Well-Visit",
        "Fri, 11 Dec 2026 11:30:00 +0000",
        "reply-1@example.com",
        Some("root@clinic.example"),
        "Could you also share the allergy chart?",
        Some(pdf_a),
        "summary-copy.pdf",
    )?;
    let m3 = make_msg(
        "Dr. Elena Rossi <elena@clinic.example>",
        "Re: Annual Pediatric Well-Visit",
        "Sat, 12 Dec 2026 14:15:00 +0000",
        "reply-2@clinic.example",
        Some("reply-1@example.com"),
        "Here is the immunization record.",
        Some(pdf_b),
        "immunizations.pdf",
    )?;

    let prepared = prepare_email_thread_document_for_import(
        EmailSource {
            id: src_id,
            name: "Personal Gmail",
            account_username: "lee@example.com",
        },
        &cfg,
        vec![
            (inbox.clone(), ImapUid::try_new(101)?, m1),
            (inbox.clone(), ImapUid::try_new(102)?, m2),
            (inbox.clone(), ImapUid::try_new(103)?, m3),
        ],
        None,
        &["pediatrics".to_string()],
    )?;

    assert_eq!(prepared.messages.len(), 3);
    assert_eq!(prepared.messages.len(), 3);
    assert!(prepared.external_key.starts_with("thread:"));
    assert_eq!(prepared.title, "Annual Pediatric Well-Visit");
    assert!(prepared.tags.contains(&"email".to_string()));
    assert!(prepared.tags.contains(&"medical".to_string()));
    assert!(prepared.tags.contains(&"pediatrics".to_string()));

    // Deduplicated attachments: summary.pdf + immunizations.pdf (summary-copy.pdf deduped!)
    let att_names: Vec<&str> = prepared.files.iter().map(|a| a.filename.as_str()).collect();
    assert_eq!(att_names, vec!["summary.pdf", "immunizations.pdf"]);
    let came_with: Vec<usize> = prepared.files.iter().map(|file| file.message).collect();
    assert_eq!(came_with, [0, 2]);
    let own_ids: Vec<_> = prepared
        .messages
        .iter()
        .map(|message| message.own_id.as_deref())
        .collect();
    assert_eq!(
        own_ids,
        [
            Some("root@clinic.example"),
            Some("reply-1@example.com"),
            Some("reply-2@clinic.example")
        ]
    );
    assert!(!prepared.body.contains(".pdf"));

    // Chronological sections + crisp summary header + Message-Keys
    assert!(prepared.body.starts_with(
        "Email thread (3 messages) between Dr. Elena Rossi, Lee - Annual Pediatric Well-Visit"
    ));
    let idx_m1 = prepared
        .body
        .find("## Dr. Elena Rossi (2026-12-10 09:00 UTC)")
        .context("missing m1 section")?;
    let idx_m2 = prepared
        .body
        .find("## Lee (2026-12-11 11:30 UTC)")
        .context("missing m2 section")?;
    let idx_m3 = prepared
        .body
        .find("## Dr. Elena Rossi (2026-12-12 14:15 UTC)")
        .context("missing m3 section")?;
    assert!(idx_m1 < idx_m2 && idx_m2 < idx_m3);

    // The import reads this line again to find the messages that are saved.
    let saved = prepared
        .body
        .lines()
        .find_map(|line| line.strip_prefix("- **Message-Keys:** "))
        .context("missing keys")?;
    assert_eq!(prepared.messages.len(), 3);
    let expected: Vec<_> = prepared
        .messages
        .iter()
        .map(|message| format!("`{}`", message.key))
        .collect();
    assert_eq!(saved, expected.join(", "));

    // Attachment cap across replies: > 20 distinct attachments cap cleanly at <= 20.
    let many_msgs: Vec<_> = (0u8..25)
        .map(|i| {
            let raw_pdf = format!("%PDF-1.4\n% unique doc {i}\n");
            let att = EmailAttachment {
                filename: format!("doc-{i:02}.pdf"),
                mime_type: "application/pdf",
                bytes: raw_pdf.into_bytes(),
                is_inline: false,
            };
            Ok((
                inbox.clone(),
                ImapUid::try_new(u32::from(i) + 1)?,
                ParsedEmail {
                    message_id: Some(format!("cap-{i}@example.com")),
                    in_reply_to: vec![],
                    references: vec![],
                    subject: "Many files".to_string(),
                    from_display: "Alice <alice@example.com>".to_string(),
                    from_address_haystack: "alice@example.com".to_string(),
                    from_display_haystack: "alice".to_string(),
                    reply_to_display: None,
                    to_display: "bob@example.com".to_string(),
                    cc_display: None,
                    list_id: None,
                    date: None,
                    body_text: format!("Part {i}"),
                    attachments: vec![att],
                },
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let capped = prepare_email_thread_document_for_import(
        EmailSource {
            id: src_id,
            name: "Personal Gmail",
            account_username: "lee@example.com",
        },
        &cfg,
        many_msgs,
        None,
        &[],
    )?;
    assert_eq!(capped.files.len(), MAX_ATTACHMENTS_PER_THREAD);
    Ok(())
}
