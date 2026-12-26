use anyhow::Context as _;
use myctx_types::{DocumentTitle, ImapFolder, ImapUid, SourceUuid, Tag, TagError, ValidationError};

use super::parse::{MAX_ATTACHMENTS_PER_EMAIL, MAX_BODY_CHARS};
use super::*;
use crate::store::{ImapSourceConfig, ImapTlsMode, SenderRule};

#[test]
fn parses_plain_email_with_pdf_attachment_and_rules() -> anyhow::Result<()> {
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
    assert_eq!(parsed.subject, "Field Trip Permission Slip");
    assert_eq!(
        parsed.message_id.as_deref(),
        Some("trip-123@school-portal.example")
    );
    assert_eq!(
        parsed.reply_to_display.as_deref(),
        Some("Ms. Smith <smith@school.edu>")
    );
    assert_eq!(parsed.cc_display.as_deref(), Some("Bob <bob@example.com>"));
    assert_eq!(parsed.in_reply_to, vec!["thread-root@school.edu"]);
    assert_eq!(
        parsed.references,
        vec!["thread-root@school.edu", "prior-1@school.edu"]
    );
    assert!(parsed.body_text.contains("Please sign the attached form"));
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].filename, "permission.pdf");
    assert_eq!(parsed.attachments[0].mime_type, "application/pdf");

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
        sync_mode: crate::store::SyncMode::Auto,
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
fn html_to_plain_text_strips_scripts_styles_and_decodes_entities() {
    let html = "<html><head><style>body{color:red}</style></head><body>\
                <h1>Hello &amp; Welcome</h1><script>alert(1)</script>\
                <p>Early dismissal &mdash; Friday at 1:30pm.</p>\
                <ul><li>Bring lunch</li><li>Wear sneakers</li></ul></body></html>";
    let text = html_to_plain_text(html);
    assert!(!text.contains("color:red"));
    assert!(!text.contains("alert(1)"));
    assert!(text.contains("Hello & Welcome"));
    assert!(text.contains("Early dismissal \u{2014} Friday at 1:30pm."));
    assert!(text.contains("- Bring lunch"));
    assert!(text.contains("- Wear sneakers"));
}

#[test]
fn long_subjects_use_the_document_limit_without_changing_fallback_keys() -> anyhow::Result<()> {
    let subject = "a".repeat(DocumentTitle::MAX_CHARS + 10);
    let raw = format!("From: Lee <lee@example.com>\r\nSubject: {subject}\r\n\r\nHello");
    let parsed = parse_rfc5322(raw.as_bytes(), false, 1024).context("expected email")?;
    let preview = parse_rfc5322_header_preview(raw.as_bytes());
    assert_eq!(parsed.subject, "a".repeat(DocumentTitle::MAX_CHARS));
    assert_eq!(preview.subject, parsed.subject);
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
    assert_eq!(thread.document.title, saved.title);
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
    cfg.validate_and_normalize(50)?;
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
    assert_eq!(thread(&[])?.document.tags, doc.tags);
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
        sync_mode: crate::store::SyncMode::Auto,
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
fn html_to_plain_text_handles_multibyte_utf8_in_skipped_blocks_and_self_closing_tags() {
    // Multi-byte Cyrillic and emoji positioned so `i + end_tag.len()` lands mid-codepoint.
    let html = concat!(
        "<html><head><!-- П --><meta title=\"Привет\"/></head>",
        "<style>/* \u{1F680} */ <div data-x=\"Прив\">body{color:red}</style>",
        "<script>var s = \"<Привет мир\"; var e = \"<\u{1F389}\";</script>",
        "<script src=\"https://example.com/tracker.js\" />",
        "<style type=\"text/css\"/>",
        "<body><p>Visible body after tags: Привет \u{1F680}</p></body></html>"
    );
    let text = html_to_plain_text(html);
    assert!(!text.contains("color:red"));
    assert!(!text.contains("tracker.js"));
    assert!(!text.contains("Привет мир"));
    assert!(text.contains("Visible body after tags: Привет \u{1F680}"));
}

#[test]
fn strips_nul_bytes_and_rejects_nul_html_entities_and_control_only_subject() -> anyhow::Result<()> {
    let html = "<p>Before\0After &#0; &#x0; &#X00; &#65;</p>";
    let text = html_to_plain_text(html);
    assert!(!text.contains('\0'));
    assert!(text.contains("BeforeAfter"));
    assert!(text.contains('A'));

    let raw = concat!(
        "From: sender@example.com\r\n",
        "Subject: \x07\x08\x1f\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Hello\0World\r\n"
    );
    let parsed =
        parse_rfc5322(raw.as_bytes(), false, 1024).context("expected parsed control-char email")?;
    assert_eq!(parsed.subject, "(No subject)");
    assert!(!parsed.body_text.contains('\0'));
    assert_eq!(parsed.body_text, "HelloWorld");
    Ok(())
}

#[test]
fn parses_html_only_and_multipart_inline_media_bodies() -> anyhow::Result<()> {
    let html_only = concat!(
        "From: newsletter@example.com\r\n",
        "Subject: Weekly Update\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\n",
        "<html><head><style>.x{display:none}</style></head><body>",
        "<h2>Highlights</h2><p>First item &mdash; done.</p></body></html>\r\n"
    );
    let parsed_html =
        parse_rfc5322(html_only.as_bytes(), false, 1024).context("expected parsed HTML email")?;
    assert!(parsed_html.body_text.contains("Highlights"));
    assert!(parsed_html.body_text.contains("First item"));
    assert!(!parsed_html.body_text.contains("display:none"));

    // Multipart/mixed where part 0 is inline media and text spans multiple parts around it.
    let inline_media = concat!(
        "From: apple-mail@example.com\r\n",
        "Subject: Photos and notes\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"MIX\"\r\n",
        "\r\n",
        "--MIX\r\n",
        "Content-Type: image/png\r\n",
        "Content-Disposition: inline\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "iVBORw0KGgo=\r\n",
        "--MIX\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "First paragraph after inline image.\r\n",
        "--MIX\r\n",
        "Content-Type: image/jpeg\r\n",
        "Content-Disposition: inline\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "/9j/4AAQ\r\n",
        "--MIX\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Second paragraph at the end.\r\n",
        "--MIX--\r\n"
    );
    let parsed_multi = parse_rfc5322(inline_media.as_bytes(), false, 1024)
        .context("expected parsed multipart email")?;
    assert!(
        parsed_multi
            .body_text
            .contains("First paragraph after inline image."),
        "got body: {:?}",
        parsed_multi.body_text
    );
    assert!(
        parsed_multi
            .body_text
            .contains("Second paragraph at the end."),
        "got body: {:?}",
        parsed_multi.body_text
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
        sync_mode: crate::store::SyncMode::Auto,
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
fn html_to_plain_text_stays_linear_on_adversarial_unclosed_delimiters() {
    let lt_flood = "<".repeat(200_000);
    assert_eq!(html_to_plain_text(&lt_flood).len(), 200_000);

    let amp_flood = "&".repeat(200_000);
    assert_eq!(html_to_plain_text(&amp_flood).len(), 200_000);

    let comment_flood = format!("Hello {}", "<!-->".repeat(50_000));
    assert_eq!(html_to_plain_text(&comment_flood), "Hello");
}

#[test]
fn filters_oversized_disallowed_and_excess_attachments_and_truncates_80k_body() -> anyhow::Result<()>
{
    // 1. Disallowed attachment (plain text/exe) & oversized PDF rejected; valid small PDF kept
    // Valid PDF header "%PDF-1.4\n% test\n" = 16 bytes -> base64 "JVBERi0xLjQKJSB0ZXN0Cg=="
    let raw_att = concat!(
        "From: sender@example.com\r\n",
        "Subject: Attachments test\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"ATT\"\r\n",
        "\r\n",
        "--ATT\r\n",
        "Content-Type: text/plain\r\n",
        "\r\n",
        "See attachments.\r\n",
        "--ATT\r\n",
        "Content-Type: application/octet-stream; name=\"malware.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"malware.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "TVqQAAMAAAA=\r\n",
        "--ATT\r\n",
        "Content-Type: application/pdf; name=\"valid.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"valid.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--ATT--\r\n"
    );
    // With max_attachment_bytes = 10, the 16-byte PDF is oversized and skipped
    let parsed_small_cap = parse_rfc5322(raw_att.as_bytes(), true, 10)
        .context("expected parsed email with small cap")?;
    assert!(parsed_small_cap.attachments.is_empty());

    // With max_attachment_bytes = 1024, only valid.pdf passes sniff_mime; malware.exe is rejected
    let parsed_ok = parse_rfc5322(raw_att.as_bytes(), true, 1024)
        .context("expected parsed email with 1024 cap")?;
    assert_eq!(parsed_ok.attachments.len(), 1);
    assert_eq!(parsed_ok.attachments[0].filename, "valid.pdf");
    assert_eq!(parsed_ok.attachments[0].mime_type, "application/pdf");

    // 2. Cap at MAX_ATTACHMENTS_PER_EMAIL (10)
    let mut many = String::from(
        "From: a@example.com\r\nSubject: Many\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n",
    );
    (0..12).for_each(|idx| {
        many.push_str(&format!(
            "--M\r\nContent-Type: application/pdf; name=\"doc{idx}.pdf\"\r\nContent-Disposition: attachment; filename=\"doc{idx}.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKJSB0ZXN0Cg==\r\n"
        ));
    });
    many.push_str("--M--\r\n");
    let parsed_many = parse_rfc5322(many.as_bytes(), true, 1024)
        .context("expected parsed email with many attachments")?;
    assert_eq!(parsed_many.attachments.len(), MAX_ATTACHMENTS_PER_EMAIL);

    // 3. 80k body truncation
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
        sync_mode: crate::store::SyncMode::Auto,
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
fn external_key_from_message_id_matches_full_parse_and_summary_reports_importable()
-> anyhow::Result<()> {
    let raw_att = concat!(
        "From: Alice <alice@example.com>\r\n",
        "To: Bob <bob@example.com>\r\n",
        "Subject: Tax Docs\r\n",
        "Message-ID: <Tax-2026@Example.COM>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"ATT\"\r\n",
        "\r\n",
        "--ATT\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "Attached.\r\n",
        "--ATT\r\n",
        "Content-Type: application/octet-stream; name=\"tool.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"tool.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "TVqQAAMAAAA=\r\n",
        "--ATT\r\n",
        "Content-Type: application/pdf; name=\"t4.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"t4.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--ATT--\r\n"
    );
    let src_id = SourceUuid::now_v7();
    let (parsed, summaries) = parse_rfc5322_with_summary(raw_att.as_bytes(), false, 1024)
        .context("expected parsed email with summary")?;
    assert!(
        parsed.attachments.is_empty(),
        "save_attachments=false skips byte buffering"
    );
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].filename, "tool.exe");
    assert!(!summaries[0].importable);
    assert_eq!(summaries[1].filename, "t4.pdf");
    assert_eq!(summaries[1].mime_type, "application/pdf");
    assert!(summaries[1].importable);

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

    // Header-only preview matches Message-ID and multipart/mixed attachment detection
    let hdr_preview = parse_rfc5322_header_preview(raw_att.as_bytes());
    assert_eq!(hdr_preview.subject, "Tax Docs");
    assert_eq!(
        hdr_preview.message_id.as_deref(),
        Some("Tax-2026@Example.COM")
    );
    assert!(hdr_preview.has_attachments);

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
fn detects_inline_vs_regular_attachments_and_aligns_preview_and_selection_indices()
-> anyhow::Result<()> {
    let raw = concat!(
        "From: Billing <billing@vendor.example>\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Subject: Monthly Invoice\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"MIX\"\r\n",
        "\r\n",
        "--MIX\r\n",
        "Content-Type: multipart/related; boundary=\"REL\"\r\n",
        "\r\n",
        "--REL\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\n",
        "<p>See invoice.<img src=\"cid:logo@vendor.example\"></p>\r\n",
        "--REL\r\n",
        "Content-Type: image/png; name=\"logo.png\"\r\n",
        "Content-ID: <logo@vendor.example>\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "iVBORw0KGgo=\r\n",
        "--REL--\r\n",
        "--MIX\r\n",
        "Content-Type: application/octet-stream; name=\"script.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"script.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "TVqQAAMAAAA=\r\n",
        "--MIX\r\n",
        "Content-Type: image/jpeg; name=\"sig.jpg\"\r\n",
        "Content-Disposition: inline; filename=\"sig.jpg\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "/9j/4AAQ\r\n",
        "--MIX\r\n",
        "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--MIX\r\n",
        "Content-Type: application/pdf; name=\"scan-with-cid.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"scan-with-cid.pdf\"\r\n",
        "Content-ID: <scan@vendor.example>\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--MIX\r\n",
        "Content-Type: image/png; name=\"badge.png\"\r\n",
        "Content-ID: <badge@vendor.example>\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "iVBORw0KGgo=\r\n",
        "--MIX\r\n",
        "Content-Type: application/pdf; name=\"plain.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--MIX--\r\n"
    );

    let (preview_parsed, summaries) = parse_rfc5322_with_summary(raw.as_bytes(), false, 1024)
        .context("expected parsed preview email")?;
    assert!(preview_parsed.attachments.is_empty());
    assert_eq!(summaries.len(), 7);

    // 0: multipart/related cid logo without Content-Disposition -> inline
    assert_eq!(summaries[0].filename, "logo.png");
    assert!(summaries[0].importable);
    assert!(summaries[0].is_inline);

    // 1: disallowed .exe attachment -> not importable, not inline
    assert_eq!(summaries[1].filename, "script.exe");
    assert!(!summaries[1].importable);
    assert!(!summaries[1].is_inline);

    // 2: explicit Content-Disposition: inline -> inline
    assert_eq!(summaries[2].filename, "sig.jpg");
    assert!(summaries[2].importable);
    assert!(summaries[2].is_inline);

    // 3: regular Content-Disposition: attachment -> not inline
    assert_eq!(summaries[3].filename, "invoice.pdf");
    assert!(summaries[3].importable);
    assert!(!summaries[3].is_inline);

    // 4: explicit Content-Disposition: attachment with Content-ID -> not inline
    assert_eq!(summaries[4].filename, "scan-with-cid.pdf");
    assert!(summaries[4].importable);
    assert!(!summaries[4].is_inline);

    // 5: multipart/mixed part with Content-ID and no Content-Disposition -> inline
    assert_eq!(summaries[5].filename, "badge.png");
    assert!(summaries[5].importable);
    assert!(summaries[5].is_inline);

    // 6: multipart/mixed PDF without Content-Disposition or Content-ID -> regular (not inline)
    assert_eq!(summaries[6].filename, "plain.pdf");
    assert!(summaries[6].importable);
    assert!(!summaries[6].is_inline);

    // Selective import aligns 1:1 with preview summary indices (even past non-importable index 1)
    let (selected_parsed, _) = parse_rfc5322_with_selection(
        raw.as_bytes(),
        AttachmentSelection::Indices(&[1, 3, 6]),
        1024,
    )
    .map_err(|e| anyhow::anyhow!("unexpected selection parse error: {e:?}"))?;
    let names: Vec<&str> = selected_parsed
        .attachments
        .iter()
        .map(|a| a.filename.as_str())
        .collect();
    // Index 1 (script.exe) is still blocked by sniff_mime safety guard!
    assert_eq!(names, vec!["invoice.pdf", "plain.pdf"]);
    assert!(selected_parsed.attachments.iter().all(|a| !a.is_inline));

    // Selecting inline index 2 populates is_inline == true on EmailAttachment
    let (inline_selected, _) =
        parse_rfc5322_with_selection(raw.as_bytes(), AttachmentSelection::Indices(&[2]), 1024)
            .map_err(|e| anyhow::anyhow!("unexpected inline selection error: {e:?}"))?;
    assert_eq!(inline_selected.attachments.len(), 1);
    assert_eq!(inline_selected.attachments[0].filename, "sig.jpg");
    assert!(inline_selected.attachments[0].is_inline);

    // Out-of-range index returns InvalidAttachmentIndex
    let Err(err) =
        parse_rfc5322_with_selection(raw.as_bytes(), AttachmentSelection::Indices(&[7]), 1024)
    else {
        anyhow::bail!("index 7 must be out of range");
    };
    assert_eq!(
        err,
        ParseEmailWithSelectionError::InvalidAttachmentIndex { index: 7, count: 7 }
    );
    Ok(())
}

#[test]
fn header_preview_extracts_in_reply_to_and_capped_normalized_references() {
    let mut refs_header = String::new();
    (0..40).for_each(|i| {
        if i > 0 {
            refs_header.push(' ');
        }
        refs_header.push_str(&format!("<Ref-{i:02}@Clinic.Example>"));
    });
    // Duplicate an earlier reference to verify dedup before capping.
    refs_header.push_str(" <ref-00@clinic.example>");

    let raw_headers = format!(
        "From: Dr. Elena Rossi <elena@clinic.example>\r\n\
         To: Alice <alice@example.com>\r\n\
         Subject: Re: Annual Well-Visit\r\n\
         Date: Sat, 12 Dec 2026 14:15:00 +0000\r\n\
         Message-ID: <Reply-03@Clinic.Example>\r\n\
         In-Reply-To: <Reply-02@Clinic.Example>\r\n\
         References: {refs_header}\r\n\
         Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n"
    );

    let preview = parse_rfc5322_header_preview(raw_headers.as_bytes());
    assert_eq!(preview.from, "Dr. Elena Rossi <elena@clinic.example>");
    assert_eq!(preview.subject, "Re: Annual Well-Visit");
    assert_eq!(
        preview.message_id.as_deref(),
        Some("Reply-03@Clinic.Example")
    );
    assert_eq!(
        preview.in_reply_to.as_deref(),
        Some("reply-02@clinic.example")
    );
    assert_eq!(preview.references.len(), 32, "references must cap at <= 32");
    assert_eq!(preview.references[0], "ref-00@clinic.example");
    assert_eq!(preview.references[31], "ref-31@clinic.example");
    assert!(preview.has_attachments);

    // Missing threading headers parse cleanly to None / empty Vec.
    let minimal = b"From: a@example.com\r\nSubject: Standalone\r\n\r\n";
    let min_preview = parse_rfc5322_header_preview(minimal);
    assert!(min_preview.in_reply_to.is_none());
    assert!(min_preview.references.is_empty());
}

#[test]
fn normalize_thread_subject_strips_reply_forward_and_list_prefixes() {
    assert_eq!(
        normalize_thread_subject("Re: Annual Pediatric Well-Visit"),
        "annual pediatric well-visit"
    );
    assert_eq!(
        normalize_thread_subject("RE: Fwd: [School-List] Re:  Field   Trip  "),
        "field trip"
    );
    assert_eq!(
        normalize_thread_subject("AW: SV: Fw: Re[2]: Tax Return 2025"),
        "tax return 2025"
    );
    assert_eq!(
        normalize_thread_subject("[Family] [2026] Summer Trip"),
        "summer trip"
    );
    // Must NOT strip regular words starting with re/fw/aw/sv when not followed by ':'.
    assert_eq!(
        normalize_thread_subject("Receipt for your order"),
        "receipt for your order"
    );
    assert_eq!(
        normalize_thread_subject("Awning quote estimate"),
        "awning quote estimate"
    );
    assert!(subject_has_reply_or_forward_prefix(
        "[School] Re: Permission Slip"
    ));
    assert!(subject_has_reply_or_forward_prefix("Fwd: Flight details"));
    assert!(!subject_has_reply_or_forward_prefix(
        "[School] Permission Slip"
    ));
    assert!(!subject_has_reply_or_forward_prefix(
        "Receipt for your order"
    ));

    assert_eq!(
        short_sender_name("Dr. Elena Rossi <elena@clinic.example>"),
        "Dr. Elena Rossi"
    );
    assert_eq!(short_sender_name("\"Lee M.\" <lee@example.com>"), "Lee M.");
    assert_eq!(
        short_sender_name("<alice@example.com>"),
        "alice@example.com"
    );
    assert_eq!(short_sender_name("alice@example.com"), "alice@example.com");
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
        sync_mode: crate::store::SyncMode::Manual,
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

    assert_eq!(prepared.message_count, 3);
    assert_eq!(prepared.member_external_keys.len(), 3);
    assert!(prepared.document.external_key.starts_with("thread:"));
    assert_eq!(prepared.document.title, "Annual Pediatric Well-Visit");
    assert!(prepared.document.tags.contains(&"email".to_string()));
    assert!(prepared.document.tags.contains(&"medical".to_string()));
    assert!(prepared.document.tags.contains(&"pediatrics".to_string()));

    // Deduplicated attachments: summary.pdf + immunizations.pdf (summary-copy.pdf deduped!)
    let att_names: Vec<&str> = prepared
        .document
        .attachments
        .iter()
        .map(|a| a.filename.as_str())
        .collect();
    assert_eq!(att_names, vec!["summary.pdf", "immunizations.pdf"]);
    assert!(!prepared.document.body.contains(".pdf"));

    // Chronological sections + crisp summary header + roundtrip Message-Keys parsing
    assert!(prepared.document.body.starts_with(
        "Email thread (3 messages) between Dr. Elena Rossi, Lee - Annual Pediatric Well-Visit"
    ));
    let idx_m1 = prepared
        .document
        .body
        .find("## Dr. Elena Rossi (2026-12-10 09:00 UTC)")
        .context("missing m1 section")?;
    let idx_m2 = prepared
        .document
        .body
        .find("## Lee (2026-12-11 11:30 UTC)")
        .context("missing m2 section")?;
    let idx_m3 = prepared
        .document
        .body
        .find("## Dr. Elena Rossi (2026-12-12 14:15 UTC)")
        .context("missing m3 section")?;
    assert!(idx_m1 < idx_m2 && idx_m2 < idx_m3);

    let parsed_keys = parse_thread_message_keys_from_header(&prepared.document.body);
    assert_eq!(parsed_keys.len(), 3);
    prepared.member_external_keys.iter().for_each(|key| {
        assert!(parsed_keys.contains(key));
    });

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
    assert_eq!(
        capped.document.attachments.len(),
        MAX_ATTACHMENTS_PER_THREAD
    );
    Ok(())
}

#[test]
fn html_to_plain_text_decodes_real_email_entities_and_strips_encoded_nul_and_bidi() {
    let html =
        "<p>Caf&eacute; price: &euro;12 &rsquo;special&rsquo; &copy; 2026\0&#x200B;&#x202E;!</p>";
    let text = html_to_plain_text(html);
    assert_eq!(
        text,
        "Caf\u{00E9} price: \u{20AC}12 \u{2019}special\u{2019} \u{00A9} 2026!"
    );
    assert!(!text.contains('\0'));
    assert!(!text.contains('\u{200B}'));
    assert!(!text.contains('\u{202E}'));

    let with_nul_entity = html_to_plain_text("<p>Hi&#0;There</p>");
    assert!(!with_nul_entity.contains('\0'));
}
