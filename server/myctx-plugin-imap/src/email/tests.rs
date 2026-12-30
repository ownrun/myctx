use anyhow::Context as _;
use myctx_email::{Email, Headers, MessageId};
use myctx_types::{
    DocumentTitle, ImapFolder, ImapTlsMode, ImapUid, MailSettings, PluginUuid, SenderRule, Tag,
    TagError, ValidationError,
};
use rstest::rstest;

use super::document::{MAX_BODY_CHARS, matching_rules};
use super::files::MailFile;
use super::thread::MAX_ATTACHMENTS_PER_THREAD;
use super::*;
use crate::settings::validate_and_normalize;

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

    let parsed = read(raw)?;

    let cfg = MailSettings {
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

    let src_id = PluginUuid::now_v7();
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
    let parsed = read(&raw)?;
    assert_eq!(parsed.head.subject, "a".repeat(DocumentTitle::MAX_CHARS));
    let mut previous = parsed.clone();
    previous.head.raw_subject = "a".repeat(200);
    let id = PluginUuid::now_v7();
    assert_eq!(
        compute_external_key(id, &previous),
        compute_external_key(id, &parsed)
    );
    // The previous key included the space when the subject was cut between words.
    let prefix = format!("{} ", "a".repeat(199));
    let raw = format!("Subject: {prefix}next word\r\n\r\nHello");
    let current = read(&raw)?;
    let mut old = current.clone();
    old.head.raw_subject = prefix;
    assert_eq!(
        compute_external_key(id, &old),
        compute_external_key(id, &current)
    );

    let cfg: MailSettings = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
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
    assert_eq!(saved.title, parsed.head.subject);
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
    let mut cfg: MailSettings = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    let parsed = read("Subject: Trip\r\n\r\nItinerary")?;
    let id = PluginUuid::now_v7();
    let sync = |config: &MailSettings| {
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
    validate_and_normalize(&mut cfg)?;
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
    let parsed = read(raw)?;
    let cfg = MailSettings {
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
                id: PluginUuid::now_v7(),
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
fn external_key_fallback_and_distinct_for_close_uuidv7_plugins() -> anyhow::Result<()> {
    let raw_no_mid = concat!(
        "From: alerts@bank.example\r\n",
        "Subject: Statement Ready\r\n",
        "Date: Fri, 11 Dec 2026 10:00:00 +0000\r\n",
        "\r\n",
        "Your monthly statement is ready.\r\n"
    );
    let parsed = read(raw_no_mid)?;
    assert!(parsed.head.message_id.is_none());

    // Two UUIDv7 plugin IDs created back-to-back share the top timestamp prefix.
    let src_a = PluginUuid::now_v7();
    let src_b = PluginUuid::now_v7();
    assert_ne!(src_a, src_b);

    let key_a1 = compute_external_key(src_a, &parsed);
    let key_a2 = compute_external_key(src_a, &parsed);
    let key_b = compute_external_key(src_b, &parsed);

    assert_eq!(key_a1, key_a2, "fallback key must be deterministic");
    assert_ne!(
        key_a1, key_b,
        "two UUIDv7 plugins created milliseconds apart must not collide"
    );

    // Also check with Message-ID present
    let raw_with_mid = concat!(
        "From: alerts@bank.example\r\n",
        "Subject: Statement Ready\r\n",
        "Message-ID: <same-id@bank.example>\r\n",
        "\r\n",
        "Body.\r\n"
    );
    let parsed_mid = read(raw_with_mid)?;
    assert_ne!(
        compute_external_key(src_a, &parsed_mid),
        compute_external_key(src_b, &parsed_mid),
        "identical Message-ID across two UUIDv7 plugins must yield distinct external_keys"
    );
    Ok(())
}

#[test]
fn matches_subject_only_cyrillic_and_list_id_rules() -> anyhow::Result<()> {
    let inbox = ImapFolder::try_new("INBOX")?;
    let base_cfg = |rules: Vec<SenderRule>| MailSettings {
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
    let parsed_subj = read(raw_subj)?;
    let cfg_subj = base_cfg(vec![SenderRule {
        from_contains: String::new(),
        subject_contains: Some("invoice".to_string()),
        tags: vec!["finance".to_string()],
    }]);
    let document_subj = prepare_email_document(
        EmailSource {
            id: PluginUuid::now_v7(),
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
    let parsed_cyr = read(raw_cyr)?;
    let cfg_cyr = base_cfg(vec![SenderRule {
        from_contains: "школа".to_string(),
        subject_contains: Some("расписание".to_string()),
        tags: vec!["Школа".to_string()],
    }]);
    let document_cyr = prepare_email_document(
        EmailSource {
            id: PluginUuid::now_v7(),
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
    let parsed_list = read(raw_list)?;
    let cfg_list = base_cfg(vec![SenderRule {
        from_contains: "pta-news.school.example".to_string(),
        subject_contains: None,
        tags: vec!["pta".to_string()],
    }]);
    let document_list = prepare_email_document(
        EmailSource {
            id: PluginUuid::now_v7(),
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
    let parsed_spoof = read(raw_spoof)?;
    let cfg_spoof = base_cfg(vec![SenderRule {
        from_contains: "school-portal.example".to_string(),
        subject_contains: None,
        tags: vec!["school".to_string()],
    }]);
    assert!(
        prepare_email_document(
            EmailSource {
                id: PluginUuid::now_v7(),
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
    let parsed_long = read(&raw_long)?;
    let cfg = MailSettings {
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
            id: PluginUuid::now_v7(),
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
    let src_id = PluginUuid::now_v7();
    let parsed = read(raw)?;
    assert_eq!(
        Headers::parse(raw.as_bytes()).message_id,
        parsed.head.message_id
    );
    ["<Tax-2026@Example.COM>", "tax-2026@example.com"]
        .into_iter()
        .try_for_each(|id| {
            let key = compute_external_key_from_message_id(src_id, &MessageId::try_new(id)?);
            assert_eq!(key, compute_external_key(src_id, &parsed), "{id}");
            anyhow::Ok(())
        })?;

    // Two back-to-back UUIDv7 plugins created in the same millisecond/65s window must
    // produce distinct full 32-hex plugin prefixes (no 8-hex UUIDv7 timestamp collision).
    let src_a = PluginUuid::now_v7();
    let src_b = PluginUuid::now_v7();
    assert_ne!(src_a, src_b);
    let id = MessageId::try_new("<same@example.com>")?;
    let key_a = compute_external_key_from_message_id(src_a, &id);
    let key_b = compute_external_key_from_message_id(src_b, &id);
    let prefix_a = key_a
        .split(':')
        .nth(1)
        .context("expected plugin prefix in key_a")?;
    let prefix_b = key_b
        .split(':')
        .nth(1)
        .context("expected plugin prefix in key_b")?;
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
    let src_id = PluginUuid::now_v7();
    let inbox = ImapFolder::try_new("INBOX")?;
    let cfg = MailSettings {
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
     -> anyhow::Result<Mail> {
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
        read(&raw)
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
    assert!(prepared.external_key.starts_with("thread:"));
    assert_eq!(prepared.title, "Annual Pediatric Well-Visit");
    assert!(prepared.tags.contains(&"email".to_string()));
    assert!(prepared.tags.contains(&"medical".to_string()));
    assert!(prepared.tags.contains(&"pediatrics".to_string()));

    // Deduplicated attachments: summary.pdf + immunizations.pdf (summary-copy.pdf deduped!)
    let att_names: Vec<&str> = prepared.files.iter().map(|a| a.filename.as_str()).collect();
    assert_eq!(att_names, vec!["summary.pdf", "immunizations.pdf"]);
    let came_with: Vec<_> = prepared.files.iter().map(|file| &file.messages).collect();
    assert_eq!(came_with, [&vec![0, 1], &vec![2]]);
    assert!(!prepared.body.contains(".pdf"));

    // Chronological sections + crisp summary header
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

    // The keys and the ID of the mailbox are in the database, and nobody needs to see them.
    let mut internal = prepared.messages.iter().map(|m| m.key.as_str());
    assert!(!internal.any(|key| prepared.body.contains(key)));
    assert!(!prepared.body.contains(prepared.external_key.as_str()));
    assert!(!prepared.body.contains(&src_id.to_string()));

    // Attachment cap across replies: > 20 distinct attachments cap cleanly at <= 20.
    let many_msgs: Vec<_> = (0u8..25)
        .map(|i| {
            let raw_pdf = format!("%PDF-1.4\n% unique doc {i}\n");
            let att = MailFile {
                filename: format!("doc-{i:02}.pdf"),
                mime_type: "application/pdf",
                bytes: raw_pdf.into_bytes(),
            };
            Ok((
                inbox.clone(),
                ImapUid::try_new(u32::from(i) + 1)?,
                Mail {
                    attachments: vec![att],
                    ..read(&format!(
                        "Message-ID: <cap-{i}@example.com>\r\nSubject: Many files\r\n\r\nPart {i}"
                    ))?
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

/// The mailbox of the tests with fixed keys.
const MAILBOX: &str = "0190a5d0-ac96-774b-bcce-b302099a8057";

fn read(raw: &str) -> anyhow::Result<Mail> {
    let email = Email::parse(raw.as_bytes()).context("expected email")?;
    Ok(Mail::of(&email, &Files::All, 1024)?)
}

fn mailbox() -> anyhow::Result<EmailSource<'static>> {
    Ok(EmailSource {
        id: MAILBOX.parse()?,
        name: "Inbox",
        account_username: "alice@example.com",
    })
}

/// The ends of the keys of a mail: its own, the one of its conversation when it is imported, and that one in a list.
fn key_ends(raw: &str) -> anyhow::Result<[String; 3]> {
    let source = mailbox()?;
    let uid = ImapUid::try_new(7)?;
    let parsed = read(raw)?;
    let own = compute_external_key(source.id, &parsed);
    let cfg: MailSettings = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    let messages = vec![(ImapFolder::try_new("INBOX")?, uid, parsed)];
    let imported =
        prepare_email_thread_document_for_import(source, &cfg, messages, None, &[])?.external_key;
    let head = MailHead::from(Headers::parse(raw.as_bytes()));
    let own_in_list =
        (head.message_id.as_ref()).map(|id| compute_external_key_from_message_id(source.id, id));
    let in_list = compute_thread_id_for_sorted_members(
        source.id,
        &[ThreadIdMember {
            message_id: head.message_id.as_ref().map(MessageId::as_ref),
            in_reply_to: head.in_reply_to.first().map(String::as_str),
            references: &head.references,
            external_key: own_in_list.as_deref(),
            subject: &head.raw_subject,
            uid,
        }],
    );
    let end = |key: &str| key.rsplit(':').next().unwrap_or_default().to_owned();
    Ok([end(&own), end(&imported), end(&in_list)])
}

/// The keys are in the database. If one of them changes, a sync imports the same mail again.
#[rstest]
#[case::message_id("From: Lee <lee@example.com>\r\nMessage-ID: <Tax-2026@Example.COM>\r\n\r\nHi", ["eabc42af32d5bb13cac03dc8", "ac2bd568ac0139f318d14408", "ac2bd568ac0139f318d14408"])]
#[case::message_id_without_brackets("Message-ID: Tax-2026@Example.COM\r\n\r\nHi", ["eabc42af32d5bb13cac03dc8", "ac2bd568ac0139f318d14408", "ac2bd568ac0139f318d14408"])]
#[case::message_id_over_two_lines("Message-ID: <Tax  2026\r\n @Example.COM>\r\n\r\nHi", ["87a442b4332de656956374f7", "229d60cafa1ee22fe071114e", "229d60cafa1ee22fe071114e"])]
#[case::references_come_first("Message-ID: <c@example.com>\r\nIn-Reply-To: <B@example.com>\r\nReferences: <A@example.com> <B@example.com>\r\n\r\nHi", ["854e118927e60aec4b61b5ea", "1aa5666d81f917c8ac4a5c68", "1aa5666d81f917c8ac4a5c68"])]
#[case::references_with_spaces("Message-ID: <c@example.com>\r\nReferences: <A  1@example.com>\r\n\r\nHi", ["854e118927e60aec4b61b5ea", "b9e79627b5a324313651730e", "b9e79627b5a324313651730e"])]
#[case::reply_without_references("Message-ID: <c@example.com>\r\nIn-Reply-To: <B@example.com>\r\n\r\nHi", ["854e118927e60aec4b61b5ea", "12133742a1b033cd239635f3", "12133742a1b033cd239635f3"])]
#[case::reply_without_an_id_of_its_own("From: lee@example.com\r\nIn-Reply-To: <B@example.com>\r\n\r\nHi", ["5a61c9ed23d01efc5641767a", "12133742a1b033cd239635f3", "12133742a1b033cd239635f3"])]
#[case::nothing_but_text("X-Test: 1\r\n\r\nHi", ["5be875a9e16e9f3b6d412b5f", "2f3f432d5939a0c78cf0bbc4", "d792e132870f28d184f23219"])]
#[case::everything_but_an_id("From: \"Lee M.\" <Lee@Example.com>\r\nSubject: Re: [School]  Trip\r\nDate: Fri, 11 Dec 2026 10:00:00 -0230\r\n\r\nSee  you\r\n\r\n\r\n there ", ["76565a8ab141bf3658b1fc7f", "24d57022116ad0f167711d9e", "14287d207374f9e2b69c1d8e"])]
#[case::two_senders("From: Bob <BOB@Example.com>, alice@example.com, Lee\r\n\r\nHi", ["2483e5c381c5bf240ea1002b", "4f7faaec4ac6a4342b770d3d", "d792e132870f28d184f23219"])]
#[case::a_group_of_senders("From: Family: Bob <bob@example.com>, alice@example.com;\r\n\r\nHi", ["2483e5c381c5bf240ea1002b", "4f7faaec4ac6a4342b770d3d", "d792e132870f28d184f23219"])]
#[case::a_list("From: Lee <lee@example.com>\r\nList-Id: \"PTA News\" <PTA.school.example>\r\n\r\nHi", ["50fcf84092caa516c3d38051", "2cfd300225824bd425aa1d92", "d792e132870f28d184f23219"])]
#[case::a_list_without_a_sender("List-Id: <pta.school.example>\r\n\r\nHi", ["1600e3f8f3ec62c3908c3607", "8ddd35e271eaf280efbcd93c", "d792e132870f28d184f23219"])]
#[case::other_letters("From: =?UTF-8?B?0KjQutC+0LvQsA==?= <news@school.example>\r\nSubject: =?UTF-8?B?0KDQsNGB0L/QuNGB0LDQvdC40LU=?=\r\n\r\nHi", ["7e2dd86a514260d04e6602ab", "9a21f55d84ddb660a6069613", "814bfec1d828bddd9115e75f"])]
#[case::rare_characters("From: lee@example.com\r\nSubject: a\u{202e}b\u{200b}c\r\nContent-Type: text/plain; charset=utf-8\r\n\r\na\u{202e}b\u{200b}c", ["0f90244a69ce005146c80b30", "c7cc360bd9414bc173203633", "76c7fac9680e22d4d64264d0"])]
#[case::only_html("From: lee@example.com\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<style>p{}</style><p>a &amp; b\u{200b}<ul><li>c</ul>", ["247d1f8a9cf1fa884cf47a83", "2388830af741331402c9cc19", "d792e132870f28d184f23219"])]
#[case::html_with_an_empty_text("From: lee@example.com\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n \r\n--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<style>p{}</style><p>a &amp; b\u{200b}<ul><li>c</ul>\r\n--B--\r\n", ["9321bae7237162aec8a30c4a", "6b8b8f5add03cf80e737622b", "d792e132870f28d184f23219"])]
#[case::two_texts("From: lee@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\none\r\n--B\r\n\r\ntwo\r\n--B--\r\n", ["d3e5cd8d58de2733447f3853", "c2bc6e58075ff0f7b32eac6e", "d792e132870f28d184f23219"])]
#[case::a_year_that_does_not_exist("From: lee@example.com\r\nDate: Fri, 31 Dec 9999 23:59:59 +0000\r\n\r\nHi", ["5a61c9ed23d01efc5641767a", "da2610182029e38d12dd723b", "d792e132870f28d184f23219"])]
fn the_same_mail_keeps_its_keys(
    #[case] raw: &str,
    #[case] expected: [&str; 3],
) -> anyhow::Result<()> {
    assert_eq!(key_ends(raw)?, expected);
    Ok(())
}

/// The limits for the length of these values are a part of the format of the keys.
#[rstest]
#[case::subject("From: lee@example.com\r\nSubject: ", "s", 200, "\r\n\r\nHi", ["9729dbb8a76fdaae547175ef", "b3411a6eb594b6392b90c5ad", "8ce2cce7d3eec2283cead861"])]
#[case::sender("From: ", "a", 180, "@example.com\r\n\r\nHi", ["5598cef4b8594cfdf8578045", "9a9e5f73c20d470ccf8d7938", "d792e132870f28d184f23219"])]
#[case::text("From: lee@example.com\r\n\r\n", "t", 256, "", ["85f5cd7b5e088e5f37413165", "1e9bfa55c08dc109b42d5d64", "d792e132870f28d184f23219"])]
#[case::message_id("Message-ID: <", "i", 256, "@example.com>\r\n\r\nHi", ["ed1b61d00396dc984e2e33a8", "9e33073715e30a96a3b90f96", "9e33073715e30a96a3b90f96"])]
#[case::reference("From: lee@example.com\r\nReferences: <", "r", 180, "@example.com>\r\n\r\nHi", ["5a61c9ed23d01efc5641767a", "c0de4ca5e7d0f2546014272c", "c0de4ca5e7d0f2546014272c"])]
fn long_values_keep_their_keys(
    #[case] before: &str,
    #[case] letter: &str,
    #[case] limit: usize,
    #[case] after: &str,
    #[case] expected: [&str; 3],
) -> anyhow::Result<()> {
    let raw = format!("{before}{}{after}", letter.repeat(limit + 10));
    assert_eq!(key_ends(&raw)?, expected);
    Ok(())
}

/// A sync looks for a mail under all of these keys.
#[test]
fn a_mail_is_known_under_the_keys_of_its_conversations() -> anyhow::Result<()> {
    let raw = "Message-ID: <c@example.com>\r\nIn-Reply-To: <B@example.com>\r\nReferences: <A@example.com> <B@example.com>\r\n\r\nHi";
    let keys = keys_of_message(mailbox()?.id, &read(raw)?);
    let id = MAILBOX.replace('-', "");
    let expected = [
        format!("thread:{id}:1aa5666d81f917c8ac4a5c68"),
        format!("thread:{id}:12133742a1b033cd239635f3"),
        format!("thread:{id}:12133742a1b033cd239635f3"),
        format!("thread:{id}:2009e2ac8a09485a9362e944"),
        format!("thread:{id}:4ab43bee222815d691dae515"),
        format!("email:{id}:854e118927e60aec4b61b5ea"),
    ];
    assert_eq!(keys, expected);
    // The import reads 20 references and 5 replies.
    let ids: String = (0..40).map(|i| format!("<{i}@example.com>")).collect();
    let raw = format!("References: {ids}\r\nIn-Reply-To: {ids}\r\n\r\nHi");
    assert_eq!(keys_of_message(mailbox()?.id, &read(&raw)?).len(), 27);
    Ok(())
}

#[rstest]
#[case::address("From: Lee <LEE@School.example>", "lee@school.example", true)]
#[case::name("From: Lee M. <a@example.com>", "lee m", true)]
#[case::name_that_looks_like_an_address(
    "From: \"school.example\" <a@evil.example>",
    "school.example",
    false
)]
#[case::name_without_an_address("From: Lee", "lee", true)]
#[case::second_sender(
    "From: a@example.com, Lee <lee@school.example>",
    "lee@school.example",
    true
)]
#[case::other_letters("From: =?UTF-8?B?0KjQmtCe0JvQkA==?= <a@example.com>", "школа", true)]
#[case::reply_to(
    "From: a@example.com\r\nReply-To: lee@school.example",
    "school.example",
    false
)]
#[case::list_id(
    "From: a@example.com\r\nList-Id: PTA <pta.school.example>",
    "pta.school.example",
    true
)]
#[case::name_of_a_list(
    "From: a@example.com\r\nList-Id: PTA News <pta.school.example>",
    "pta news",
    true
)]
#[case::no_sender("Subject: Hi", "unknown", false)]
fn a_sender_rule_finds_the_same_mails(
    #[case] head: &str,
    #[case] from_contains: &str,
    #[case] found: bool,
) -> anyhow::Result<()> {
    assert_eq!(rule_finds(head, from_contains, None)?, found);
    Ok(())
}

#[test]
fn a_sender_rule_reads_only_the_start_of_long_values() -> anyhow::Result<()> {
    // The last address that counts is number 50, and an address counts up to its character 180.
    let senders = |n: usize| {
        let others = "a@example.com, ".repeat(n - 1);
        format!("From: {others}lee@school.example")
    };
    assert!(rule_finds(&senders(50), "lee@school.example", None)?);
    assert!(!rule_finds(&senders(51), "lee@school.example", None)?);
    let long = |n: usize| format!("From: {}@school.example", "a".repeat(n));
    assert!(rule_finds(&long(165), "@school.example", None)?);
    assert!(!rule_finds(&long(166), "@school.example", None)?);
    let name = |n: usize| format!("From: {}lee <a@example.com>", "b".repeat(n));
    assert!(rule_finds(&name(97), "lee", None)?);
    assert!(!rule_finds(&name(98), "lee", None)?);
    let subject = |n: usize| format!("Subject: {}trip", "c".repeat(n));
    assert!(rule_finds(&subject(296), "", Some("trip"))?);
    assert!(!rule_finds(&subject(297), "", Some("trip"))?);
    assert!(rule_finds("X-Test: 1", "", Some("(no subject)"))?);
    Ok(())
}

fn rule_finds(head: &str, from: &str, subject: Option<&str>) -> anyhow::Result<bool> {
    let mut cfg: MailSettings = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    cfg.sender_rules = vec![SenderRule {
        from_contains: from.to_owned(),
        subject_contains: subject.map(str::to_owned),
        tags: Vec::new(),
    }];
    let parsed = read(&format!("{head}\r\n\r\nHi"))?;
    Ok(matching_rules(&cfg, &parsed).next().is_some())
}

#[test]
fn a_sender_rule_reads_a_subject_as_it_was_sent() -> anyhow::Result<()> {
    let head = "From: lee@example.com\r\nSubject: Tr\u{200b}ip";
    assert!(rule_finds(head, "", Some("tr\u{200b}ip"))?);
    assert!(!rule_finds(head, "", Some("trip"))?);
    Ok(())
}

/// If this text changes, mails that did not change look edited.
#[test]
fn the_saved_text_of_a_mail_stays_the_same() -> anyhow::Result<()> {
    let cfg: MailSettings = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    let full = concat!(
        "From: \"Lee M.\" <Lee@Example.com>, bob@example.com\r\n",
        "Reply-To: office@school.example\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Cc: Bob <bob@example.com>\r\n",
        "Subject: Re: [School]  Trip\r\n",
        "Date: Fri, 11 Dec 2026 10:00:00 -0230\r\n",
        "Message-ID: <C  1@Example.com>\r\n",
        "In-Reply-To: <B@Example.com>\r\n",
        "References: <A@Example.com> <A@Example.com> <B@Example.com>\r\n",
        "\r\n",
        "See you\r\n",
    );
    let saved = |raw: &str| -> anyhow::Result<[String; 4]> {
        let inbox = ImapFolder::try_new("INBOX")?;
        let one = prepare_email_document(mailbox()?, "INBOX", &cfg, read(raw)?)?
            .context("expected document")?;
        let messages = vec![(inbox, ImapUid::try_new(7)?, read(raw)?)];
        let thread =
            prepare_email_thread_document_for_import(mailbox()?, &cfg, messages, None, &[])?;
        Ok([one.title, one.body, thread.title, thread.body])
    };
    assert_eq!(
        saved(full)?,
        [
            "Re: [School] Trip",
            concat!(
                "Email from Lee M. <Lee@Example.com>, bob@example.com - Re: [School] Trip\n",
                "\n",
                "- **Source:** Inbox (`INBOX`)\n",
                "- **Account:** `alice@example.com`\n",
                "- **From:** Lee M. <Lee@Example.com>, bob@example.com\n",
                "- **Reply-To:** office@school.example\n",
                "- **To:** Alice <alice@example.com>\n",
                "- **Cc:** Bob <bob@example.com>\n",
                "- **Date:** 2026-12-11T12:30:00+00:00\n",
                "- **Message-ID:** `<C 1@Example.com>`\n",
                "- **In-Reply-To:** `<B@Example.com>`\n",
                "- **References:** `<A@Example.com> <A@Example.com> <B@Example.com>`\n",
                "\n",
                "---\n",
                "\n",
                "See you"
            ),
            "Trip",
            concat!(
                "Email thread (1 message) between Lee M. - Trip\n",
                "\n",
                "- **Source:** Inbox (`INBOX`)\n",
                "- **Account:** `alice@example.com`\n",
                "- **Messages:** 1 (2026-12-11T12:30:00Z)\n",
                "- **Participants:** Lee M.\n",
                "\n",
                "---\n",
                "\n",
                "## Lee M. (2026-12-11 12:30 UTC)\n",
                "\n",
                "- **From:** Lee M. <Lee@Example.com>, bob@example.com\n",
                "- **Reply-To:** office@school.example\n",
                "- **To:** Alice <alice@example.com>\n",
                "- **Cc:** Bob <bob@example.com>\n",
                "- **Date:** 2026-12-11T12:30:00Z\n",
                "- **Subject:** Re: [School] Trip\n",
                "- **Message-ID:** `<C 1@Example.com>`\n",
                "\n",
                "See you\n"
            )
        ]
    );
    assert_eq!(
        saved("X-Test: 1\r\n\r\n")?,
        [
            "(No subject)",
            concat!(
                "Email from Unknown - (No subject)\n",
                "\n",
                "- **Source:** Inbox (`INBOX`)\n",
                "- **Account:** `alice@example.com`\n",
                "- **From:** Unknown\n"
            ),
            "(No subject)",
            concat!(
                "Email thread (1 message) between Unknown - (No subject)\n",
                "\n",
                "- **Source:** Inbox (`INBOX`)\n",
                "- **Account:** `alice@example.com`\n",
                "- **Messages:** 1\n",
                "- **Participants:** Unknown\n",
                "\n",
                "---\n",
                "\n",
                "## Unknown (Unknown date)\n",
                "\n",
                "- **From:** Unknown\n",
                "- **Subject:** (No subject)\n"
            )
        ]
    );
    Ok(())
}

/// Nobody should save or read what a person cannot see. The keys and the sender rules still use what was sent.
#[test]
fn hidden_characters_are_not_saved() -> anyhow::Result<()> {
    let hidden = "\u{200b}\u{202e}\u{e0041}";
    let raw = format!(
        "From: L{hidden}ee <lee@ex\u{200b}ample.com>\r\nSubject: Tr{hidden}ip\r\nMessage-ID: <a{hidden}@example.com>\r\nReferences: <b{hidden}@example.com>\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>H{hidden}\u{1b}i&#x202E;&#xE0041;</p>\r\n--B\r\nContent-Type: application/pdf; name=\"le{hidden}ase.pdf\"\r\n\r\n%PDF-1\r\n--B--\r\n"
    );
    let cfg: MailSettings = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    let one = prepare_email_document(mailbox()?, "INBOX", &cfg, read(&raw)?)?
        .context("expected document")?;
    let messages = vec![(
        ImapFolder::try_new("INBOX")?,
        ImapUid::try_new(7)?,
        read(&raw)?,
    )];
    let thread = prepare_email_thread_document_for_import(mailbox()?, &cfg, messages, None, &[])?;
    [one, thread].into_iter().for_each(|saved| {
        assert_eq!(saved.title, "Trip");
        assert_eq!(saved.files[0].filename, "lease.pdf");
        assert_eq!(
            saved.messages[0].sender.as_deref(),
            Some("Lee <lee@ex\u{fffd}ample.com>")
        );
        assert!(saved.body.trim_end().ends_with("\n\nHi"), "{}", saved.body);
        assert!(
            !saved
                .body
                .contains(['\u{200b}', '\u{202e}', '\u{e0041}', '\u{1b}']),
            "{:?}",
            saved.body
        );
    });
    Ok(())
}

/// The key must not change with the rules for what is hidden.
#[test]
fn text_that_a_mail_program_does_not_show_is_only_in_the_key() -> anyhow::Result<()> {
    let head = "From: lee@example.com\r\nContent-Type: ";
    let plain = read(&format!("{head}text/plain\r\n\r\nNow"))?;
    let both = read(&format!(
        "{head}multipart/alternative; boundary=B\r\n\r\n--B\r\n\r\nNow\r\n--B\r\nContent-Type: text/html\r\n\r\n<p>Lunch?</p>\r\n--B--\r\n"
    ))?;
    assert_eq!(both.body_text, "Lunch?");
    let id = mailbox()?.id;
    assert_eq!(
        compute_external_key(id, &both),
        compute_external_key(id, &plain)
    );
    Ok(())
}
