use std::collections::{HashMap, HashSet};

use myctx_console_api::Timestamp;
use myctx_console_api::plugins::{
    EmailFeedHitView, EmailImportStatusWire, EmailThreadMemberView, GetEmailOutcomeView,
    PaperlessPreviewOutcomeView, PluginKindWire,
};
use myctx_types::{
    ExternalKey, ImapFolder, ImapUid, ImapUidValidity, MAX_THREAD_IMPORT_MESSAGES, PaperlessDocId,
    PluginUuid, RecordUuid, SpaceName,
};
use uuid::Uuid;

use super::*;

fn sample_plugin_id() -> anyhow::Result<PluginUuid> {
    Ok(PluginUuid::from_non_nil(Uuid::from_u128(1))?)
}

fn sample_hit(
    kind: PluginKindWire,
    folder: &str,
    uid: u32,
    status: EmailImportStatusWire,
) -> anyhow::Result<EmailFeedHitView> {
    Ok(EmailFeedHitView {
        plugin_id: sample_plugin_id()?,
        plugin_name: "Personal Gmail".to_string(),
        kind,
        folder: ImapFolder::try_optional(Some(folder))?,
        uidvalidity: Some(ImapUidValidity::try_new(7)?),
        uid: Some(ImapUid::try_new(uid)?),
        from: "\"Lee\" <lee@example.com>".to_string(),
        to: "alice@example.com".to_string(),
        subject: "Invoice".to_string(),
        date: Some(Timestamp::UNIX_EPOCH),
        message_id: None,
        size_bytes: 1024,
        unseen: false,
        has_attachments: uid == 2,
        external_key: Some(ExternalKey::try_new(format!("email:{folder}:{uid}"))?),
        import_status: status,
        existing_document_id: None,
        existing_space: None,
        doc_id: (kind == PluginKindWire::Paperless)
            .then(|| PaperlessDocId::try_new(u64::from(uid)))
            .transpose()?,
        correspondent: (kind == PluginKindWire::Paperless).then(|| "City Clinic".to_string()),
        document_type: None,
        paperless_tags: None,
        original_file_name: None,
        external_uri: None,
        archive_serial_number: None,
        thread_id: None,
        thread_count: 1,
        thread_participants: Vec::new(),
        thread_messages: Vec::new(),
    })
}

#[test]
fn imap_keys_distinguish_identical_uids_across_folders_and_prevent_wrong_external_key()
-> anyhow::Result<()> {
    let inbox_hit = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        42,
        EmailImportStatusWire::New,
    )?;
    let mut archive_hit = sample_hit(
        PluginKindWire::Imap,
        "Archive",
        42,
        EmailImportStatusWire::New,
    )?;
    archive_hit.external_key = None;

    // Identical `(plugin_id, uidvalidity, uid)` in different folders produce distinct keys.
    assert_ne!(hit_key(&inbox_hit), hit_key(&archive_hit));

    // Previewing INBOX UID 42 must NOT leak its external_key when resolving Archive UID 42.
    let inbox_preview = GetEmailOutcomeView {
        plugin_id: inbox_hit.plugin_id,
        plugin_name: "Personal Gmail".to_string(),
        folder: ImapFolder::try_new("INBOX")?,
        uid: ImapUid::try_new(42)?,
        uidvalidity: ImapUidValidity::try_new(7)?,
        from: "Lee <lee@example.com>".to_string(),
        to: None,
        cc: None,
        reply_to: None,
        subject: "Inbox msg".to_string(),
        date: None,
        message_id: None,
        external_key: ExternalKey::try_new("email:inbox-only")?,
        import_status: EmailImportStatusWire::New,
        existing_document_id: None,
        existing_space: None,
        body: "Hi".to_string(),
        body_total_chars: 2,
        body_truncated: false,
        attachments: Vec::new(),
    };
    let mut cache = HashMap::new();
    cache.insert(email_preview_key(&inbox_preview), inbox_preview.clone());

    assert_eq!(
        resolve_cached_external_key(&archive_hit, Some(&inbox_preview), &cache),
        None
    );
    let mut inbox_no_key = inbox_hit;
    inbox_no_key.external_key = None;
    assert_eq!(
        resolve_cached_external_key(&inbox_no_key, Some(&inbox_preview), &cache),
        Some(ExternalKey::try_new("email:inbox-only")?)
    );
    Ok(())
}

#[test]
fn bounded_thread_import_updates_only_submitted_members_and_preserves_existing_docs()
-> anyhow::Result<()> {
    let existing_doc = RecordUuid::from_non_nil(Uuid::from_u128(500))?;
    let new_chain_doc = RecordUuid::from_non_nil(Uuid::from_u128(900))?;
    let src_id = sample_plugin_id()?;

    // 26-member thread where member #1 was already independently imported.
    let members: Vec<_> = (1..=26u32)
        .map(|i| {
            Ok(EmailThreadMemberView {
                uid: ImapUid::try_new(i)?,
                uidvalidity: ImapUidValidity::try_new(7)?,
                folder: ImapFolder::try_new("INBOX")?,
                from: "Lee <lee@example.com>".to_string(),
                subject: format!("Re: Thread {i}"),
                date: None,
                has_attachments: false,
                external_key: Some(ExternalKey::try_new(format!("email:{i}"))?),
                import_status: if i == 1 {
                    EmailImportStatusWire::Imported
                } else {
                    EmailImportStatusWire::New
                },
                existing_document_id: (i == 1).then_some(existing_doc),
                existing_space: (i == 1).then(|| SpaceName::try_new("family")).transpose()?,
                matched: true,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut hit = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        26,
        EmailImportStatusWire::New,
    )?;
    hit.thread_count = 26;
    hit.thread_messages = members;

    let covered: HashSet<FeedItemKey> = hit
        .thread_messages
        .iter()
        .take(MAX_THREAD_IMPORT_MESSAGES)
        .map(|m| member_preview_key(src_id, m))
        .collect();

    let alice_space = SpaceName::try_new("alice")?;
    apply_thread_import_result(
        &mut hit,
        &covered,
        EmailImportStatusWire::Imported,
        new_chain_doc,
        &alice_space,
    );

    // Member #1 kept its original independent document link!
    assert_eq!(
        hit.thread_messages[0].existing_document_id,
        Some(existing_doc)
    );
    assert_eq!(
        hit.thread_messages[0]
            .existing_space
            .as_ref()
            .map(SpaceName::as_str),
        Some("family")
    );
    // Member #25 was covered and got the new chain document.
    assert_eq!(
        hit.thread_messages[24].import_status,
        EmailImportStatusWire::Imported
    );
    assert_eq!(
        hit.thread_messages[24].existing_document_id,
        Some(new_chain_doc)
    );
    // Member #26 was NOT submitted and remains New (aggregate status stays New!).
    assert_eq!(
        hit.thread_messages[25].import_status,
        EmailImportStatusWire::New
    );
    assert_eq!(hit.thread_messages[25].existing_document_id, None);
    assert_eq!(hit.import_status, EmailImportStatusWire::New);
    Ok(())
}

#[test]
fn feed_helpers_handle_senders_thread_status_and_filters() -> anyhow::Result<()> {
    let imap = sample_hit(PluginKindWire::Imap, "INBOX", 1, EmailImportStatusWire::New)?;
    let pl = sample_hit(
        PluginKindWire::Paperless,
        "",
        2,
        EmailImportStatusWire::Imported,
    )?;
    let dismissed = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        3,
        EmailImportStatusWire::Dismissed,
    )?;

    assert_eq!(extract_sender_display("\"Lee\" <lee@example.com>"), "Lee");
    assert_eq!(hit_sender_label(&pl), "City Clinic");
    assert!(is_batch_selectable(&imap));
    assert!(!is_batch_selectable(&pl));
    assert!(is_batch_selectable(&dismissed));

    let all = vec![imap, pl, dismissed];
    assert_eq!(
        filter_visible_hits(&all, FeedStatusFilter::New, false).len(),
        1
    );
    assert_eq!(
        filter_visible_hits(&all, FeedStatusFilter::Imported, false).len(),
        1
    );
    assert_eq!(
        filter_visible_hits(&all, FeedStatusFilter::Dismissed, false).len(),
        1
    );
    assert_eq!(
        filter_visible_hits(&all, FeedStatusFilter::All, true).len(),
        1
    );

    let counts = compute_status_counts(&all);
    assert_eq!(counts.new, 1);
    assert_eq!(counts.imported, 1);
    assert_eq!(counts.dismissed, 1);
    assert_eq!(counts.total, 3);
    Ok(())
}

#[test]
fn custom_import_fields_validate_space_title_relation_and_note() -> anyhow::Result<()> {
    let doc_id = RecordUuid::now_v7();
    let family = SpaceName::try_new("family")?;
    let c = build_custom_import_fields(&CustomImportInput {
        target_space: family.clone(),
        base_title: "Original",
        use_custom: true,
        custom_title_raw: "Custom Title",
        custom_tags_csv: "Finance, Tax, finance",
        link_to_id: Some(doc_id),
        link_relation: crate::routes::LinkRelationPreset::EvidenceFor,
        link_note_raw: "Attached bill",
        prefix_raw: " Travel / 2026/ ",
    })?;
    assert_eq!(c.space.as_ref().map(SpaceName::as_str), Some("family"));
    assert_eq!(c.prefix.as_deref().map(String::as_str), Some("Travel/2026"));
    assert_eq!(
        c.title.as_ref().map(myctx_types::DocumentTitle::as_str),
        Some("Custom Title")
    );
    assert_eq!(c.tags, vec!["finance".to_string(), "tax".to_string()]);
    assert_eq!(c.link_to_id, Some(doc_id));
    assert_eq!(
        c.link_relation
            .as_ref()
            .map(myctx_types::LinkRelation::as_str),
        Some("evidence_for")
    );
    assert_eq!(
        c.link_note
            .as_ref()
            .map(myctx_types::ShortDescription::as_str),
        Some("Attached bill")
    );

    // Invalid title fails cleanly with typed error variant.
    let err = build_custom_import_fields(&CustomImportInput {
        target_space: family,
        base_title: "Orig",
        use_custom: true,
        custom_title_raw: "bad\ntitle",
        custom_tags_csv: "",
        link_to_id: None,
        link_relation: crate::routes::LinkRelationPreset::EvidenceFor,
        link_note_raw: "",
        prefix_raw: "",
    });
    assert!(matches!(err, Err(FeedImportError::Title(_))));
    Ok(())
}

#[test]
fn default_attachment_selection_skips_inline_and_non_importable_attachments() {
    let atts = vec![
        myctx_console_api::plugins::EmailAttachmentMetaView {
            filename: "invoice.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            size_bytes: 1024,
            importable: true,
            is_inline: false,
        },
        myctx_console_api::plugins::EmailAttachmentMetaView {
            filename: "logo.png".to_string(),
            mime_type: "image/png".to_string(),
            size_bytes: 512,
            importable: true,
            is_inline: true,
        },
        myctx_console_api::plugins::EmailAttachmentMetaView {
            filename: "archive.zip".to_string(),
            mime_type: "application/zip".to_string(),
            size_bytes: 2048,
            importable: false,
            is_inline: false,
        },
    ];
    let selected = default_attachment_selection(&atts);
    assert_eq!(selected, HashSet::from([0]));

    let start_of_today = 1_700_000_000_000.0;
    assert_eq!(
        feed_date_group_label_from_ms(start_of_today + 3_600_000.0, start_of_today),
        "TODAY"
    );
    assert_eq!(
        feed_date_group_label_from_ms(start_of_today - 3.0 * 86_400_000.0, start_of_today),
        "THIS WEEK"
    );
    assert_eq!(
        feed_date_group_label_from_ms(start_of_today - 14.0 * 86_400_000.0, start_of_today),
        "EARLIER"
    );
}

#[test]
fn build_feed_list_entries_inserts_group_headers_and_keys_by_item_and_status() -> anyhow::Result<()>
{
    let today_ts: Timestamp = "2026-12-20T12:00:00Z".parse()?;
    let earlier_ts: Timestamp = "2026-01-01T00:00:00Z".parse()?;
    let src = sample_plugin_id()?;
    let mut first = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        10,
        EmailImportStatusWire::New,
    )?;
    first.date = Some(today_ts);
    let mut second = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        11,
        EmailImportStatusWire::Imported,
    )?;
    second.date = Some(today_ts);
    let mut third = sample_hit(
        PluginKindWire::Imap,
        "Receipts",
        10,
        EmailImportStatusWire::New,
    )?;
    third.date = Some(earlier_ts);

    let entries = build_feed_list_entries_with(vec![first, second, third], |date| {
        if date == Some(today_ts) {
            "Today"
        } else {
            "Earlier"
        }
    });
    let keys: Vec<FeedListKey> = entries.iter().map(FeedListEntry::key).collect();
    let uv7 = Some(ImapUidValidity::try_new(7)?);
    let inbox = Some(ImapFolder::try_new("INBOX")?);
    let receipts = Some(ImapFolder::try_new("Receipts")?);
    assert_eq!(
        keys,
        vec![
            FeedListKey::Group("Today", 0),
            FeedListKey::Hit {
                key: FeedItemKey::Imap {
                    plugin_id: src,
                    folder: inbox.clone(),
                    uidvalidity: uv7,
                    uid: Some(ImapUid::try_new(10)?),
                },
                status: EmailImportStatusWire::New,
                thread_count: 1,
                thread_status_counts: (0, 0, 0),
            },
            FeedListKey::Hit {
                key: FeedItemKey::Imap {
                    plugin_id: src,
                    folder: inbox,
                    uidvalidity: uv7,
                    uid: Some(ImapUid::try_new(11)?),
                },
                status: EmailImportStatusWire::Imported,
                thread_count: 1,
                thread_status_counts: (0, 0, 0),
            },
            FeedListKey::Group("Earlier", 0),
            FeedListKey::Hit {
                key: FeedItemKey::Imap {
                    plugin_id: src,
                    folder: receipts,
                    uidvalidity: uv7,
                    uid: Some(ImapUid::try_new(10)?),
                },
                status: EmailImportStatusWire::New,
                thread_count: 1,
                thread_status_counts: (0, 0, 0),
            },
        ]
    );
    Ok(())
}

#[test]
fn build_feed_list_entries_disambiguates_non_monotonic_repeated_group_headers() -> anyhow::Result<()>
{
    let today_ts: Timestamp = "2026-12-20T12:00:00Z".parse()?;
    let earlier_ts: Timestamp = "2026-01-01T00:00:00Z".parse()?;
    let mut first = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        10,
        EmailImportStatusWire::New,
    )?;
    first.date = Some(today_ts);
    let mut second = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        11,
        EmailImportStatusWire::New,
    )?;
    second.date = Some(earlier_ts);
    let mut third = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        12,
        EmailImportStatusWire::New,
    )?;
    third.date = Some(today_ts);

    let entries = build_feed_list_entries_with(vec![first, second, third], |date| {
        if date == Some(today_ts) {
            "Today"
        } else {
            "Earlier"
        }
    });
    let group_keys: Vec<FeedListKey> = entries
        .iter()
        .map(FeedListEntry::key)
        .filter(|k| matches!(k, FeedListKey::Group(_, _)))
        .collect();
    assert_eq!(
        group_keys,
        vec![
            FeedListKey::Group("Today", 0),
            FeedListKey::Group("Earlier", 0),
            FeedListKey::Group("Today", 1),
        ]
    );
    Ok(())
}

#[test]
fn feed_list_key_changes_when_partial_thread_member_is_imported() -> anyhow::Result<()> {
    let imported_doc_id = RecordUuid::from_non_nil(Uuid::from_u128(99))?;
    let make_member =
        |uid: u32, status: EmailImportStatusWire| -> anyhow::Result<EmailThreadMemberView> {
            Ok(EmailThreadMemberView {
                uid: ImapUid::try_new(uid)?,
                uidvalidity: ImapUidValidity::try_new(7)?,
                folder: ImapFolder::try_new("INBOX")?,
                from: "Lee <lee@example.com>".to_string(),
                subject: format!("Re: Thread {uid}"),
                date: None,
                has_attachments: false,
                external_key: Some(ExternalKey::try_new(format!("email:{uid}"))?),
                import_status: status,
                existing_document_id: (status == EmailImportStatusWire::Imported)
                    .then_some(imported_doc_id),
                existing_space: (status == EmailImportStatusWire::Imported)
                    .then(|| SpaceName::try_new("alice"))
                    .transpose()?,
                matched: false,
            })
        };

    let mut before = sample_hit(PluginKindWire::Imap, "INBOX", 2, EmailImportStatusWire::New)?;
    before.thread_count = 2;
    before.thread_messages = vec![
        make_member(1, EmailImportStatusWire::New)?,
        make_member(2, EmailImportStatusWire::New)?,
    ];

    let mut after = before.clone();
    after.thread_messages[0] = make_member(1, EmailImportStatusWire::Imported)?;
    recompute_thread_aggregate(&mut after);
    assert_eq!(after.import_status, EmailImportStatusWire::New);

    let key_before = FeedListEntry::Hit(Box::new(before)).key();
    let key_after = FeedListEntry::Hit(Box::new(after)).key();
    assert_ne!(key_before, key_after);
    assert!(matches!(
        key_before,
        FeedListKey::Hit {
            status: EmailImportStatusWire::New,
            thread_count: 2,
            thread_status_counts: (2, 0, 0),
            ..
        }
    ));
    assert!(matches!(
        key_after,
        FeedListKey::Hit {
            status: EmailImportStatusWire::New,
            thread_count: 2,
            thread_status_counts: (1, 1, 0),
            ..
        }
    ));
    Ok(())
}

#[test]
fn triage_candidate_group_labels_paperless_keys_chains_and_thread_status() -> anyhow::Result<()> {
    let h1 = sample_hit(PluginKindWire::Imap, "INBOX", 1, EmailImportStatusWire::New)?;
    let h2 = sample_hit(PluginKindWire::Imap, "INBOX", 2, EmailImportStatusWire::New)?;
    let h3 = sample_hit(PluginKindWire::Imap, "INBOX", 3, EmailImportStatusWire::New)?;
    let visible = vec![h1.clone(), h2.clone(), h3.clone()];

    // Advances to next item, falls back to previous when at end, and returns None if missing/solo.
    assert_eq!(
        next_triage_candidate(&visible, &hit_key(&h1)),
        Some(h2.clone())
    );
    assert_eq!(next_triage_candidate(&visible, &hit_key(&h3)), Some(h2));
    assert_eq!(
        next_triage_candidate(std::slice::from_ref(&h1), &hit_key(&h1)),
        None
    );
    assert_eq!(next_triage_candidate(&[], &hit_key(&h1)), None);
    let missing = sample_hit(
        PluginKindWire::Imap,
        "INBOX",
        99,
        EmailImportStatusWire::New,
    )?;
    assert_eq!(next_triage_candidate(&visible, &hit_key(&missing)), None);

    // Table group labels and non-finite date fallbacks.
    assert_eq!(feed_table_group_label("TODAY"), "Today");
    assert_eq!(feed_table_group_label("THIS WEEK"), "This Week");
    assert_eq!(feed_table_group_label("EARLIER"), "Earlier");
    assert_eq!(feed_table_group_label("OTHER"), "Earlier");
    assert_eq!(
        feed_date_group_label_from_ms(f64::NAN, 1_700_000_000_000.0),
        "EARLIER"
    );
    assert_eq!(
        feed_date_group_label_from_ms(1_700_000_000_000.0, f64::INFINITY),
        "EARLIER"
    );

    // hit_doc_id prefers explicit doc_id and falls back to uid; paperless_preview_key matches hit_key.
    let mut pl = sample_hit(
        PluginKindWire::Paperless,
        "",
        42,
        EmailImportStatusWire::New,
    )?;
    let doc_777 = PaperlessDocId::try_new(777)?;
    let doc_42 = PaperlessDocId::try_new(42)?;
    pl.doc_id = Some(doc_777);
    assert_eq!(hit_doc_id(&pl), Some(doc_777));
    let mut pl_no_doc_id = pl.clone();
    pl_no_doc_id.doc_id = None;
    assert_eq!(hit_doc_id(&pl_no_doc_id), Some(doc_42));

    let pl_preview = PaperlessPreviewOutcomeView {
        plugin_id: pl.plugin_id,
        plugin_name: pl.plugin_name.clone(),
        doc_id: doc_777,
        title: "Clinic bill".to_string(),
        correspondent: Some("City Clinic".to_string()),
        document_type: None,
        tags: Vec::new(),
        created: None,
        archive_serial_number: None,
        original_file_name: None,
        external_key: ExternalKey::try_new("paperless:777")?,
        external_uri: "https://paperless.example.com/documents/777/".to_string(),
        default_save_pdf: false,
        import_status: EmailImportStatusWire::New,
        existing_document_id: None,
        existing_space: None,
        content: "Body".to_string(),
        content_total_chars: 4,
        content_truncated: false,
    };
    assert_eq!(paperless_preview_key(&pl_preview), hit_key(&pl));

    // is_email_chain and chain_count across IMAP single, IMAP chain, and Paperless.
    let make_member =
        |uid: u32, status: EmailImportStatusWire| -> anyhow::Result<EmailThreadMemberView> {
            Ok(EmailThreadMemberView {
                uid: ImapUid::try_new(uid)?,
                uidvalidity: ImapUidValidity::try_new(7)?,
                folder: ImapFolder::try_new("INBOX")?,
                from: "Lee <lee@example.com>".to_string(),
                subject: format!("Re: {uid}"),
                date: None,
                has_attachments: false,
                external_key: Some(ExternalKey::try_new(format!("email:{uid}"))?),
                import_status: status,
                existing_document_id: None,
                existing_space: None,
                matched: true,
            })
        };

    assert!(!is_email_chain(&h1));
    assert_eq!(chain_count(&h1), 1);

    let mut by_count = h1.clone();
    by_count.thread_count = 4;
    assert!(is_email_chain(&by_count));
    assert_eq!(chain_count(&by_count), 4);

    let mut by_members = h1;
    by_members.thread_count = 1;
    by_members.thread_messages = vec![
        make_member(1, EmailImportStatusWire::New)?,
        make_member(2, EmailImportStatusWire::Imported)?,
        make_member(3, EmailImportStatusWire::Dismissed)?,
    ];
    assert!(is_email_chain(&by_members));
    assert_eq!(chain_count(&by_members), 3);

    pl.thread_count = 5;
    assert!(!is_email_chain(&pl));
    assert_eq!(chain_count(&pl), 1);

    // compute_thread_status precedence: New > Imported > all Dismissed > Archived (including empty).
    assert_eq!(compute_thread_status(&[]), EmailImportStatusWire::Archived);
    assert_eq!(
        compute_thread_status(&[
            make_member(1, EmailImportStatusWire::Imported)?,
            make_member(2, EmailImportStatusWire::New)?,
        ]),
        EmailImportStatusWire::New
    );
    assert_eq!(
        compute_thread_status(&[
            make_member(1, EmailImportStatusWire::Dismissed)?,
            make_member(2, EmailImportStatusWire::Imported)?,
            make_member(3, EmailImportStatusWire::Archived)?,
        ]),
        EmailImportStatusWire::Imported
    );
    assert_eq!(
        compute_thread_status(&[
            make_member(1, EmailImportStatusWire::Dismissed)?,
            make_member(2, EmailImportStatusWire::Dismissed)?,
        ]),
        EmailImportStatusWire::Dismissed
    );
    assert_eq!(
        compute_thread_status(&[
            make_member(1, EmailImportStatusWire::Dismissed)?,
            make_member(2, EmailImportStatusWire::Archived)?,
        ]),
        EmailImportStatusWire::Archived
    );
    Ok(())
}
