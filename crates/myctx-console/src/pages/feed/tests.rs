use std::collections::HashSet;

use myctx_console_api::Timestamp;
use myctx_console_api::connected_accounts::{
    ConnectorKindWire, EmailFeedConnectedAccountStatusView, EmailFeedHitView,
    EmailImportStatusWire, EmailThreadMemberView,
};
use myctx_types::{ConnectedAccountItem, ConnectedAccountUuid, ExternalKey, RecordUuid, SpaceName};
use uuid::Uuid;

use super::*;
use crate::systems::{feed_sender, is_email_chain};

fn sample_connected_account_id() -> anyhow::Result<ConnectedAccountUuid> {
    Ok(ConnectedAccountUuid::from_non_nil(Uuid::from_u128(1))?)
}

fn item(id: u32) -> anyhow::Result<ConnectedAccountItem> {
    Ok(ConnectedAccountItem::try_new(format!("item-{id}"))?)
}

fn mail(id: u32, status: EmailImportStatusWire) -> anyhow::Result<EmailThreadMemberView> {
    Ok(EmailThreadMemberView {
        item: item(id)?,
        from: "Lee <lee@example.com>".to_string(),
        subject: format!("Re: {id}"),
        date: None,
        has_attachments: false,
        external_key: None,
        import_status: status,
        existing_document_id: None,
        existing_space: None,
        matched: true,
    })
}

fn sample_hit(
    kind: ConnectorKindWire,
    id: u32,
    status: EmailImportStatusWire,
) -> anyhow::Result<EmailFeedHitView> {
    Ok(EmailFeedHitView {
        connected_account_id: sample_connected_account_id()?,
        connected_account_name: "Personal Gmail".to_string(),
        kind,
        item: item(id)?,
        from: "\"Lee\" <lee@example.com>".to_string(),
        to: "alice@example.com".to_string(),
        subject: "Invoice".to_string(),
        date: Some(Timestamp::UNIX_EPOCH),
        message_id: None,
        size_bytes: 1024,
        unseen: false,
        has_attachments: id == 2,
        external_key: Some(ExternalKey::try_new(format!("email:{id}"))?),
        import_status: status,
        existing_document_id: None,
        existing_space: None,
        correspondent: (kind == ConnectorKindWire::Paperless).then(|| "City Clinic".to_string()),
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
fn bounded_thread_import_updates_only_submitted_members_and_preserves_existing_docs()
-> anyhow::Result<()> {
    let existing_doc = RecordUuid::from_non_nil(Uuid::from_u128(500))?;
    let new_chain_doc = RecordUuid::from_non_nil(Uuid::from_u128(900))?;

    // 26-member thread where member #1 was already independently imported.
    let members: Vec<_> = (1..=26u32)
        .map(|i| {
            if i > 1 {
                return mail(i, EmailImportStatusWire::New);
            }
            Ok(EmailThreadMemberView {
                existing_document_id: Some(existing_doc),
                existing_space: Some(SpaceName::try_new("family")?),
                ..mail(i, EmailImportStatusWire::Imported)?
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut hit = sample_hit(ConnectorKindWire::Imap, 26, EmailImportStatusWire::New)?;
    hit.thread_count = 26;
    hit.thread_messages = members;

    let covered = items_to_import(&hit);
    assert_eq!(covered.len(), 25);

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
    let imap = sample_hit(ConnectorKindWire::Imap, 1, EmailImportStatusWire::New)?;
    let pl = sample_hit(
        ConnectorKindWire::Paperless,
        2,
        EmailImportStatusWire::Imported,
    )?;
    let dismissed = sample_hit(ConnectorKindWire::Imap, 3, EmailImportStatusWire::Dismissed)?;

    assert_eq!(feed_sender(&imap), "Lee");
    assert_eq!(feed_sender(&pl), "City Clinic");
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
        myctx_console_api::connected_accounts::EmailAttachmentMetaView {
            filename: "invoice.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            size_bytes: 1024,
            importable: true,
            is_inline: false,
        },
        myctx_console_api::connected_accounts::EmailAttachmentMetaView {
            filename: "logo.png".to_string(),
            mime_type: "image/png".to_string(),
            size_bytes: 512,
            importable: true,
            is_inline: true,
        },
        myctx_console_api::connected_accounts::EmailAttachmentMetaView {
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
    let mut first = sample_hit(ConnectorKindWire::Imap, 10, EmailImportStatusWire::New)?;
    first.date = Some(today_ts);
    let mut second = sample_hit(ConnectorKindWire::Imap, 11, EmailImportStatusWire::Imported)?;
    second.date = Some(today_ts);
    let mut third = sample_hit(ConnectorKindWire::Imap, 12, EmailImportStatusWire::New)?;
    third.date = Some(earlier_ts);

    let entries = build_feed_list_entries_with(vec![first, second, third], |date| {
        if date == Some(today_ts) {
            "Today"
        } else {
            "Earlier"
        }
    });
    let keys: Vec<FeedListKey> = entries.iter().map(FeedListEntry::key).collect();
    assert_eq!(
        keys,
        vec![
            FeedListKey::Group("Today", 0),
            FeedListKey::Hit {
                key: item(10)?,
                status: EmailImportStatusWire::New,
                mails: Vec::new(),
                thread_count: 1,
            },
            FeedListKey::Hit {
                key: item(11)?,
                status: EmailImportStatusWire::Imported,
                mails: Vec::new(),
                thread_count: 1,
            },
            FeedListKey::Group("Earlier", 0),
            FeedListKey::Hit {
                key: item(12)?,
                status: EmailImportStatusWire::New,
                mails: Vec::new(),
                thread_count: 1,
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
    let mut first = sample_hit(ConnectorKindWire::Imap, 10, EmailImportStatusWire::New)?;
    first.date = Some(today_ts);
    let mut second = sample_hit(ConnectorKindWire::Imap, 11, EmailImportStatusWire::New)?;
    second.date = Some(earlier_ts);
    let mut third = sample_hit(ConnectorKindWire::Imap, 12, EmailImportStatusWire::New)?;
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
    let mut before = sample_hit(ConnectorKindWire::Imap, 2, EmailImportStatusWire::New)?;
    before.thread_count = 2;
    before.thread_messages = vec![
        mail(1, EmailImportStatusWire::New)?,
        mail(2, EmailImportStatusWire::New)?,
    ];

    let mut after = before.clone();
    after.thread_messages[0] = mail(1, EmailImportStatusWire::Imported)?;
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
            ..
        }
    ));
    assert!(matches!(
        key_after,
        FeedListKey::Hit {
            status: EmailImportStatusWire::New,
            thread_count: 2,
            ..
        }
    ));
    Ok(())
}

#[test]
fn triage_candidate_group_labels_paperless_keys_chains_and_thread_status() -> anyhow::Result<()> {
    let h1 = sample_hit(ConnectorKindWire::Imap, 1, EmailImportStatusWire::New)?;
    let h2 = sample_hit(ConnectorKindWire::Imap, 2, EmailImportStatusWire::New)?;
    let h3 = sample_hit(ConnectorKindWire::Imap, 3, EmailImportStatusWire::New)?;
    let visible = vec![h1.clone(), h2.clone(), h3.clone()];

    // Advances to next item, falls back to previous when at end, and returns None if missing/solo.
    assert_eq!(next_triage_candidate(&visible, &h1.item), Some(h2.clone()));
    assert_eq!(next_triage_candidate(&visible, &h3.item), Some(h2));
    assert_eq!(
        next_triage_candidate(std::slice::from_ref(&h1), &h1.item),
        None
    );
    assert_eq!(next_triage_candidate(&[], &h1.item), None);
    let missing = sample_hit(ConnectorKindWire::Imap, 99, EmailImportStatusWire::New)?;
    assert_eq!(next_triage_candidate(&visible, &missing.item), None);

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

    // is_email_chain and chain_count across IMAP single and IMAP chain.
    assert!(!is_email_chain(&h1));
    assert_eq!(chain_count(&h1), 1);

    let mut by_count = h1.clone();
    by_count.thread_count = 4;
    assert!(is_email_chain(&by_count));
    assert_eq!(chain_count(&by_count), 4);

    let mut by_members = h1;
    by_members.thread_count = 1;
    by_members.thread_messages = vec![
        mail(1, EmailImportStatusWire::New)?,
        mail(2, EmailImportStatusWire::Imported)?,
        mail(3, EmailImportStatusWire::Dismissed)?,
    ];
    assert!(is_email_chain(&by_members));
    assert_eq!(chain_count(&by_members), 3);

    // The feed names no messages of this one, so there is nothing to import without a preview.
    assert!(mails(&by_count).is_none());
    let mut scan = by_count;
    scan.kind = ConnectorKindWire::Paperless;
    assert!(!is_email_chain(&scan));
    assert_eq!(chain_count(&scan), 1);

    // compute_thread_status precedence: New > Imported > all Dismissed > Archived (including empty).
    assert_eq!(compute_thread_status(&[]), EmailImportStatusWire::Archived);
    assert_eq!(
        compute_thread_status(&[
            mail(1, EmailImportStatusWire::Imported)?,
            mail(2, EmailImportStatusWire::New)?,
        ]),
        EmailImportStatusWire::New
    );
    assert_eq!(
        compute_thread_status(&[
            mail(1, EmailImportStatusWire::Dismissed)?,
            mail(2, EmailImportStatusWire::Imported)?,
            mail(3, EmailImportStatusWire::Archived)?,
        ]),
        EmailImportStatusWire::Imported
    );
    assert_eq!(
        compute_thread_status(&[
            mail(1, EmailImportStatusWire::Dismissed)?,
            mail(2, EmailImportStatusWire::Dismissed)?,
        ]),
        EmailImportStatusWire::Dismissed
    );
    assert_eq!(
        compute_thread_status(&[
            mail(1, EmailImportStatusWire::Dismissed)?,
            mail(2, EmailImportStatusWire::Archived)?,
        ]),
        EmailImportStatusWire::Archived
    );
    Ok(())
}

#[test]
fn a_conversation_with_other_mails_is_another_row() -> anyhow::Result<()> {
    use EmailImportStatusWire::{Dismissed, New};

    let row = |mails: [(u32, EmailImportStatusWire); 2]| -> anyhow::Result<_> {
        let mut hit = sample_hit(ConnectorKindWire::Imap, 2, EmailImportStatusWire::New)?;
        hit.thread_count = 2;
        hit.thread_messages = mails
            .into_iter()
            .map(|(id, status)| mail(id, status))
            .collect::<Result<_, _>>()?;
        Ok(hit)
    };
    let key = |hit: &EmailFeedHitView| FeedListEntry::Hit(Box::new(hit.clone())).key();
    let first = row([(1, New), (2, Dismissed)])?;
    assert_eq!(key(&first), key(&row([(1, New), (2, Dismissed)])?));
    // The same numbers of new and skipped mails, but other ones.
    let swapped = row([(1, Dismissed), (2, New)])?;
    assert_ne!(key(&first), key(&swapped));
    assert!(same_mails(&first, &swapped));
    let other = row([(3, New), (2, Dismissed)])?;
    assert_ne!(key(&first), key(&other));
    assert!(!same_mails(&first, &other));
    Ok(())
}

#[test]
fn an_archived_conversation_leaves_its_new_mails_new() -> anyhow::Result<()> {
    use EmailImportStatusWire::{Archived, New};

    let mut chain = sample_hit(ConnectorKindWire::Imap, 2, New)?;
    chain.thread_count = 2;
    chain.thread_messages = vec![mail(1, Archived)?, mail(2, New)?];
    let before = chain.clone();
    let document = RecordUuid::from_non_nil(Uuid::from_u128(900))?;
    let items = items_to_import(&chain);
    let space = SpaceName::try_new("alice")?;
    apply_thread_import_result(&mut chain, &items, Archived, document, &space);
    assert_eq!(chain, before);
    Ok(())
}

#[test]
fn a_later_page_keeps_the_warning_of_a_connected_account_that_failed() -> anyhow::Result<()> {
    let status = |id: u128, error: Option<&str>| {
        anyhow::Ok(EmailFeedConnectedAccountStatusView {
            connected_account_id: ConnectedAccountUuid::from_non_nil(Uuid::from_u128(id))?,
            connected_account_name: format!("Mail {id}"),
            kind: ConnectorKindWire::Imap,
            folder: None,
            ok: error.is_none(),
            error: error.map(str::to_owned),
            hit_count: 0,
            new_count: 0,
        })
    };
    let mut known = vec![status(1, Some("offline"))?, status(2, None)?];
    merge_connected_account_statuses(&mut known, vec![status(2, Some("slow"))?]);
    assert_eq!(
        known,
        [status(1, Some("offline"))?, status(2, Some("slow"))?]
    );
    Ok(())
}

#[test]
fn a_row_sends_the_items_of_its_mails_and_shows_their_new_statuses() -> anyhow::Result<()> {
    use EmailImportStatusWire::{Dismissed, Imported, New};

    let mut single = sample_hit(ConnectorKindWire::Imap, 1, New)?;
    assert_eq!(items_to_import(&single), [item(1)?]);
    assert_eq!(items_with_status(&single, New), [item(1)?]);
    apply_statuses(&mut single, &[item(1)?], &[Dismissed]);
    assert_eq!(single.import_status, Dismissed);
    assert!(items_with_status(&single, New).is_empty());

    let mut chain = sample_hit(ConnectorKindWire::Imap, 3, New)?;
    chain.thread_count = 3;
    chain.thread_messages = vec![mail(1, New)?, mail(2, Imported)?, mail(3, New)?];
    assert_eq!(items_to_import(&chain), [item(1)?, item(2)?, item(3)?]);
    // Hide only what is new, so that a saved mail stays as it is.
    let new = items_with_status(&chain, New);
    assert_eq!(new, [item(1)?, item(3)?]);
    // Somebody else imported one of them meanwhile.
    apply_statuses(&mut chain, &new, &[Dismissed, Imported]);
    let statuses: Vec<_> = chain
        .thread_messages
        .iter()
        .map(|mail| mail.import_status)
        .collect();
    assert_eq!(statuses, [Dismissed, Imported, Imported]);
    assert_eq!(chain.import_status, Imported);
    Ok(())
}
