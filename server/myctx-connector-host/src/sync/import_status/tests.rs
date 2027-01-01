use std::collections::{HashMap, HashSet};

use anyhow::{Context as _, Result};
use jiff::Timestamp;
use myctx_connector_api::{Conversation, DocumentDetails, ItemRef, ListedItem, Member};
use myctx_database::connected_accounts::triage::ImportedRecord;
use myctx_types::{
    ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, ExternalKey, ImapMessageFetchRef,
    PaperlessDocId, PaperlessDocumentRef, RecordUuid, SpaceName, SyncPart,
};

use super::*;
use crate::sync::item::open_item;

#[test]
fn classify_email_status_enforces_imported_archived_dismissed_new_precedence() -> Result<()> {
    let document_id = RecordUuid::now_v7();
    let mut existing = HashMap::new();
    existing.insert(
        "k_imp".to_string(),
        ImportedRecord {
            id: document_id,
            space: SpaceName::try_new("alice")?,
            archived: false,
        },
    );
    existing.insert(
        "k_arch".to_string(),
        ImportedRecord {
            id: document_id,
            space: SpaceName::try_new("family")?,
            archived: true,
        },
    );

    let mut dismissed = HashSet::new();
    dismissed.insert("k_imp".to_string());
    dismissed.insert("k_arch".to_string());
    dismissed.insert("k_dis".to_string());

    // Imported overrides Dismissed
    let (st, id, sp) = classify_email_status(Some("k_imp"), &existing, &dismissed);
    assert_eq!(st, EmailImportStatus::Imported);
    assert_eq!(id, Some(document_id));
    assert_eq!(sp.as_ref().map(SpaceName::as_str), Some("alice"));

    // Archived overrides Dismissed
    let (st, id, sp) = classify_email_status(Some("k_arch"), &existing, &dismissed);
    assert_eq!(st, EmailImportStatus::Archived);
    assert_eq!(id, Some(document_id));
    assert_eq!(sp.as_ref().map(SpaceName::as_str), Some("family"));

    // Dismissed when not in context.records
    let (st, id, sp) = classify_email_status(Some("k_dis"), &existing, &dismissed);
    assert_eq!(st, EmailImportStatus::Dismissed);
    assert!(id.is_none());
    assert!(sp.is_none());

    // Unknown or missing key -> New
    assert_eq!(
        classify_email_status(Some("k_new"), &existing, &dismissed).0,
        EmailImportStatus::New
    );
    assert_eq!(
        classify_email_status(None, &existing, &dismissed).0,
        EmailImportStatus::New
    );
    Ok(())
}

fn make_raw_hit(
    connected_account_id: ConnectedAccountUuid,
    connected_account_name: &str,
    uid: u32,
    day: u32,
    ext_key: &str,
) -> Result<FeedItem> {
    let dt = format!("2026-12-{day:02}T12:00:00Z").parse::<Timestamp>()?;
    Ok(FeedItem {
        connected_account_id,
        connected_account_name: ConnectedAccountName::try_new(connected_account_name)?,
        kind: ConnectorKind::Imap,
        item: ListedItem {
            item: ItemRef::of(&ImapMessageFetchRef::try_new("INBOX", uid, 100)?)?,
            key: Some(ExternalKey::try_new(ext_key)?),
            title: format!("{connected_account_name} msg {uid}"),
            from: "sender@example.com".to_string(),
            to: "alice@example.com".to_string(),
            date: Some(dt),
            order: uid.into(),
            message_id: Some(format!("<{ext_key}@example.com>")),
            size_bytes: 512,
            unseen: true,
            has_files: false,
            conversation: None,
            document: None,
        },
    })
}

#[test]
fn a_status_counts_only_its_own_connected_account() -> Result<()> {
    let [work, family] = [
        ConnectedAccountUuid::now_v7(),
        ConnectedAccountUuid::now_v7(),
    ];
    let hits = vec![
        make_raw_hit(work, "Work", 30, 30, "work-30")?,
        make_raw_hit(work, "Work", 29, 29, "work-29")?,
        make_raw_hit(work, "Work", 28, 28, "work-28")?,
        make_raw_hit(family, "Family", 2, 2, "family-2")?,
    ];
    let existing = HashMap::from([(
        "work-30".to_owned(),
        ImportedRecord {
            id: RecordUuid::now_v7(),
            space: SpaceName::try_new("alice")?,
            archived: false,
        },
    )]);
    let dismissed = HashSet::from(["work-29".to_owned()]);
    let status = |id, name| {
        let folder = Some(SyncPart::try_new("INBOX")?);
        anyhow::Ok(EmailFeedConnectedAccountStatus::ok(
            id,
            ConnectedAccountName::try_new(name)?,
            ConnectorKind::Imap,
            folder,
            0,
        ))
    };
    let connected_accounts = vec![status(work, "Work")?, status(family, "Family")?];
    let (connected_accounts, counts, messages) =
        annotate_feed_payload(connected_accounts, hits, &existing, &dismissed)?;
    assert_eq!((messages.len(), counts.total, counts.new), (4, 4, 2));
    assert_eq!((counts.imported, counts.dismissed), (1, 1));
    let shown: Vec<_> = connected_accounts
        .iter()
        .map(|s| (s.hit_count, s.new_count))
        .collect();
    assert_eq!(shown, [(3, 1), (1, 1)]);
    Ok(())
}

#[test]
fn unified_feed_merges_and_annotates_imap_and_paperless_hits() -> Result<()> {
    let imap_id = ConnectedAccountUuid::now_v7();
    let pl_id = ConnectedAccountUuid::now_v7();
    let dt_pl = "2026-12-20T09:00:00Z".parse::<Timestamp>()?;
    let pl_doc_id = PaperlessDocId::try_new(418)?;
    let pl_key = format!("paperless:{}:418", pl_id.as_uuid().simple());

    let imap_hit = make_raw_hit(imap_id, "Personal Gmail", 5, 18, "imap-key-5")?;
    let pl_hit = FeedItem {
        connected_account_id: pl_id,
        connected_account_name: ConnectedAccountName::try_new("Home Paperless")?,
        kind: ConnectorKind::Paperless,
        item: ListedItem {
            item: ItemRef::of(&PaperlessDocumentRef { doc_id: pl_doc_id })?,
            key: Some(ExternalKey::try_new(&pl_key)?),
            title: "2025 Federal Tax Return".to_string(),
            from: "IRS".to_string(),
            to: String::new(),
            date: Some(dt_pl),
            order: pl_doc_id.get(),
            message_id: None,
            size_bytes: 0,
            unseen: false,
            has_files: true,
            conversation: None,
            document: Some(DocumentDetails {
                correspondent: Some("IRS".to_string()),
                document_type: Some("Tax Return".to_string()),
                tags: vec!["Taxes".to_string()],
                original_file_name: Some("form_1040.pdf".to_string()),
                external_uri: "paperless:doc/418".to_string(),
                archive_serial_number: Some(1042),
            }),
        },
    };

    let scan = pl_hit.item.item.clone();
    let merged = vec![pl_hit, imap_hit];
    let connected_accounts = vec![
        EmailFeedConnectedAccountStatus::ok(
            imap_id,
            ConnectedAccountName::try_new("Personal Gmail")?,
            ConnectorKind::Imap,
            Some(SyncPart::try_new("INBOX")?),
            1,
        ),
        EmailFeedConnectedAccountStatus::ok(
            pl_id,
            ConnectedAccountName::try_new("Home Paperless")?,
            ConnectorKind::Paperless,
            None,
            1,
        ),
    ];

    let mut dismissed = HashSet::new();
    dismissed.insert(pl_key);
    let (out_connected_accounts, counts, messages) =
        annotate_feed_payload(connected_accounts, merged, &HashMap::new(), &dismissed)?;

    assert_eq!(out_connected_accounts.len(), 2);
    assert_eq!(counts.total, 2);
    assert_eq!(counts.new, 1);
    assert_eq!(counts.dismissed, 1);
    assert_eq!(messages[0].kind, ConnectorKind::Paperless);
    assert_eq!(open_item(&messages[0].item)?, (pl_id, scan));
    let document = messages[0].document.as_ref().context("no document")?;
    assert_eq!(document.correspondent.as_deref(), Some("IRS"));
    assert_eq!(document.external_uri, "paperless:doc/418");
    assert_eq!(messages[0].from, "IRS");
    assert_eq!(messages[0].subject, "2025 Federal Tax Return");
    assert!(messages[0].has_attachments);
    assert_eq!(messages[0].import_status, EmailImportStatus::Dismissed);
    assert_eq!(messages[1].kind, ConnectorKind::Imap);
    assert_eq!(messages[1].import_status, EmailImportStatus::New);
    assert_eq!(messages[0].thread_count, 1);
    assert!(messages[0].thread_id.is_none());
    assert!(messages[0].thread_messages.is_empty());
    assert_eq!(messages[1].thread_count, 1);
    assert!(messages[1].thread_id.is_none());
    assert!(messages[1].thread_messages.is_empty());
    Ok(())
}

/// A conversation of these messages, as a connector lists it.
fn conversation(
    connected_account_id: ConnectedAccountUuid,
    keys: &[&str],
) -> Result<Vec<FeedItem>> {
    let mut items = (1u32..)
        .zip(keys)
        .map(|(uid, key)| make_raw_hit(connected_account_id, "Gmail", uid, uid, key))
        .collect::<Result<Vec<_>>>()?;
    let members = items
        .iter()
        .map(|FeedItem { item, .. }| Member {
            item: item.item.clone(),
            key: item.key.clone(),
            from: item.from.clone(),
            title: item.title.clone(),
            date: item.date,
            has_files: item.has_files,
            matched: true,
        })
        .collect();
    let mut newest = items.pop().context("no messages")?;
    newest.item.conversation = Some(Conversation {
        key: THREAD.to_owned(),
        participants: vec!["Alice".to_owned(), "CPA".to_owned()],
        members,
    });
    Ok(vec![newest])
}

const THREAD: &str = "thread-of-the-tax-documents";

#[test]
fn a_row_of_a_conversation_shows_what_the_connected_account_listed() -> Result<()> {
    let mut listed = conversation(ConnectedAccountUuid::now_v7(), &["tax-1", "tax-2", "tax-3"])?;
    let conversation = listed[0]
        .item
        .conversation
        .as_mut()
        .context("no conversation")?;
    conversation
        .members
        .iter_mut()
        .zip([false, true, false])
        .for_each(|(member, matched)| member.matched = matched);
    let (_, _, rows) = annotate_feed_payload(vec![], listed, &HashMap::new(), &HashSet::new())?;
    let matched: Vec<_> = rows[0].thread_messages.iter().map(|m| m.matched).collect();
    assert_eq!(matched, [false, true, false]);
    assert_eq!(rows[0].thread_participants, ["Alice", "CPA"]);
    assert_eq!(rows[0].thread_id.as_deref(), Some(THREAD));
    Ok(())
}

#[test]
fn thread_aware_import_status_bubbles_new_replies_and_tracks_imported_threads() -> Result<()> {
    let src_id = ConnectedAccountUuid::now_v7();
    let [k1, k2, k3] = ["tax-1", "tax-2", "tax-3"].map(str::to_owned);
    let grouped_two = conversation(src_id, &[&k1, &k2])?;
    let document_id = RecordUuid::now_v7();

    // 1. M1 individually imported, M2 is New -> thread bubbles back to New!
    let mut existing = HashMap::new();
    existing.insert(
        k1.clone(),
        ImportedRecord {
            id: document_id,
            space: SpaceName::try_new("family")?,
            archived: false,
        },
    );
    let (_, _, res1) =
        annotate_feed_payload(vec![], grouped_two.clone(), &existing, &HashSet::new())?;
    assert_eq!(res1[0].import_status, EmailImportStatus::New);
    assert_eq!(
        res1[0].thread_messages[0].import_status,
        EmailImportStatus::Imported
    );
    assert_eq!(
        res1[0].thread_messages[1].import_status,
        EmailImportStatus::New
    );

    // 2. M1 imported, M2 dismissed (no New members) -> thread status is Imported!
    let mut dismissed = HashSet::new();
    dismissed.insert(k2.clone());
    let (_, _, res2) = annotate_feed_payload(vec![], grouped_two.clone(), &existing, &dismissed)?;
    assert_eq!(res2[0].import_status, EmailImportStatus::Imported);
    assert_eq!(res2[0].existing_document_id, Some(document_id));

    // 3. Thread imported as ONE doc (`thread:<src32>:<hash24>`) from {k1, k2}:
    //    a) With [M1, M2] -> Imported!
    let conversation_document = ImportedRecord {
        id: document_id,
        space: SpaceName::try_new("family")?,
        archived: false,
    };
    let thread_existing: HashMap<_, _> = [THREAD, &k1, &k2]
        .into_iter()
        .map(|key| (key.to_owned(), conversation_document.clone()))
        .collect();
    let (_, _, res3a) = annotate_feed_payload(
        vec![],
        grouped_two.clone(),
        &thread_existing,
        &HashSet::new(),
    )?;
    assert_eq!(res3a[0].import_status, EmailImportStatus::Imported);
    assert_eq!(res3a[0].existing_document_id, Some(document_id));
    assert!(
        res3a[0]
            .thread_messages
            .iter()
            .all(|m| m.import_status == EmailImportStatus::Imported)
    );

    //    b) New reply M3 arrives -> k3 is not saved -> bubbles back to New!
    let grouped_three = conversation(src_id, &[&k1, &k2, &k3])?;
    let (_, _, res3b) =
        annotate_feed_payload(vec![], grouped_three, &thread_existing, &HashSet::new())?;
    assert_eq!(res3b[0].import_status, EmailImportStatus::New);
    assert_eq!(
        res3b[0].thread_messages[0].import_status,
        EmailImportStatus::Imported
    );
    assert_eq!(
        res3b[0].thread_messages[1].import_status,
        EmailImportStatus::Imported
    );
    assert_eq!(
        res3b[0].thread_messages[2].import_status,
        EmailImportStatus::New
    );

    //    c) Nobody knows which messages it has -> none may count as saved
    let without_messages = HashMap::from([(THREAD.to_owned(), conversation_document)]);
    let (_, _, res3c) = annotate_feed_payload(
        vec![],
        grouped_two.clone(),
        &without_messages,
        &HashSet::new(),
    )?;
    assert_eq!(res3c[0].import_status, EmailImportStatus::New);

    // 4. All members dismissed -> Dismissed
    let all_dismissed: HashSet<String> = [k1.clone(), k2].into_iter().collect();
    let (_, _, res4) =
        annotate_feed_payload(vec![], grouped_two.clone(), &HashMap::new(), &all_dismissed)?;
    assert_eq!(res4[0].import_status, EmailImportStatus::Dismissed);

    // 5. Archived thread (and no New/Imported members) -> Archived
    let mut archived_map = HashMap::new();
    archived_map.insert(
        k1,
        ImportedRecord {
            id: document_id,
            space: SpaceName::try_new("family")?,
            archived: true,
        },
    );
    let (_, _, res5) = annotate_feed_payload(vec![], grouped_two, &archived_map, &dismissed)?;
    assert_eq!(res5[0].import_status, EmailImportStatus::Archived);
    assert_eq!(res5[0].existing_document_id, Some(document_id));
    Ok(())
}
