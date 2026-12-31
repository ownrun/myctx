use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use jiff::Timestamp;
use jiff::civil::date;
use myctx_connector_api::{Conversation, DocumentDetails, ListedItem, Member};
use myctx_types::{
    ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, ExternalKey, ImapMessageFetchRef,
    PaperlessDocId, PaperlessDocumentRef, RecordUuid, SpaceName, SyncPart, UserId,
};
use uuid::Uuid;

use super::cache::{
    CachedFeedPayload, ExistingDocumentInfo, FeedCacheKey, FeedHeaderCache, FeedItem,
};
use super::feed::{
    annotate_feed_payload, classify_email_status, listed_folder, truncate_preview_body,
};
use super::item::open_item;
use super::locks::{InFlightGuard, advisory_lock_key};
use super::*;

#[test]
fn in_flight_guard_enforces_single_flight_and_releases_on_error() -> anyhow::Result<()> {
    let set = Mutex::new(HashSet::new());
    let id = ConnectedAccountUuid::now_v7();

    // 1. Acquire blocks concurrent re-entry, drop releases cleanly
    {
        let _guard = InFlightGuard::try_acquire(&set, id).context("initial acquire succeeds")?;
        assert!(
            InFlightGuard::try_acquire(&set, id).is_none(),
            "second acquire while held must fail"
        );
    }
    assert!(
        InFlightGuard::try_acquire(&set, id).is_some(),
        "acquire after drop must succeed"
    );

    // Propagate a specific error through the guard's scope so a failed
    // acquisition cannot accidentally satisfy the assertion.
    let run = || -> Result<()> {
        let _guard = InFlightGuard::try_acquire(&set, id).context("acquire before failure")?;
        Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
    };
    let Err(error) = run() else {
        anyhow::bail!("expected the sync to fail");
    };
    let cause = error.downcast::<std::io::Error>()?;
    assert_eq!(cause.kind(), std::io::ErrorKind::TimedOut);
    InFlightGuard::try_acquire(&set, id).context("acquire after error")?;
    Ok(())
}

#[tokio::test]
async fn in_flight_guard_releases_on_async_cancellation_and_timeout() -> anyhow::Result<()> {
    let set = Arc::new(Mutex::new(HashSet::new()));
    let id = ConnectedAccountUuid::now_v7();

    let set_clone = set.clone();
    let timed_out = tokio::time::timeout(Duration::from_millis(20), async move {
        let _guard = InFlightGuard::try_acquire(&set_clone, id)
            .context("acquire inside cancellable future")?;
        assert!(InFlightGuard::try_acquire(&set_clone, id).is_none());
        tokio::time::sleep(Duration::from_secs(60)).await;
        Ok::<(), anyhow::Error>(())
    })
    .await;
    if let Ok(inner) = timed_out {
        inner?;
        anyhow::bail!("future should time out and be dropped");
    }

    // Guard must have been dropped synchronously on cancellation.
    assert!(
        InFlightGuard::try_acquire(&set, id).is_some(),
        "connected account must not remain wedged after timeout/cancellation"
    );
    Ok(())
}

#[test]
fn advisory_lock_key_is_deterministic_and_distinct_for_close_uuidv7s() {
    let a = ConnectedAccountUuid::now_v7();
    let b = ConnectedAccountUuid::now_v7();
    assert_eq!(advisory_lock_key(a), advisory_lock_key(a));
    assert_ne!(advisory_lock_key(a), advisory_lock_key(b));
}

#[test]
fn preview_body_truncation_and_search_folder_selection_work() -> anyhow::Result<()> {
    let (body, total, trunc) = truncate_preview_body("  hello world  ", 20);
    assert_eq!(body, "hello world");
    assert_eq!(total, 11);
    assert!(!trunc);

    let (body_ru, total_ru, trunc_ru) = truncate_preview_body("Привет мир", 6);
    assert_eq!(body_ru, "Привет");
    assert_eq!(total_ru, 10);
    assert!(trunc_ru);

    // The requested folder, else the first one of the connected account. A connected account without folders has none.
    let all_mail = SyncPart::try_new("[Gmail]/All Mail")?;
    let receipts = SyncPart::try_new("Receipts")?;
    let configured = [all_mail.clone(), SyncPart::try_new("INBOX")?];
    assert_eq!(listed_folder(None, &configured), Some(all_mail));
    assert_eq!(
        listed_folder(Some(&receipts), &configured),
        Some(receipts.clone())
    );
    assert_eq!(listed_folder(Some(&receipts), &[]), None);

    // 100-char lower bound matches MCP get_email(max_body_chars: 100)
    let long_body = "x".repeat(250);
    let (short, total_long, trunc_long) =
        truncate_preview_body(&long_body, 100usize.clamp(100, 40_000));
    assert_eq!(short.len(), 100);
    assert_eq!(total_long, 250);
    assert!(trunc_long);
    Ok(())
}

fn dummy_cached_payload(tag: &str) -> Result<CachedFeedPayload> {
    Ok(CachedFeedPayload {
        connected_accounts: vec![EmailFeedConnectedAccountStatus::ok(
            ConnectedAccountUuid::now_v7(),
            ConnectedAccountName::try_new(tag)?,
            ConnectorKind::Imap,
            Some(SyncPart::try_new("INBOX")?),
            0,
        )],
        hits: Vec::new(),
        next: Vec::new(),
    })
}

fn test_owner_id(tag: u128) -> Result<UserId> {
    Ok(UserId::from_non_nil(Uuid::from_u128(
        0x0190_0000_0000_7000_8000_0000_0000_0000 | tag,
    ))?)
}

fn feed_key(owner: UserId, query: Option<&str>, limit: usize) -> FeedCacheKey {
    FeedCacheKey {
        revisions: vec![],
        owner_user_id: owner,
        connected_account_id: None,
        kind: None,
        folder: None,
        query: query.map(str::to_string),
        from: None,
        since: None,
        before: None,
        cursor: None,
        limit,
    }
}

#[test]
fn feed_header_cache_enforces_tenant_isolation_ttl_caps_and_invalidation() -> Result<()> {
    let ttl = Duration::from_secs(45);
    let mut cache = FeedHeaderCache::new(ttl, 64, 16);
    let t0 = Instant::now();
    let alice = test_owner_id(1)?;
    let bob = test_owner_id(2)?;
    let u1 = test_owner_id(11)?;
    let u2 = test_owner_id(12)?;
    let u3 = test_owner_id(13)?;
    let u4 = test_owner_id(14)?;
    let u5 = test_owner_id(15)?;

    // 1. Tenant isolation: identical query for alice vs bob never collides
    let alice_k = feed_key(alice, Some("invoice"), 30);
    let bob_k = feed_key(bob, Some("invoice"), 30);
    cache.insert(alice_k.clone(), dummy_cached_payload("alice-src")?, t0);
    cache.insert(bob_k.clone(), dummy_cached_payload("bob-src")?, t0);

    let mut edited = alice_k.clone();
    edited
        .revisions
        .push((ConnectedAccountUuid::now_v7(), Timestamp::now()));
    assert!(cache.get(&edited, t0).is_none());
    cache.insert(edited.clone(), dummy_cached_payload("new mailbox")?, t0);
    let later = edited.revisions[0].1 + jiff::SignedDuration::from_secs(1);
    edited.revisions[0].1 = later;
    assert!(cache.get(&edited, t0).is_none());

    let alice_cached = cache
        .get(&alice_k, t0 + Duration::from_secs(10))
        .ok_or_else(|| anyhow::anyhow!("missing alice cache entry"))?;
    assert_eq!(
        alice_cached.connected_accounts[0].connected_account_name,
        "alice-src"
    );
    let bob_cached = cache
        .get(&bob_k, t0 + Duration::from_secs(10))
        .ok_or_else(|| anyhow::anyhow!("missing bob cache entry"))?;
    assert_eq!(
        bob_cached.connected_accounts[0].connected_account_name,
        "bob-src"
    );

    // 2. TTL expiry: returns None at/after 45s and removes stale entry
    assert!(cache.get(&alice_k, t0 + Duration::from_secs(45)).is_none());
    assert!(cache.get(&bob_k, t0 + Duration::from_secs(46)).is_none());

    // 3. Per-owner cap (<= 16): filling alice's 17th entry evicts alice's LRU ONLY, never bob's!
    let t1 = t0 + Duration::from_secs(50);
    let bob_keep = feed_key(bob, Some("keep"), 30);
    cache.insert(bob_keep.clone(), dummy_cached_payload("bob-keep")?, t1);
    (0..16).try_for_each(|i| -> Result<()> {
        let k = feed_key(alice, Some(&format!("q{i}")), 30);
        cache.insert(k, dummy_cached_payload(&format!("a{i}"))?, t1);
        Ok(())
    })?;
    // Touch q0 so q1 becomes Alice's LRU
    assert!(cache.get(&feed_key(alice, Some("q0"), 30), t1).is_some());
    cache.insert(
        feed_key(alice, Some("q16"), 30),
        dummy_cached_payload("a16")?,
        t1,
    );

    assert!(
        cache.get(&bob_keep, t1).is_some(),
        "per-owner eviction for alice must never evict bob's entry"
    );
    assert!(
        cache.get(&feed_key(alice, Some("q0"), 30), t1).is_some(),
        "recently accessed q0 must survive per-owner LRU eviction"
    );
    assert!(
        cache.get(&feed_key(alice, Some("q1"), 30), t1).is_none(),
        "least recently used q1 must be evicted when alice exceeds 16 entries"
    );
    assert!(cache.get(&feed_key(alice, Some("q16"), 30), t1).is_some());

    // 4. invalidate_owner clears only target owner
    cache.invalidate_owner(alice);
    assert!(cache.get(&feed_key(alice, Some("q0"), 30), t1).is_none());
    assert!(cache.get(&bob_keep, t1).is_some());

    // 5. Global cap (<= 64): evicts expired entries first, then global LRU
    let mut small = FeedHeaderCache::new(ttl, 3, 2);
    let k_exp = feed_key(u1, Some("old"), 30);
    small.insert(k_exp.clone(), dummy_cached_payload("old")?, t0);
    let k_u2 = feed_key(u2, Some("a"), 30);
    let k_u3 = feed_key(u3, Some("a"), 30);
    let t_fresh = t0 + Duration::from_secs(40);
    small.insert(k_u2.clone(), dummy_cached_payload("u2")?, t_fresh);
    small.insert(k_u3.clone(), dummy_cached_payload("u3")?, t_fresh);
    // At t0 + 46s, k_exp is expired; inserting k_u4 must purge k_exp and keep k_u2 & k_u3!
    let k_u4 = feed_key(u4, Some("a"), 30);
    let t_after_exp = t0 + Duration::from_secs(46);
    small.insert(k_u4.clone(), dummy_cached_payload("u4")?, t_after_exp);
    assert!(small.get(&k_exp, t_after_exp).is_none());
    assert!(small.get(&k_u2, t_after_exp).is_some());
    assert!(small.get(&k_u3, t_after_exp).is_some());
    assert!(small.get(&k_u4, t_after_exp).is_some());
    // Inserting k_u5 with all 3 fresh evicts global LRU (k_u2 was touched above before k_u3/k_u4)
    let k_u5 = feed_key(u5, Some("a"), 30);
    small.insert(k_u5.clone(), dummy_cached_payload("u5")?, t_after_exp);
    assert_eq!(small.len(), 3);
    assert!(small.get(&k_u2, t_after_exp).is_none());
    assert!(small.get(&k_u5, t_after_exp).is_some());
    Ok(())
}

#[test]
fn classify_email_status_enforces_imported_archived_dismissed_new_precedence() -> Result<()> {
    let document_id = RecordUuid::now_v7();
    let mut existing = HashMap::new();
    existing.insert(
        "k_imp".to_string(),
        ExistingDocumentInfo {
            id: document_id,
            space: SpaceName::try_new("alice")?,
            archived: false,
        },
    );
    existing.insert(
        "k_arch".to_string(),
        ExistingDocumentInfo {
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

#[test]
fn a_search_is_not_logged() -> Result<()> {
    let req = EmailFeedRequest {
        connected_account_id: None,
        kind: None,
        folder: Some(SyncPart::try_new("INBOX")?),
        query: Some("secret-passport-number".to_string()),
        from: Some("doctor@clinic.example".to_string()),
        since: Some(date(2026, 1, 1)),
        before: Some(date(2026, 12, 31)),
        status: None,
        cursor: None,
        limit: 20,
        refresh: false,
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("secret-passport-number"));
    assert!(!dbg.contains("doctor@clinic.example"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("INBOX"));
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
        ExistingDocumentInfo {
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
        ExistingDocumentInfo {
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
    let conversation_document = ExistingDocumentInfo {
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
        ExistingDocumentInfo {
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
