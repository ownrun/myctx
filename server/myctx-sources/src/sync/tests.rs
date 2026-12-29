use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use jiff::Timestamp;
use jiff::civil::date;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_plugin_imap::{ImapSearchHit, compute_external_key_from_message_id};
use myctx_plugin_paperless::{PaperlessDocumentSummary, format_paperless_external_key};
use myctx_types::{
    ExternalKey, ImapFolder, ImapUid, ImapUidValidity, MAX_THREAD_IMPORT_MESSAGES, PaperlessDocId,
    RecordUuid, SourceName, SourceUuid, SpaceName, UserId,
};
use uuid::Uuid;

use super::cache::{
    CachedFeedPayload, ExistingDocumentInfo, FeedCacheKey, FeedHeaderCache, RawFeedHit,
    RawFeedHitPayload, RawImapMember,
};
use super::feed::{
    annotate_feed_payload, classify_email_status, compute_feed_pagination, group_email_threads,
    group_source_imap_members, merge_feed_hits_with_fair_quota, resolve_search_folder,
    sanitize_feed_source_error, truncate_preview_body,
};
use super::import::{normalize_attachment_indices, parse_email_for_import};
use super::locks::{InFlightGuard, advisory_lock_key};
use super::*;
use crate::store::SourceKind;

#[test]
fn in_flight_guard_enforces_single_flight_and_releases_on_error() -> anyhow::Result<()> {
    let set = Mutex::new(HashSet::new());
    let id = SourceUuid::now_v7();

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
    let id = SourceUuid::now_v7();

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
        "source must not remain wedged after timeout/cancellation"
    );
    Ok(())
}

#[test]
fn advisory_lock_key_is_deterministic_and_distinct_for_close_uuidv7s() {
    let a = SourceUuid::now_v7();
    let b = SourceUuid::now_v7();
    assert_eq!(advisory_lock_key(a), advisory_lock_key(a));
    assert_ne!(advisory_lock_key(a), advisory_lock_key(b));
}

#[test]
fn import_links_validate_the_target_relation_and_note_together() -> anyhow::Result<()> {
    assert!(super::ImportLink::parse(None, None, None)?.is_none());
    let target = Some(RecordUuid::now_v7());
    let link = super::ImportLink::parse(target, Some("Evidence_For"), Some("  note "))?
        .context("missing link")?;
    assert_eq!(link.relation.as_str(), "evidence_for");
    assert_eq!(link.note.as_str(), "note");
    assert!(super::ImportLink::parse(target, Some("bad-dash"), None).is_err());
    assert!(super::ImportLink::parse(target, Some("1invalid"), None).is_err());
    assert!(super::ImportLink::parse(target, None, Some("bad\nnote")).is_err());
    assert!(super::ImportLink::parse(None, None, Some("orphan")).is_err());
    let defaults =
        super::ImportLink::parse(target, Some(" "), None)?.context("missing default link")?;
    assert_eq!(defaults.relation.as_str(), "related_to");
    assert_eq!(defaults.note.as_str(), "");
    Ok(())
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

    // resolve_search_folder honors explicit folder, else first configured folder, else INBOX
    let all_mail = ImapFolder::try_new("[Gmail]/All Mail")?;
    let inbox = ImapFolder::try_new("INBOX")?;
    let receipts = ImapFolder::try_new("Receipts")?;
    let configured = vec![all_mail.clone(), inbox.clone()];
    assert_eq!(resolve_search_folder(None, &configured), Some(all_mail));
    assert_eq!(
        resolve_search_folder(Some(&receipts), &configured),
        Some(receipts)
    );
    assert_eq!(resolve_search_folder(None, &[]), Some(inbox));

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
        sources: vec![EmailFeedSourceStatus::ok(
            SourceUuid::now_v7(),
            SourceName::try_new(tag)?,
            SourceKind::Imap,
            Some(ImapFolder::try_new("INBOX")?),
            Some(ImapUidValidity::try_new(1)?),
            0,
        )],
        hits: Vec::new(),
        any_source_has_more: false,
        truncated_by_limit: false,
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
        source_id: None,
        kind: None,
        folder: None,
        query: query.map(str::to_string),
        from: None,
        subject: None,
        since: None,
        before: None,
        unseen_only: false,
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
        .push((SourceUuid::now_v7(), Timestamp::now()));
    assert!(cache.get(&edited, t0).is_none());
    cache.insert(edited.clone(), dummy_cached_payload("new mailbox")?, t0);
    let later = edited.revisions[0].1 + jiff::SignedDuration::from_secs(1);
    edited.revisions[0].1 = later;
    assert!(cache.get(&edited, t0).is_none());

    let alice_cached = cache
        .get(&alice_k, t0 + Duration::from_secs(10))
        .ok_or_else(|| anyhow::anyhow!("missing alice cache entry"))?;
    assert_eq!(alice_cached.sources[0].source_name, "alice-src");
    let bob_cached = cache
        .get(&bob_k, t0 + Duration::from_secs(10))
        .ok_or_else(|| anyhow::anyhow!("missing bob cache entry"))?;
    assert_eq!(bob_cached.sources[0].source_name, "bob-src");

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
fn compute_feed_pagination_advances_strictly_and_prevents_loops() -> Result<()> {
    let d_dec12 = "2026-12-12T10:00:00Z".parse::<Timestamp>()?;
    let d_dec10 = "2026-12-10T08:00:00Z".parse::<Timestamp>()?;

    // No more available -> None, false
    assert_eq!(
        compute_feed_pagination([Some(d_dec12), Some(d_dec10)], None, false),
        (None, false)
    );

    // First page with more available -> oldest date
    assert_eq!(
        compute_feed_pagination([Some(d_dec12), Some(d_dec10)], None, true),
        (Some(date(2026, 12, 10)), true)
    );

    // Subsequent page strictly earlier than requested_before -> advances
    assert_eq!(
        compute_feed_pagination([Some(d_dec10)], Some(date(2026, 12, 12)), true,),
        (Some(date(2026, 12, 10)), true)
    );

    // Guard against loop: oldest_date >= requested_before -> (None, false)
    assert_eq!(
        compute_feed_pagination([Some(d_dec10)], Some(date(2026, 12, 10)), true,),
        (None, false)
    );

    // Undated messages -> (None, false)
    assert_eq!(
        compute_feed_pagination([None, None], None, true),
        (None, false)
    );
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
            covered_keys: None,
        },
    );
    existing.insert(
        "k_arch".to_string(),
        ExistingDocumentInfo {
            id: document_id,
            space: SpaceName::try_new("family")?,
            archived: true,
            covered_keys: None,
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
fn sanitize_feed_source_error_never_leaks_secrets_ips_or_sql() {
    let cases = [
        ServiceError::BadGateway(
            "IMAP connection failed: tcp connect to 10.0.0.42:993 timed out".into(),
        ),
        ServiceError::BadGateway("IMAP login failed for alice@gmail.com password=secret-pw".into()),
        ServiceError::BadGateway("IMAP TLS handshake failed: invalid cert".into()),
        ServiceError::Internal(anyhow::anyhow!(
            "sqlx: relation ingest.sources password leak 192.168.1.5"
        )),
    ];
    cases.into_iter().for_each(|err| {
        let msg = sanitize_feed_source_error(&err);
        assert!(!msg.contains("10.0.0.42"));
        assert!(!msg.contains("192.168.1.5"));
        assert!(!msg.contains("secret-pw"));
        assert!(!msg.contains("sqlx"));
        assert!(!msg.contains("alice@gmail.com"));
    });
}

#[test]
fn email_feed_request_debug_redacts_query_from_and_subject() -> Result<()> {
    let req = EmailFeedRequest {
        source_id: None,
        kind: None,
        folder: Some(ImapFolder::try_new("INBOX")?),
        query: Some("secret-passport-number".to_string()),
        from: Some("doctor@clinic.example".to_string()),
        subject: Some("Confidential lab results".to_string()),
        since: Some(date(2026, 1, 1)),
        before: Some(date(2026, 12, 31)),
        unseen_only: true,
        limit: 20,
        refresh: false,
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("secret-passport-number"));
    assert!(!dbg.contains("doctor@clinic.example"));
    assert!(!dbg.contains("Confidential lab results"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("INBOX"));
    assert!(dbg.contains("unseen_only: true"));
    Ok(())
}

fn make_raw_hit(
    source_id: SourceUuid,
    source_name: &str,
    uid: u32,
    day: u32,
    ext_key: &str,
) -> Result<RawFeedHit> {
    let dt = format!("2026-12-{day:02}T12:00:00Z").parse::<Timestamp>()?;
    Ok(RawFeedHit {
        source_id,
        source_name: SourceName::try_new(source_name)?,
        payload: RawFeedHitPayload::Imap {
            folder: ImapFolder::try_new("INBOX")?,
            uidvalidity: ImapUidValidity::try_new(100)?,
            hit: ImapSearchHit {
                uid: ImapUid::try_new(uid)?,
                from: "sender@example.com".to_string(),
                to: "alice@example.com".to_string(),
                subject: format!("{source_name} msg {uid}"),
                date: Some(dt),
                message_id: Some(format!("<{ext_key}@example.com>")),
                in_reply_to: None,
                references: Vec::new(),
                size_bytes: 512,
                unseen: true,
                has_attachments: false,
            },
        },
        external_key: Some(ExternalKey::try_new(ext_key)?),
    })
}

#[test]
fn fair_per_source_quota_preserves_quiet_mailbox_and_computes_accurate_new_counts() -> Result<()> {
    let noisy_id = SourceUuid::now_v7();
    let quiet_id = SourceUuid::now_v7();

    // 20 newer hits in noisy source (Dec 11..Dec 30)
    let noisy_hits: Vec<RawFeedHit> = (11u32..=30)
        .map(|day| make_raw_hit(noisy_id, "Work", 100 + day, day, &format!("noisy-{day}")))
        .collect::<Result<Vec<_>>>()?;

    // 2 older hits in quiet source (Dec 1, Dec 2) - would be starved without fair quota!
    let quiet_hits = vec![
        make_raw_hit(quiet_id, "Family", 1, 1, "quiet-1")?,
        make_raw_hit(quiet_id, "Family", 2, 2, "quiet-2")?,
    ];

    let (selected, truncated) =
        merge_feed_hits_with_fair_quota(vec![noisy_hits, quiet_hits], 10, true);
    assert!(truncated);
    assert_eq!(selected.len(), 10);

    // Quiet source's 2 older hits MUST both be preserved; noisy gets 8 newest (Dec 23..30)
    let quiet_selected: Vec<u64> = selected
        .iter()
        .filter(|h| h.source_id == quiet_id)
        .map(RawFeedHit::sort_id)
        .collect();
    let noisy_selected: Vec<u64> = selected
        .iter()
        .filter(|h| h.source_id == noisy_id)
        .map(RawFeedHit::sort_id)
        .collect();
    assert_eq!(quiet_selected, vec![2, 1]);
    assert_eq!(noisy_selected, vec![130, 129, 128, 127, 126, 125, 124, 123]);

    // Final order must be strictly newest-first `(date DESC NULLS LAST, uid DESC)`
    selected.windows(2).for_each(|pair| {
        assert!(
            pair[0].date() >= pair[1].date(),
            "selected hits must be sorted newest-first"
        );
    });

    // Annotate against live statuses: 1 noisy imported, 1 noisy dismissed -> noisy has 6 new, quiet has 2 new
    let mut existing = HashMap::new();
    existing.insert(
        "noisy-30".to_string(),
        ExistingDocumentInfo {
            id: RecordUuid::now_v7(),
            space: SpaceName::try_new("alice")?,
            archived: false,
            covered_keys: None,
        },
    );
    let mut dismissed = HashSet::new();
    dismissed.insert("noisy-29".to_string());

    let initial_sources = vec![
        EmailFeedSourceStatus::ok(
            noisy_id,
            SourceName::try_new("Work")?,
            SourceKind::Imap,
            Some(ImapFolder::try_new("INBOX")?),
            Some(ImapUidValidity::try_new(100)?),
            20,
        ),
        EmailFeedSourceStatus::ok(
            quiet_id,
            SourceName::try_new("Family")?,
            SourceKind::Imap,
            Some(ImapFolder::try_new("INBOX")?),
            Some(ImapUidValidity::try_new(100)?),
            2,
        ),
    ];

    let (sources, counts, messages) =
        annotate_feed_payload(initial_sources, selected, &existing, &dismissed);
    assert_eq!(messages.len(), 10);
    assert_eq!(counts.total, 10);
    assert_eq!(counts.new, 8);
    assert_eq!(counts.imported, 1);
    assert_eq!(counts.dismissed, 1);
    assert_eq!(counts.archived, 0);

    let noisy_status = sources
        .iter()
        .find(|s| s.source_id == noisy_id)
        .ok_or_else(|| anyhow::anyhow!("missing noisy source status"))?;
    assert_eq!(noisy_status.hit_count, 8);
    assert_eq!(noisy_status.new_count, 6);

    let quiet_status = sources
        .iter()
        .find(|s| s.source_id == quiet_id)
        .ok_or_else(|| anyhow::anyhow!("missing quiet source status"))?;
    assert_eq!(quiet_status.hit_count, 2);
    assert_eq!(quiet_status.new_count, 2);

    // Edge case: N = 4 sources with limit = 10 (floor = 3, 4 * 3 = 12 > 10) must never exceed limit
    let four_sources: Vec<Vec<RawFeedHit>> = (0..4)
        .map(|idx| {
            let sid = SourceUuid::now_v7();
            (1u32..=6)
                .map(|d| {
                    make_raw_hit(
                        sid,
                        &format!("S{idx}"),
                        d,
                        d + idx * 5,
                        &format!("s{idx}-{d}"),
                    )
                })
                .collect::<Result<Vec<_>>>()
        })
        .collect::<Result<Vec<_>>>()?;
    let (bounded, trunc4) = merge_feed_hits_with_fair_quota(four_sources, 10, true);
    assert!(trunc4);
    assert_eq!(bounded.len(), 10);
    Ok(())
}

#[test]
fn selective_attachment_indices_filtering_validation_and_backward_compat() -> Result<()> {
    // 1. Validation & deterministic deduplication
    assert_eq!(normalize_attachment_indices(&[2, 0, 2, 1])?, vec![0, 1, 2]);
    assert_eq!(normalize_attachment_indices(&[])?, Vec::<usize>::new());
    assert_eq!(normalize_attachment_indices(&[0; 64])?, vec![0]);
    let Err(over_err) = normalize_attachment_indices(&[0; 65]) else {
        anyhow::bail!("expected invalid input for > 64 attachment_indices");
    };
    assert_eq!(over_err.code(), ErrorCode::InvalidInput);

    // 2. Email with: [0] tool.exe (non-importable), [1] logo.png (inline), [2] receipt.pdf (regular)
    let raw_multi = concat!(
        "From: Vendor <billing@vendor.example>\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Subject: Order Receipt\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"B\"\r\n",
        "\r\n",
        "--B\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Thanks for your order.\r\n",
        "--B\r\n",
        "Content-Type: application/octet-stream; name=\"tool.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"tool.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "TVqQAAMAAAA=\r\n",
        "--B\r\n",
        "Content-Type: image/png; name=\"logo.png\"\r\n",
        "Content-Disposition: inline; filename=\"logo.png\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "iVBORw0KGgo=\r\n",
        "--B\r\n",
        "Content-Type: application/pdf; name=\"receipt.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"receipt.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--B--\r\n"
    );

    // Select only regular PDF at index 2 (skipping inline logo at index 1)
    let parsed_pdf_only = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[2]), 1024)?;
    assert_eq!(parsed_pdf_only.attachments.len(), 1);
    assert_eq!(parsed_pdf_only.attachments[0].filename, "receipt.pdf");
    assert!(!parsed_pdf_only.attachments[0].is_inline);

    // Duplicate & unordered indices deduplicate into deterministic MIME order
    let parsed_dedup = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[2, 1, 2]), 1024)?;
    let names_dedup: Vec<&str> = parsed_dedup
        .attachments
        .iter()
        .map(|a| a.filename.as_str())
        .collect();
    assert_eq!(names_dedup, vec!["logo.png", "receipt.pdf"]);

    // Selecting disallowed .exe at index 0 still enforces magic-byte safety guard (0 saved)
    let parsed_exe = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[0]), 1024)?;
    assert!(parsed_exe.attachments.is_empty());

    // Some(vec![]) imports zero attachments even when save_attachments is None or Some(true)
    let parsed_empty_none = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[]), 1024)?;
    assert!(parsed_empty_none.attachments.is_empty());
    let parsed_empty_true =
        parse_email_for_import(raw_multi.as_bytes(), Some(true), Some(&[]), 1024)?;
    assert!(parsed_empty_true.attachments.is_empty());

    // Out-of-range index returns invalid input with "Invalid attachment index"
    let Err(oor_err) = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[3]), 1024) else {
        anyhow::bail!("expected invalid input for out-of-range attachment index");
    };
    assert_eq!(oor_err.code(), ErrorCode::InvalidInput);
    assert!(
        oor_err.to_string().contains("Invalid attachment index"),
        "unexpected error message: {oor_err}"
    );

    // Zero-attachment email: Some(&[]) succeeds; Some(&[0]) is invalid
    let raw_plain = "From: a@example.com\r\nSubject: Plain\r\n\r\nHello.\r\n";
    assert!(
        parse_email_for_import(raw_plain.as_bytes(), None, Some(&[]), 1024)?
            .attachments
            .is_empty()
    );
    let Err(plain_oor) = parse_email_for_import(raw_plain.as_bytes(), None, Some(&[0]), 1024)
    else {
        anyhow::bail!("expected invalid input for index 0 on email without attachments");
    };
    assert_eq!(plain_oor.code(), ErrorCode::InvalidInput);
    assert!(plain_oor.to_string().contains("Invalid attachment index"));

    // Backward-compatible None preserves save_attachments (None/true -> all importable, false -> none)
    let parsed_compat_default = parse_email_for_import(raw_multi.as_bytes(), None, None, 1024)?;
    assert_eq!(parsed_compat_default.attachments.len(), 2);
    let parsed_compat_true = parse_email_for_import(raw_multi.as_bytes(), Some(true), None, 1024)?;
    assert_eq!(parsed_compat_true.attachments.len(), 2);
    let parsed_compat_false =
        parse_email_for_import(raw_multi.as_bytes(), Some(false), None, 1024)?;
    assert!(parsed_compat_false.attachments.is_empty());
    Ok(())
}

#[test]
fn unified_feed_merges_and_annotates_imap_and_paperless_hits() -> Result<()> {
    let imap_id = SourceUuid::now_v7();
    let pl_id = SourceUuid::now_v7();
    let dt_pl = "2026-12-20T09:00:00Z".parse::<Timestamp>()?;
    let pl_doc_id = PaperlessDocId::try_new(418)?;
    let pl_key = format_paperless_external_key(pl_id, pl_doc_id);

    let imap_hit = make_raw_hit(imap_id, "Personal Gmail", 5, 18, "imap-key-5")?;
    let pl_hit = RawFeedHit {
        source_id: pl_id,
        source_name: SourceName::try_new("Home Paperless")?,
        payload: RawFeedHitPayload::Paperless(PaperlessDocumentSummary {
            doc_id: pl_doc_id,
            title: "2025 Federal Tax Return".to_string(),
            correspondent: Some("IRS".to_string()),
            document_type: Some("Tax Return".to_string()),
            tags: vec!["Taxes".to_string()],
            created: Some(dt_pl),
            archive_serial_number: Some(1042),
            original_file_name: Some("form_1040.pdf".to_string()),
        }),
        external_key: Some(ExternalKey::try_new(&pl_key)?),
    };

    let (merged, _) = merge_feed_hits_with_fair_quota(vec![vec![imap_hit], vec![pl_hit]], 10, true);
    let sources = vec![
        EmailFeedSourceStatus::ok(
            imap_id,
            SourceName::try_new("Personal Gmail")?,
            SourceKind::Imap,
            Some(ImapFolder::try_new("INBOX")?),
            Some(ImapUidValidity::try_new(100)?),
            1,
        ),
        EmailFeedSourceStatus::ok(
            pl_id,
            SourceName::try_new("Home Paperless")?,
            SourceKind::Paperless,
            None,
            None,
            1,
        ),
    ];

    let mut dismissed = HashSet::new();
    dismissed.insert(pl_key);
    let (out_sources, counts, messages) =
        annotate_feed_payload(sources, merged, &HashMap::new(), &dismissed);

    assert_eq!(out_sources.len(), 2);
    assert_eq!(counts.total, 2);
    assert_eq!(counts.new, 1);
    assert_eq!(counts.dismissed, 1);
    assert_eq!(messages[0].kind, SourceKind::Paperless);
    assert_eq!(messages[0].doc_id, Some(pl_doc_id));
    assert_eq!(messages[0].correspondent.as_deref(), Some("IRS"));
    assert_eq!(
        messages[0].external_uri.as_deref(),
        Some("paperless:doc/418")
    );
    assert_eq!(messages[0].from, "IRS");
    assert_eq!(messages[0].subject, "2025 Federal Tax Return");
    assert!(messages[0].has_attachments);
    assert_eq!(messages[0].import_status, EmailImportStatus::Dismissed);
    assert_eq!(messages[1].kind, SourceKind::Imap);
    assert_eq!(messages[1].import_status, EmailImportStatus::New);
    assert_eq!(messages[0].thread_count, 1);
    assert!(messages[0].thread_id.is_none());
    assert!(messages[0].thread_messages.is_empty());
    assert_eq!(messages[1].thread_count, 1);
    assert!(messages[1].thread_id.is_none());
    assert!(messages[1].thread_messages.is_empty());
    Ok(())
}

struct ThreadHeaders<'a> {
    message_id: Option<&'a str>,
    in_reply_to: Option<&'a str>,
    references: &'a [&'a str],
}

fn make_threaded_raw_hit(
    source_id: SourceUuid,
    source_name: &str,
    uid: u32,
    date_rfc3339: &str,
    from: &str,
    subject: &str,
    headers: ThreadHeaders<'_>,
) -> Result<RawFeedHit> {
    let ThreadHeaders {
        message_id,
        in_reply_to,
        references,
    } = headers;
    let dt = date_rfc3339.parse::<Timestamp>()?;
    let external_key = message_id
        .and_then(|m| compute_external_key_from_message_id(source_id, m))
        .map(ExternalKey::try_new)
        .transpose()?;
    Ok(RawFeedHit {
        source_id,
        source_name: SourceName::try_new(source_name)?,
        payload: RawFeedHitPayload::Imap {
            folder: ImapFolder::try_new("INBOX")?,
            uidvalidity: ImapUidValidity::try_new(9001)?,
            hit: ImapSearchHit {
                uid: ImapUid::try_new(uid)?,
                from: from.to_string(),
                to: "Alice <alice@example.com>".to_string(),
                subject: subject.to_string(),
                date: Some(dt),
                message_id: message_id.map(str::to_string),
                in_reply_to: in_reply_to.map(str::to_string),
                references: references.iter().map(|s| (*s).to_string()).collect(),
                size_bytes: 1024,
                unseen: false,
                has_attachments: false,
            },
        },
        external_key,
    })
}

#[test]
fn union_find_groups_multi_reply_chains_and_subject_fallbacks_within_source_only() -> Result<()> {
    let src_a = SourceUuid::now_v7();
    let src_b = SourceUuid::now_v7();
    let pl_id = SourceUuid::now_v7();

    // 1. Primary RFC 5322 3-message chain in src_a (supplied out-of-order!)
    let m3 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        30,
        "2026-12-12T14:00:00Z",
        "Dr. Elena Rossi <elena@clinic.example>",
        "Re: Well-Visit Summary",
        ThreadHeaders {
            message_id: Some("reply-2@clinic.example"),
            in_reply_to: Some("reply-1@example.com"),
            references: &["root@clinic.example", "reply-1@example.com"],
        },
    )?;
    let m1 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        10,
        "2026-12-10T09:00:00Z",
        "Dr. Elena Rossi <elena@clinic.example>",
        "Well-Visit Summary",
        ThreadHeaders {
            message_id: Some("root@clinic.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let m2 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        20,
        "2026-12-11T11:30:00Z",
        "Lee <lee@example.com>",
        "Re: Well-Visit Summary",
        ThreadHeaders {
            message_id: Some("reply-1@example.com"),
            in_reply_to: Some("root@clinic.example"),
            references: &["root@clinic.example"],
        },
    )?;

    // 2. Same Message-IDs in DIFFERENT source src_b -> MUST NEVER merge with src_a!
    let m_other_src = make_threaded_raw_hit(
        src_b,
        "Gmail B",
        10,
        "2026-12-10T09:00:00Z",
        "Dr. Elena Rossi <elena@clinic.example>",
        "Well-Visit Summary",
        ThreadHeaders {
            message_id: Some("root@clinic.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;

    // 3. Fallback subject grouping (no In-Reply-To/References):
    //    a) Same subject with Re: prefix (>30 days apart) -> merges!
    let subj_a1 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        40,
        "2026-01-05T10:00:00Z",
        "Alice <alice@example.com>",
        "Lease Renewal Terms",
        ThreadHeaders {
            message_id: Some("lease-1@example.com"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let subj_a2 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        41,
        "2026-06-15T10:00:00Z",
        "Landlord <owner@rentals.example>",
        "Re: [Apt] Lease Renewal Terms",
        ThreadHeaders {
            message_id: Some("lease-2@rentals.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    //    b) Same subject WITHOUT Re: prefix, 60 days apart -> MUST NOT merge!
    let far_1 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        50,
        "2026-02-01T10:00:00Z",
        "Bank <alerts@bank.example>",
        "Monthly Statement Ready",
        ThreadHeaders {
            message_id: Some("stmt-feb@bank.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let far_2 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        51,
        "2026-04-05T10:00:00Z",
        "Bank <alerts@bank.example>",
        "Monthly Statement Ready",
        ThreadHeaders {
            message_id: Some("stmt-apr@bank.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    //    c) Same subject WITHOUT Re: prefix, within 30 days -> merges!
    let near_1 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        60,
        "2026-08-01T10:00:00Z",
        "School <office@school.example>",
        "Fall Soccer Registration",
        ThreadHeaders {
            message_id: Some("soc-1@school.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let near_2 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        61,
        "2026-08-18T10:00:00Z",
        "Coach <coach@school.example>",
        "Fall Soccer Registration",
        ThreadHeaders {
            message_id: Some("soc-2@school.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    //    d) "(No subject)" and short (<4 chars) subjects -> MUST NOT merge!
    let nosubj_1 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        70,
        "2026-09-01T10:00:00Z",
        "Bob <bob@example.com>",
        "(No subject)",
        ThreadHeaders {
            message_id: Some("ns-1@example.com"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let nosubj_2 = make_threaded_raw_hit(
        src_a,
        "Gmail A",
        71,
        "2026-09-02T10:00:00Z",
        "Bob <bob@example.com>",
        "(No subject)",
        ThreadHeaders {
            message_id: Some("ns-2@example.com"),
            in_reply_to: None,
            references: &[],
        },
    )?;

    // 4. Paperless document with matching title -> NEVER grouped!
    let pl_doc_99 = PaperlessDocId::try_new(99)?;
    let pl_hit = RawFeedHit {
        source_id: pl_id,
        source_name: SourceName::try_new("Paperless")?,
        payload: RawFeedHitPayload::Paperless(PaperlessDocumentSummary {
            doc_id: pl_doc_99,
            title: "Well-Visit Summary".to_string(),
            correspondent: Some("Clinic".to_string()),
            document_type: None,
            tags: vec![],
            created: Some("2026-12-12T15:00:00Z".parse::<Timestamp>()?),
            archive_serial_number: None,
            original_file_name: Some("visit.pdf".to_string()),
        }),
        external_key: Some(ExternalKey::try_new(format_paperless_external_key(
            pl_id, pl_doc_99,
        ))?),
    };

    let grouped = group_email_threads(
        vec![
            m3,
            m1,
            m2,
            m_other_src,
            subj_a1,
            subj_a2,
            far_1,
            far_2,
            near_1,
            near_2,
            nosubj_1,
            nosubj_2,
            pl_hit,
        ],
        None,
    );

    let sources = vec![
        EmailFeedSourceStatus::ok(
            src_a,
            SourceName::try_new("Gmail A")?,
            SourceKind::Imap,
            Some(ImapFolder::try_new("INBOX")?),
            Some(ImapUidValidity::try_new(9001)?),
            0,
        ),
        EmailFeedSourceStatus::ok(
            src_b,
            SourceName::try_new("Gmail B")?,
            SourceKind::Imap,
            Some(ImapFolder::try_new("INBOX")?),
            Some(ImapUidValidity::try_new(9001)?),
            0,
        ),
        EmailFeedSourceStatus::ok(
            pl_id,
            SourceName::try_new("Paperless")?,
            SourceKind::Paperless,
            None,
            None,
            0,
        ),
    ];

    let (_, _, annotated) =
        annotate_feed_payload(sources, grouped, &HashMap::new(), &HashSet::new());

    // Check primary 3-message chain in src_a
    let well_visit = annotated
        .iter()
        .find(|h| h.source_id == src_a && h.subject.contains("Well-Visit"))
        .ok_or_else(|| anyhow::anyhow!("missing well-visit chain"))?;
    assert_eq!(well_visit.thread_count, 3);
    assert!(
        well_visit
            .thread_id
            .as_deref()
            .is_some_and(|id| id.starts_with(&format!("thread:{}:", src_a.as_uuid().simple())))
    );
    assert_eq!(
        well_visit.uid,
        ImapUid::new(30),
        "lead row must use latest message UID"
    );
    assert_eq!(
        well_visit.thread_participants,
        vec!["Dr. Elena Rossi", "Lee"]
    );
    let member_uids: Vec<u32> = well_visit
        .thread_messages
        .iter()
        .map(|m| m.uid.get())
        .collect();
    assert_eq!(
        member_uids,
        vec![10, 20, 30],
        "members sorted oldest->newest"
    );

    // Cross-source isolation: src_b message stays standalone!
    let src_b_hits: Vec<&EmailFeedHit> =
        annotated.iter().filter(|h| h.source_id == src_b).collect();
    assert_eq!(src_b_hits.len(), 1);
    assert_eq!(src_b_hits[0].thread_count, 1);
    assert!(src_b_hits[0].thread_messages.is_empty());

    // Fallback Re: subject merge (lease)
    let lease = annotated
        .iter()
        .find(|h| h.source_id == src_a && h.subject.contains("Lease Renewal"))
        .ok_or_else(|| anyhow::anyhow!("missing lease chain"))?;
    assert_eq!(lease.thread_count, 2);
    assert_eq!(
        lease
            .thread_messages
            .iter()
            .map(|m| m.uid.get())
            .collect::<Vec<_>>(),
        vec![40, 41]
    );

    // Fallback within 30 days merge (soccer)
    let soccer = annotated
        .iter()
        .find(|h| h.source_id == src_a && h.subject.contains("Soccer"))
        .ok_or_else(|| anyhow::anyhow!("missing soccer chain"))?;
    assert_eq!(soccer.thread_count, 2);

    // > 30 days without Re: MUST stay 2 separate standalone hits
    let statements: Vec<&EmailFeedHit> = annotated
        .iter()
        .filter(|h| h.source_id == src_a && h.subject == "Monthly Statement Ready")
        .collect();
    assert_eq!(statements.len(), 2);
    assert!(statements.iter().all(|h| h.thread_count == 1));

    // "(No subject)" MUST stay 2 separate standalone hits
    let no_subjs: Vec<&EmailFeedHit> = annotated
        .iter()
        .filter(|h| h.source_id == src_a && h.subject == "(No subject)")
        .collect();
    assert_eq!(no_subjs.len(), 2);
    assert!(no_subjs.iter().all(|h| h.thread_count == 1));

    // Paperless stays standalone
    let pl_rows: Vec<&EmailFeedHit> = annotated
        .iter()
        .filter(|h| h.kind == SourceKind::Paperless)
        .collect();
    assert_eq!(pl_rows.len(), 1);
    assert_eq!(pl_rows[0].thread_count, 1);
    assert!(pl_rows[0].thread_id.is_none());
    Ok(())
}

#[test]
fn search_as_chains_keeps_sibling_context_with_matched_flags() -> Result<()> {
    let src_id = SourceUuid::now_v7();

    // Thread 1: only message #2 mentions "allergy" (in its subject); #1 and #3 are siblings.
    let t1_m1 = make_threaded_raw_hit(
        src_id,
        "Gmail",
        1,
        "2026-12-10T09:00:00Z",
        "Dr. Elena Rossi <elena@clinic.example>",
        "Annual Pediatric Well-Visit",
        ThreadHeaders {
            message_id: Some("visit-1@clinic.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let t1_m2 = make_threaded_raw_hit(
        src_id,
        "Gmail",
        2,
        "2026-12-11T10:00:00Z",
        "Lee <lee@example.com>",
        "Re: Annual Pediatric Well-Visit (allergy question)",
        ThreadHeaders {
            message_id: Some("visit-2@example.com"),
            in_reply_to: Some("visit-1@clinic.example"),
            references: &["visit-1@clinic.example"],
        },
    )?;
    let t1_m3 = make_threaded_raw_hit(
        src_id,
        "Gmail",
        3,
        "2026-12-12T11:00:00Z",
        "Dr. Elena Rossi <elena@clinic.example>",
        "Re: Annual Pediatric Well-Visit",
        ThreadHeaders {
            message_id: Some("visit-3@clinic.example"),
            in_reply_to: Some("visit-2@example.com"),
            references: &["visit-1@clinic.example", "visit-2@example.com"],
        },
    )?;

    // Thread 2: unrelated thread that does NOT match "allergy"
    let t2_m1 = make_threaded_raw_hit(
        src_id,
        "Gmail",
        10,
        "2026-12-12T12:00:00Z",
        "Airline <news@airline.example>",
        "Boarding Pass Ready",
        ThreadHeaders {
            message_id: Some("flight-1@airline.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;

    // 1. Header-batch search-as-chains
    let filtered = group_email_threads(vec![t1_m1, t1_m2, t1_m3, t2_m1], Some("allergy"));
    assert_eq!(filtered.len(), 1, "only matching thread should remain");
    let (_, _, hits) = annotate_feed_payload(vec![], filtered, &HashMap::new(), &HashSet::new());
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].thread_count, 3);
    let match_flags: Vec<(u32, bool)> = hits[0]
        .thread_messages
        .iter()
        .map(|m| (m.uid.get(), m.matched))
        .collect();
    assert_eq!(match_flags, vec![(1, false), (2, true), (3, false)]);

    // A body match is retained even if no header matches the query.
    let body_matched = vec![RawImapMember {
        folder: ImapFolder::try_new("INBOX")?,
        uidvalidity: ImapUidValidity::try_new(9001)?,
        hit: ImapSearchHit {
            uid: ImapUid::try_new(2)?,
            from: "Lee <lee@example.com>".to_string(),
            to: "elena@clinic.example".to_string(),
            subject: "Re: Annual Pediatric Well-Visit".to_string(),
            date: Some("2026-12-11T10:00:00Z".parse::<Timestamp>()?),
            message_id: Some("visit-2@example.com".to_string()),
            in_reply_to: Some("visit-1@clinic.example".to_string()),
            references: vec!["visit-1@clinic.example".to_string()],
            size_bytes: 512,
            unseen: false,
            has_attachments: false,
        },
        external_key: compute_external_key_from_message_id(src_id, "visit-2@example.com")
            .map(ExternalKey::try_new)
            .transpose()?,
        matched: true,
    }];
    let gmail_name = SourceName::try_new("Gmail")?;
    let body_grouped = group_source_imap_members(
        src_id,
        &gmail_name,
        body_matched,
        Some("body-only-term"),
        true,
    );
    let (_, _, body_hits) =
        annotate_feed_payload(vec![], body_grouped, &HashMap::new(), &HashSet::new());
    assert_eq!(body_hits.len(), 1);
    assert_eq!(body_hits[0].thread_count, 1);
    Ok(())
}

#[test]
fn thread_aware_import_status_bubbles_new_replies_and_tracks_imported_threads() -> Result<()> {
    let src_id = SourceUuid::now_v7();
    let m1 = make_threaded_raw_hit(
        src_id,
        "Gmail",
        1,
        "2026-12-10T09:00:00Z",
        "Alice <alice@example.com>",
        "Tax Docs",
        ThreadHeaders {
            message_id: Some("tax-1@example.com"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let m2 = make_threaded_raw_hit(
        src_id,
        "Gmail",
        2,
        "2026-12-11T09:00:00Z",
        "CPA <cpa@firm.example>",
        "Re: Tax Docs",
        ThreadHeaders {
            message_id: Some("tax-2@firm.example"),
            in_reply_to: Some("tax-1@example.com"),
            references: &["tax-1@example.com"],
        },
    )?;
    let m3 = make_threaded_raw_hit(
        src_id,
        "Gmail",
        3,
        "2026-12-12T09:00:00Z",
        "Alice <alice@example.com>",
        "Re: Tax Docs",
        ThreadHeaders {
            message_id: Some("tax-3@example.com"),
            in_reply_to: Some("tax-2@firm.example"),
            references: &["tax-1@example.com", "tax-2@firm.example"],
        },
    )?;

    let k1 = compute_external_key_from_message_id(src_id, "tax-1@example.com")
        .ok_or_else(|| anyhow::anyhow!("missing k1"))?;
    let k2 = compute_external_key_from_message_id(src_id, "tax-2@firm.example")
        .ok_or_else(|| anyhow::anyhow!("missing k2"))?;
    let k3 = compute_external_key_from_message_id(src_id, "tax-3@example.com")
        .ok_or_else(|| anyhow::anyhow!("missing k3"))?;

    let grouped_two = group_email_threads(vec![m1.clone(), m2.clone()], None);
    let thread_id = match &grouped_two[0].payload {
        RawFeedHitPayload::ImapThread { thread_id, .. } => thread_id.clone(),
        _ => anyhow::bail!("expected grouped ImapThread"),
    };
    let document_id = RecordUuid::now_v7();

    // 1. M1 individually imported, M2 is New -> thread bubbles back to New!
    let mut existing = HashMap::new();
    existing.insert(
        k1.clone(),
        ExistingDocumentInfo {
            id: document_id,
            space: SpaceName::try_new("family")?,
            archived: false,
            covered_keys: None,
        },
    );
    let (_, _, res1) =
        annotate_feed_payload(vec![], grouped_two.clone(), &existing, &HashSet::new());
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
    let (_, _, res2) = annotate_feed_payload(vec![], grouped_two.clone(), &existing, &dismissed);
    assert_eq!(res2[0].import_status, EmailImportStatus::Imported);
    assert_eq!(res2[0].existing_document_id, Some(document_id));

    // 3. Thread imported as ONE doc (`thread:<src32>:<hash24>`) covering {k1, k2}:
    //    a) With [M1, M2] -> Imported!
    let mut thread_existing = HashMap::new();
    thread_existing.insert(
        thread_id,
        ExistingDocumentInfo {
            id: document_id,
            space: SpaceName::try_new("family")?,
            archived: false,
            covered_keys: Some([k1.clone(), k2.clone()].into_iter().collect()),
        },
    );
    let (_, _, res3a) = annotate_feed_payload(
        vec![],
        grouped_two.clone(),
        &thread_existing,
        &HashSet::new(),
    );
    assert_eq!(res3a[0].import_status, EmailImportStatus::Imported);
    assert_eq!(res3a[0].existing_document_id, Some(document_id));
    assert!(
        res3a[0]
            .thread_messages
            .iter()
            .all(|m| m.import_status == EmailImportStatus::Imported)
    );

    //    b) New reply M3 arrives -> k3 not in covered_keys -> bubbles back to New!
    let grouped_three = group_email_threads(vec![m1, m2, m3], None);
    let (_, _, res3b) =
        annotate_feed_payload(vec![], grouped_three, &thread_existing, &HashSet::new());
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

    //    c) Someone removed the list from the text -> no reply may count as saved
    let mut without_list = thread_existing.clone();
    without_list
        .values_mut()
        .for_each(|thread| thread.covered_keys = Some(HashSet::new()));
    let (_, _, res3c) =
        annotate_feed_payload(vec![], grouped_two.clone(), &without_list, &HashSet::new());
    assert_eq!(res3c[0].import_status, EmailImportStatus::New);

    //    d) ... unless the thread is archived, which an import skips
    without_list
        .values_mut()
        .for_each(|thread| thread.archived = true);
    let (_, _, res3d) =
        annotate_feed_payload(vec![], grouped_two.clone(), &without_list, &HashSet::new());
    assert_eq!(res3d[0].import_status, EmailImportStatus::Archived);

    // 4. All members dismissed -> Dismissed
    let all_dismissed: HashSet<String> = [k1.clone(), k2].into_iter().collect();
    let (_, _, res4) =
        annotate_feed_payload(vec![], grouped_two.clone(), &HashMap::new(), &all_dismissed);
    assert_eq!(res4[0].import_status, EmailImportStatus::Dismissed);

    // 5. Archived thread (and no New/Imported members) -> Archived
    let mut archived_map = HashMap::new();
    archived_map.insert(
        k1,
        ExistingDocumentInfo {
            id: document_id,
            space: SpaceName::try_new("family")?,
            archived: true,
            covered_keys: None,
        },
    );
    let (_, _, res5) = annotate_feed_payload(vec![], grouped_two, &archived_map, &dismissed);
    assert_eq!(res5[0].import_status, EmailImportStatus::Archived);
    assert_eq!(res5[0].existing_document_id, Some(document_id));
    // Silence unused k3 warning
    assert!(k3.starts_with("email:"));
    Ok(())
}

#[test]
fn thread_messages_validate_bounds_and_deduplicate() -> Result<()> {
    let Err(empty_err) = ThreadMessages::parse(&[]) else {
        anyhow::bail!("expected invalid input for empty messages");
    };
    assert_eq!(empty_err.code(), ErrorCode::InvalidInput);

    [(" ", 1, 1), ("Inbox", 0, 1), ("Inbox", 1, 0)]
        .into_iter()
        .try_for_each(|(folder, uid, uidvalidity)| {
            let Err(error) =
                myctx_plugin_imap::ImapMessageFetchRef::try_new(folder, uid, uidvalidity)
            else {
                anyhow::bail!("accepted invalid message reference");
            };
            assert_eq!(ServiceError::from(error).code(), ErrorCode::InvalidInput);
            anyhow::Ok(())
        })?;

    let inbox = ImapFolder::try_new("INBOX")?;
    let uv9001 = ImapUidValidity::try_new(9001)?;
    let uv9002 = ImapUidValidity::try_new(9002)?;
    let over: Vec<ImportThreadMessageInput> = (1..=u32::try_from(MAX_THREAD_IMPORT_MESSAGES)? + 1)
        .map(|uid| {
            Ok(ImportThreadMessageInput {
                folder: inbox.clone(),
                uid: ImapUid::try_new(uid)?,
                uidvalidity: uv9001,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(
        ThreadMessages::parse(&over[..MAX_THREAD_IMPORT_MESSAGES])?
            .as_slice()
            .len(),
        MAX_THREAD_IMPORT_MESSAGES
    );
    let Err(over_err) = ThreadMessages::parse(&over) else {
        anyhow::bail!("expected invalid input for an oversized thread");
    };
    assert_eq!(over_err.code(), ErrorCode::InvalidInput);

    // Deduplicates exact duplicates and normalizes "inbox" -> "INBOX"
    let deduped = ThreadMessages::parse(&[
        ImportThreadMessageInput {
            folder: ImapFolder::try_new("inbox")?,
            uid: ImapUid::try_new(10)?,
            uidvalidity: uv9001,
        },
        ImportThreadMessageInput {
            folder: inbox.clone(),
            uid: ImapUid::try_new(10)?,
            uidvalidity: uv9001,
        },
        ImportThreadMessageInput {
            folder: inbox.clone(),
            uid: ImapUid::try_new(11)?,
            uidvalidity: uv9001,
        },
    ])?;
    let deduped = deduped.as_slice();
    assert_eq!(deduped.len(), 2);
    assert_eq!(deduped[0].folder.as_str(), "INBOX");
    assert_eq!(deduped[0].uid.get(), 10);
    assert_eq!(deduped[1].uid.get(), 11);

    // Conflicting uidvalidity for same (folder, uid) is rejected
    let Err(conflict_err) = ThreadMessages::parse(&[
        ImportThreadMessageInput {
            folder: inbox.clone(),
            uid: ImapUid::try_new(10)?,
            uidvalidity: uv9001,
        },
        ImportThreadMessageInput {
            folder: inbox,
            uid: ImapUid::try_new(10)?,
            uidvalidity: uv9002,
        },
    ]) else {
        anyhow::bail!("expected invalid input for conflicting uidvalidity");
    };
    assert_eq!(conflict_err.code(), ErrorCode::InvalidInput);
    Ok(())
}
