use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me, signed_in_me_builder};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_wire::circles::{CircleMemberView, CircleView, CirclesListResponse};
use myctx_wire::sources::{
    EmailAttachmentMetaView, EmailFeedCountsView, EmailFeedHitView, EmailFeedResponse,
    EmailFeedSourceStatusView, EmailImportStatusWire, EmailTriageResponse, GetEmailOutcomeView,
    ImapTlsModeWire, SourceKindWire, SourceView, SyncModeWire,
};
use serde_json::Value;
use tokio::sync::watch;
use uuid::{Uuid, uuid};

fn single_owner_family_circles(description: &str) -> CirclesListResponse {
    CirclesListResponse {
        circles: vec![CircleView {
            name: "family".to_string(),
            description: description.to_string(),
            auto_co_own: false,
            my_role: "owner".to_string(),
            document_count: 1,
            members: vec![CircleMemberView {
                member: "alice".to_string(),
                role: "owner".to_string(),
                joined_at: "2026-12-20T00:00:00Z".to_string(),
            }],
            created_at: "2026-12-20T00:00:00Z".to_string(),
            archived_at: None,
        }],
        known_users: vec!["alice".to_string(), "bob".to_string()],
    }
}

struct FeedHitSpec<'a> {
    source_id: Uuid,
    uid: u32,
    from: &'a str,
    subject: &'a str,
    date: &'a str,
    message_id: &'a str,
    unseen: bool,
    has_attachments: bool,
}

fn feed_hit(spec: FeedHitSpec<'_>) -> EmailFeedHitView {
    EmailFeedHitView {
        source_id: spec.source_id,
        source_name: "Personal Mail".to_string(),
        kind: SourceKindWire::Imap,
        folder: "INBOX".to_string(),
        uidvalidity: 1,
        uid: spec.uid,
        from: spec.from.to_string(),
        to: "alice@example.com".to_string(),
        subject: spec.subject.to_string(),
        date: Some(spec.date.to_string()),
        message_id: Some(spec.message_id.to_string()),
        size_bytes: 1024,
        unseen: spec.unseen,
        has_attachments: spec.has_attachments,
        external_key: Some(format!("email:{}", spec.uid)),
        import_status: EmailImportStatusWire::New,
        existing_document_id: None,
        existing_space: None,
        doc_id: None,
        correspondent: None,
        document_type: None,
        paperless_tags: None,
        original_file_name: None,
        external_uri: None,
        archive_serial_number: None,
        thread_id: None,
        thread_count: 1,
        thread_participants: Vec::new(),
        thread_messages: Vec::new(),
    }
}

#[tokio::test]
async fn stalled_circles_get_times_out_cleanly_and_recovers_on_retry() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().install(None).await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let circles_calls = Arc::new(AtomicUsize::new(0));
    let (stalled_get_tx, stalled_get_rx) = watch::channel(false);

    let circles_calls_route = Arc::clone(&circles_calls);
    page.route("**/api/circles*", move |req| {
        let circles_calls_route = Arc::clone(&circles_calls_route);
        let mut gate_rx = stalled_get_rx.clone();
        async move {
            if req.method != "GET" {
                return RouteAction::Continue;
            }
            let call_num = circles_calls_route.fetch_add(1, Ordering::AcqRel) + 1;
            if call_num == 1 {
                drop(gate_rx.wait_for(|&released| released).await);
                return RouteAction::Abort;
            }
            RouteAction::json(single_owner_family_circles("Shared household docs"))
        }
    })
    .await?;

    page.goto(&env.url("/?tab=circles")).await?;
    page.get_by_text("Loading circles...").wait_for().await?;

    // Advance past the default 35s api_read timeout.
    page.clock().run_for(36_000).await?;
    page.get_by_text("Refresh failed: Request timed out.")
        .wait_for()
        .await?;

    page.get_by_role("button", Some(NameMatch::contains("Retry")))
        .click()
        .await?;
    page.locator(".settings-dir-row")
        .filter_has_text("family")
        .wait_for()
        .await?;
    assert_eq!(circles_calls.load(Ordering::Acquire), 2);

    let _ = stalled_get_tx.send_replace(true);
    page.close().await
}

#[tokio::test]
async fn circles_renders_free_text_invite_input_when_all_known_users_are_members() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json(
        "**/api/circles*",
        CirclesListResponse {
            circles: vec![CircleView {
                name: "family".to_string(),
                description: "Home docs".to_string(),
                auto_co_own: true,
                my_role: "owner".to_string(),
                document_count: 1,
                created_at: "2026-12-20T00:00:00Z".to_string(),
                archived_at: None,
                members: vec![
                    CircleMemberView {
                        member: "alice".to_string(),
                        role: "owner".to_string(),
                        joined_at: "2026-12-20T00:00:00Z".to_string(),
                    },
                    CircleMemberView {
                        member: "bob".to_string(),
                        role: "write".to_string(),
                        joined_at: "2026-12-20T00:00:00Z".to_string(),
                    },
                ],
            }],
            known_users: vec!["alice".to_string(), "bob".to_string()],
        },
    )
    .await?;

    // When all known_users are already members, free-text username invite input still renders.
    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    page.get_by_placeholder("Username to invite...")
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn feed_renders_markdown_skips_inline_attachments_by_default_and_advances_after_skip()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = uuid!("01950000-0000-7000-8000-00000000e101");

    let me = signed_in_me_builder()
        .with_sources(vec![SourceView {
            id: src_id,
            kind: "imap".to_string(),
            name: "Personal Mail".to_string(),
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsModeWire::Implicit,
            username: "alice@example.com".to_string(),
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules_text: String::new(),
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncModeWire::Manual,
            base_url: None,
            include_tags: None,
            save_pdf: None,
            enabled: true,
            last_sync_at: Some("2026-12-20T09:00:00Z".to_string()),
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 1,
            last_error: Some("Authentication failed".to_string()),
        }])
        .build()?;

    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json(
        "**/api/sources/feed",
        EmailFeedResponse {
            cached: false,
            sources: vec![EmailFeedSourceStatusView {
                source_id: src_id,
                source_name: "Personal Mail".to_string(),
                kind: SourceKindWire::Imap,
                folder: "INBOX".to_string(),
                uidvalidity: Some(1),
                ok: true,
                error: None,
                hit_count: 2,
                new_count: 2,
            }],
            counts: EmailFeedCountsView {
                new: 2,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 2,
            },
            messages: vec![
                feed_hit(FeedHitSpec {
                    source_id: src_id,
                    uid: 10,
                    from: "Lee <lee@example.com>",
                    subject: "Invoice Alpha",
                    date: "2026-12-20T10:00:00Z",
                    message_id: "<a@example.com>",
                    unseen: true,
                    has_attachments: true,
                }),
                feed_hit(FeedHitSpec {
                    source_id: src_id,
                    uid: 11,
                    from: "Harvey <harvey@example.com>",
                    subject: "Invoice Beta",
                    date: "2026-12-20T09:00:00Z",
                    message_id: "<b@example.com>",
                    unseen: false,
                    has_attachments: false,
                }),
            ],
            has_more: false,
            next_before: None,
        },
    )
    .await?;
    page.route(
        format!("**/api/sources/{src_id}/emails/preview"),
        move |req| async move {
            let uid = req
                .post_data_json()
                .ok()
                .and_then(|v| v.get("uid").and_then(Value::as_u64))
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let subject = if uid == 10 {
                "Invoice Alpha"
            } else {
                "Invoice Beta"
            };
            let attachments = if uid == 10 {
                vec![
                    EmailAttachmentMetaView {
                        filename: "bill.pdf".to_string(),
                        mime_type: "application/pdf".to_string(),
                        size_bytes: 4096,
                        importable: true,
                        is_inline: false,
                    },
                    EmailAttachmentMetaView {
                        filename: "sig.png".to_string(),
                        mime_type: "image/png".to_string(),
                        size_bytes: 512,
                        importable: true,
                        is_inline: true,
                    },
                ]
            } else {
                Vec::new()
            };
            RouteAction::json(GetEmailOutcomeView {
                source_id: src_id,
                source_name: "Personal Mail".to_string(),
                folder: "INBOX".to_string(),
                uid,
                uidvalidity: 1,
                from: "Lee <lee@example.com>".to_string(),
                to: Some("alice@example.com".to_string()),
                cc: None,
                reply_to: Some("billing@example.com".to_string()),
                subject: subject.to_string(),
                date: Some("2026-12-20T10:00:00Z".to_string()),
                message_id: Some("<a@example.com>".to_string()),
                external_key: format!("email:{uid}"),
                import_status: EmailImportStatusWire::New,
                existing_document_id: None,
                existing_space: None,
                body: "## Summary\n\nTotal due: **$42**".to_string(),
                body_total_chars: 30,
                body_truncated: false,
                attachments,
            })
        },
    )
    .await?;
    page.route_json(
        format!("**/api/sources/{src_id}/emails/dismiss"),
        EmailTriageResponse {
            source_id: src_id,
            external_key: "email:10".to_string(),
            import_status: EmailImportStatusWire::Dismissed,
        },
    )
    .await?;

    // Feed: Markdown body, inline attachment skipped by default, and auto-advance after Skip.
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Summary")))
        .wait_for()
        .await?;
    page.get_by_text("1 of 2 selected").wait_for().await?;
    page.get_by_text("Inline image - skipped by default")
        .wait_for()
        .await?;
    page.locator("summary")
        .filter_has_text("Details")
        .click()
        .await?;
    page.get_by_text("billing@example.com").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Skip")))
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("Invoice Beta")))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn stalled_circle_mutation_times_out_into_reconciliation_lock_and_unlocks_after_follow_up_get()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().install(None).await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let get_count = Arc::new(AtomicUsize::new(0));
    let (stalled_put_tx, stalled_put_rx) = watch::channel(false);
    let (reconcile_get_tx, reconcile_get_rx) = watch::channel(false);

    page.route("**/api/circles/family", move |req| {
        let mut put_rx = stalled_put_rx.clone();
        async move {
            if req.method == "PUT" {
                drop(put_rx.wait_for(|&released| released).await);
                return RouteAction::Abort;
            }
            RouteAction::Continue
        }
    })
    .await?;

    let get_count_route = Arc::clone(&get_count);
    page.route("**/api/circles", move |req| {
        let get_count_route = Arc::clone(&get_count_route);
        let mut reconcile_rx = reconcile_get_rx.clone();
        async move {
            if req.method != "GET" {
                return RouteAction::Continue;
            }
            let call_num = get_count_route.fetch_add(1, Ordering::AcqRel) + 1;
            if call_num == 1 {
                return RouteAction::json(single_owner_family_circles("Initial"));
            }
            drop(reconcile_rx.wait_for(|&released| released).await);
            RouteAction::json(single_owner_family_circles(
                "Server authoritative description",
            ))
        }
    })
    .await?;

    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    let desc_input = page.get_by_label("Description");
    desc_input.wait_for().await?;
    assert_eq!(desc_input.input_value().await?, "Initial");

    desc_input.fill("Updated").await?;
    let reconcile_req =
        page.watch_request(|url, method| url.as_str().ends_with("/api/circles") && method == "GET");
    page.get_by_role("button", Some(NameMatch::contains("Save")))
        .click()
        .await?;

    // Advance past the default 40s api_mutation timeout.
    page.clock().run_for(41_000).await?;
    drop(reconcile_req.await?);

    // Circle must stay locked with an uncertain-outcome banner until reconciliation GET completes.
    let reconcile_banner = page
        .locator(".circles-view")
        .get_by_text(NameMatch::regex("Verifying authoritative circle state"));
    reconcile_banner.wait_for().await?;
    assert!(desc_input.is_disabled().await?);

    // Now allow the post-timeout GET to complete and verify unlock + authoritative description.
    let _ = reconcile_get_tx.send_replace(true);
    reconcile_banner.wait_for_detached().await?;
    assert!(!desc_input.is_disabled().await?);
    assert_eq!(
        desc_input.input_value().await?,
        "Server authoritative description"
    );

    let _ = stalled_put_tx.send_replace(true);
    page.close().await
}
