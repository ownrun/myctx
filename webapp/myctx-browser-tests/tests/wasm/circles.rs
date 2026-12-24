use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me, signed_in_secrets_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::watch;

const AGENT_1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const FIELD_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CONN_1: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn merge_json(mut base: Value, overrides: Value) -> Value {
    if let (Some(base_obj), Some(over_obj)) = (base.as_object_mut(), overrides.as_object()) {
        over_obj.iter().for_each(|(k, v)| {
            base_obj.insert(k.clone(), v.clone());
        });
    }
    base
}

fn future_expiry_iso(secs_ahead: u64) -> String {
    let total_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(secs_ahead);
    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[tokio::test]
async fn stalled_circles_get_times_out_cleanly_and_recovers_on_retry() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().install(None).await?;

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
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
            RouteAction::json(json!({
                "circles": [
                    {
                        "name": "family",
                        "description": "Shared household docs",
                        "auto_co_own": false,
                        "my_role": "owner",
                        "document_count": 1,
                        "members": [
                            { "member": "alice", "role": "owner", "joined_at": "2026-12-20T00:00:00Z" },
                        ],
                        "created_at": "2026-12-20T00:00:00Z",
                        "archived_at": null,
                    },
                ],
                "known_users": ["alice", "bob"],
            }))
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
async fn circles_fallback_invite_feed_markdown_and_inline_skip_approvals_granted_key_fix_agent_capability_summary_sources_fix_and_account_audit_sentences()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = "01950000-0000-7000-8000-00000000e101";
    let doc_id = "01950000-0000-7000-8000-00000000e201";
    let user_id = signed_in_secrets_me()
        .get("user_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let future_expiry = future_expiry_iso(3_600);

    page.route("**/api/me", move |_| async move {
        RouteAction::json(merge_json(
            signed_in_secrets_me(),
            json!({
                "sources_enabled": true,
                "sources": [
                    {
                        "id": src_id,
                        "kind": "imap",
                        "name": "Personal Mail",
                        "host": "imap.gmail.com",
                        "port": 993,
                        "tls_mode": "implicit",
                        "username": "alice@example.com",
                        "folders": ["INBOX"],
                        "default_tags": ["email"],
                        "sender_rules_text": "",
                        "only_matching_rules": false,
                        "save_attachments": true,
                        "max_initial_messages": 50,
                        "poll_interval_secs": 300,
                        "sync_mode": "manual",
                        "enabled": true,
                        "last_sync_at": "2026-12-20T09:00:00Z",
                        "last_success_at": null,
                        "next_sync_at": null,
                        "last_sync_count": 0,
                        "consecutive_errors": 1,
                        "last_error": "Authentication failed",
                    },
                ],
            }),
        ))
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/circles*", |_| async {
        RouteAction::json(json!({
            "circles": [
                {
                    "name": "family",
                    "description": "Home docs",
                    "auto_co_own": true,
                    "my_role": "owner",
                    "document_count": 1,
                    "created_at": "2026-12-20T00:00:00Z",
                    "archived_at": null,
                    "members": [
                        { "member": "alice", "role": "owner", "joined_at": "2026-12-20T00:00:00Z" },
                        { "member": "bob", "role": "write", "joined_at": "2026-12-20T00:00:00Z" },
                    ],
                },
            ],
            "known_users": ["alice", "bob"],
        }))
    })
    .await?;
    page.route("**/api/sources/feed", move |_| async move {
        RouteAction::json(json!({
            "cached": false,
            "sources": [{
                "source_id": src_id,
                "source_name": "Personal Mail",
                "kind": "imap",
                "folder": "INBOX",
                "uidvalidity": 1,
                "ok": true,
                "error": null,
                "hit_count": 2,
                "new_count": 2,
            }],
            "counts": { "new": 2, "imported": 0, "dismissed": 0, "archived": 0, "total": 2 },
            "messages": [
                {
                    "source_id": src_id,
                    "source_name": "Personal Mail",
                    "kind": "imap",
                    "folder": "INBOX",
                    "uidvalidity": 1,
                    "uid": 10,
                    "from": "Lee <lee@example.com>",
                    "to": "alice@example.com",
                    "subject": "Invoice Alpha",
                    "date": "2026-12-20T10:00:00Z",
                    "message_id": "<a@example.com>",
                    "size_bytes": 1024,
                    "unseen": true,
                    "has_attachments": true,
                    "external_key": "email:10",
                    "import_status": "new",
                    "existing_document_id": null,
                    "existing_space": null,
                    "thread_id": null,
                    "thread_count": 1,
                    "thread_participants": [],
                    "thread_messages": [],
                },
                {
                    "source_id": src_id,
                    "source_name": "Personal Mail",
                    "kind": "imap",
                    "folder": "INBOX",
                    "uidvalidity": 1,
                    "uid": 11,
                    "from": "Harvey <harvey@example.com>",
                    "to": "alice@example.com",
                    "subject": "Invoice Beta",
                    "date": "2026-12-20T09:00:00Z",
                    "message_id": "<b@example.com>",
                    "size_bytes": 1024,
                    "unseen": false,
                    "has_attachments": false,
                    "external_key": "email:11",
                    "import_status": "new",
                    "existing_document_id": null,
                    "existing_space": null,
                    "thread_id": null,
                    "thread_count": 1,
                    "thread_participants": [],
                    "thread_messages": [],
                },
            ],
            "has_more": false,
            "next_before": null,
        }))
    })
    .await?;
    page.route(
        format!("**/api/sources/{src_id}/emails/preview"),
        move |req| async move {
            let uid = req
                .post_data_json()
                .ok()
                .and_then(|v| v.get("uid").and_then(Value::as_u64))
                .unwrap_or(0);
            let subject = if uid == 10 {
                "Invoice Alpha"
            } else {
                "Invoice Beta"
            };
            let attachments = if uid == 10 {
                json!([
                    { "filename": "bill.pdf", "mime_type": "application/pdf", "size_bytes": 4096, "importable": true, "is_inline": false },
                    { "filename": "sig.png", "mime_type": "image/png", "size_bytes": 512, "importable": true, "is_inline": true },
                ])
            } else {
                json!([])
            };
            RouteAction::json(json!({
                "source_id": src_id,
                "source_name": "Personal Mail",
                "folder": "INBOX",
                "uid": uid,
                "uidvalidity": 1,
                "from": "Lee <lee@example.com>",
                "to": "alice@example.com",
                "cc": null,
                "reply_to": "billing@example.com",
                "subject": subject,
                "date": "2026-12-20T10:00:00Z",
                "message_id": "<a@example.com>",
                "external_key": format!("email:{uid}"),
                "import_status": "new",
                "existing_document_id": null,
                "existing_space": null,
                "body": "## Summary\n\nTotal due: **$42**",
                "body_total_chars": 30,
                "body_truncated": false,
                "attachments": attachments,
            }))
        },
    )
    .await?;
    page.route(
        format!("**/api/sources/{src_id}/emails/dismiss"),
        move |_| async move {
            RouteAction::json(json!({
                "source_id": src_id,
                "external_key": "email:10",
                "import_status": "dismissed",
            }))
        },
    )
    .await?;
    let approvals_expiry = future_expiry.clone();
    page.route("**/api/secret-approvals*", move |_| {
        let approvals_expiry = approvals_expiry.clone();
        async move {
            RouteAction::json(json!([
                {
                    "id": "01950000-0000-7000-8000-00000000e301",
                    "document_id": doc_id,
                    "title": "Policy",
                    "space": "family",
                    "key": "policy_number",
                    "file_id": null,
                    "issuer": "https://idp.example.com",
                    "client_id": "dyn$bot",
                    "connection_id": CONN_1,
                    "agent_id": AGENT_1,
                    "access_agent_id": AGENT_1,
                    "default_name": "Research Bot",
                    "custom_name": null,
                    "reported_name": "codex-mcp-client",
                    "field_id": FIELD_1,
                    "can_remember": true,
                    "decision": "pending",
                    "requested_at": "2026-12-20T12:00:00Z",
                    "granted_at": null,
                    "expires_at": approvals_expiry,
                    "available": true,
                    "nested": false,
                },
                {
                    "id": "01950000-0000-7000-8000-00000000e302",
                    "document_id": doc_id,
                    "title": "Policy",
                    "space": "family",
                    "key": "agent_pin",
                    "file_id": null,
                    "issuer": "https://idp.example.com",
                    "client_id": "dyn$bot",
                    "connection_id": CONN_1,
                    "agent_id": AGENT_1,
                    "access_agent_id": AGENT_1,
                    "default_name": "Research Bot",
                    "custom_name": null,
                    "reported_name": null,
                    "field_id": FIELD_1,
                    "can_remember": true,
                    "decision": "always",
                    "requested_at": "2026-12-20T11:00:00Z",
                    "granted_at": "2026-12-20T11:01:00Z",
                    "expires_at": null,
                    "available": true,
                    "nested": false,
                },
            ]))
        }
    })
    .await?;
    let agents_expiry = future_expiry.clone();
    page.route("**/api/agents", move |_| {
        let agents_expiry = agents_expiry.clone();
        async move {
            RouteAction::json(json!([
                {
                    "id": AGENT_1,
                    "name": "Research Bot",
                    "client": "dyn$bot",
                    "issuer": "https://idp.example.com",
                    "seen": "2026-12-20T12:00:00Z",
                    "revision": 1,
                    "selected": false,
                    "files": true,
                    "documents": [],
                    "circles": [],
                    "tokens": [{
                        "until": agents_expiry,
                        "scopes": ["context:read", "context:write", "vault:read", "sources:read"],
                    }],
                },
            ]))
        }
    })
    .await?;
    page.route(format!("**/api/agents/{AGENT_1}*"), |_| async {
        RouteAction::json(json!({ "revision": 1, "circles": [], "documents": [] }))
    })
    .await?;
    page.route("**/api/secret-agents/inactive", |_| async {
        RouteAction::json(json!([]))
    })
    .await?;
    page.route("**/api/auth/providers", |_| async {
        RouteAction::json(json!({ "providers": [] }))
    })
    .await?;
    page.route("**/api/auth", move |_| {
        let user_id = user_id.clone();
        let future_expiry = future_expiry.clone();
        async move {
            RouteAction::json(json!({
                "user": "alice",
                "user_id": user_id,
                "target_space": "alice",
                "mcp_url": "https://myctx.example.com/mcp",
                "external_as_issuer": "https://idp.example.com",
                "current_session_id": "11111111-1111-4111-8111-111111111111",
                "authenticated_at": "2026-12-20T00:00:00Z",
                "fresh_auth_until": future_expiry,
                "sessions": [],
                "identities": [],
                "audit_log": [
                    {
                        "id": 1,
                        "occurred_at": "2026-12-20T12:00:00Z",
                        "action": "invite.redeemed",
                        "actor": "alice",
                        "provider_id": null,
                        "session_id": null,
                        "details": {},
                    },
                    {
                        "id": 2,
                        "occurred_at": "2026-12-20T11:00:00Z",
                        "action": "user.provisioned",
                        "actor": "alice",
                        "provider_id": "dex",
                        "session_id": null,
                        "details": {},
                    },
                ],
            }))
        }
    })
    .await?;

    // 1. Circles: when all known_users are already members, free-text username invite input still renders.
    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    page.get_by_placeholder("Username to invite...")
        .wait_for()
        .await?;

    // 2. Feed: Markdown body, inline attachment skipped by default, and auto-advance after Skip.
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

    // 3. Secret Approvals: shared-secrets table picks granted `agent_pin`, NOT pending `policy_number`!
    page.goto(&env.url("/?tab=secrets")).await?;
    let shared_table = page.locator("table.directory");
    shared_table
        .get_by_text(NameMatch::exact("agent_pin"))
        .wait_for()
        .await?;
    assert_eq!(shared_table.get_by_text("policy_number").count().await?, 0);
    shared_table
        .get_by_role("link", Some(NameMatch::contains("Research Bot")))
        .wait_for()
        .await?;

    // 4. Agents: read-only 3-column capability summary + connected sources notice.
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_text(NameMatch::exact("Read and edit"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("1 approved"))
        .wait_for()
        .await?;
    page.get_by_text("Connected sources can be read.")
        .wait_for()
        .await?;

    // 5. Sources: red Fix button opens edit, focuses password, shows edit-mode presets & connectionChanged warning.
    page.goto(&env.url("/?tab=sources")).await?;
    page.get_by_role("button", Some(NameMatch::exact("Fix")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Fastmail")))
        .wait_for()
        .await?;
    assert_eq!(
        page.eval_json("document.activeElement?.id ?? null").await?,
        json!("src-password")
    );
    page.locator("summary")
        .filter_has_text("Server settings")
        .click()
        .await?;
    page.locator("#src-host").fill("imap.fastmail.com").await?;
    page.get_by_text("Re-enter password because host, port, or TLS mode changed.")
        .wait_for()
        .await?;

    // 6. Account: Identities filter matches invite.redeemed & user.provisioned with human sentences.
    page.goto(&env.url("/?tab=auth&audit=identities")).await?;
    page.get_by_role("button", Some(NameMatch::regex("Recent activity")))
        .click()
        .await?;
    page.get_by_text("Redeemed account invite")
        .wait_for()
        .await?;
    page.get_by_text("Provisioned account via dex")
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

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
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
                return RouteAction::json(json!({
                    "circles": [
                        {
                            "name": "family",
                            "description": "Initial",
                            "auto_co_own": false,
                            "my_role": "owner",
                            "document_count": 1,
                            "members": [
                                { "member": "alice", "role": "owner", "joined_at": "2026-12-20T00:00:00Z" },
                            ],
                            "created_at": "2026-12-20T00:00:00Z",
                            "archived_at": null,
                        },
                    ],
                    "known_users": ["alice", "bob"],
                }));
            }
            drop(reconcile_rx.wait_for(|&released| released).await);
            RouteAction::json(json!({
                "circles": [
                    {
                        "name": "family",
                        "description": "Server authoritative description",
                        "auto_co_own": false,
                        "my_role": "owner",
                        "document_count": 1,
                        "members": [
                            { "member": "alice", "role": "owner", "joined_at": "2026-12-20T00:00:00Z" },
                        ],
                        "created_at": "2026-12-20T00:00:00Z",
                        "archived_at": null,
                    },
                ],
                "known_users": ["alice", "bob"],
            }))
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
