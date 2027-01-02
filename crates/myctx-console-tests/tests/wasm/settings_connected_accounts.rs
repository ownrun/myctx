use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_console_api::DeletedResponse;
use myctx_console_api::connected_accounts::{
    AccountAccessRequest, AccountAssistantView, AssistantAccountRequest,
    ConnectedAccountDefaultsView, ConnectedAccountDraftView, ConnectedAccountEnvelope,
    ConnectedAccountForm, ConnectedAccountPayload, ConnectedAccountToggleResponse,
    ConnectedAccountView, ConnectedAccountsListEnvelope, ConnectorKindWire, DraftEnvelope,
    PaperlessTestResponse, PasswordAnswerView, PasswordListResponse, PasswordListView,
    PasswordRequestView, SyncModeWire,
};
use myctx_console_tests::fixtures::{
    api_error, bitwarden_connected_account_view, empty_overview, imap_connected_account_view,
    mail_connected_account_view, paperless_connected_account_view, signed_in_me_builder,
    space_summary,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{AccountAccess, AgentId, ConnectedAccountUuid, ConnectorSettings};
use serde_json::json;
use tokio::sync::{Mutex, Notify, watch};
use url::Url;

const CONNECTED_ACCOUNTS_CSRF: &str = "csrf-connected-accounts";

async fn setup_connected_accounts_base_routes(
    page: &Page,
    connected_accounts: Vec<ConnectedAccountView>,
) -> Result<()> {
    let mut me_builder = signed_in_me_builder()
        .with_connected_accounts(connected_accounts)
        .with_defaults(ConnectedAccountDefaultsView {
            max_initial_messages: 50,
            poll_interval: std::time::Duration::from_secs(300),
        });
    me_builder.csrf_token = CONNECTED_ACCOUNTS_CSRF.to_string();
    me_builder.oidc_display_name = "Dex".to_string();
    page.route_json("**/api/me", me_builder.build()?).await?;

    let mut overview = empty_overview()?;
    overview.allowed_spaces = vec![myctx_types::SpaceName::try_new("alice")?];
    overview.spaces = vec![space_summary("alice", 0)?];
    page.route_json("**/api/content/overview*", overview)
        .await?;
    Ok(())
}

#[tokio::test]
async fn connected_accounts_settings_consumes_draft_setup_link_connects_paperless_ngx_and_discovers_tags()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let created_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c001")?;
    let draft_consumed = Arc::new(AtomicBool::new(false));
    let draft_requested = Arc::new(Notify::new());
    let (release_draft_tx, release_draft_rx) = watch::channel(false);
    let created_payload: Arc<Mutex<Option<ConnectedAccountPayload>>> = Arc::new(Mutex::new(None));
    let test_calls = Arc::new(AtomicUsize::new(0));

    setup_connected_accounts_base_routes(&page, Vec::new()).await?;

    let draft_consumed_route = Arc::clone(&draft_consumed);
    let draft_requested_route = Arc::clone(&draft_requested);
    page.route(
        "**/api/connected-accounts/draft/tok-setup-123",
        move |req| {
            let draft_consumed_route = Arc::clone(&draft_consumed_route);
            let draft_requested_route = Arc::clone(&draft_requested_route);
            let mut release_draft_rx = release_draft_rx.clone();
            async move {
                if req.method != "GET" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                draft_consumed_route.store(true, Ordering::Release);
                draft_requested_route.notify_one();
                if release_draft_rx
                    .wait_for(|released| *released)
                    .await
                    .is_err()
                {
                    return RouteAction::Abort;
                }
                RouteAction::json(DraftEnvelope {
                    draft: ConnectedAccountDraftView {
                        kind: Some(ConnectorKindWire::Paperless),
                        name: Some("Home Paperless".to_string()),
                        base_url: Some("https://paperless.example.com".to_string()),
                        ..ConnectedAccountDraftView::default()
                    },
                })
            }
        },
    )
    .await?;

    let created_payload_route = Arc::clone(&created_payload);
    page.route("**/api/connected-accounts", move |req| {
        let created_payload_route = Arc::clone(&created_payload_route);
        async move {
            if req.method != "POST" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf(CONNECTED_ACCOUNTS_CSRF) {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let Ok(payload) = req.post_data_as::<ConnectedAccountPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ConnectedAccountPayload"));
            };
            let ConnectedAccountForm::Paperless { settings, .. } = &payload.system else {
                return RouteAction::json_status(400, api_error("Not a Paperless server"));
            };
            let connected_account = ConnectedAccountView {
                settings: ConnectorSettings::Paperless(settings.clone()),
                ..paperless_connected_account_view(created_id, payload.name.as_str(), false)
            };
            *created_payload_route.lock().await = Some(payload);
            RouteAction::json_status(201, ConnectedAccountEnvelope { connected_account })
        }
    })
    .await?;

    let test_calls_route = Arc::clone(&test_calls);
    page.route(
        format!("**/api/connected-accounts/{created_id}/test"),
        move |req| {
            let test_calls_route = Arc::clone(&test_calls_route);
            async move {
                if req.method != "POST" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf(CONNECTED_ACCOUNTS_CSRF) {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                test_calls_route.fetch_add(1, Ordering::AcqRel);
                RouteAction::json(PaperlessTestResponse {
                    ok: true,
                    document_count: 14,
                    tags: vec!["medical".to_string(), "tax".to_string()],
                })
            }
        },
    )
    .await?;

    page.goto(&env.url("/?draft=tok-setup-123")).await?;
    // Wait deterministically for the draft request to arrive before releasing its response,
    // then verify `?draft=` is stripped from the URL as the form hydrates.
    tokio::time::timeout(Duration::from_secs(10), draft_requested.notified())
        .await
        .context("timed out waiting for /api/connected-accounts/draft/tok-setup-123 request")?;
    assert!(draft_consumed.load(Ordering::Acquire));

    release_draft_tx.send_modify(|released| *released = true);
    let _ = page
        .wait_for_function(
            "() => new URL(window.location.href).searchParams.get('draft') === null",
            Duration::from_millis(25),
            None,
        )
        .await?;
    let stripped_url = Url::parse(&page.url().await?)?;
    assert_eq!(stripped_url.query_pairs().find(|(k, _)| k == "draft"), None);
    page.get_by_text("Pre-filled by your assistant")
        .wait_for()
        .await?;
    let connected_accounts_url = Url::parse(&page.url().await?)?;
    let tab_param = connected_accounts_url
        .query_pairs()
        .find_map(|(k, v)| (k == "tab").then(|| v.into_owned()));
    assert_eq!(tab_param.as_deref(), Some("connected-accounts"));

    assert_eq!(
        page.locator("#pl-name").input_value().await?,
        "Home Paperless"
    );
    assert_eq!(
        page.locator("#pl-url").input_value().await?,
        "https://paperless.example.com"
    );

    page.locator("#pl-token").fill("pl-secret-token").await?;
    let access = page.locator("section[aria-label='What assistants may do']");
    assert!(access.get_by_label("Allow").is_checked().await?);
    access.get_by_label("Deny").click().await?;
    page.screenshots("account-access-new").await?;
    page.get_by_role("button", Some(NameMatch::contains("Connect Paperless-ngx")))
        .click()
        .await?;

    page.get_by_text("14 documents accessible (2 tags)")
        .wait_for()
        .await?;
    let payload = created_payload.lock().await.clone().context("payload")?;
    let ConnectedAccountForm::Paperless { settings, login } = payload.system.clone() else {
        anyhow::bail!("expected a Paperless server");
    };
    assert_eq!(login.api_token.as_ref().expose(), "pl-secret-token");
    assert_eq!(settings.base_url, "https://paperless.example.com");
    assert_eq!(settings.default_tags, ["paperless"]);
    assert!(!settings.save_pdf);
    assert_eq!(payload.assistant_access, Some(AccountAccess::Deny));
    assert_eq!(test_calls.load(Ordering::Acquire), 1);
    // Discovered tag chips appear immediately after auto-test.
    page.get_by_role("button", Some(NameMatch::contains("#medical")))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn connected_accounts_settings_toggles_pause_and_deletes_connected_account_behind_confirm_modal()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let src_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c001")?;
    let toggled = Arc::new(AtomicBool::new(false));
    let deleted = Arc::new(AtomicBool::new(false));

    let connected_account = paperless_connected_account_view(src_id, "Home Paperless", false);
    setup_connected_accounts_base_routes(&page, vec![connected_account]).await?;

    let toggled_route = Arc::clone(&toggled);
    page.route(
        format!("**/api/connected-accounts/{src_id}/toggle"),
        move |req| {
            let toggled_route = Arc::clone(&toggled_route);
            async move {
                if req.method != "POST" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf(CONNECTED_ACCOUNTS_CSRF) {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                toggled_route.store(true, Ordering::Release);
                RouteAction::json(ConnectedAccountToggleResponse { enabled: false })
            }
        },
    )
    .await?;

    let deleted_route = Arc::clone(&deleted);
    page.route(format!("**/api/connected-accounts/{src_id}"), move |req| {
        let deleted_route = Arc::clone(&deleted_route);
        async move {
            if req.method != "DELETE" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf(CONNECTED_ACCOUNTS_CSRF) {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            deleted_route.store(true, Ordering::Release);
            RouteAction::json(DeletedResponse { deleted: true })
        }
    })
    .await?;

    page.goto(&env.url("/?tab=connected-accounts")).await?;
    page.locator(".connected-account-row-trigger")
        .filter_has_text("Home Paperless")
        .click()
        .await?;

    page.get_by_role("button", Some(NameMatch::contains("Pause")))
        .click()
        .await?;
    page.get_by_text("\"Home Paperless\" paused.")
        .wait_for()
        .await?;
    assert!(toggled.load(Ordering::Acquire));

    page.get_by_role("button", Some(NameMatch::contains("Delete")))
        .click()
        .await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains("Delete connected account")),
    )
    .click()
    .await?;
    page.get_by_text("Deleted \"Home Paperless\".")
        .wait_for()
        .await?;
    assert!(deleted.load(Ordering::Acquire));

    page.close().await
}

#[tokio::test]
async fn settings_connected_accounts_fix_button_opens_edit_focuses_password_and_warns_on_server_change()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000e101")?;

    let mut connected_account = mail_connected_account_view(
        src_id,
        "Personal Mail",
        vec!["INBOX", "Tax, receipts", "Archive", "archive"],
        |mail| {
            mail.host = "imap.gmail.com".to_string();
        },
    );
    connected_account.last_sync_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0));
    connected_account.consecutive_errors = 1;
    connected_account.last_error = Some("Authentication failed".to_string());

    setup_connected_accounts_base_routes(&page, vec![connected_account.clone()]).await?;
    let expected = connected_account.folders().to_vec();
    let saved = Arc::new(Mutex::new(None));
    let received = Arc::clone(&saved);
    page.route(format!("**/api/connected-accounts/{src_id}"), move |req| {
        let received = Arc::clone(&received);
        let mut connected_account = connected_account.clone();
        async move {
            if req.method != "PUT" {
                return RouteAction::method_not_allowed(&req.method);
            }
            let Ok(payload) = req.post_data_as::<ConnectedAccountPayload>() else {
                return RouteAction::json_status(400, api_error("Missing settings"));
            };
            let ConnectedAccountForm::Imap { settings, .. } = payload.system else {
                return RouteAction::json_status(400, api_error("Expected a mailbox"));
            };
            *received.lock().await = Some(settings.folders.clone());
            connected_account.settings = ConnectorSettings::Imap(settings);
            RouteAction::json(ConnectedAccountEnvelope { connected_account })
        }
    })
    .await?;

    // Red Fix button opens edit, focuses password, shows edit-mode presets & connectionChanged warning.
    page.goto(&env.url("/?tab=connected-accounts")).await?;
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
    let host = page.locator("#src-host");
    let original_host = host.input_value().await?;
    host.fill("imap.fastmail.com").await?;
    page.get_by_text("Re-enter password because host, port, or TLS mode changed.")
        .wait_for()
        .await?;
    assert_eq!(
        page.locator("#src-folders").input_value().await?,
        "INBOX\nTax, receipts\nArchive\narchive"
    );

    // Saving an unrelated edit must keep all four folders.
    host.fill(&original_host).await?;
    page.locator("#src-tags").fill("family").await?;
    page.get_by_role("button", Some(NameMatch::exact("Save changes")))
        .click()
        .await?;
    page.get_by_text("Saved \"Personal Mail\" (Triage in Feed).")
        .wait_for()
        .await?;
    assert_eq!(*saved.lock().await, Some(expected));

    page.close().await
}

/// The server refuses to sync a paused mailbox.
#[tokio::test]
async fn a_paused_mailbox_offers_no_sync() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000e102")?;
    let mut connected_account =
        mail_connected_account_view(id, "Personal Mail", vec!["INBOX"], |mail| {
            mail.sync_mode = SyncModeWire::Auto;
        });
    let sync = page.get_by_role("button", Some(NameMatch::exact("Sync now")));
    for (enabled, toggle, offers) in [(true, "Pause", 1), (false, "Resume", 0)] {
        connected_account.enabled = enabled;
        setup_connected_accounts_base_routes(&page, vec![connected_account.clone()]).await?;
        page.goto(&env.url("/?tab=connected-accounts")).await?;
        page.locator(".connected-account-row-trigger")
            .filter_has_text("Personal Mail")
            .click()
            .await?;
        page.locator(".editor-actions")
            .get_by_role("button", Some(NameMatch::exact(toggle)))
            .wait_for()
            .await?;
        assert_eq!(sync.count().await?, offers, "{toggle}");
    }
    page.close().await
}

#[tokio::test]
async fn a_password_manager_is_read_after_a_click_on_the_phone() -> Result<()> {
    const CLIENT_ID: &str = "user.00000000-0000-4000-8000-000000000001";
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c002")?;
    let now = myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0);
    let read = |items, minutes| PasswordListView {
        items,
        unreadable: 1,
        read_at: now + jiff::SignedDuration::from_mins(minutes),
    };
    setup_connected_accounts_base_routes(&page, Vec::new()).await?;

    let entered: Arc<Mutex<Option<ConnectedAccountPayload>>> = Arc::new(Mutex::new(None));
    let entered_route = Arc::clone(&entered);
    page.route("**/api/connected-accounts", move |req| {
        let entered_route = Arc::clone(&entered_route);
        async move {
            let Ok(payload) = req.post_data_as::<ConnectedAccountPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ConnectedAccountPayload"));
            };
            let connected_account = bitwarden_connected_account_view(id, payload.name.as_str());
            *entered_route.lock().await = Some(payload);
            RouteAction::json_status(201, ConnectedAccountEnvelope { connected_account })
        }
    })
    .await?;
    page.route_json(
        format!("**/api/connected-accounts/{id}/test"),
        PaperlessTestResponse {
            ok: true,
            document_count: 0,
            tags: Vec::new(),
        },
    )
    .await?;
    // The list on the server. While somebody holds it, the page waits for the answer.
    let saved = Arc::new(Mutex::new(None));
    let on_server = Arc::clone(&saved);
    page.route(
        format!("**/api/connected-accounts/{id}/passwords"),
        move |_| {
            let on_server = Arc::clone(&on_server);
            async move {
                let list = on_server.lock().await.clone();
                RouteAction::json(PasswordListResponse { list })
            }
        },
    )
    .await?;
    // Each request has other words. In the second one the clock of the device is 20 minutes ahead of the server.
    let words = [
        "alpha-bravo-charlie-delta-echo",
        "foxtrot-golf-hotel-india-juliett",
        "kilo-lima-mike-november-oscar",
        "papa-quebec-romeo-sierra-tango",
    ];
    let requests = Arc::new(Mutex::new(words.into_iter().zip([15, -5, 15, 15])));
    page.route(
        format!("**/api/connected-accounts/{id}/passwords/request"),
        move |_| {
            let requests = Arc::clone(&requests);
            async move {
                let next = requests.lock().await.next();
                match next {
                    Some((words, minutes)) => RouteAction::json(PasswordRequestView {
                        words: words.to_string(),
                        ends_at: now + jiff::SignedDuration::from_mins(minutes),
                    }),
                    None => RouteAction::json_status(500, api_error("Asked too often")),
                }
            }
        },
    )
    .await?;
    // `None` is a lost connection: a phone cuts it while Bitwarden is in front of the browser.
    let answers = Arc::new(Mutex::new(VecDeque::from([
        Some(PasswordAnswerView::Waiting),
        None,
        Some(PasswordAnswerView::Denied),
        None,
        Some(PasswordAnswerView::Waiting),
        Some(PasswordAnswerView::Updated { list: read(3, 0) }),
        Some(PasswordAnswerView::Gone),
        Some(PasswordAnswerView::Gone),
    ])));
    let left = Arc::clone(&answers);
    page.route(
        format!("**/api/connected-accounts/{id}/passwords/check"),
        move |_| {
            let answers = Arc::clone(&answers);
            async move {
                let next = answers.lock().await.pop_front();
                match next {
                    Some(Some(answer)) => RouteAction::json(answer),
                    Some(None) => RouteAction::Abort,
                    None => RouteAction::json_status(500, api_error("Nobody asked")),
                }
            }
        },
    )
    .await?;

    page.clock()
        .install(Some(now.as_millisecond() as f64))
        .await?;
    page.goto(&env.url("/?tab=connected-accounts&connected_account=new"))
        .await?;
    page.locator(".connected-account-catalog-row")
        .filter_has_text("Bitwarden")
        .click()
        .await?;
    page.locator("#bw-url")
        .fill("https://vault.example.com")
        .await?;
    page.locator("#bw-email").fill("alice@example.com").await?;
    page.locator("#bw-client-id").fill(CLIENT_ID).await?;
    page.locator("#bw-client-secret").fill("API-SECRET").await?;
    page.get_by_role("button", Some(NameMatch::exact("Connect Bitwarden")))
        .click()
        .await?;
    page.get_by_text("Connected to \"Bitwarden\".")
        .wait_for()
        .await?;
    let payload = entered.lock().await.clone().context("payload")?;
    let ConnectedAccountForm::Bitwarden { settings, login } = payload.system else {
        anyhow::bail!("expected Bitwarden");
    };
    assert_eq!(settings.base_url, "https://vault.example.com");
    assert_eq!(login.email, "alice@example.com");
    assert_eq!(login.client_id.as_ref().expose(), CLIENT_ID);
    assert_eq!(login.client_secret.as_ref().expose(), "API-SECRET");
    assert_eq!(
        page.locator("#bw-client-secret").input_value().await?,
        "",
        "the key stays in the page"
    );

    page.get_by_text("Nothing read yet").wait_for().await?;
    // The page sets its timer only after it used the last answer, so one move of the clock asks once.
    let clock = page.clock();
    let look = async || -> Result<()> {
        clock.wait_for_timer(5_000).await?;
        clock.run_for(5_000).await
    };
    let ask = page.get_by_role("button", Some(NameMatch::exact("Update the list")));
    ask.click().await?;
    let [first, second, third, fourth] = words.map(|words| page.get_by_text(words));
    first.wait_for().await?;
    page.screenshots("bitwarden-asked").await?;
    // Neither "not yet" nor a lost connection ends it.
    look().await?;
    look().await?;
    clock.wait_for_timer(5_000).await?;
    assert!(first.is_visible().await?);
    look().await?;
    page.get_by_text("You refused the request on your phone.")
        .wait_for()
        .await?;
    first.wait_for_detached().await?;
    // Nobody asks again on their own.
    clock.run_for(60_000).await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(left.lock().await.len(), 5);

    ask.click().await?;
    second.wait_for().await?;
    assert_eq!(first.count().await?, 0);
    look().await?;
    look().await?;
    clock.wait_for_timer(5_000).await?;
    assert!(second.is_visible().await?);
    *saved.lock().await = Some(read(3, 0));
    look().await?;
    page.get_by_text("The list was updated.").wait_for().await?;
    page.get_by_text("3 items, read").wait_for().await?;
    page.get_by_text("1 could not be read").wait_for().await?;
    second.wait_for_detached().await?;
    page.screenshots("bitwarden-read").await?;

    // No answer, and the server still has the same list. The words are gone before the page knows that.
    ask.click().await?;
    third.wait_for().await?;
    let held = saved.lock().await;
    look().await?;
    third.wait_for_detached().await?;
    assert!(ask.is_disabled().await?);
    drop(held);
    page.get_by_text("The request ended without an answer.")
        .wait_for()
        .await?;

    // The answer got lost, but its list is there.
    ask.click().await?;
    fourth.wait_for().await?;
    *saved.lock().await = Some(read(4, 1));
    look().await?;
    page.get_by_text("The list was updated.").wait_for().await?;
    page.get_by_text("4 items, read").wait_for().await?;
    fourth.wait_for_detached().await?;

    // A new key does not stay in the page either, and it ends the old list.
    let changed = Arc::clone(&entered);
    let on_server = Arc::clone(&saved);
    page.route(format!("**/api/connected-accounts/{id}"), move |req| {
        let changed = Arc::clone(&changed);
        let on_server = Arc::clone(&on_server);
        async move {
            *changed.lock().await = req.post_data_as::<ConnectedAccountPayload>().ok();
            *on_server.lock().await = None;
            RouteAction::json(ConnectedAccountEnvelope {
                connected_account: bitwarden_connected_account_view(id, "Bitwarden"),
            })
        }
    })
    .await?;
    let key = ["#bw-client-id", "#bw-client-secret"].map(|field| page.locator(field));
    key[0].fill(CLIENT_ID).await?;
    key[1].fill("NEW-SECRET").await?;
    page.get_by_role("button", Some(NameMatch::exact("Save changes")))
        .click()
        .await?;
    page.get_by_text("Saved changes to \"Bitwarden\".")
        .wait_for()
        .await?;
    let payload = entered.lock().await.clone().context("payload")?;
    let ConnectedAccountForm::Bitwarden { login, .. } = payload.system else {
        anyhow::bail!("expected Bitwarden");
    };
    assert_eq!(login.email, "alice@example.com");
    assert_eq!(login.client_id.as_ref().expose(), CLIENT_ID);
    assert_eq!(login.client_secret.as_ref().expose(), "NEW-SECRET");
    page.locator(".connected-account-row-trigger")
        .click()
        .await?;
    page.get_by_text("Nothing read yet").wait_for().await?;
    for field in key {
        assert_eq!(field.input_value().await?, "");
    }

    // The question before it is deleted is not about documents.
    page.get_by_role("button", Some(NameMatch::exact("Delete")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_text("Removes the API key and the list.")
        .wait_for()
        .await?;

    page.close().await
}

/// Serves a password manager and what is saved for it.
async fn serve_access(
    page: &Page,
    id: ConnectedAccountUuid,
    assistant: &AgentId,
) -> Result<Arc<Mutex<ConnectedAccountView>>> {
    let mut account = bitwarden_connected_account_view(id, "Family vault");
    account.assistant_access = AccountAccess::Ask;
    account.assistants = vec![AccountAssistantView {
        id: assistant.clone(),
        name: "Research Bot".to_string(),
        access: None,
        selected: true,
    }];
    setup_connected_accounts_base_routes(page, vec![account.clone()]).await?;
    page.route_json(
        format!("**/api/connected-accounts/{id}/passwords"),
        PasswordListResponse { list: None },
    )
    .await?;
    let saved = Arc::new(Mutex::new(account));

    let account = Arc::clone(&saved);
    page.route(
        format!("**/api/connected-accounts/{id}/access"),
        move |req| {
            let account = Arc::clone(&account);
            async move {
                let mut account = account.lock().await;
                if req.method != "PUT" || !req.has_csrf(CONNECTED_ACCOUNTS_CSRF) {
                    return RouteAction::json_status(403, api_error("Not a save"));
                }
                let Ok(new) = req.post_data_as::<AccountAccessRequest>() else {
                    return RouteAction::json_status(400, api_error("Invalid setting"));
                };
                // The person has two pages open, and this one is refused.
                if new.access == AccountAccess::Allow {
                    return RouteAction::json_status(409, api_error("Try again."));
                }
                account.assistant_access = new.access;
                RouteAction::json(ConnectedAccountEnvelope {
                    connected_account: account.clone(),
                })
            }
        },
    )
    .await?;
    let account = Arc::clone(&saved);
    page.route(
        format!("**/api/connected-accounts/{id}/assistants/{assistant}"),
        move |req| {
            let account = Arc::clone(&account);
            async move {
                let mut account = account.lock().await;
                let Ok(new) = req.post_data_as::<AssistantAccountRequest>() else {
                    return RouteAction::json_status(400, api_error("Invalid setting"));
                };
                account
                    .assistants
                    .iter_mut()
                    .for_each(|row| row.access = new.access);
                RouteAction::json(ConnectedAccountEnvelope {
                    connected_account: account.clone(),
                })
            }
        },
    )
    .await?;
    Ok(saved)
}

/// While one choice is saved, the page locks the other buttons.
async fn all_saved(page: &Page) -> Result<()> {
    let _ = page
        .wait_for_function(
            "() => document.querySelector('fieldset:disabled') === null",
            Duration::from_millis(25),
            None,
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn an_account_says_what_assistants_may_do_and_saves_each_choice_at_once() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c00a")?;
    let assistant = AgentId::try_new("0123456789abcdef".repeat(4))?;
    let saved = serve_access(&page, id, &assistant).await?;

    page.goto(&env.url("/?tab=connected-accounts")).await?;
    page.locator(".connected-account-row-trigger")
        .filter_has_text("Family vault")
        .click()
        .await?;
    let section = page.locator("section[aria-label='What assistants may do']");
    section
        .get_by_text(AccountAccess::allows(ConnectorKindWire::Bitwarden))
        .wait_for()
        .await?;
    let of_account = section.locator("fieldset").filter_has_text("Assistants");
    let singles = page.locator("section[aria-label='Single assistants']");
    let of_assistant = singles.locator("fieldset");
    assert!(of_account.get_by_label("Ask").is_checked().await?);
    assert!(of_assistant.get_by_label("As above").is_checked().await?);
    singles
        .get_by_text("It is limited to a selection of records and sees no accounts. This counts when you end that limit.")
        .wait_for()
        .await?;
    singles.evaluate("el => el.scrollIntoView()").await?;
    page.screenshots("account-access").await?;

    of_account.get_by_label("Deny").click().await?;
    all_saved(&page).await?;
    of_account
        .locator("label:has(input:checked)")
        .filter_has_text("Deny")
        .wait_for()
        .await?;
    of_assistant.get_by_label("Allow").click().await?;
    all_saved(&page).await?;
    of_assistant
        .locator("label:has(input:checked)")
        .filter_has_text("Allow")
        .wait_for()
        .await?;
    {
        let saved = saved.lock().await;
        assert_eq!(saved.assistant_access, AccountAccess::Deny);
        assert_eq!(saved.assistants[0].access, Some(AccountAccess::Allow));
    }
    of_assistant.get_by_label("As above").click().await?;
    all_saved(&page).await?;
    of_assistant
        .locator("label:has(input:checked)")
        .filter_has_text("As above")
        .wait_for()
        .await?;
    assert_eq!(saved.lock().await.assistants[0].access, None);

    // The focus stays, so the next keys work too, and the last one counts.
    of_account.get_by_label("Deny").press("ArrowLeft").await?;
    for key in ["ArrowRight", "ArrowLeft"] {
        page.keyboard().press(key).await?;
    }
    all_saved(&page).await?;
    let focus = of_account
        .evaluate("() => document.activeElement.name")
        .await?;
    assert_eq!(focus, "account-access");
    assert!(of_account.get_by_label("Ask").is_checked().await?);
    assert_eq!(saved.lock().await.assistant_access, AccountAccess::Ask);

    // A choice that the server refuses goes back to what is true.
    of_account.get_by_label("Allow").click().await?;
    page.get_by_text(NameMatch::contains("Try again."))
        .wait_for()
        .await?;
    of_account
        .locator("label:has(input:checked)")
        .filter_has_text("Ask")
        .wait_for()
        .await?;
    page.close().await
}

/// Leaving the page does not lose a choice that waits for another one, and a save does not undo what is not saved yet.
#[tokio::test]
async fn a_choice_for_assistants_is_saved_also_after_leaving_the_page() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c00b")?;
    let account = imap_connected_account_view(id, "Family mail", vec!["INBOX"]);
    setup_connected_accounts_base_routes(&page, vec![account.clone()]).await?;
    // The assistant got a new name since the console started.
    let mut fresh = account.clone();
    fresh.assistants = vec![AccountAssistantView {
        id: AgentId::try_new("0123456789abcdef".repeat(4))?,
        name: "Renamed Bot".to_string(),
        access: None,
        selected: false,
    }];
    let fresh = Arc::new(Mutex::new(fresh));
    let listed = Arc::clone(&fresh);
    page.route("**/api/connected-accounts", move |_| {
        let listed = Arc::clone(&listed);
        async move {
            RouteAction::json(ConnectedAccountsListEnvelope {
                connected_accounts: vec![listed.lock().await.clone()],
            })
        }
    })
    .await?;
    let saved = Arc::new(Mutex::new(Vec::new()));
    let saves = Arc::clone(&saved);
    let answer = Arc::new(tokio::sync::Semaphore::new(1));
    let answers = Arc::clone(&answer);
    page.route(
        format!("**/api/connected-accounts/{id}/access"),
        move |req| {
            let (saves, answers) = (Arc::clone(&saves), Arc::clone(&answers));
            let account = Arc::clone(&fresh);
            async move {
                let Ok(new) = req.post_data_as::<AccountAccessRequest>() else {
                    return RouteAction::json_status(400, api_error("Invalid setting"));
                };
                saves.lock().await.push(new.access);
                if let Ok(permit) = answers.acquire().await {
                    permit.forget();
                }
                let mut account = account.lock().await;
                account.assistant_access = new.access;
                RouteAction::json(ConnectedAccountEnvelope {
                    connected_account: account.clone(),
                })
            }
        },
    )
    .await?;

    page.goto(&env.url("/?tab=connected-accounts")).await?;
    page.locator(".connected-account-row-trigger")
        .filter_has_text("Family mail")
        .click()
        .await?;
    page.get_by_text("Renamed Bot").wait_for().await?;
    let access = page
        .locator("section[aria-label='What assistants may do'] fieldset")
        .filter_has_text("Assistants");
    page.locator("details summary")
        .filter_has_text("Import mode")
        .click()
        .await?;
    let enabled = page.get_by_label("Enabled");
    enabled.click().await?;
    let was = enabled.is_checked().await?;
    access.get_by_label("Ask").click().await?;
    all_saved(&page).await?;
    access
        .locator("label:has(input:checked)")
        .filter_has_text("Ask")
        .wait_for()
        .await?;
    assert_eq!(enabled.is_checked().await?, was);

    // The first answer does not come before the person leaves.
    access.get_by_label("Allow").click().await?;
    access.get_by_label("Deny").click().await?;
    page.get_by_role("button", Some(NameMatch::contains("Cancel")))
        .click()
        .await?;
    page.locator(".connected-account-row-trigger")
        .filter_has_text("Family mail")
        .wait_for()
        .await?;
    page.locator(".rail-nav-item")
        .filter_has_text("Circles")
        .click()
        .await?;
    page.locator(".connected-account-row-trigger")
        .wait_for_detached()
        .await?;
    answer.add_permits(2);
    tokio::time::timeout(Duration::from_secs(10), async {
        while saved.lock().await.len() < 3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    assert_eq!(
        *saved.lock().await,
        [
            AccountAccess::Ask,
            AccountAccess::Allow,
            AccountAccess::Deny
        ]
    );
    // The console knows the new setting on every page.
    page.locator(".rail-nav-item")
        .filter_has_text("Connected accounts")
        .click()
        .await?;
    page.locator(".connected-account-row-trigger")
        .filter_has_text("Family mail")
        .click()
        .await?;
    access
        .locator("label:has(input:checked)")
        .filter_has_text("Deny")
        .wait_for()
        .await?;
    page.close().await
}

/// The answer to a pause comes while the person is on the page again. It shows what the server has, and nothing is stuck.
#[tokio::test]
async fn a_pause_counts_also_after_leaving_the_page() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c00c")?;
    let account = paperless_connected_account_view(id, "Home Paperless", false);
    setup_connected_accounts_base_routes(&page, vec![account.clone()]).await?;
    let paused = Arc::new(AtomicBool::new(false));
    let listed = Arc::clone(&paused);
    page.route("**/api/connected-accounts", move |_| {
        let account = ConnectedAccountView {
            enabled: !listed.load(Ordering::Acquire),
            ..account.clone()
        };
        async move {
            RouteAction::json(ConnectedAccountsListEnvelope {
                connected_accounts: vec![account],
            })
        }
    })
    .await?;
    let answer = Arc::new(Notify::new());
    let answers = Arc::clone(&answer);
    page.route(
        format!("**/api/connected-accounts/{id}/toggle"),
        move |_| {
            let (paused, answers) = (Arc::clone(&paused), Arc::clone(&answers));
            async move {
                paused.store(true, Ordering::Release);
                answers.notified().await;
                RouteAction::json(ConnectedAccountToggleResponse { enabled: false })
            }
        },
    )
    .await?;

    page.goto(&env.url("/?tab=connected-accounts")).await?;
    let row = page
        .locator(".connected-account-row-trigger")
        .filter_has_text("Home Paperless");
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::contains(name)));
    let go = |name: &str| page.locator(".rail-nav-item").filter_has_text(name);
    row.click().await?;
    button("Pause").click().await?;
    go("Circles").click().await?;
    row.wait_for_detached().await?;
    go("Connected accounts").click().await?;
    row.click().await?;
    answer.notify_one();
    button("Resume").wait_for().await?;
    assert!(!button("Resume").is_disabled().await?);
    page.close().await
}

/// The server lets assistants change mails only after this page told the person about it.
#[tokio::test]
async fn the_page_of_an_older_mailbox_says_what_is_new() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let [old, new] = [
        "01950000-0000-7000-8000-00000000c00d",
        "01950000-0000-7000-8000-00000000c00e",
    ]
    .map(ConnectedAccountUuid::parse);
    let account = imap_connected_account_view(old?, "Old mail", vec!["INBOX"]);
    let known = imap_connected_account_view(new?, "New mail", vec!["INBOX"]);
    show_news_once(
        &page,
        &env,
        account,
        known,
        "move mails to the archive and back, and save drafts. They do not ask each time",
        "Moving mail to the trash needs your click each time.",
    )
    .await?;
    page.screenshots("account-news").await?;
    page.close().await
}

#[tokio::test]
async fn opening_an_older_document_account_explains_uploads_and_trash() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let old = paperless_connected_account_view(ConnectedAccountUuid::now_v7(), "Old docs", false);
    let known = paperless_connected_account_view(ConnectedAccountUuid::now_v7(), "New docs", false);
    show_news_once(
        &page,
        &env,
        old,
        known,
        "upload documents and files from myctx without asking each time",
        "Moving a document and all its versions to the trash needs your click each time.",
    )
    .await?;
    page.close().await
}

async fn show_news_once(
    page: &Page,
    env: &WasmTestEnv,
    mut account: ConnectedAccountView,
    known: ConnectedAccountView,
    news_text: &str,
    confirmation: &str,
) -> Result<()> {
    account.changes_explained = false;
    let old_name = account.name.clone();
    let new_name = known.name.clone();
    setup_connected_accounts_base_routes(page, vec![account.clone(), known]).await?;
    let told = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&told);
    let heard = Arc::new(Notify::new());
    let hears = Arc::clone(&heard);
    page.route(
        "**/api/connected-accounts/*/changes-explained",
        move |req| {
            if req.method != "POST"
                || !req.url.contains(&account.id.to_string())
                || !req.has_csrf(CONNECTED_ACCOUNTS_CSRF)
            {
                return std::future::ready(RouteAction::json_status(
                    400,
                    api_error("Not this one"),
                ));
            }
            count.fetch_add(1, Ordering::AcqRel);
            hears.notify_one();
            let mut connected_account = account.clone();
            connected_account.changes_explained = true;
            std::future::ready(RouteAction::json(ConnectedAccountEnvelope {
                connected_account,
            }))
        },
    )
    .await?;

    page.goto(&env.url("/?tab=connected-accounts")).await?;
    let open = |name: &str| {
        page.locator(".connected-account-row-trigger")
            .filter_has_text(name)
    };
    let news = page.get_by_text(news_text);
    open(&new_name).click().await?;
    page.locator("section[aria-label='What assistants may do']")
        .wait_for()
        .await?;
    assert_eq!((news.count().await?, told.load(Ordering::Acquire)), (0, 0));

    page.goto(&env.url("/?tab=connected-accounts")).await?;
    open(&old_name).click().await?;
    news.wait_for().await?;
    page.locator("p.security-note")
        .filter_has_text(confirmation)
        .wait_for()
        .await?;
    tokio::time::timeout(Duration::from_secs(10), heard.notified()).await?;
    // It stays to be read, and the server hears it once.
    assert_eq!((news.count().await?, told.load(Ordering::Acquire)), (1, 1));
    Ok(())
}
