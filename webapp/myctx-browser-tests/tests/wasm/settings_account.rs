use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me, signed_in_secrets_me};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use url::Url;

fn query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn auth_payload_from_signed_in_me() -> Value {
    let mut auth = signed_in_me();
    let user_id = auth
        .get("user_id")
        .cloned()
        .unwrap_or_else(|| json!("22222222-2222-4222-8222-222222222222"));
    if let Some(obj) = auth.as_object_mut() {
        obj.insert(
            "mcp_url".to_string(),
            json!("https://myctx.example.com/mcp"),
        );
        obj.insert(
            "external_as_issuer".to_string(),
            json!("https://idp.example.com"),
        );
        obj.insert("current_session_id".to_string(), user_id);
        obj.insert(
            "authenticated_at".to_string(),
            json!("2026-12-20T00:00:00Z"),
        );
        obj.insert(
            "fresh_auth_until".to_string(),
            json!("2026-12-20T01:00:00Z"),
        );
        obj.insert("sessions".to_string(), json!([]));
        obj.insert("identities".to_string(), json!([]));
        obj.insert("audit_log".to_string(), json!([]));
    }
    auth
}

async fn setup_sign_out_routes(page: &Page) -> Result<()> {
    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/content/documents*", |_| async {
        RouteAction::json(json!({
            "documents": [],
            "total": 0,
            "limit": 20,
            "offset": 0,
        }))
    })
    .await?;
    page.route("**/api/auth", |_| async {
        RouteAction::json(auth_payload_from_signed_in_me())
    })
    .await?;
    page.route("**/api/auth/providers", |_| async {
        RouteAction::json(json!({ "providers": [] }))
    })
    .await?;
    // A fragment redirect keeps the same document alive so a reload cannot hide stale state.
    let page_for_logout = page.clone();
    page.route("**/api/auth/logout", move |_| {
        let page_for_logout = page_for_logout.clone();
        async move {
            let current = page_for_logout.url().await.unwrap_or_default();
            RouteAction::json(json!({
                "ok": true,
                "logout_url": format!("{current}#provider-logout"),
            }))
        }
    })
    .await?;
    Ok(())
}

async fn verify_sign_out_clears_local_state(page: &Page, selector: &str) -> Result<()> {
    let uploads = "myctx.multipart.uploads.v1";
    let _ = page
        .eval_json(&format!("sessionStorage.setItem({uploads:?}, '[]')"))
        .await?;
    page.locator(selector)
        .filter_has_text(NameMatch::regex("^Sign out$"))
        .first()
        .click()
        .await?;
    let _ = page
        .wait_for_url(|url| url.fragment() == Some("provider-logout"))
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Continue to Demo")))
        .wait_for()
        .await?;
    let stored = page
        .eval_json(&format!("sessionStorage.getItem({uploads:?})"))
        .await?;
    assert_eq!(stored, Value::Null);
    Ok(())
}

#[tokio::test]
async fn signing_out_from_sidebar_clears_local_state_before_provider_navigation() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.set_viewport_size(1440, 960).await?;
    setup_sign_out_routes(&page).await?;

    page.goto(&env.url("/?tab=auth")).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Account")))
        .wait_for()
        .await?;
    verify_sign_out_clears_local_state(&page, ".rail-signout-btn, .rail-nav-item").await?;
    page.close().await
}

#[tokio::test]
async fn signing_out_from_mobile_settings_directory_clears_local_state_before_provider_navigation()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.set_viewport_size(390, 844).await?;
    setup_sign_out_routes(&page).await?;

    page.goto(&env.url("/")).await?;
    page.get_by_role("button", Some(NameMatch::contains("Open navigation menu")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::regex("Settings and account")))
        .click()
        .await?;
    page.locator(".settings-dir-row")
        .filter_has_text(NameMatch::regex("^Sign out$"))
        .wait_for()
        .await?;
    verify_sign_out_clears_local_state(&page, ".settings-dir-row").await?;
    page.close().await
}

fn two_sessions(current_session_id: &str, other_session_id: &str) -> Vec<Value> {
    vec![
        json!({
            "id": current_session_id,
            "provider_id": "dex",
            "issuer": "https://idp.example.com",
            "user_agent": "Chrome Desktop",
            "created_at": "2026-12-20T00:00:00Z",
            "last_seen_at": "2026-12-20T12:00:00Z",
            "idle_expires_at": "2026-12-21T12:00:00Z",
            "absolute_expires_at": "2026-12-27T00:00:00Z",
            "is_current": true,
        }),
        json!({
            "id": other_session_id,
            "provider_id": "dex",
            "issuer": "https://idp.example.com",
            "user_agent": "Mobile Browser",
            "created_at": "2026-12-19T00:00:00Z",
            "last_seen_at": "2026-12-20T10:00:00Z",
            "idle_expires_at": "2026-12-21T10:00:00Z",
            "absolute_expires_at": "2026-12-26T00:00:00Z",
            "is_current": false,
        }),
    ]
}

#[tokio::test]
async fn settings_account_tab_filters_linked_providers_handles_ordinary_403_vs_fresh_auth_required_and_revokes_sessions()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route("**/api/me", |_| async {
        RouteAction::json(signed_in_secrets_me())
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;

    let current_session_id = "11111111-1111-4111-8111-111111111111";
    let other_session_id = "33333333-3333-4333-8333-333333333333";
    let sessions = Arc::new(Mutex::new(two_sessions(
        current_session_id,
        other_session_id,
    )));
    let revoke_attempts = Arc::new(AtomicUsize::new(0));
    let revoke_requests = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let logout_all_requests = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));

    let user_id = signed_in_secrets_me()
        .get("user_id")
        .cloned()
        .unwrap_or_else(|| json!("22222222-2222-4222-8222-222222222222"));

    let sessions_auth = Arc::clone(&sessions);
    page.route("**/api/auth", move |_| {
        let sessions_auth = Arc::clone(&sessions_auth);
        let user_id = user_id.clone();
        async move {
            let current_sessions = sessions_auth.lock().await.clone();
            RouteAction::json(json!({
                "user": "alice",
                "user_id": user_id,
                "target_space": "alice",
                "mcp_url": "https://myctx.example.com/mcp",
                "external_as_issuer": "https://idp.example.com",
                "current_session_id": current_session_id,
                "authenticated_at": "2026-12-20T00:00:00Z",
                "fresh_auth_until": "2026-12-20T13:00:00Z",
                "sessions": current_sessions,
                "identities": [
                    {
                        "id": "id-1",
                        "provider_id": "dex",
                        "issuer": "https://idp.example.com",
                        "subject": "sub-alice",
                        "email": "alice@example.com",
                        "email_verified": true,
                        "created_at": "2026-12-01T00:00:00Z",
                        "last_login_at": "2026-12-20T00:00:00Z",
                    },
                    {
                        "id": "id-2",
                        "provider_id": "backup",
                        "issuer": "https://backup.example.com",
                        "subject": "sub-alice-2",
                        "email": "alice+backup@example.com",
                        "email_verified": true,
                        "created_at": "2026-12-02T00:00:00Z",
                        "last_login_at": null,
                    },
                ],
                "audit_log": [
                    {
                        "id": 42,
                        "occurred_at": "2026-12-20T12:00:00Z",
                        "action": "login",
                        "actor": "alice",
                        "provider_id": "dex",
                        "session_id": current_session_id,
                        "details": { "provider": "dex" },
                    },
                    {
                        "id": 43,
                        "occurred_at": "2026-12-20T12:05:00Z",
                        "action": "identity_linked",
                        "actor": "alice",
                        "provider_id": "backup",
                        "session_id": null,
                        "details": { "provider": "backup" },
                    },
                ],
            }))
        }
    })
    .await?;

    page.route("**/api/auth/providers", |_| async {
        RouteAction::json(json!({
            "providers": [
                { "id": "dex", "display_name": "Demo", "registration": "open" },
                { "id": "github", "display_name": "GitHub", "registration": "open" },
            ],
        }))
    })
    .await?;

    let sessions_revoke = Arc::clone(&sessions);
    let revoke_attempts_route = Arc::clone(&revoke_attempts);
    let revoke_requests_route = Arc::clone(&revoke_requests);
    page.route(format!("**/api/auth/sessions/{other_session_id}"), move |req| {
        let sessions_revoke = Arc::clone(&sessions_revoke);
        let revoke_attempts_route = Arc::clone(&revoke_attempts_route);
        let revoke_requests_route = Arc::clone(&revoke_requests_route);
        async move {
            let csrf = req.header("x-csrf-token").map(str::to_string);
            revoke_requests_route.lock().await.push((req.method, csrf));
            let attempt = revoke_attempts_route.fetch_add(1, Ordering::AcqRel) + 1;
            if attempt == 1 {
                // Ordinary 403 (e.g. CSRF error) must NOT kick user out to sign-in screen.
                return RouteAction::json_status(
                    403,
                    json!({ "error": { "message": "CSRF token mismatch", "code": "csrf_invalid" } }),
                );
            }
            let mut list = sessions_revoke.lock().await;
            list.retain(|s| s.get("id").and_then(Value::as_str) != Some(other_session_id));
            RouteAction::json(json!({ "ok": true }))
        }
    })
    .await?;

    let logout_all_requests_route = Arc::clone(&logout_all_requests);
    page.route("**/api/auth/logout-all", move |req| {
        let logout_all_requests_route = Arc::clone(&logout_all_requests_route);
        async move {
            let csrf = req.header("x-csrf-token").map(str::to_string);
            logout_all_requests_route
                .lock()
                .await
                .push((req.method, csrf));
            RouteAction::json_status(
                403,
                json!({
                    "error": {
                        "message": "Please re-verify your sign-in.",
                        "code": "fresh_auth_required",
                        "reauth_url": "/login?provider=dex&fresh=1",
                    },
                }),
            )
        }
    })
    .await?;

    page.goto(&env.url("/?tab=auth")).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Account")))
        .wait_for()
        .await?;
    page.get_by_text("Mobile Browser").wait_for().await?;
    page.get_by_text(NameMatch::regex(r"alice@example\.com"))
        .wait_for()
        .await?;
    // Already-linked `dex` must be filtered out; unlinked `github` is offered via Link provider button.
    page.get_by_role("button", Some(NameMatch::contains("Link provider")))
        .wait_for()
        .await?;

    // Activity filter updates URL and filters activity rows (expand Recent activity first).
    page.get_by_role("button", Some(NameMatch::regex("Recent activity")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Identities")))
        .click()
        .await?;
    page.get_by_text("Linked backup identity")
        .wait_for()
        .await?;
    let filtered_url = Url::parse(&page.url().await?)?;
    assert_eq!(
        query_param(&filtered_url, "audit").as_deref(),
        Some("identities")
    );

    // Ordinary 403 stays in-page with a flash banner; retry succeeds (both behind ConfirmModal).
    let other_row = page.locator(".list-row").filter_has_text("Mobile Browser");
    other_row
        .get_by_role("button", Some(NameMatch::contains("Sign out")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::contains("Sign out")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("CSRF token mismatch"))
        .wait_for()
        .await?;

    // While >1 sessions exist, `Sign out all` is visible; 403 fresh_auth_required redirects cleanly.
    other_row
        .get_by_role("button", Some(NameMatch::contains("Sign out")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::contains("Sign out")))
        .click()
        .await?;
    other_row.wait_for_detached().await?;
    let recorded_revokes = revoke_requests.lock().await.clone();
    assert_eq!(
        recorded_revokes,
        vec![
            ("DELETE".to_string(), Some("fixture".to_string())),
            ("DELETE".to_string(), Some("fixture".to_string())),
        ]
    );
    // Once <= 1 session remains, `Sign out all` hides.
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::contains("Sign out all")))
            .count()
            .await?,
        0
    );

    // Reload with 2 sessions again to verify 403 fresh_auth_required transitions to Re-verify sign-in.
    *sessions.lock().await = two_sessions(current_session_id, other_session_id);
    page.reload().await?;
    page.get_by_role("button", Some(NameMatch::contains("Sign out all")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::contains("Sign out all")))
        .click()
        .await?;
    let reauth_link = page.get_by_role("link", Some(NameMatch::contains("Re-verify sign-in")));
    reauth_link.wait_for().await?;
    let recorded_logout_all = logout_all_requests.lock().await.clone();
    assert_eq!(
        recorded_logout_all,
        vec![("POST".to_string(), Some("fixture".to_string()))]
    );
    let reauth_href = reauth_link
        .get_attribute("href")
        .await?
        .context("missing href on Re-verify sign-in link")?;
    assert!(
        reauth_href.starts_with("/login?provider=dex&fresh=1&return_to="),
        "unexpected reauth href: {reauth_href}"
    );
    let reauth_url = Url::parse(&format!("http://localhost{reauth_href}"))?;
    let return_to =
        query_param(&reauth_url, "return_to").context("missing return_to in reauth href")?;
    assert!(
        return_to.contains("/?tab=auth&audit=identities"),
        "unexpected decoded return_to: {return_to}"
    );
    page.close().await
}
