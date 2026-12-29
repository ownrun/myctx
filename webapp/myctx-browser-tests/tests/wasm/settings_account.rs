use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{
    ALICE_USER_UUID, api_error, auth_info_response, auth_provider_view, auth_providers_response,
    empty_documents_response, empty_overview, fresh_auth_required_error, signed_in_me,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_console_api::OkResponse;
use myctx_console_api::auth::{
    AuthAuditEntryView, LogoutResponse, UserIdentityView, WebSessionView,
};
use myctx_types::SessionUuid;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use url::Url;

const CURRENT_SESSION_ID: &str = "11111111-1111-4111-8111-111111111111";
const OTHER_SESSION_ID: &str = "33333333-3333-4333-8333-333333333333";

type RecordedRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct AccountTabRoutes {
    revoke_requests: RecordedRequests,
    logout_all_requests: RecordedRequests,
}

async fn setup_sign_out_routes(page: &Page) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        "**/api/content/{documents,search}*",
        empty_documents_response(),
    )
    .await?;
    page.route_json(
        "**/api/auth",
        auth_info_response(SessionUuid::parse(CURRENT_SESSION_ID)?)?,
    )
    .await?;
    page.route_json("**/api/auth/providers", auth_providers_response(Vec::new()))
        .await?;
    // A fragment redirect keeps the same document alive so a reload cannot hide stale state.
    let page_for_logout = page.clone();
    page.route("**/api/auth/logout", move |req| {
        let page_for_logout = page_for_logout.clone();
        async move {
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let current = page_for_logout.url().await.unwrap_or_default();
            RouteAction::json(LogoutResponse {
                ok: true,
                logout_url: Some(format!("{current}#provider-logout")),
            })
        }
    })
    .await?;
    Ok(())
}

async fn verify_sign_out_clears_local_state(page: &Page, selector: &str) -> Result<()> {
    let uploads = "myctx.multipart.uploads.v2";
    let _ = page
        .eval_json(&format!(
            r#"sessionStorage.setItem({uploads:?}, '[]');
            for (const n of [1, 2, 3, 4, 5]) {{
                sessionStorage.setItem(`lc_doc_draft:{ALICE_USER_UUID}:${{n}}1111111-1111-4111-8111-111111111111`, '{{}}');
                sessionStorage.setItem(`other:${{n}}`, 'stays');
            }}"#
        ))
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
    // All drafts are gone, and nothing next to them.
    let left = page
        .eval_json(
            "Object.keys(sessionStorage).filter(key => /^(lc_doc_draft|other):/.test(key)).sort()",
        )
        .await?;
    assert_eq!(
        left,
        json!(["other:1", "other:2", "other:3", "other:4", "other:5"])
    );
    Ok(())
}

fn two_sessions(
    current_session_id: SessionUuid,
    other_session_id: SessionUuid,
) -> Result<Vec<WebSessionView>> {
    let issuer = myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?;
    let dex = myctx_types::OidcProviderId::try_new("dex")?;
    Ok(vec![
        WebSessionView {
            id: current_session_id,
            provider_id: Some(dex.clone()),
            issuer: issuer.clone(),
            user_agent: "Chrome Desktop".to_string(),
            created_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0),
            last_seen_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 12, 0, 0),
            idle_expires_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 21, 12, 0, 0),
            absolute_expires_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 27, 0, 0, 0),
            is_current: true,
        },
        WebSessionView {
            id: other_session_id,
            provider_id: Some(dex),
            issuer,
            user_agent: "Mobile Browser".to_string(),
            created_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 19, 0, 0, 0),
            last_seen_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0),
            idle_expires_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 21, 10, 0, 0),
            absolute_expires_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 26, 0, 0, 0),
            is_current: false,
        },
    ])
}

async fn setup_account_tab_routes(page: &Page) -> Result<AccountTabRoutes> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let current_session_id = SessionUuid::parse(CURRENT_SESSION_ID)?;
    let other_session_id = SessionUuid::parse(OTHER_SESSION_ID)?;
    let sessions = Arc::new(Mutex::new(two_sessions(
        current_session_id,
        other_session_id,
    )?));
    let revoke_attempts = Arc::new(AtomicUsize::new(0));
    let revoke_requests = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let logout_all_requests = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));

    let mut base_auth = auth_info_response(current_session_id)?;
    base_auth.mcp_url = "https://myctx.example.com/mcp".to_string();
    base_auth.external_as_issuer = myctx_types::OidcIssuer::try_new("https://idp.example.com")?;
    base_auth.authenticated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    base_auth.fresh_auth_until = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 13, 0, 0);
    base_auth.identities = vec![
        UserIdentityView {
            id: "id-1".to_string(),
            provider_id: Some(myctx_types::OidcProviderId::try_new("dex")?),
            issuer: myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?,
            subject: myctx_types::OidcSubject::try_new("sub-alice")?,
            email: "alice@example.com".to_string(),
            email_verified: true,
            created_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 1, 0, 0, 0),
            last_login_at: Some(myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0)),
        },
        UserIdentityView {
            id: "id-2".to_string(),
            provider_id: Some(myctx_types::OidcProviderId::try_new("backup")?),
            issuer: myctx_types::StoredOidcIssuer::try_new("https://backup.example.com")?,
            subject: myctx_types::OidcSubject::try_new("sub-alice-2")?,
            email: "alice+backup@example.com".to_string(),
            email_verified: true,
            created_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 2, 0, 0, 0),
            last_login_at: None,
        },
    ];
    base_auth.audit_log = vec![
        AuthAuditEntryView {
            id: 42,
            occurred_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 12, 0, 0),
            action: "login".to_string(),
            actor: "alice".to_string(),
            provider_id: Some("dex".to_string()),
            session_id: Some(current_session_id),
            details: json!({ "provider": "dex" }),
        },
        AuthAuditEntryView {
            id: 43,
            occurred_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 12, 5, 0),
            action: "identity_linked".to_string(),
            actor: "alice".to_string(),
            provider_id: Some("backup".to_string()),
            session_id: None,
            details: json!({ "provider": "backup" }),
        },
    ];

    let sessions_auth = Arc::clone(&sessions);
    page.route("**/api/auth", move |_| {
        let sessions_auth = Arc::clone(&sessions_auth);
        let mut auth = base_auth.clone();
        async move {
            auth.sessions = sessions_auth.lock().await.clone();
            RouteAction::json(auth)
        }
    })
    .await?;

    page.route_json(
        "**/api/auth/providers",
        auth_providers_response(vec![
            auth_provider_view("dex", "Demo")?,
            auth_provider_view("github", "GitHub")?,
        ]),
    )
    .await?;

    let sessions_revoke = Arc::clone(&sessions);
    let revoke_attempts_route = Arc::clone(&revoke_attempts);
    let revoke_requests_route = Arc::clone(&revoke_requests);
    page.route(
        format!("**/api/auth/sessions/{other_session_id}"),
        move |req| {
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
                        api_error(
                            "Session security token expired or invalid. Please reload and retry.",
                        ),
                    );
                }
                let mut list = sessions_revoke.lock().await;
                list.retain(|s| s.id != other_session_id);
                RouteAction::json(OkResponse::OK)
            }
        },
    )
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
                fresh_auth_required_error(
                    "Please re-verify your sign-in.",
                    "/login?provider=dex&fresh=1",
                ),
            )
        }
    })
    .await?;

    Ok(AccountTabRoutes {
        revoke_requests,
        logout_all_requests,
    })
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

#[tokio::test]
async fn settings_account_tab_filters_linked_providers_and_updates_audit_filter_url() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let _routes = setup_account_tab_routes(&page).await?;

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
    let audit_param = filtered_url
        .query_pairs()
        .find_map(|(k, v)| (k == "audit").then(|| v.into_owned()));
    assert_eq!(audit_param.as_deref(), Some("identities"));

    page.close().await
}

#[tokio::test]
async fn settings_account_tab_handles_ordinary_403_flash_and_revokes_session_on_retry() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let routes = setup_account_tab_routes(&page).await?;

    page.goto(&env.url("/?tab=auth")).await?;
    page.get_by_text("Mobile Browser").wait_for().await?;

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
    page.get_by_text(NameMatch::regex("Session security token expired"))
        .wait_for()
        .await?;

    other_row
        .get_by_role("button", Some(NameMatch::contains("Sign out")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::contains("Sign out")))
        .click()
        .await?;
    other_row.wait_for_detached().await?;
    let recorded_revokes = routes.revoke_requests.lock().await.clone();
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

    page.close().await
}

#[tokio::test]
async fn settings_account_tab_redirects_to_reauth_with_return_to_on_fresh_auth_required()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let routes = setup_account_tab_routes(&page).await?;

    page.goto(&env.url("/?tab=auth&audit=identities")).await?;
    page.get_by_role("button", Some(NameMatch::contains("Sign out all")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::contains("Sign out all")))
        .click()
        .await?;
    let reauth_link = page.get_by_role("link", Some(NameMatch::contains("Re-verify sign-in")));
    reauth_link.wait_for().await?;
    let recorded_logout_all = routes.logout_all_requests.lock().await.clone();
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
    let return_to = reauth_url
        .query_pairs()
        .find_map(|(k, v)| (k == "return_to").then(|| v.into_owned()))
        .context("missing return_to in reauth href")?;
    assert!(
        return_to.contains("/?tab=auth&audit=identities"),
        "unexpected decoded return_to: {return_to}"
    );

    page.close().await
}

#[tokio::test]
async fn settings_account_identities_audit_filter_renders_invite_and_provisioned_sentences()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let mut auth = auth_info_response(SessionUuid::parse(CURRENT_SESSION_ID)?)?;
    auth.mcp_url = "https://myctx.example.com/mcp".to_string();
    auth.external_as_issuer = myctx_types::OidcIssuer::try_new("https://idp.example.com")?;
    auth.authenticated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    auth.fresh_auth_until = myctx_browser_tests::fixtures::future_expiry(3_600);
    auth.audit_log = vec![
        AuthAuditEntryView {
            id: 1,
            occurred_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 12, 0, 0),
            action: "invite.redeemed".to_string(),
            actor: "alice".to_string(),
            provider_id: None,
            session_id: None,
            details: json!({}),
        },
        AuthAuditEntryView {
            id: 2,
            occurred_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 11, 0, 0),
            action: "user.provisioned".to_string(),
            actor: "alice".to_string(),
            provider_id: Some("dex".to_string()),
            session_id: None,
            details: json!({}),
        },
    ];

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/auth/providers", auth_providers_response(Vec::new()))
        .await?;
    page.route_json("**/api/auth", auth).await?;

    // Identities filter matches invite.redeemed and user.provisioned with human sentences.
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
