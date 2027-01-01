//! What a sign-in in the browser accepts, and when a session ends.
use std::time::Duration;

use anyhow::{Context as _, Result};
use http::{StatusCode, header};
use jiff::Timestamp;
use jsonwebtoken::EncodingKey;
use myctx_database::TokenHash;
use myctx_database::auth::audit::AuthAuditAction;
use myctx_database::auth::sign_ins::ReturnTo;
use myctx_identity::{ConsoleSessionError, SessionToken, SignInStart, WebSessionUser};
use myctx_test_server::fixtures::{
    TestServer, extract_html_input_value, extract_location_url, extract_query_params,
    extract_set_cookie_pair, header_str,
};
use myctx_test_server::mocks::ed25519_test_key;
use myctx_types::UserId;
use reqwest::{Method, Response};
use serde_json::{Value, json};
use sqlx::Executor as _;
use url::Url;
use uuid::Uuid;

use crate::{MultiIdpServer, patched, sign_jwt, with_database};

/// If the entry in the log cannot be saved, the session goes on. The person has to learn that.
pub async fn nobody_seems_signed_out_who_is_not(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    env.ephemeral_admin_pool
        .execute(
            "CREATE FUNCTION mcp.reject_test_entry() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN RAISE EXCEPTION 'test entry failure'; END $$;
             CREATE TRIGGER reject_test_entry BEFORE INSERT ON mcp.auth_audit_log
               FOR EACH ROW EXECUTE FUNCTION mcp.reject_test_entry()",
        )
        .await?;
    let failed = alice
        .post_status(
            "/api/auth/logout",
            json!({}),
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await?;
    assert!(!failed.headers().contains_key(header::SET_COOKIE));
    let failed: Value = failed.json().await?;
    assert_eq!(
        failed["error"]["message"],
        "Could not sign you out. Please try again."
    );
    assert_eq!(alice.get_json("/api/me").await?["authenticated"], true);

    env.ephemeral_admin_pool
        .execute("DROP TRIGGER reject_test_entry ON mcp.auth_audit_log")
        .await?;
    let ended = alice
        .post_status("/api/auth/logout", json!({}), StatusCode::OK)
        .await?;
    assert!(ended.headers().contains_key(header::SET_COOKIE));
    assert_eq!(alice.get_json("/api/me").await?["authenticated"], false);
    Ok(())
}

/// If the server cannot look up a session, nobody has to sign in again, and nobody seems signed out.
pub async fn a_broken_lookup_ends_no_session(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    env.ephemeral_admin_pool
        .execute("ALTER TABLE mcp.web_sessions RENAME TO away")
        .await?;
    let file = format!("/f/{}", Uuid::now_v7());
    let answers = [
        alice.get("/api/me").await?,
        alice.get("/api/auth").await?,
        alice.get(&file).await?,
        alice
            .api(Method::POST, "/api/auth/logout", Some(json!({})))
            .await?,
    ];
    for answer in answers {
        let path = answer.url().path().to_owned();
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert!(!answer.headers().contains_key(header::SET_COOKIE), "{path}");
        let text = answer.text().await?;
        assert!(
            text.contains("Could not check your sign-in."),
            "{path}: {text}"
        );
    }
    env.ephemeral_admin_pool
        .execute("ALTER TABLE mcp.away RENAME TO web_sessions")
        .await?;
    assert_eq!(alice.get_json("/api/me").await?["authenticated"], true);
    Ok(())
}

/// A sign-in at the first provider that waits for the browser to come back.
struct Started {
    cookie: String,
    state: String,
    nonce: String,
}

impl Started {
    fn new(cookie: String, authorize_url: &Url) -> Result<Self> {
        let params = extract_query_params(authorize_url);
        Ok(Self {
            cookie,
            state: params.get("state").context("state")?.clone(),
            nonce: params.get("nonce").context("nonce")?.clone(),
        })
    }

    async fn login(srv: &MultiIdpServer) -> Result<Self> {
        Self::from_start(
            &srv.oauth
                .begin_web_login(None, ReturnTo::sanitize("/"), false)
                .await?,
        )
    }

    fn from_start(start: &SignInStart) -> Result<Self> {
        let cookie = format!("lc_tx={}", start.tx_token.as_ref().expose());
        Self::new(cookie, &Url::parse(&start.authorize_url)?)
    }

    /// The claims of a good ID token for the person `sub-demo`, with these changes.
    fn claims(&self, srv: &MultiIdpServer, patch: &Value) -> Result<Value> {
        let now = Timestamp::now().as_second();
        let claims = json!({
            "iss": srv.idp.issuer1, "sub": "sub-demo", "aud": "lc-p1",
            "exp": now + 300, "iat": now, "auth_time": now,
            "nonce": self.nonce, "groups": ["myctx"]
        });
        patched(claims, patch)
    }

    /// The browser comes back, and the provider gives out this ID token.
    async fn finish_with(&self, srv: &MultiIdpServer, id_token: String) -> Result<Response> {
        *srv.idp.next_id_token.lock().await = id_token;
        let url = format!(
            "{}/oauth/callback?code=c1&state={}",
            srv.server_url, self.state
        );
        let request = srv.http.get(url).header(header::COOKIE, &self.cookie);
        Ok(request.send().await?)
    }

    async fn finish(&self, srv: &MultiIdpServer, patch: Value) -> Result<Response> {
        let claims = self.claims(srv, &patch)?;
        let token = sign_jwt(&srv.idp.kid, Some("JWT"), &srv.idp.enc, &claims)?;
        self.finish_with(srv, token).await
    }
}

/// The token of the session that the answer starts.
fn session_token(resp: &Response) -> Option<SessionToken> {
    let cookie = extract_set_cookie_pair(resp, "lc_session").ok()?;
    cookie
        .strip_prefix("lc_session=")
        .and_then(SessionToken::from_cookie)
}

/// Whether the answer changes the cookie of the session at all, also if it only clears it.
fn touches_session(resp: &Response) -> bool {
    let mut cookies = resp.headers().get_all(header::SET_COOKIE).iter();
    cookies.any(|cookie| cookie.as_bytes().starts_with(b"lc_session="))
}

async fn session(srv: &MultiIdpServer, token: &SessionToken) -> Result<WebSessionUser> {
    Ok(srv.oauth.verify_web_session(token).await?)
}

/// `sub-demo` signs in for the first time.
async fn first_sign_in(srv: &MultiIdpServer) -> Result<(Started, SessionToken)> {
    let start = Started::login(srv).await?;
    let resp = start
        .finish(
            srv,
            json!({
                "sid": "sid-1", "preferred_username": "demo",
                "email": "demo@localhost", "email_verified": true
            }),
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let token = session_token(&resp).context("expected lc_session cookie")?;
    Ok((start, token))
}

async fn count_rows(env: &TestServer) -> Result<[i64; 3]> {
    let (sessions, identities, audit) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM mcp.web_sessions), (SELECT count(*) FROM mcp.user_identities),
                (SELECT count(*) FROM mcp.auth_audit_log)",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    Ok([sessions, identities, audit])
}

async fn callback_works_once(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;
    let (start, token) = first_sign_in(&srv).await?;

    // Replaying same callback fails (single-use transaction).
    let replay = start.finish(&srv, json!({})).await?;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

    // Verify session + fresh auth.
    let sess = session(&srv, &token).await?;
    assert_eq!(sess.db_role.as_str(), "demo");
    assert!(sess.is_fresh(Duration::from_mins(5)));

    // Fresh re-auth fails closed when auth_time is missing!
    let start = srv
        .oauth
        .begin_web_login(None, ReturnTo::sanitize("/settings"), true)
        .await?;
    assert!(start.authorize_url.contains("max_age=300"));
    let fresh = Started::from_start(&start)?
        .finish(&srv, json!({ "auth_time": null }))
        .await?;
    assert_eq!(fresh.status(), StatusCode::FORBIDDEN);
    Ok(())
}

/// Each row changes one thing in a token the control rows prove valid. A rejected row mints no
/// session and spends the transaction.
async fn id_token_claims(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;
    first_sign_in(&srv).await?;
    let now = Timestamp::now().as_second();
    let (good_kid, good_key) = (srv.idp.kid.as_str(), &srv.idp.enc);
    let (other_key, _) = ed25519_test_key([78; 32], "other")?;
    let changed = |name, patch, accepted| (name, good_kid, good_key, patch, accepted);
    let cases: Vec<(&str, &str, &EncodingKey, Value, bool)> = vec![
        changed("control: valid token", json!({}), true),
        changed(
            "linked user with blank verified email",
            json!({ "email": "", "email_verified": true }),
            true,
        ),
        changed(
            "linked user with internal email domain",
            json!({ "email": "lee@corp", "email_verified": true }),
            true,
        ),
        changed(
            "control: multiple aud with matching azp",
            json!({ "aud": ["lc-p1", "lc-p2"], "azp": "lc-p1" }),
            true,
        ),
        changed(
            "wrong nonce",
            json!({ "nonce": "not-this-transaction" }),
            false,
        ),
        changed("missing nonce", json!({ "nonce": null }), false),
        changed("wrong aud", json!({ "aud": "lc-p2" }), false),
        changed(
            "multiple aud without azp",
            json!({ "aud": ["lc-p1", "lc-p2"] }),
            false,
        ),
        changed(
            "multiple aud with wrong azp",
            json!({ "aud": ["lc-p1", "lc-p2"], "azp": "lc-p2" }),
            false,
        ),
        changed(
            "single aud with wrong azp",
            json!({ "azp": "lc-p2" }),
            false,
        ),
        changed("wrong iss", json!({ "iss": srv.idp.issuer2 }), false),
        changed("expired", json!({ "exp": now - 120 }), false),
        changed("not yet valid", json!({ "nbf": now + 300 }), false),
        changed(
            "sub with a space at the end",
            json!({ "sub": "sub-demo " }),
            false,
        ),
        changed(
            "sub with a space at the start",
            json!({ "sub": " sub-demo" }),
            false,
        ),
        ("unknown kid", "missing", good_key, json!({}), false),
        (
            "known kid, wrong key",
            good_kid,
            &other_key,
            json!({}),
            false,
        ),
    ];
    for (name, kid, key, patch, accepted) in cases {
        let start = Started::login(&srv).await?;
        let token = sign_jwt(kid, Some("JWT"), key, &start.claims(&srv, &patch)?)?;

        let before = count_rows(env).await?;
        let resp = start.finish_with(&srv, token).await?;
        let after = count_rows(env).await?;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{name}");
        if accepted {
            let token =
                session_token(&resp).with_context(|| format!("{name}: expected lc_session"))?;
            assert!(session(&srv, &token).await.is_ok(), "{name}");
            assert_eq!(after[0], before[0] + 1, "{name}");
            continue;
        }
        assert_eq!(
            header_str(&resp, &header::LOCATION)?,
            "/?err=id_token_invalid",
            "{name}"
        );
        assert!(!touches_session(&resp), "{name}");
        assert_eq!(after, before, "{name}");

        // The transaction is spent: the valid token for the same nonce cannot be retried on it.
        let retry = start.finish(&srv, json!({})).await?;
        assert_eq!(retry.status(), StatusCode::BAD_REQUEST, "{name}");
        assert!(!touches_session(&retry), "{name}");
    }
    Ok(())
}

/// The provider can end a session only with a recent and complete notice.
async fn logout_notices(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;
    let (_, token) = first_sign_in(&srv).await?;
    let now = Timestamp::now().as_second();
    for (name, patch, accepted) in [
        ("a year old", json!({ "iat": now - 365 * 86_400 }), false),
        ("a bit too old", json!({ "iat": now - 360 }), false),
        ("from the future", json!({ "iat": now + 60 }), false),
        ("space after sub", json!({ "sub": "sub-demo " }), false),
        ("space before sub", json!({ "sub": " sub-demo" }), false),
        ("with a nonce", json!({ "nonce": "forbidden" }), false),
        ("control: valid notice", json!({}), true),
    ] {
        let claims = json!({
            "iss": srv.idp.issuer1, "sub": "sub-demo", "aud": "lc-p1", "iat": now, "jti": name,
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} }
        });
        let notice = sign_jwt(
            &srv.idp.kid,
            Some("logout+jwt"),
            &srv.idp.enc,
            &patched(claims, &patch)?,
        )?;
        let resp = srv
            .http
            .post(format!(
                "{}/oauth/backchannel-logout/rauthy",
                srv.server_url
            ))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("logout_token={notice}"))
            .send()
            .await?;
        let status = if accepted {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(resp.status(), status, "{name}");
        // Only the valid notice ends the session.
        assert_eq!(session(&srv, &token).await.is_err(), accepted, "{name}");
    }
    Ok(())
}

/// The cutoff is compared with the session's own creation time, not the IdP `auth_time`.
async fn cutoff_of_tokens(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;
    first_sign_in(&srv).await?;
    let set_cutoff = async |ago: &str| {
        sqlx::query(
            "UPDATE mcp.user_identities SET tokens_valid_after = now() - $1::text::interval
             WHERE subject = 'sub-demo'",
        )
        .bind(ago)
        .execute(&env.ephemeral_admin_pool)
        .await
    };

    // Reused IdP session (auth_time before the cutoff), session created after it: valid.
    set_cutoff("5 seconds").await?;
    let old_auth_time = Timestamp::now().as_second() - 65;
    let resp = Started::login(&srv)
        .await?
        .finish(
            &srv,
            json!({ "auth_time": old_auth_time, "sid": "sid-reused" }),
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let token = session_token(&resp).context("sso session")?;
    let reused = session(&srv, &token)
        .await
        .context("session created after the cutoff must be valid")?;
    // Fresh-auth still follows the IdP auth_time.
    assert_eq!(reused.authenticated_at.as_second(), old_auth_time);
    assert!(!reused.is_fresh(Duration::from_secs(30)));

    // Created before the cutoff: dead even with no revoked_at and a newer auth_time.
    let changed = sqlx::query(
        "UPDATE mcp.web_sessions s
         SET created_at = i.tokens_valid_after - interval '1 second', authenticated_at = now()
         FROM mcp.user_identities i
         WHERE s.id = $1 AND i.issuer = s.identity_issuer AND i.subject = s.identity_subject",
    )
    .bind(reused.session_id.into_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(changed.rows_affected(), 1);
    assert!(matches!(
        srv.oauth.verify_web_session(&token).await,
        Err(ConsoleSessionError::Unauthorized)
    ));

    // A sign-in started before the cutoff is refused at the callback.
    let late = Started::login(&srv).await?;
    set_cutoff("0").await?;
    let resp = late.finish(&srv, json!({})).await?;
    assert_eq!(
        header_str(&resp, &header::LOCATION)?,
        "/?err=sign_in_interrupted"
    );
    assert!(!touches_session(&resp));
    Ok(())
}

/// The second identity may have another address, and the provider need not say when the person
/// signed in. The browser sends only the cookie of this transaction.
async fn link_second_identity(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;
    let (_, token) = first_sign_in(&srv).await?;
    let sess = session(&srv, &token).await?;
    let start = srv
        .oauth
        .begin_identity_link(sess.user_id, "second", ReturnTo::sanitize("/?tab=account"))
        .await?;
    let resp = Started::from_start(&start)?
        .finish(
            &srv,
            json!({
                "iss": srv.idp.issuer2, "sub": "sub-second", "aud": "lc-p2",
                "auth_time": null, "groups": null,
                "email": "demo2@example.com", "email_verified": true
            }),
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let identities: Vec<String> = sqlx::query_scalar(
        "SELECT subject::text FROM mcp.user_identities WHERE user_id = $1 ORDER BY subject",
    )
    .bind(sess.user_id.as_uuid())
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(identities, ["sub-demo", "sub-second"]);
    Ok(())
}

async fn invite_for_one_provider_and_email(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;
    let invite = "invite-secret-token-123";
    let user_id = UserId::from_non_nil(Uuid::now_v7())?;
    sqlx::query(
        "INSERT INTO context.users (id, username, display_name) VALUES ($1, 'alice', 'Alice')",
    )
    .bind(user_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    sqlx::query(
        "INSERT INTO mcp.user_invites (token_hash, user_id, allowed_issuer, expected_email, expires_at)
         VALUES ($1, $2, $3, 'alice@example.com', now() + interval '1 day')",
    )
    .bind(TokenHash::of(invite).to_bytes())
    .bind(user_id.as_uuid())
    .bind(&srv.idp.issuer2)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let page = srv
        .http
        .get(format!("{}/invite/{invite}", srv.server_url))
        .send()
        .await?;
    assert_eq!(page.status(), StatusCode::OK);
    let csrf_cookie = extract_set_cookie_pair(&page, "lc_invite_csrf")?;
    let csrf = extract_html_input_value(&page.text().await?, "csrf")?;
    // Without an `Origin`, as some browsers send it. The cookie and the value of the form are enough.
    let accept = async |provider: &str| {
        srv.http
            .post(format!("{}/invite/accept", srv.server_url))
            .header(header::COOKIE, &csrf_cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("token={invite}&csrf={csrf}&provider={provider}"))
            .send()
            .await
    };
    // An invite that cannot be looked up may well be valid.
    env.ephemeral_admin_pool
        .execute("ALTER TABLE mcp.user_invites RENAME TO away")
        .await?;
    let open = srv
        .http
        .get(format!("{}/invite/{invite}", srv.server_url))
        .send()
        .await?;
    assert_eq!(open.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        accept("second").await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    env.ephemeral_admin_pool
        .execute("ALTER TABLE mcp.away RENAME TO user_invites")
        .await?;

    // Wrong provider rejected with 403.
    assert_eq!(accept("rauthy").await?.status(), StatusCode::FORBIDDEN);

    // Matching provider initiates invite OIDC tx -> callback redeems when verified email matches.
    let accepted = accept("second").await?;
    assert_eq!(accepted.status(), StatusCode::FOUND);
    let resp = Started::new(
        extract_set_cookie_pair(&accepted, "lc_tx")?,
        &extract_location_url(&accepted)?,
    )?
    .finish(
        &srv,
        json!({
            "iss": srv.idp.issuer2, "sub": "sub-alice-p2", "aud": "lc-p2",
            "auth_time": null, "groups": null,
            "email": "alice@example.com", "email_verified": true
        }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let redeemed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM mcp.auth_audit_log WHERE user_id = $1 AND action = $2)",
    )
    .bind(user_id.as_uuid())
    .bind(AuthAuditAction::InviteRedeemed.as_str())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(redeemed);

    let sess = session(&srv, &session_token(&resp).context("invite session")?).await?;
    assert_eq!(sess.db_role.as_str(), "alice");
    Ok(())
}

#[tokio::test]
async fn a_callback_works_once_and_a_fresh_sign_in_needs_its_time() -> Result<()> {
    with_database(callback_works_once).await
}

#[tokio::test]
async fn a_wrong_id_token_starts_no_session() -> Result<()> {
    with_database(id_token_claims).await
}

#[tokio::test]
async fn a_wrong_logout_notice_ends_no_session() -> Result<()> {
    with_database(logout_notices).await
}

#[tokio::test]
async fn a_cutoff_ends_older_sessions_and_sign_ins() -> Result<()> {
    with_database(cutoff_of_tokens).await
}

#[tokio::test]
async fn a_second_identity_may_have_another_address() -> Result<()> {
    with_database(link_second_identity).await
}

#[tokio::test]
async fn an_invite_can_ask_for_a_provider_and_an_email() -> Result<()> {
    with_database(invite_for_one_provider_and_email).await
}
