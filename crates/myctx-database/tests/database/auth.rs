use anyhow::{Context as _, Result};
use jiff::{SignedDuration, Timestamp};
use myctx_database::TokenHash;
use myctx_database::auth::approval_binding::approval_binding;
use myctx_database::auth::audit::{
    AuthAuditAction, NewAuthAuditEvent, insert_auth_audit_event, list_my_auth_audit_events,
};
use myctx_database::auth::backchannel_logout::{
    BackchannelLogout, apply_backchannel_logout, prune_expired_logout_token_jtis,
};
use myctx_database::auth::identities::{
    IdentityStatus, ProvisionOidcUserParams, find_enabled_identity, find_identity,
    link_oidc_identity, list_my_identities, provision_oidc_user, touch_identity_login,
    unlink_my_oidc_identity,
};
use myctx_database::auth::invites::find_pending_invite;
use myctx_database::auth::sessions::{
    CsrfSecret, NewWebSession, create_web_session, find_active_web_session, list_my_web_sessions,
    prune_expired_web_sessions, revoke_my_sessions, revoke_my_web_session, touch_web_session,
};
use myctx_database::auth::sign_ins::{
    AuthTransactionPurpose, NewSignIn, PkceVerifier, ReturnTo, SignInNonce, consume_sign_in,
    create_sign_in, prune_expired_sign_ins,
};
use myctx_database::auth::users::{
    find_enabled_user, find_enabled_user_by_name, list_enabled_users,
};
use myctx_database::db::DbPools;
use myctx_database::{Caller, Database, ErrorCode, ServiceError};
use myctx_sealing::Keys;
use myctx_test_database::{TestDatabase, isolated};
use myctx_types::{
    AgentId, AuthScope, AuthTxUuid, EffectiveScopes, OidcProviderId, OidcSubject, SessionUuid,
    StoredOidcIssuer, UserId,
};
use sqlx::Executor as _;
use uuid::Uuid;

use crate::{caller, connect, in_console};

const ISSUER: &str = "https://auth.example.com";

fn in_minutes(minutes: i64) -> Timestamp {
    Timestamp::now() + SignedDuration::from_mins(minutes)
}

/// A session of this person with the token `token`, which ends at `ends` if nobody uses it.
async fn start_session(
    pools: &DbPools,
    user_id: UserId,
    subject: &str,
    token: &str,
    ends: Timestamp,
) -> Result<SessionUuid> {
    let now = Timestamp::now();
    let session = NewWebSession {
        id: SessionUuid::now_v7(),
        token_hash: TokenHash::of(token),
        user_id,
        identity_issuer: StoredOidcIssuer::try_new(ISSUER)?,
        identity_subject: OidcSubject::try_new(subject)?,
        upstream_sid: Some(format!("sid-{token}")),
        csrf_secret: CsrfSecret::generate(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: ends,
        absolute_expires_at: in_minutes(60),
        user_agent: String::new(),
    };
    let event = event(user_id, AuthAuditAction::SessionLogin, subject);
    create_web_session(pools, &session, &event).await?;
    Ok(session.id)
}

async fn end_session(
    pools: &DbPools,
    caller: &Caller,
    session_id: SessionUuid,
) -> Result<bool, ServiceError> {
    let event = event(caller.user_id(), AuthAuditAction::SessionRevoked, "test");
    revoke_my_web_session(pools, caller, session_id, &event).await
}

/// Somebody with two identities at the provider, `name` and `name-2`, and one session with the token `name`.
async fn signed_in(
    db: &TestDatabase,
    pools: &DbPools,
    name: &str,
) -> Result<(Caller, SessionUuid)> {
    let user_id = UserId::from_non_nil(db.create_user(name).await?)?;
    link_oidc_identity(pools, user_id, ISSUER, name, None).await?;
    link_oidc_identity(pools, user_id, ISSUER, &format!("{name}-2"), None).await?;
    let session = start_session(pools, user_id, name, name, in_minutes(60)).await?;
    Ok((in_console(user_id), session))
}

fn event(user_id: UserId, action: AuthAuditAction, actor: &str) -> NewAuthAuditEvent<'_> {
    NewAuthAuditEvent {
        user_id: Some(user_id),
        action,
        actor,
        provider_id: None,
        session_id: None,
        details: serde_json::json!({}),
    }
}

async fn sessions(pools: &DbPools, caller: &Caller) -> Result<Vec<SessionUuid>> {
    let found =
        list_my_web_sessions(&Database::new(pools.clone(), Keys::default(), 3), caller).await?;
    Ok(found.into_iter().map(|session| session.id).collect())
}

async fn subjects(pools: &DbPools, caller: &Caller) -> Result<Vec<String>> {
    let found =
        list_my_identities(&Database::new(pools.clone(), Keys::default(), 3), caller).await?;
    Ok(found.iter().map(|i| i.subject.to_string()).collect())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_person_sees_and_ends_only_their_own_sign_ins() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, alices_session) = signed_in(db, &pools, "alice").await?;
        let (bob, bobs_session) = signed_in(db, &pools, "bob").await?;
        start_session(&pools, alice.user_id(), "alice", "ended", in_minutes(-1)).await?;

        assert_eq!(sessions(&pools, &alice).await?, [alices_session]);
        assert_eq!(subjects(&pools, &alice).await?, ["alice", "alice-2"]);

        assert!(!end_session(&pools, &alice, bobs_session).await?);
        assert_eq!(sessions(&pools, &bob).await?, [bobs_session]);
        let refused = unlink_my_oidc_identity(&pools, &alice, ISSUER, "bob-2")
            .await
            .err()
            .context("alice removed an identity of bob")?;
        assert_eq!(refused.code(), ErrorCode::NotFound);
        assert_eq!(subjects(&pools, &bob).await?, ["bob", "bob-2"]);

        assert!(end_session(&pools, &bob, bobs_session).await?);
        assert!(!end_session(&pools, &bob, bobs_session).await?);
        assert!(sessions(&pools, &bob).await?.is_empty());
        unlink_my_oidc_identity(&pools, &bob, ISSUER, "bob-2").await?;
        assert_eq!(subjects(&pools, &bob).await?, ["bob"]);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_person_sees_which_identity_they_signed_in_with() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, _) = signed_in(db, &pools, "alice").await?;
        let used = async || -> Result<Vec<bool>> {
            let found =
                list_my_identities(&Database::new(pools.clone(), Keys::default(), 3), &alice)
                    .await?;
            Ok(found.iter().map(|i| i.last_login_at.is_some()).collect())
        };
        // Linking them counts as a sign-in.
        assert_eq!(used().await?, [true, true]);
        db.admin
            .execute("UPDATE mcp.user_identities SET last_login_at = NULL")
            .await?;
        touch_identity_login(&pools, ISSUER, "alice-2").await?;
        assert_eq!(used().await?, [false, true]);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_assistant_neither_sees_nor_ends_sign_ins() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, session) = signed_in(db, &pools, "alice").await?;
        let scopes = EffectiveScopes::from_scopes([AuthScope::ContextRead])?
            .with_agent(Some(AgentId::try_new("a".repeat(64))?));
        let assistant = caller(alice.user_id(), scopes, "claude-mcp");
        let database = Database::new(pools.clone(), Keys::default(), 3);
        let refused = |err: Option<ServiceError>| {
            err.is_some_and(|err| err.code() == ErrorCode::PersonRequired)
        };

        assert!(refused(
            list_my_web_sessions(&database, &assistant).await.err()
        ));
        assert!(refused(
            list_my_identities(&database, &assistant).await.err()
        ));
        assert!(refused(
            list_my_auth_audit_events(&database, &assistant, 50)
                .await
                .err()
        ));
        assert!(refused(
            end_session(&pools, &assistant, session).await.err()
        ));
        assert!(refused(
            unlink_my_oidc_identity(&pools, &assistant, ISSUER, "alice-2")
                .await
                .err()
        ));
        assert_eq!(sessions(&pools, &alice).await?, [session]);
        assert_eq!(subjects(&pools, &alice).await?, ["alice", "alice-2"]);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_person_reads_the_latest_of_their_own_log() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, _) = signed_in(db, &pools, "alice").await?;
        signed_in(db, &pools, "bob").await?;
        let logout = event(alice.user_id(), AuthAuditAction::SessionLogout, "alice");
        insert_auth_audit_event(&pools, &logout).await;
        // An old migration logged this one wrongly.
        sqlx::query(
            "INSERT INTO mcp.approval_audit_corrections
             SELECT id FROM mcp.auth_audit_log WHERE actor = 'alice' AND action = 'session.login'",
        )
        .execute(&db.admin)
        .await?;
        let read = async |limit| -> Result<Vec<(String, String)>> {
            let database = Database::new(pools.clone(), Keys::default(), 3);
            let found = list_my_auth_audit_events(&database, &alice, limit).await?;
            Ok(found
                .into_iter()
                .map(|event| (event.action.into_inner(), event.actor))
                .collect())
        };
        let latest = ("session.logout".to_owned(), "alice".to_owned());
        let corrected = ("secret.invalidate".to_owned(), "system".to_owned());
        assert_eq!(read(50).await?, [latest.clone(), corrected]);
        assert_eq!(read(1).await?, [latest]);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_session_that_ended_is_not_found() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, session) = signed_in(db, &pools, "alice").await?;
        let user_id = alice.user_id();
        start_session(&pools, user_id, "alice", "ended", in_minutes(-1)).await?;
        let found = async |token: &str| -> Result<Option<SessionUuid>> {
            let found = find_active_web_session(&pools, &TokenHash::of(token)).await?;
            Ok(found.map(|session| session.id))
        };
        assert_eq!(found("alice").await?, Some(session));
        assert_eq!(found("other").await?, None);
        assert_eq!(found("ended").await?, None);
        end_session(&pools, &alice, session).await?;
        assert_eq!(found("alice").await?, None);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_session_in_use_stays_open_until_its_last_end() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, _) = signed_in(db, &pools, "alice").await?;
        let id = start_session(&pools, alice.user_id(), "alice", "phone", in_minutes(5)).await?;
        let ends = async || {
            let found =
                list_my_web_sessions(&Database::new(pools.clone(), Keys::default(), 3), &alice)
                    .await?;
            let phone = found.into_iter().find(|session| session.id == id);
            let phone = phone.context("the session is still active")?;
            anyhow::Ok((phone.idle_expires_at, phone.absolute_expires_at))
        };
        let (before, last) = ends().await?;
        touch_web_session(&pools, id, Timestamp::now(), in_minutes(30)).await?;
        let (longer, _) = ends().await?;
        assert!(before < longer && longer < last);
        touch_web_session(&pools, id, Timestamp::now(), in_minutes(120)).await?;
        assert_eq!(ends().await?, (last, last));
        Ok(())
    })
    .await
}

fn new_sign_in(name: &str, expires_at: Timestamp) -> Result<NewSignIn> {
    Ok(NewSignIn {
        id: AuthTxUuid::now_v7(),
        tx_hash: TokenHash::of(&format!("cookie-{name}")),
        purpose: AuthTransactionPurpose::Reauth,
        provider_id: OidcProviderId::try_new("rauthy")?,
        state_hash: TokenHash::of(&format!("state-{name}")),
        nonce: SignInNonce::generate(),
        pkce_verifier: PkceVerifier::generate(),
        return_to: ReturnTo::sanitize("/settings"),
        invite_token_hash: None,
        link_user_id: None,
        require_fresh_auth: true,
        expires_at,
    })
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_sign_in_ends_once_in_the_browser_that_started_it() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let started = new_sign_in("one", in_minutes(5))?;
        create_sign_in(&pools, &started).await?;
        create_sign_in(&pools, &new_sign_in("two", in_minutes(5))?).await?;
        create_sign_in(&pools, &new_sign_in("late", in_minutes(-1))?).await?;
        let consume = async |cookie: &str, state: &str| {
            let cookie = TokenHash::of(&format!("cookie-{cookie}"));
            consume_sign_in(&pools, &cookie, &TokenHash::of(&format!("state-{state}"))).await
        };

        assert!(consume("one", "two").await?.is_none());
        assert!(consume("two", "one").await?.is_none());
        assert!(consume("late", "late").await?.is_none());
        let found = consume("one", "one").await?.context("our own sign-in")?;
        assert_eq!(found.purpose, AuthTransactionPurpose::Reauth);
        assert_eq!(found.provider_id.as_str(), "rauthy");
        assert_eq!(found.return_to.as_ref().expose(), "/settings");
        assert!(found.require_fresh_auth);
        assert!(found.nonce == started.nonce);
        assert_eq!(
            found.pkce_verifier.as_ref().expose(),
            started.pkce_verifier.as_ref().expose()
        );
        assert!(consume("one", "one").await?.is_none());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_logout_of_the_provider_counts_once_and_ends_what_it_names() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, _) = signed_in(db, &pools, "alice").await?;
        let (bob, bobs_session) = signed_in(db, &pools, "bob").await?;
        start_session(&pools, alice.user_id(), "alice", "phone", in_minutes(60)).await?;
        let logout = |jti, sid, subject| BackchannelLogout {
            provider_id: "rauthy",
            issuer: ISSUER,
            jti,
            issued_at: Timestamp::now(),
            expires_at: in_minutes(5),
            sid,
            subject,
        };
        let cutoffs = async || -> Result<i64> {
            let sql = "SELECT count(*) FROM mcp.user_identities WHERE tokens_valid_after IS NOT NULL";
            Ok(sqlx::query_scalar(sql).fetch_one(&db.admin).await?)
        };

        // Only one session, and no person whose tokens could be refused.
        let phone = logout("phone", Some("sid-phone"), None);
        assert!(apply_backchannel_logout(&pools, &phone).await?);
        assert_eq!(sessions(&pools, &alice).await?.len(), 1);
        assert_eq!(cutoffs().await?, 0);

        // If the last step fails, nothing has happened, and the provider can try again.
        db.admin
            .execute(
                "CREATE FUNCTION mcp.reject_test_cutoff() RETURNS trigger LANGUAGE plpgsql
                   AS 'BEGIN RAISE EXCEPTION ''test cutoff failure''; END';
                 CREATE TRIGGER reject_test_cutoff BEFORE UPDATE OF tokens_valid_after ON mcp.user_identities
                   FOR EACH ROW EXECUTE FUNCTION mcp.reject_test_cutoff()",
            )
            .await?;
        let everywhere = logout("everywhere", None, Some("alice"));
        assert!(apply_backchannel_logout(&pools, &everywhere).await.is_err());
        assert_eq!(sessions(&pools, &alice).await?.len(), 1);
        db.admin
            .execute("DROP TRIGGER reject_test_cutoff ON mcp.user_identities")
            .await?;

        assert!(apply_backchannel_logout(&pools, &everywhere).await?);
        assert!(sessions(&pools, &alice).await?.is_empty());
        assert_eq!(cutoffs().await?, 1);
        assert!(!apply_backchannel_logout(&pools, &everywhere).await?);
        assert_eq!(sessions(&pools, &bob).await?, [bobs_session]);

        let entries: Vec<(Option<Uuid>, String, serde_json::Value)> = sqlx::query_as(
            "SELECT user_id, concat(actor, ' ', provider_id), details FROM mcp.auth_audit_log
             WHERE action = 'session.backchannel_logout' ORDER BY id",
        )
        .fetch_all(&db.admin)
        .await?;
        let by_provider = "backchannel-logout rauthy".to_owned();
        let details = |sid, sub| serde_json::json!({ "revoked_sessions": 1, "has_sid": sid, "has_sub": sub });
        assert_eq!(
            entries,
            [
                (None, by_provider.clone(), details(true, false)),
                (Some(alice.user_id().into_uuid()), by_provider, details(false, true)),
            ]
        );
        Ok(())
    })
    .await
}

/// Nobody signs in or out without an entry in the log, and no entry says what did not happen.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_sign_in_or_sign_out_happens_only_with_its_entry() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, first) = signed_in(db, &pools, "alice").await?;
        let user_id = alice.user_id();
        start_session(&pools, user_id, "alice", "phone", in_minutes(60)).await?;
        let notice = BackchannelLogout {
            provider_id: "rauthy",
            issuer: ISSUER,
            jti: "one",
            issued_at: Timestamp::now(),
            expires_at: in_minutes(5),
            sid: Some("sid-phone"),
            subject: Some("alice"),
        };
        let sign_in = async || start_session(&pools, user_id, "alice", "new", in_minutes(60)).await;
        let sign_out_everywhere =
            async || revoke_my_sessions(&pools, &alice, first, Some("rauthy")).await;
        let everything = async || -> Result<serde_json::Value> {
            let sql = "SELECT jsonb_build_object(
                'sessions', (SELECT jsonb_agg(s ORDER BY s.id) FROM mcp.web_sessions s),
                'users', (SELECT jsonb_agg(u ORDER BY u.id) FROM context.users u),
                'identities', (SELECT jsonb_agg(i ORDER BY i.subject) FROM mcp.user_identities i),
                'notices', (SELECT jsonb_agg(n) FROM mcp.logout_token_jtis n),
                'log', (SELECT jsonb_agg(l ORDER BY l.id) FROM mcp.auth_audit_log l))";
            Ok(sqlx::query_scalar(sql).fetch_one(&db.admin).await?)
        };

        db.admin
            .execute(
                "CREATE FUNCTION mcp.reject_test_entry() RETURNS trigger LANGUAGE plpgsql
                   AS 'BEGIN RAISE EXCEPTION ''test entry failure''; END';
                 CREATE TRIGGER reject_test_entry BEFORE INSERT ON mcp.auth_audit_log
                   FOR EACH ROW EXECUTE FUNCTION mcp.reject_test_entry()",
            )
            .await?;
        let before = everything().await?;
        assert!(sign_in().await.is_err());
        assert!(end_session(&pools, &alice, first).await.is_err());
        assert!(apply_backchannel_logout(&pools, &notice).await.is_err());
        assert!(sign_out_everywhere().await.is_err());
        assert_eq!(everything().await?, before);
        db.admin
            .execute("DROP TRIGGER reject_test_entry ON mcp.auth_audit_log")
            .await?;

        sign_in().await?;
        assert!(end_session(&pools, &alice, first).await?);
        assert!(!end_session(&pools, &alice, first).await?);
        assert!(apply_backchannel_logout(&pools, &notice).await?);
        assert!(!apply_backchannel_logout(&pools, &notice).await?);
        sign_out_everywhere().await?;
        assert!(sessions(&pools, &alice).await?.is_empty());
        let actions: Vec<String> =
            sqlx::query_scalar("SELECT action FROM mcp.auth_audit_log ORDER BY id OFFSET 2")
                .fetch_all(&db.admin)
                .await?;
        assert_eq!(
            actions,
            [
                "session.login",
                "session.revoked",
                "session.backchannel_logout",
                "session.revoked_all"
            ]
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_clean_up_deletes_only_what_nobody_needs() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, _) = signed_in(db, &pools, "alice").await?;
        let user_id = alice.user_id();
        for token in ["revoked 6 days", "revoked 8 days", "ended"] {
            start_session(&pools, user_id, "alice", token, in_minutes(60)).await?;
        }
        for (name, minutes) in [
            ("waits", 5),
            ("ended", -1),
            ("used 30 minutes", 5),
            ("used 2 hours", 5),
        ] {
            create_sign_in(&pools, &new_sign_in(name, in_minutes(minutes))?).await?;
        }
        for (jti, minutes) in [("counts", 5), ("ended", -1)] {
            let logout = BackchannelLogout {
                provider_id: "rauthy",
                issuer: ISSUER,
                jti,
                issued_at: Timestamp::now(),
                expires_at: in_minutes(minutes),
                sid: Some("other"),
                subject: None,
            };
            apply_backchannel_logout(&pools, &logout).await?;
        }
        db.admin
            .execute(
                "UPDATE mcp.web_sessions SET revoked_at = now() - split_part(upstream_sid, 'revoked ', 2)::interval
                 WHERE upstream_sid LIKE '%revoked%';
                 UPDATE mcp.web_sessions
                 SET idle_expires_at = now() - interval '1 minute', absolute_expires_at = now() - interval '1 minute'
                 WHERE upstream_sid = 'sid-ended';
                 UPDATE mcp.auth_transactions SET consumed_at = now() - interval '30 minutes'
                 WHERE tx_hash = sha256('cookie-used 30 minutes');
                 UPDATE mcp.auth_transactions SET consumed_at = now() - interval '2 hours'
                 WHERE tx_hash = sha256('cookie-used 2 hours')",
            )
            .await?;

        assert_eq!(prune_expired_web_sessions(&pools).await?, 2);
        assert_eq!(prune_expired_sign_ins(&pools).await?, 2);
        assert_eq!(prune_expired_logout_token_jtis(&pools).await?, 1);
        let left: Vec<String> = sqlx::query_scalar(
            "SELECT upstream_sid FROM mcp.web_sessions
             UNION ALL SELECT jti FROM mcp.logout_token_jtis
             UNION ALL SELECT CASE WHEN consumed_at IS NULL THEN 'waits' ELSE 'used' END FROM mcp.auth_transactions
             ORDER BY 1",
        )
        .fetch_all(&db.admin)
        .await?;
        assert_eq!(
            left,
            ["counts", "sid-alice", "sid-revoked 6 days", "used", "waits"]
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_an_open_invite_is_shown() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, bob) = (db.create_user("alice").await?, db.create_user("bob").await?);
        for (token, user_id, column) in [
            ("open", alice, "created_at"),
            ("used", alice, "redeemed_at"),
            ("revoked", alice, "revoked_at"),
            ("ended", alice, "expires_at"),
            ("disabled", bob, "created_at"),
        ] {
            sqlx::query("INSERT INTO mcp.user_invites (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '1 hour')")
                .bind(TokenHash::of(token).to_bytes())
                .bind(user_id)
                .execute(&db.admin)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE mcp.user_invites SET {column} = now() - interval '1 minute' WHERE token_hash = $1"
            )))
            .bind(TokenHash::of(token).to_bytes())
            .execute(&db.admin)
            .await?;
        }
        db.admin
            .execute("UPDATE context.users SET enabled = false WHERE username = 'bob'")
            .await?;

        let shown = find_pending_invite(&pools, &TokenHash::of("open")).await?;
        assert_eq!(shown.context("an open invite")?.username, "alice");
        for token in ["used", "revoked", "ended", "disabled", "unknown"] {
            let shown = find_pending_invite(&pools, &TokenHash::of(token)).await?;
            assert!(shown.is_none(), "{token}");
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_account_is_made_once_and_keeps_its_cutoff() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let params = ProvisionOidcUserParams {
            issuer: ISSUER,
            subject: "carol",
            preferred_username: "carol",
            display_name: "Carol",
            verified_email: None,
        };
        let (first, other) = tokio::try_join!(
            provision_oidc_user(&pools, &params),
            provision_oidc_user(&pools, &params)
        )?;
        assert_ne!(first.created, other.created);
        assert_eq!(first.identity, other.identity);
        assert_eq!(first.identity.user.username.as_str(), "carol");
        assert_eq!(first.identity.effective_tokens_valid_after(), None);

        db.admin
            .execute("UPDATE mcp.user_identities SET tokens_valid_after = '2026-12-01T09:00:00Z'")
            .await?;
        let second = provision_oidc_user(&pools, &params).await?;
        assert!(!second.created);
        assert_eq!(second.identity.user, first.identity.user);
        let cutoff = Some("2026-12-01T09:00:00Z".parse()?);
        assert_eq!(second.identity.effective_tokens_valid_after(), cutoff);

        // The later one counts.
        db.admin
            .execute("UPDATE context.users SET tokens_valid_after = '2026-12-02T09:00:00Z'")
            .await?;
        let third = provision_oidc_user(&pools, &params).await?;
        let cutoff = Some("2026-12-02T09:00:00Z".parse()?);
        assert_eq!(third.identity.effective_tokens_valid_after(), cutoff);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_enabled_accounts_are_found() -> Result<()> {
    isolated(async |db| {
        let pools = &connect(db).await?;
        let (alice, _) = signed_in(db, pools, "alice").await?;
        let (bob, _) = signed_in(db, pools, "bob").await?;
        let id = bob.user_id();
        let mut bob = find_enabled_user(pools, id)
            .await?
            .context("an enabled account is found")?;
        assert_eq!(bob.username.as_str(), "bob");
        assert_eq!(bob.tokens_valid_after, None, "never signed out everywhere");

        sqlx::query(
            "UPDATE context.users SET tokens_valid_after = '2026-12-01T09:00:00Z' WHERE id = $1",
        )
        .bind(id.as_uuid())
        .execute(&db.admin)
        .await?;
        bob.tokens_valid_after = Some("2026-12-01T09:00:00Z".parse()?);
        assert_eq!(find_enabled_user(pools, id).await?, Some(bob.clone()));
        assert_eq!(
            find_enabled_user_by_name(pools, &bob.username).await?,
            Some(bob.clone())
        );
        assert!(list_enabled_users(pools).await?.contains(&bob));
        let identity = find_enabled_identity(pools, id, ISSUER, "bob").await?;
        assert_eq!(identity.context("an enabled account")?.user, bob);
        let of_bob = find_enabled_identity(pools, alice.user_id(), ISSUER, "bob").await?;
        assert_eq!(of_bob, None);

        sqlx::query("UPDATE context.users SET enabled = FALSE WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&db.admin)
            .await?;
        assert_eq!(find_enabled_user(pools, id).await?, None);
        assert_eq!(find_enabled_user_by_name(pools, &bob.username).await?, None);
        let left = list_enabled_users(pools).await?;
        assert!(left.iter().all(|user| user.user_id != id));
        assert_eq!(find_enabled_identity(pools, id, ISSUER, "bob").await?, None);
        assert_eq!(
            find_identity(pools, ISSUER, "bob").await?,
            IdentityStatus::Disabled
        );
        assert_eq!(
            find_identity(pools, ISSUER, "nobody").await?,
            IdentityStatus::NotFound
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_approval_belongs_to_one_token_on_one_server() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let binding = approval_binding(&pools, "token-1").await?;
        assert_eq!(approval_binding(&pools, "token-1").await?, binding);
        assert_ne!(approval_binding(&pools, "token-2").await?, binding);
        sqlx::query("UPDATE mcp.approval_binding_key SET key_bytes = sha256('other')")
            .execute(&db.admin)
            .await?;
        // Computed with another program. Approvals that people gave before an update must still count.
        assert_eq!(
            approval_binding(&pools, "token-1").await?,
            "7c7b29b7d4d0f9e7d2a0930f1655c119ff8285eb72e5a033be95b9d9572af8ee"
        );
        Ok(())
    })
    .await
}
