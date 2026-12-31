use std::time::Duration;

use anyhow::{Context as _, Result};
use jiff::{SignedDuration, Timestamp};
use myctx_caller::{Caller, ErrorCode};
use myctx_database::Database;
use myctx_database::auth::approval_binding::approval_binding;
use myctx_database::auth::audit::{
    AuthAuditAction, NewAuthAuditEvent, insert_auth_audit_event, list_my_auth_audit_events,
};
use myctx_database::auth::identities::{
    link_oidc_identity, list_my_identities, unlink_my_oidc_identity,
};
use myctx_database::auth::sessions::{
    CsrfSecret, NewWebSession, create_web_session, list_my_web_sessions, revoke_my_web_session,
};
use myctx_database::db::DbPools;
use myctx_schema_tests::{TestDatabase, isolated};
use myctx_types::{EffectiveScopes, OidcSubject, SessionUuid, StoredOidcIssuer, TokenHash, UserId};
use sqlx::postgres::PgPoolOptions;

const ISSUER: &str = "https://auth.example.com";

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
fn in_console(user: UserId) -> Caller {
    Caller::new(user, EffectiveScopes::console_full(), "console-ui")
}

async fn connect(db: &TestDatabase) -> Result<DbPools> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&db.prepare().await?)
        .await?;
    let timeout = Duration::from_secs(10);
    Ok(DbPools::from_pools(pool.clone(), pool, timeout, timeout))
}

/// Somebody with two sign-ins at the provider, `name` and `name-2`, one session, and one entry in the log.
async fn signed_in(
    db: &TestDatabase,
    pools: &DbPools,
    name: &str,
) -> Result<(Caller, SessionUuid)> {
    let user_id = UserId::from_non_nil(db.create_user(name).await?)?;
    link_oidc_identity(pools, user_id, ISSUER, name, "", false).await?;
    link_oidc_identity(pools, user_id, ISSUER, &format!("{name}-2"), "", false).await?;
    let now = Timestamp::now();
    let later = now + SignedDuration::from_hours(1);
    let session = NewWebSession {
        id: SessionUuid::now_v7(),
        token_hash: TokenHash::of(name),
        user_id,
        identity_issuer: StoredOidcIssuer::try_new(ISSUER)?,
        identity_subject: OidcSubject::try_new(name)?,
        upstream_sid: None,
        csrf_secret: CsrfSecret::generate(),
        authenticated_at: now,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at: later,
        absolute_expires_at: later,
        user_agent: String::new(),
    };
    create_web_session(pools, &session).await?;
    let event = NewAuthAuditEvent {
        user_id: Some(user_id),
        action: AuthAuditAction::SessionLogin,
        actor: name,
        provider_id: None,
        session_id: Some(session.id),
        details: serde_json::json!({}),
    };
    insert_auth_audit_event(pools, &event).await;
    Ok((in_console(user_id), session.id))
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_person_sees_and_ends_only_their_own_sign_ins() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (alice, alices_session) = signed_in(db, &pools, "alice").await?;
        let (bob, bobs_session) = signed_in(db, &pools, "bob").await?;
        let database = Database::new(pools.clone());
        let sessions = async |caller: &Caller| -> Result<Vec<SessionUuid>> {
            let found = list_my_web_sessions(&database, caller).await?;
            Ok(found.into_iter().map(|session| session.id).collect())
        };
        let subjects = async |caller: &Caller| -> Result<Vec<String>> {
            let found = list_my_identities(&database, caller).await?;
            Ok(found.iter().map(|i| i.subject.to_string()).collect())
        };

        assert_eq!(sessions(&alice).await?, [alices_session]);
        assert_eq!(subjects(&alice).await?, ["alice", "alice-2"]);
        let log = list_my_auth_audit_events(&database, &alice, 50).await?;
        assert!(log.iter().any(|entry| entry.actor == "alice"));
        assert!(
            log.iter()
                .all(|entry| entry.user_id == Some(alice.user_id()))
        );

        assert!(!revoke_my_web_session(&pools, &alice, bobs_session).await?);
        assert_eq!(sessions(&bob).await?, [bobs_session]);
        let refused = unlink_my_oidc_identity(&pools, &alice, ISSUER, "bob-2")
            .await
            .err()
            .context("alice removed a sign-in of bob")?;
        assert_eq!(refused.code(), ErrorCode::NotFound);
        assert_eq!(subjects(&bob).await?, ["bob", "bob-2"]);

        assert!(revoke_my_web_session(&pools, &bob, bobs_session).await?);
        assert!(sessions(&bob).await?.is_empty());
        unlink_my_oidc_identity(&pools, &bob, ISSUER, "bob-2").await?;
        assert_eq!(subjects(&bob).await?, ["bob"]);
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
        assert_ne!(approval_binding(&pools, "token-1").await?, binding);
        Ok(())
    })
    .await
}
