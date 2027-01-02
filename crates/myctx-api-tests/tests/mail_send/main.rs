//! A complete approval with two replicas, one without outgoing settings. All addresses and messages are fictional.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context as _, Result};
use axum::Router;
use http::{Method, StatusCode};
use jiff::Timestamp;
use myctx_connector_host::sync::{DraftFor, NewDraft};
use myctx_connector_host::{ConnectedAccountSyncEngine, ConnectedAccountsHandle};
use myctx_database::access::agents::{AgentClientIdentity, observe_agent};
use myctx_database::connected_accounts::logins::LoginBinding;
use myctx_database::connected_accounts::mail_sends::{MailSendAnswer, mail_send_answer};
use myctx_database::{AuthUser, Caller, Database};
use myctx_server::options::sync_options;
use myctx_server::{ServerComponents, build_app};
use myctx_test_server::fixtures::{TestServer, with_fixture};
use myctx_test_server::mocks::submission::{ATTEMPTS, CHANGED, for_owner};
use myctx_types::{
    AuditReason, ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, DbRole,
    EffectiveScopes, MailAddress, MailChangeState, MailSetupUuid, MailSubject, OidcSubject,
    RecordText, StoredOidcIssuer,
};
use serde_json::json;
use uuid::Uuid;

fn setup() -> Result<MailSetupUuid> {
    Ok(MailSetupUuid::from_non_nil(Uuid::from_u128(17))?)
}

fn database(env: &TestServer) -> Database {
    Database::new(
        env.pools.clone(),
        env.keys.clone(),
        env.config.server.trash_days,
    )
}

fn engine(env: &TestServer) -> Result<ConnectedAccountSyncEngine> {
    Ok(ConnectedAccountSyncEngine::new(
        sync_options(&env.config),
        database(env),
        env.pools.clone(),
        env.keys.clone(),
        env.file_store(),
        for_owner(env.alice_id, setup()?)?,
    ))
}

fn review_server(env: &TestServer) -> Result<Router> {
    build_app(ServerComponents {
        database: database(env),
        config: env.config.clone(),
        pools: env.pools.clone(),
        keys: env.keys.clone(),
        oauth: env.oauth.clone(),
        transfers: env.transfers.clone(),
        connected_accounts: Some(ConnectedAccountsHandle {
            sync: Arc::new(engine(env)?),
        }),
    })
}

#[expect(clippy::disallowed_methods, reason = "the assistant of the test")]
async fn assistant(env: &TestServer) -> Result<AuthUser> {
    let caller = |scopes| Caller::new(env.alice_id, scopes, "test");
    let scopes = EffectiveScopes::from_external_scope_str("context:read context:write")?;
    let scopes = observe_agent(
        &env.pools,
        &caller(scopes),
        AgentClientIdentity {
            issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
            subject: OidcSubject::try_new("alice")?,
            client_id: "test".into(),
        },
        Timestamp::now(),
    )
    .await?;
    Ok(AuthUser {
        caller: caller(scopes),
        db_role: DbRole::parse(&env.alice_role)?,
    })
}

#[tokio::test]
async fn only_the_owner_can_submit_the_sealed_preview_once() -> Result<()> {
    with_fixture("", Default::default(), Some(review_server), run).await
}

async fn run(env: &TestServer) -> Result<()> {
    let auth = assistant(env).await?;
    let account = ConnectedAccountUuid::now_v7();
    let endpoint =
        ConnectedAccountEndpoint::of(ConnectorKind::Imap, "incoming.example.com:993:implicit");
    let login = LoginBinding::new(account, env.alice_id, &endpoint)
        .seal(&env.keys, &b"{}".as_slice().into())?;
    sqlx::query(
        "INSERT INTO ingest.connected_accounts (id, owner_user_id, name, kind, config, login, assistant_access, mail_setup_id)
         VALUES ($1, $2, 'Letters', 'imap', $3, $4, 'allow', $5)",
    )
    .bind(account.as_uuid())
    .bind(env.alice_id.as_uuid())
    .bind(json!({"host":"incoming.example.com"}))
    .bind(login.as_bytes())
    .bind(setup()?.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let why = AuditReason::try_new("Arrange lunch")?;
    let time = Duration::from_secs(30);
    let mail = || {
        anyhow::Ok(NewDraft {
            is_for: DraftFor::Account(account),
            to: vec![MailAddress::try_new("bob@example.com")?],
            cc: Vec::new(),
            subject: Some(MailSubject::try_new("Lunch")?),
            text: RecordText::try_entered("Lunch tomorrow?")?,
        })
    };
    // The marker in the database alone cannot turn on sending.
    assert!(
        env.sync_engine
            .ask_mail_send(&auth, mail()?, &why, time)
            .await
            .is_err()
    );
    let id = engine(env)?
        .ask_mail_send(&auth, mail()?, &why, time)
        .await?
        .id
        .context("question")?;
    let path = format!("/api/questions/{id}");
    let send = format!("{path}/send");
    let owner = env.alice_web().await?;
    let other = env.bob_web().await?;
    other.get_status(&path, StatusCode::NOT_FOUND).await?;
    let question = owner.get_json(&path).await?;
    let review = &question["mail_send"];
    assert_eq!(review["connected_account"], "Letters");
    assert_eq!(review["preview"]["from"], "alice@example.com");
    assert_eq!(review["preview"]["to"], json!(["bob@example.com"]));
    assert_eq!(review["preview"]["subject"], "Lunch");
    assert_eq!(review["preview"]["text"], "Lunch tomorrow?");
    assert!(question["change"].is_null());
    assert!(!question.to_string().contains("outgoing.example.com"));
    let click = json!({"seen": review["seen"]});
    let wrong = other.api(Method::POST, &send, Some(click.clone())).await?;
    assert!(wrong.status().is_client_error());
    let mut altered = click.clone();
    altered["text"] = json!("Another message");
    let invalid = owner.api(Method::POST, &send, Some(altered)).await?;
    assert!(invalid.status().is_client_error());
    CHANGED.store(true, Ordering::SeqCst);
    let stale = owner.api(Method::POST, &send, Some(click.clone())).await?;
    assert!(stale.status().is_client_error());
    CHANGED.store(false, Ordering::SeqCst);
    assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 0);
    let response = owner
        .post_json(&send, click.clone(), StatusCode::OK)
        .await?;
    assert_eq!(response, json!({"state": "done"}));
    let repeat = owner.api(Method::POST, &send, Some(click)).await?;
    assert!(repeat.status().is_client_error());
    let result = mail_send_answer(&database(env), &auth.caller, id).await?;
    assert!(matches!(
        result,
        Some(MailSendAnswer::Done(MailChangeState::Done))
    ));
    assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 1);
    Ok(())
}
