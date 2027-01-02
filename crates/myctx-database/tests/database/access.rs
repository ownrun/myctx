use anyhow::{Context as _, Result};
use jiff::Timestamp;
use myctx_database::Database;
use myctx_database::access::agents::{AgentClientIdentity, observe_agent};
use myctx_database::access::assistant_action::{AssistantAction, ShareWith};
use myctx_database::access::circles::list_known_users;
use myctx_database::access::circles::{CircleDetailOptions, create_circle};
use myctx_database::changes::{AssistantAnswer, change_or_ask};
use myctx_sealing::Keys;
use myctx_test_database::{add_file, isolated};
use myctx_types::{
    AclRole, AuditReason, AuthScope, CircleAccess, CircleName, EffectiveScopes, OidcSubject,
    StoredOidcIssuer, UserId, Username,
};
use sqlx::Executor as _;

use crate::{caller, connect};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_who_may_read_documents_sees_the_other_people() -> Result<()> {
    isolated(async |db| {
        let database = Database::new(connect(db).await?, Keys::default(), 3);
        db.create_user("carol").await?;
        db.create_user("bob").await?;
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        db.admin
            .execute("UPDATE context.users SET enabled = false WHERE username = 'carol'")
            .await?;
        let known = async |scope| -> Result<Vec<String>> {
            let scopes = EffectiveScopes::from_scopes([scope])?.for_background();
            let caller = caller(alice, scopes, "file-worker");
            Ok(list_known_users(&database, &caller)
                .await?
                .into_iter()
                .map(|user| user.username.into_inner())
                .collect())
        };

        assert_eq!(known(AuthScope::ContextRead).await?, ["alice", "bob"]);
        assert_eq!(known(AuthScope::VaultRead).await?, Vec::<String>::new());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_a_circle_change_returns_its_members_without_counts() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let bob = UserId::from_non_nil(db.create_user("bob").await?)?;
        db.create_user("alice").await?;
        let scopes = EffectiveScopes::from_external_scope_str(
            "context:read context:write vault:read vault:write sharing:write",
        )?;
        let client = AgentClientIdentity {
            issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
            subject: OidcSubject::try_new("sub-bob")?,
            client_id: "test".into(),
        };
        let scopes = observe_agent(
            &pools,
            &caller(bob, scopes, "test"),
            client,
            Timestamp::now(),
        )
        .await?;
        let assistant = caller(bob, scopes, "test");
        let database = Database::new(pools, Keys::default(), 3);
        let circle = CircleName::try_new("family")?;
        create_circle(
            &database,
            &assistant,
            circle.clone(),
            String::new(),
            false,
            CircleDetailOptions::ASSISTANT,
        )
        .await?;
        let why = AuditReason::try_new("Share a file")?;
        let change = async |action: AssistantAction| {
            let AssistantAnswer::Done(done) =
                change_or_ask(&database, &assistant, &action, &why).await?
            else {
                anyhow::bail!("expected an immediate change");
            };
            anyhow::Ok(done)
        };
        let id = add_file(&db.admin, bob.as_uuid(), "scan.pdf", &[]).await?;
        let shared = change(AssistantAction::Share {
            ids: vec![id.try_into()?],
            with: ShareWith::Circle(circle.clone(), CircleAccess::Read),
        })
        .await?;
        assert!(shared.circle.is_none());
        let invited = change(AssistantAction::AddCircleMember {
            circle,
            member: Username::try_new("alice")?,
            role: AclRole::Read,
        })
        .await?;
        let detail = invited.circle.context("changed circle")?;
        assert!(detail.counts.is_none());
        let members: Vec<_> = detail
            .members
            .iter()
            .map(|m| (m.member.as_str(), m.role))
            .collect();
        assert_eq!(members, [("alice", AclRole::Read), ("bob", AclRole::Owner)]);
        Ok(())
    })
    .await
}
