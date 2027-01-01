use anyhow::Result;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_database::Database;
use myctx_database::connected_accounts::drafts::ConnectedAccountDraft;
use myctx_database::connected_accounts::imports::{
    ImportPreflight, ImportToSave, SyncStep, SyncedItem, WantedImport, add_synced_item,
    preflight_import,
};
use myctx_database::connected_accounts::originals::OriginalError;
use myctx_database::connected_accounts::prune_expired;
use myctx_database::connected_accounts::syncs::AccountRevision;
use myctx_database::records::imports::ImportedMessage;
use myctx_sealing::Keys;
use myctx_test_database::isolated;
use myctx_types::{
    ConnectedAccountUuid, EffectiveScopes, ExternalKey, RecordText, SpaceName, SyncPart, UserId,
};
use serde_json::json;
use sqlx::Executor as _;
use uuid::Uuid;

use crate::{caller, connect, in_console};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_the_owner_can_consume_a_draft_once_across_replicas() -> Result<()> {
    isolated(async |db| {
        let pools = [connect(db).await?, connect(db).await?];
        let [first, second] = pools
            .clone()
            .map(|pools| Database::new(pools, Keys::default(), 3));
        let owner = in_console(UserId::from_non_nil(db.create_user("alice").await?)?);
        let other = in_console(UserId::from_non_nil(db.create_user("bob").await?)?);
        let (draft, _) = ConnectedAccountDraft {
            name: Some("Shared draft".into()),
            ..Default::default()
        }
        .mint(&first, &owner)
        .await?;
        assert!(
            ConnectedAccountDraft::consume(&second, &other, &draft)
                .await?
                .is_none()
        );
        let (a, b) = tokio::try_join!(
            ConnectedAccountDraft::consume(&second, &owner, &draft),
            ConnectedAccountDraft::consume(&first, &owner, &draft)
        )?;
        assert_ne!(a.is_some(), b.is_some());
        assert_eq!(
            a.or(b).and_then(|x| x.name).as_deref(),
            Some("Shared draft")
        );

        let [first, second] = pools;
        first.close().await;
        second.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_an_expired_draft_is_removed() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let database = Database::new(pools.clone(), Keys::default(), 3);
        let alice = in_console(UserId::from_non_nil(db.create_user("alice").await?)?);
        ConnectedAccountDraft::default()
            .mint(&database, &alice)
            .await?;
        db.admin
            .execute(
                "UPDATE mcp.setup_drafts SET issued_at = now() - interval '2 minutes',
                 expires_at = now() - interval '1 minute'",
            )
            .await?;
        let (fresh, _) = ConnectedAccountDraft::default()
            .mint(&database, &alice)
            .await?;

        prune_expired(&pools).await?;

        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp.setup_drafts")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(left, 1);
        assert!(
            ConnectedAccountDraft::consume(&database, &alice, &fresh)
                .await?
                .is_some()
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_sync_saves_an_item_once_and_only_for_the_account_that_it_read() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (keys, alice) = (Keys::default(), db.create_user("alice").await?);
        db.create_user("bob").await?;
        let account: Uuid = sqlx::query_scalar(
            "INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
             VALUES ($1, 'Mail', 'imap', '{}', '\\x02' || decode(repeat('00', 48), 'hex')) RETURNING id",
        )
        .bind(alice)
        .fetch_one(&db.admin)
        .await?;
        let updated_at: jiff_sqlx::Timestamp =
            sqlx::query_scalar("SELECT updated_at FROM ingest.connected_accounts")
                .fetch_one(&db.admin)
                .await?;
        let account_now = AccountRevision {
            id: ConnectedAccountUuid::from_non_nil(account)?,
            updated_at: updated_at.to_jiff(),
        };
        let alice = UserId::from_non_nil(alice)?;
        let scopes = EffectiveScopes::console_full().for_background();
        let sync = caller(alice, scopes, "email-sync");
        let (part, place) = (SyncPart::try_new("INBOX")?, json!({ "uid": 7 }));
        let space = SpaceName::try_new("alice")?;
        let body: RecordText = "Paid".parse()?;
        let key = |mail: &str| {
            ExternalKey::try_new(format!("email:{}:{}", account.simple(), mail.repeat(24)))
        };
        let save = async |account: AccountRevision, place, key: &ExternalKey, saved: &ExternalKey| {
            let step = SyncStep {
                account,
                part: &part,
                place,
            };
            let mail = ImportToSave {
                title: "Invoice",
                body: &body,
                tags: &[],
                starts_on: None,
                external_key: key,
                external_uri: None,
                label: "email",
                messages: vec![ImportedMessage {
                    key,
                    sender: None,
                    sent_at: None,
                }],
                is_conversation: false,
                files: Vec::new(),
            };
            let saved_keys = [saved.to_string()];
            add_synced_item(&pools, &keys, &sync, &step, &space, &saved_keys, &mail).await
        };
        let (first, other) = (key("a")?, key("b")?);

        let old = AccountRevision {
            updated_at: account_now.updated_at - std::time::Duration::from_secs(1),
            ..account_now
        };
        let changed = save(old, None, &first, &first).await?;
        assert!(matches!(changed, SyncedItem::AccountChanged), "{changed:?}");
        let moved_on = save(account_now, Some(&place), &first, &first).await?;
        assert!(matches!(moved_on, SyncedItem::AccountChanged), "{moved_on:?}");
        let added = save(account_now, None, &first, &first).await?;
        assert!(matches!(added, SyncedItem::Added { files: 0 }), "{added:?}");
        // The same mail under another key, such as one of a conversation.
        let known = save(account_now, None, &other, &first).await?;
        assert!(matches!(known, SyncedItem::Known), "{known:?}");
        let saved: i64 = sqlx::query_scalar("SELECT count(*) FROM context.records")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(saved, 1);

        // A refused import hears it before its files are stored.
        let database = Database::new(pools.clone(), Keys::default(), 3);
        let alice = in_console(alice);
        let look = async |space: &SpaceName| {
            let wanted = WantedImport {
                external_key: &other,
                label: "email",
                saved_keys: &[],
                member_keys: None,
                space,
                link: None,
            };
            preflight_import(&database, &alice, wanted).await
        };
        let refused = look(&SpaceName::try_new("bob")?).await;
        assert!(matches!(
            refused,
            Err(OriginalError::Service(ServiceError::Tool {
                code: ErrorCode::SpaceAccessDenied,
                ..
            }))
        ));
        let allowed = look(&space).await?;
        assert!(matches!(
            allowed,
            ImportPreflight::ReadyToCreate {
                can_add_files: true
            }
        ));
        Ok(())
    })
    .await
}
