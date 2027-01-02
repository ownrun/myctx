use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_database::connected_accounts::drafts::ConnectedAccountDraft;
use myctx_database::connected_accounts::imports::{
    AddedImport, ImportPreflight, ImportToSave, SyncStep, SyncedItem, WantedImport, add_document,
    add_synced_item, preflight_import, update_conversation,
};
use myctx_database::connected_accounts::originals::OriginalError;
use myctx_database::connected_accounts::prune_expired;
use myctx_database::connected_accounts::syncs::AccountRevision;
use myctx_database::db::DbPools;
use myctx_database::records::imports::ImportedMessage;
use myctx_database::{AuthUser, Database, ErrorCode, ServiceError};
use myctx_sealing::Keys;
use myctx_test_database::{TestDatabase, begin_role_tx, isolated, until_blocked};
use myctx_types::{
    AUDIT_ACTOR_UI, ConnectedAccountUuid, ConnectorKind, EffectiveScopes, ExternalKey,
    RecordPrefix, RecordText, SpaceName, SyncPart, UserId, Username,
};
use serde_json::json;
use sqlx::Executor as _;
use uuid::Uuid;

use crate::{caller, connect, in_console};

async fn console_owner(db: &TestDatabase) -> Result<AuthUser> {
    Ok(AuthUser {
        caller: in_console(UserId::from_non_nil(db.create_user("alice").await?)?)
            .with_credential_id(Some("test-session".into())),
        db_role: Username::try_new("alice")?,
    })
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_the_owner_can_consume_a_draft_once_across_replicas() -> Result<()> {
    isolated(async |db| {
        let pools = [connect(db).await?, connect(db).await?];
        let [first, second] = pools
            .clone()
            .map(|pools| Database::new(pools, Keys::default(), 3));
        let owner = console_owner(db).await?;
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
            ConnectedAccountDraft::consume(&second, &owner.caller, &draft),
            ConnectedAccountDraft::consume(&first, &owner.caller, &draft)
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
        let alice = console_owner(db).await?;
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
            ConnectedAccountDraft::consume(&database, &alice.caller, &fresh)
                .await?
                .is_some()
        );
        Ok(())
    })
    .await
}

async fn add_mailbox(db: &TestDatabase, owner: Uuid) -> Result<Uuid> {
    let id = sqlx::query_scalar(
        "INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
         VALUES ($1, 'Mail', 'imap', '{}', '\\x02' || decode(repeat('00', 48), 'hex')) RETURNING id",
    )
    .bind(owner)
    .fetch_one(&db.admin)
    .await?;
    Ok(id)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_setup_link_needs_a_safe_draft_and_its_audit_entry() -> Result<()> {
    isolated(async |db| {
        let database = Database::new(connect(db).await?, Keys::default(), 3);
        let owner = console_owner(db).await?;
        let id = add_mailbox(db, owner.caller.user_id().as_uuid()).await?;
        let edit = ConnectedAccountDraft {
            connected_account_id: Some(ConnectedAccountUuid::from_non_nil(id)?),
            ..Default::default()
        };
        let replaced = ConnectedAccountDraft {
            host: Some("other.example.com".into()),
            ..edit.clone()
        };
        let manager = ConnectedAccountDraft {
            kind: Some(ConnectorKind::Bitwarden),
            ..Default::default()
        };
        for refused in [replaced, manager] {
            let error = refused
                .mint(&database, &owner)
                .await
                .err()
                .context("accepted unsafe draft")?;
            assert_eq!(error.code(), ErrorCode::InvalidInput);
        }

        let (token, _) = edit.clone().mint(&database, &owner).await?;
        let logged: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM ingest.audit_log WHERE action = 'connected_account.draft_created'
             AND owner_user_id = $1 AND connected_account_id = $2 AND actor = $3
             AND auth_key_id IS NULL AND session_jti = 'test-session'
             AND details->>'mode' = 'edit' AND details->>'kind' = 'imap'",
        )
        .bind(owner.caller.user_id().as_uuid())
        .bind(id)
        .bind(AUDIT_ACTOR_UI)
        .fetch_one(&db.admin)
        .await?;
        assert_eq!(logged, 1);
        assert_eq!(
            ConnectedAccountDraft::consume(&database, &owner.caller, &token).await?,
            Some(edit)
        );

        db.admin
            .execute(
                "ALTER TABLE ingest.audit_log ADD CONSTRAINT refuse_new_drafts
                 CHECK (action <> 'connected_account.draft_created') NOT VALID",
            )
            .await?;
        assert!(
            ConnectedAccountDraft::default()
                .mint(&database, &owner)
                .await
                .is_err()
        );
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp.setup_drafts")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(left, 0);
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
        let account = add_mailbox(db, alice).await?;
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
        let save =
            async |account: AccountRevision, place, key: &ExternalKey, saved: &ExternalKey| {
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
        assert!(
            matches!(moved_on, SyncedItem::AccountChanged),
            "{moved_on:?}"
        );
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

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn new_replies_are_saved_only_if_all_readers_can_read_the_destination() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let (keys, owner) = (Keys::default(), db.create_user("alice").await?);
        let bob = db.create_user("bob").await?;
        let account = add_mailbox(db, owner).await?;
        let alice = in_console(UserId::from_non_nil(owner)?);
        let space = SpaceName::try_new("alice")?;
        let thread = ExternalKey::try_new(format!("thread:{}:picnic", account.simple()))?;
        let [first, reply]: [RecordText; 2] = ["Who brings tea?".parse()?, "I do".parse()?];
        let conversation = |title, body| ImportToSave {
            title,
            body,
            tags: &[],
            starts_on: None,
            external_key: &thread,
            external_uri: None,
            label: "email",
            messages: vec![ImportedMessage {
                key: &thread,
                sender: None,
                sent_at: None,
            }],
            is_conversation: true,
            files: Vec::new(),
        };
        let place = (&space, &RecordPrefix::try_new("email")?);
        let added = add_document(
            &pools,
            &keys,
            &alice,
            place,
            &conversation("Picnic", &first),
            None,
        )
        .await?;
        let AddedImport::Created(document) = added else {
            anyhow::bail!("the conversation was there before");
        };
        let update = async |space: &str| {
            let (saved, space) = ((document.id, 1), SpaceName::try_new(space)?);
            let new = conversation("Picnic on Sunday", &reply);
            let updated = update_conversation(&pools, &keys, &alice, saved, &space, &new, None);
            anyhow::Ok(updated.await)
        };
        let revision = async || {
            sqlx::query_scalar::<_, i32>("SELECT revision FROM context.records")
                .fetch_one(&db.admin)
                .await
        };

        // She shares it in another window, and the update starts before that is saved.
        let mut share = begin_role_tx(&db.admin, "myctx_request", owner).await?;
        sqlx::query("SELECT context.lock_approvals(ARRAY[$1])")
            .bind(document.id.as_uuid())
            .execute(&mut *share)
            .await?;
        sqlx::query(
            "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, $2, 'read')",
        )
        .bind(document.id.as_uuid())
        .bind(bob)
        .execute(&mut *share)
        .await?;
        let (shared, refused) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                async {
                    until_blocked(&db.admin).await?;
                    share.commit().await
                },
                update("alice")
            )
        })
        .await
        .context("the update never waited for the other window")?;
        shared?;
        let refused = refused?;
        // The update is undone, so the record still has its old title.
        let why = "already saved as \"Picnic\" in `alice`, and people who cannot read `alice`";
        assert!(
            matches!(&refused, Err(ServiceError::Conflict(text)) if text.contains(why)),
            "{refused:?}"
        );
        assert_eq!(revision().await?, 1);

        // Bob can read the destination, so it does not matter that he cannot read the space of the thread.
        sqlx::raw_sql(
            "INSERT INTO context.circles (name) VALUES ('family');
             INSERT INTO context.circle_members (circle, user_id, role)
               SELECT 'family', id, 'write' FROM context.users",
        )
        .execute(&db.admin)
        .await?;
        update("family").await??;
        assert_eq!(revision().await?, 2);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_mail_question_survives_a_poll_and_only_one_click_can_move_the_selection() -> Result<()> {
    use myctx_database::access::approvals::approvals;
    use myctx_database::access::assistant_action::AssistantAction;
    use myctx_database::changes::{answer_request, open_request};
    use myctx_database::connected_accounts::mail_changes::{MovedMail, end_mail_changes};
    use myctx_database::connected_accounts::mail_deletions::{
        MailDeleteAnswer, MailToDelete, ask_mail_delete, claim_mail_delete, mail_delete_answer,
        open_mail_delete,
    };
    use myctx_types::{AuditReason, ConnectedAccountItem, MailChangeState, Sha256Hex};

    isolated(async |db| {
        let pools = connect(db).await?;
        let keys = Keys::from(myctx_test_database::new_data_key()?.1);
        let database = Database::new(pools.clone(), keys.clone(), 3);
        let alice = db.create_user("alice").await?;
        let id = add_mailbox(db, alice).await?;
        let updated: jiff_sqlx::Timestamp = sqlx::query_scalar(
            "UPDATE ingest.connected_accounts SET assistant_access = 'allow' WHERE id = $1 RETURNING updated_at",
        )
        .bind(id)
        .fetch_one(&db.admin)
        .await?;
        let account = AccountRevision {
            id: ConnectedAccountUuid::from_non_nil(id)?,
            updated_at: updated.to_jiff(),
        };
        let alice = UserId::from_non_nil(alice)?;
        let person = in_console(alice);
        let assistant = account_assistant(&pools, alice).await?;
        let why = AuditReason::try_new("Clean up the trip receipts")?;
        let mails: Vec<_> = ["a", "b", "c"].into_iter().map(|item| {
            anyhow::Ok(MailToDelete {
                item: ConnectedAccountItem::try_new(item)?,
                key: ExternalKey::try_new(format!("email:{}:{}", id.simple(), item.repeat(24)))?,
                saved_keys: Vec::new(),
                mail: MovedMail {
                    subject: item.to_owned(),
                    sender: "alice@example.com".into(),
                    from: SyncPart::try_new("INBOX")?,
                    before: (),
                    item: (),
                    message_id: None,
                },
                date: None,
                trash: SyncPart::try_new("Trash")?,
            })
        }).collect::<Result<_>>()?;
        let ask = async || -> Result<myctx_types::QuestionUuid> {
            ask_mail_delete(&database, &assistant, account, &why, &mails).await?.id.context("a question")
        };
        let question = ask().await?;
        assert_eq!(question, ask().await?);
        let request = open_request(&database, &person, question).await?.context("open")?;
        assert!(matches!(request.action, AssistantAction::DeleteMail { .. }));
        let list = open_mail_delete::<()>(&database, &person, question).await?.context("list")?;
        assert_eq!(list.mails[1].mail.subject, "b");
        let claim = async |seen| {
            claim_mail_delete::<()>(
                &database, &person, question, seen, &[2, 0], Duration::from_secs(300),
            )
            .await
        };
        let wrong = claim(Sha256Hex::try_from_bytes([0; 32])?).await.err().context("wrong list worked")?;
        assert_eq!(wrong.code(), ErrorCode::VersionConflict);
        let claimed = claim(list.seen.clone()).await?.context("first click")?;
        assert!(claim(list.seen).await?.is_none());
        let poll = async || { mail_delete_answer::<()>(&database, &assistant, question).await };
        assert!(matches!(poll().await?, Some(MailDeleteAnswer::Running)));
        db.admin.execute("UPDATE ingest.mail_changes SET runs_until = now() - interval '1 minute'").await?;
        let Some(MailDeleteAnswer::Done { results, .. }) = poll().await? else {
            anyhow::bail!("no result after the deadline");
        };
        assert!(matches!(results[0].1, Some((MailChangeState::Unknown, _))));
        let changes: Vec<_> = claimed.selected.into_iter().map(|one| {
            let state = if one.index == 0 { MailChangeState::Done } else { MailChangeState::Failed };
            (one.change, state)
        }).collect();
        end_mail_changes(&pools, &keys, &person, &changes).await?;
        let Some(MailDeleteAnswer::Done { results, .. }) = poll().await? else {
            anyhow::bail!("no results");
        };
        let items: Vec<_> = results.iter().map(|(item, state)| (item.as_str(), state.as_ref().map(|s| s.0))).collect();
        assert_eq!(items, [("a", Some(MailChangeState::Done)), ("b", None), ("c", Some(MailChangeState::Failed))]);

        let denied = ask().await?;
        assert!(answer_request(&database, &person, denied, None).await?);
        let view = approvals(&database, &person, &request.agent_id, None).await?;
        assert_eq!(view.denied_requests[0].account.as_ref().map(|name| name.as_str()), Some("Mail"));
        Ok(())
    }).await
}

async fn account_assistant(pools: &DbPools, alice: UserId) -> Result<myctx_database::Caller> {
    use jiff::Timestamp;
    use myctx_database::access::agents::{AgentClientIdentity, observe_agent};
    use myctx_types::{OidcSubject, StoredOidcIssuer};

    let scopes = EffectiveScopes::from_external_scope_str("context:read context:write")?;
    let scopes = observe_agent(
        pools,
        &caller(alice, scopes, "test"),
        AgentClientIdentity {
            issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
            subject: OidcSubject::try_new("alice")?,
            client_id: "test".into(),
        },
        Timestamp::now(),
    )
    .await?;
    Ok(caller(alice, scopes, "test"))
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_file_move_stays_in_progress_until_the_last_answer_or_its_deadline() -> Result<()> {
    use myctx_database::connected_accounts::file_changes::{
        FileDeleteAnswer, FileToDelete, ask_file_delete, claim_file_delete, end_file_changes,
        file_delete_answer, open_file_delete,
    };
    use myctx_types::{AuditReason, ConnectedAccountItem, FileChangeState};

    isolated(async |db| {
        let pools = connect(db).await?;
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let person = in_console(alice);
        let assistant = account_assistant(&pools, alice).await?;
        let database = Database::new(pools, Keys::from(myctx_test_database::new_data_key()?.1), 3);
        let (id, updated): (Uuid, jiff_sqlx::Timestamp) = sqlx::query_as(
            "INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login, assistant_access)
             VALUES ($1, 'Files', 'paperless', '{}', decode('02' || repeat('00', 48), 'hex'), 'allow')
             RETURNING id, updated_at",
        )
        .bind(alice.as_uuid())
        .fetch_one(&db.admin)
        .await?;
        let account = AccountRevision {
            id: ConnectedAccountUuid::from_non_nil(id)?,
            updated_at: updated.to_jiff(),
        };
        let files = [1, 2, 3].into_iter().map(|n| {
            anyhow::Ok(FileToDelete {
                item: ConnectedAccountItem::try_new(n.to_string())?,
                key: ExternalKey::try_new(format!("paperless:{}:{n}", id.simple()))?,
                snapshot: format!("Receipt {n}"),
            })
        }).collect::<Result<Vec<_>>>()?;
        let why = AuditReason::try_new("Remove old receipts")?;
        let question = ask_file_delete(&database, &assistant, account, &why, &files)
            .await?.id.context("a question")?;
        let list = open_file_delete::<String>(&database, &person, question).await?.context("list")?;
        let changes = claim_file_delete::<String>(
            &database, &person, question, list.seen, &[2, 0], Duration::from_secs(300),
        )
        .await?.context("the first click")?;
        let poll = async || { file_delete_answer(&database, &assistant, question).await };
        assert!(matches!(poll().await?, Some(FileDeleteAnswer::Running)));
        end_file_changes(&database, &person, &[(changes.selected[0].1, FileChangeState::Done)]).await?;
        assert!(matches!(poll().await?, Some(FileDeleteAnswer::Running)));
        db.admin.execute("UPDATE ingest.file_changes SET runs_until = now() - interval '1 minute' WHERE runs_until IS NOT NULL").await?;
        let Some(FileDeleteAnswer::Done { results, .. }) = poll().await? else {
            anyhow::bail!("no results after deadline");
        };
        assert_eq!(results, [
            (files[0].item.clone(), Some(FileChangeState::Done)),
            (files[1].item.clone(), None),
            (files[2].item.clone(), Some(FileChangeState::Unknown)),
        ]);
        Ok(())
    })
    .await
}
