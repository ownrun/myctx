use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Context as _;
use jiff::Timestamp;
use myctx_connector_imap::submission::{Envelope, SubmissionReply};
use myctx_database::Database;
use myctx_database::access::agents::{AgentClientIdentity, observe_agent};
use myctx_database::connected_accounts::accounts::get_user_connected_account as read_account;
use myctx_database::connected_accounts::mail_sends::{MailSendAnswer, mail_send_answer};
use myctx_net_guard::Port;
use myctx_sealing::Keys;
use myctx_test_database::{isolated, new_data_key};
use myctx_types::{EffectiveScopes, MailSetupUuid, OidcSubject, StoredOidcIssuer, UserId};
use sqlx::postgres::PgPoolOptions;

use super::*;

const MESSAGE: &str =
    "From: alice@example.com\r\nTo: bob@example.com\r\n\r\nCafé  tomorrow?\r\n.\r\n";

struct AcceptOnce {
    attempts: Arc<AtomicUsize>,
    close_after_acceptance: Option<DbPools>,
}

impl SubmissionTransport for AcceptOnce {
    type Envelope = Self;

    fn begin(self, settings: &OutgoingSettings) -> BoxFuture<'_, Option<Self>> {
        Box::pin(async move {
            assert_eq!(settings.from.as_ref(), "alice@example.com");
            Some(self)
        })
    }
}

impl Envelope for AcceptOnce {
    fn recipient<'a>(&'a mut self, address: &'a MailAddress) -> BoxFuture<'a, bool> {
        Box::pin(async move { address.as_ref() == "bob@example.com" })
    }

    fn data(self, message: RecordText) -> BoxFuture<'static, SubmissionReply> {
        Box::pin(async move {
            assert_eq!(message.as_ref().expose(), MESSAGE);
            self.attempts.fetch_add(1, Ordering::SeqCst);
            // The other replica can still read the reservation, but this one cannot save the result.
            if let Some(writer) = self.close_after_acceptance {
                writer.close().await;
            }
            SubmissionReply::Accepted
        })
    }
}

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
fn caller(id: UserId, scopes: EffectiveScopes) -> Caller {
    Caller::new(id, scopes, "test")
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn acceptance_followed_by_a_lost_save_never_releases_another_attempt() -> anyhow::Result<()> {
    acceptance(true, MailChangeState::Unknown).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn acceptance_with_a_saved_result_stays_done() -> anyhow::Result<()> {
    acceptance(false, MailChangeState::Done).await
}

async fn acceptance(lose_save: bool, expected: MailChangeState) -> anyhow::Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let time = Duration::from_secs(30);
        let connect = async || {
            let pool = PgPoolOptions::new().max_connections(2).connect(&url).await?;
            anyhow::Ok(DbPools::from_pools(pool.clone(), pool, time, time))
        };
        let pools = connect().await?;
        let writer = connect().await?;
        let keys = Keys::from(new_data_key()?.1);
        let database = Database::new(pools.clone(), keys.clone(), 3);
        let user = UserId::from_non_nil(db.create_user("alice").await?)?;
        let person = caller(user, EffectiveScopes::console_full());
        let scopes = EffectiveScopes::from_external_scope_str("context:read context:write")?;
        let scopes = observe_agent(
            &pools,
            &caller(user, scopes),
            AgentClientIdentity {
                issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
                subject: OidcSubject::try_new("alice")?,
                client_id: "test".into(),
            },
            Timestamp::now(),
        )
        .await?;
        let assistant = caller(user, scopes);
        let settings = OutgoingSettings {
            account: ConnectedAccountUuid::now_v7(),
            setup: MailSetupUuid::now_v7(),
            host: "outgoing.example.com".parse()?,
            port: Port::try_new(465)?,
            from: MailAddress::try_new("alice@example.com")?,
        };
        sqlx::query(
            "INSERT INTO ingest.connected_accounts (id, owner_user_id, name, kind, config, login, assistant_access, mail_setup_id)
             VALUES ($1, $2, 'Letters', 'imap', '{}', decode('02' || repeat('11', 48), 'hex'), 'allow', $3)",
        )
        .bind(settings.account.as_uuid())
        .bind(user.as_uuid())
        .bind(settings.setup.as_uuid())
        .execute(&db.admin)
        .await?;
        let account = read_account(&database, &assistant, settings.account)
            .await?
            .context("account")?;
        let mail = MailToSend {
            route: route(&settings),
            preview: MailPreview {
                from: settings.from.clone(),
                to: vec![MailAddress::try_new("bob@example.com")?],
                cc: Vec::new(),
                subject: None,
                text: RecordText::try_entered("Café  tomorrow?\n.\n")?,
            },
            message: MESSAGE.parse()?,
            saved_keys: Vec::new(),
        };
        check_mail_send(&database, &assistant, &mail.route).await?;
        let why = AuditReason::try_new("Confirm lunch")?;
        let id = ask_mail_send(&pools, &keys, &assistant, account.revision(), &why, mail)
            .await?
            .id
            .context("question")?;
        let preview = open_mail_send(&database, &person, id).await?.context("preview")?;
        assert_eq!(preview.preview.text.as_ref().expose(), "Café  tomorrow?\n.\n");
        assert!(!format!("{:?}", preview.preview).contains("example.com"));
        assert!(!format!("{:?}", preview.preview).contains("tomorrow"));
        let target = route(&settings);
        let click = async || {
            claim_mail_send(&database, &person, id, preview.seen.clone(), &target, time).await
        };
        let claim = click().await?.context("first click")?;
        let attempts = Arc::new(AtomicUsize::new(0));
        let mock = AcceptOnce {
            close_after_acceptance: lose_save.then(|| writer.clone()),
            attempts: Arc::clone(&attempts),
        };
        let outgoing = OutgoingAccount::new(settings, mock);
        let state = finish(claim, writer, person.clone(), outgoing, Instant::now() + time).await;
        assert_eq!(state, expected);
        assert!(click().await?.is_none());
        if lose_save {
            sqlx::query("UPDATE ingest.mail_changes SET runs_until = now() - interval '1 second'")
                .execute(&db.admin).await?;
        }
        let poll = async || mail_send_answer(&database, &assistant, id).await;
        assert!(matches!(poll().await?, Some(MailSendAnswer::Done(state)) if state == expected));
        assert!(matches!(poll().await?, Some(MailSendAnswer::Done(state)) if state == expected));
        assert!(click().await?.is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        Ok(())
    })
    .await
}
