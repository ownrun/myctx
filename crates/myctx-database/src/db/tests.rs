use std::io::ErrorKind;
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_test_database::{TestDatabase, isolated};
use myctx_types::{AgentId, AuthScope, EffectiveScopes, UserId};
use serde_json::Value;
use sqlx::Executor as _;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};

use crate::db::{DatabaseUnreachable, DbPools, connect_pool};
use crate::options::{DatabaseUrl, PoolOptions};
use crate::tx::UserTx;
use crate::workload::{StoreFixture, with_many_records};
use crate::{Caller, ErrorCode, SecretClient, ServiceError, from_sqlx};

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
fn caller(user: UserId, scopes: EffectiveScopes, actor: &str) -> Caller {
    Caller::new(user, scopes, actor)
}

fn in_console(user: UserId) -> Caller {
    caller(user, EffectiveScopes::console_full(), "console-ui")
}

/// With the login of the server.
async fn connect(db: &TestDatabase) -> Result<DbPools> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&db.prepare().await?)
        .await?;
    let timeout = Duration::from_secs(10);
    Ok(DbPools::from_pools(pool.clone(), pool, timeout, timeout))
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_the_server_reads_sessions_and_only_a_caller_reads_records() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let alice = in_console(UserId::from_non_nil(db.create_user("alice").await?)?);
        let sessions = "SELECT 1 FROM mcp.web_sessions LIMIT 1";
        let records = "SELECT 1 FROM context.records LIMIT 1";
        let mut server = pools.begin_system_tx().await?;
        let mut person = pools.begin_read_tx(&alice).await?;
        for (tx, allowed, denied) in [
            (&mut *server, sessions, records),
            (&mut *person, records, sessions),
        ] {
            tx.execute(allowed).await?;
            let error = tx.execute(denied).await.err().context(denied)?;
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("42501"),
                "{denied}: {error}"
            );
        }
        Ok(())
    })
    .await
}

/// Who asks, as the access rules and the history see it.
async fn seen(tx: &mut UserTx) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT ARRAY[current_user::text, current_setting('myctx.user_id'), current_setting('myctx.scopes'),
                      current_setting('myctx.agent_id'), current_setting('myctx.credential_id'),
                      current_setting('myctx.secret_client'), current_setting('myctx.actor'),
                      current_setting('myctx.reason'), current_setting('myctx.caller'),
                      current_setting('transaction_read_only'), current_setting('statement_timeout')]",
    )
    .fetch_one(&mut **tx)
    .await?)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_transaction_has_the_rights_of_who_asks_and_no_others() -> Result<()> {
    isolated(async |db| {
        // One connection, so that the next caller gets the one that the assistant used.
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.prepare().await?)
            .await?;
        let pools = DbPools::from_pools(
            pool.clone(),
            pool,
            Duration::from_secs(10),
            Duration::from_secs(30),
        );
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let agent = "a".repeat(64);
        let scopes = EffectiveScopes::from_scopes([AuthScope::ContextRead])?;
        let assistant = caller(
            alice,
            scopes.with_agent(Some(AgentId::try_new(&agent)?)),
            "claude-mcp",
        )
        .with_credential_id(Some("token-1".into()))
        .with_secret_client(Some(SecretClient::new("{\"binding\":\"b\"}".into())))
        .with_reason("Tidy up");
        let id = alice.to_string();
        let expected = |read_only, timeout| {
            [
                "myctx_request",
                &id,
                "context:read",
                &agent,
                "token-1",
                "{\"binding\":\"b\"}",
                "claude-mcp",
                "Tidy up",
                "",
                read_only,
                timeout,
            ]
            .map(str::to_owned)
        };
        assert_eq!(
            seen(&mut pools.begin_read_tx(&assistant).await?).await?,
            expected("on", "10s")
        );
        assert_eq!(
            seen(&mut pools.begin_write_tx(&assistant).await?).await?,
            expected("off", "10s")
        );
        assert_eq!(
            seen(&mut pools.with_file_timeout().begin_write_tx(&assistant).await?).await?,
            expected("off", "30s")
        );

        let worker = caller(
            alice,
            EffectiveScopes::console_full().for_background(),
            "file-worker",
        );
        assert_eq!(
            seen(&mut pools.begin_read_tx(&worker).await?).await?[3..9],
            ["", "", "", "file-worker", "", "background"]
        );
        // Nothing of a caller is left on the connection, also after a commit.
        for caller in [&assistant, &worker] {
            pools.begin_write_tx(caller).await?.commit().await?;
            let mut system = pools.begin_system_tx().await?;
            let left: Vec<String> = sqlx::query_scalar(
                "SELECT name FROM unnest(ARRAY['myctx.user_id', 'myctx.scopes', 'myctx.agent_id', 'myctx.credential_id',
                   'myctx.secret_client', 'myctx.actor', 'myctx.reason', 'myctx.caller']) name
                 WHERE current_setting(name, true) <> ''
                 UNION ALL SELECT 'role' WHERE current_user <> session_user",
            )
            .fetch_all(&mut *system)
            .await?;
            assert_eq!(left, Vec::<String>::new());
        }

        let person = in_console(alice);
        let add = "SELECT context.add_record('document', context.acting_user(), 'Plan')";
        let mut tx = pools.begin_read_tx(&person).await?;
        let refused = sqlx::query(add)
            .execute(&mut *tx)
            .await
            .err()
            .context("a read changed something")?;
        // read_only_sql_transaction
        assert_eq!(
            refused
                .as_database_error()
                .and_then(|err| err.code())
                .as_deref(),
            Some("25006")
        );
        drop(tx);
        let count = async || -> Result<i64> {
            let mut tx = pools.begin_read_tx(&person).await?;
            Ok(sqlx::query_scalar("SELECT count(*) FROM context.records")
                .fetch_one(&mut *tx)
                .await?)
        };
        let failed: Result<(), ServiceError> = pools
            .with_write_tx(&person, move |tx| {
                Box::pin(async move {
                    sqlx::query(add)
                        .execute(&mut **tx)
                        .await
                        .map_err(crate::from_sqlx)?;
                    Err(ServiceError::Invalid("no".into()))
                })
            })
            .await;
        assert!(failed.is_err());
        assert_eq!(count().await?, 0);
        pools
            .with_write_tx(&person, move |tx| {
                Box::pin(async move {
                    sqlx::query(add)
                        .execute(&mut **tx)
                        .await
                        .map_err(crate::from_sqlx)
                })
            })
            .await?;
        assert_eq!(count().await?, 1);

        sqlx::query("UPDATE context.users SET enabled = false WHERE id = $1")
            .bind(alice.as_uuid())
            .execute(&db.admin)
            .await?;
        // One after the other, because there is only one connection.
        let refused =
            |tx: Result<UserTx, ServiceError>| tx.is_err_and(|err| err.code() == ErrorCode::UserDisabled);
        assert!(refused(pools.begin_read_tx(&person).await));
        assert!(refused(pools.begin_write_tx(&person).await));
        assert!(refused(pools.begin_old_contents_read_tx(&worker).await));
        assert!(refused(pools.begin_old_contents_write_tx(&worker).await));
        pools.close().await;
        Ok(())
    })
    .await
}

/// PostgreSQL may have saved it, so nobody may hear "Please retry", or a new document is there twice.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_lost_commit_does_not_ask_to_repeat_it() -> Result<()> {
    isolated(async |db| {
        let server: PgConnectOptions = db.prepare().await?.parse()?;
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let through = server
            .clone()
            .host("127.0.0.1")
            .port(proxy.local_addr()?.port());
        let connection = tokio::spawn(async move {
            let (mut client, _) = proxy.accept().await?;
            let mut server = TcpStream::connect((server.get_host(), server.get_port())).await?;
            copy_bidirectional(&mut client, &mut server).await
        });
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(through)
            .await?;
        let time = Duration::from_secs(5);
        let pools = DbPools::from_pools(pool.clone(), pool, time, time);
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let tx = pools.begin_write_tx(&in_console(alice)).await?;
        connection.abort();
        assert!(connection.await.is_err_and(|err| err.is_cancelled()));
        let lost = tx
            .commit()
            .await
            .err()
            .context("saved without a connection")?;
        assert_eq!(lost.code(), ErrorCode::Unavailable);
        let text = lost.public_message();
        assert!(text.contains("it may have been saved"), "{text}");
        Ok(())
    })
    .await
}

/// A pooler that lost the connection, or a server that stops, does not say if it was saved. A refusal does.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_a_refused_commit_saved_nothing() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        sqlx::raw_sql(
            "CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS
               $$ BEGIN RAISE EXCEPTION 'failed at the end' USING ERRCODE = NEW.title; END $$;
             CREATE CONSTRAINT TRIGGER fail AFTER INSERT ON context.records
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail()",
        )
        .execute(&db.admin)
        .await?;
        for (state, code, may_be_saved) in [
            ("08P01", ErrorCode::Unavailable, true),
            ("57P01", ErrorCode::Unavailable, true),
            ("23514", ErrorCode::InvalidInput, false),
        ] {
            let mut tx = pools.begin_write_tx(&in_console(alice)).await?;
            sqlx::query("SELECT context.add_record('document', context.acting_user(), $1)")
                .bind(state)
                .execute(&mut *tx)
                .await?;
            let failed = tx.commit().await.err().context("the commit went through")?;
            assert_eq!(failed.code(), code);
            let text = failed.public_message();
            assert_eq!(
                text.contains("it may have been saved"),
                may_be_saved,
                "{text}"
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_pools_use_both_time_limits_of_their_options() -> Result<()> {
    isolated(async |db| {
        let pools = DbPools::connect(&PoolOptions {
            url: DatabaseUrl::try_new(db.prepare().await?.into())?,
            max_connections: 1,
            file_max_connections: 1,
            statement_timeout: Duration::from_secs(11),
            file_statement_timeout: Duration::from_secs(47),
            quotas: Some("{}".into()),
        })
        .await?;
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let person = in_console(alice);
        for (pools, expected) in [(pools.clone(), "11s"), (pools.with_file_timeout(), "47s")] {
            for (mut tx, expected) in [
                (pools.begin_read_tx(&person).await?, expected),
                (pools.begin_old_contents_read_tx(&person).await?, "47s"),
            ] {
                assert_eq!(seen(&mut tx).await?[9..], ["on", expected]);
                let quotas: String = sqlx::query_scalar("SELECT current_setting('myctx.quotas')")
                    .fetch_one(&mut *tx)
                    .await?;
                assert_eq!(quotas, "{}");
            }
            // That pool has only one connection, so this comes after the read.
            let mut tx = pools.begin_old_contents_write_tx(&person).await?;
            assert_eq!(seen(&mut tx).await?[9..], ["off", "47s"]);
            // The next one on the same connection has no person, and so no limits.
            let left: String = sqlx::query_scalar("SELECT current_setting('myctx.quotas')")
                .fetch_one(&mut *pools.begin_system_tx().await?)
                .await?;
            assert_eq!(left, "");
        }
        Ok(())
    })
    .await
}

/// The login of the server has the same limits, so this uses another one.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_transaction_brings_its_own_limits() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let time = Duration::from_secs(5);
        let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), time, time);
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let settings: Vec<String> = sqlx::query_scalar(
            "SELECT ARRAY[current_setting('search_path'), current_setting('lock_timeout'),
                          current_setting('idle_in_transaction_session_timeout'), current_setting('jit')]",
        )
        .fetch_one(&mut *pools.begin_read_tx(&in_console(alice)).await?)
        .await?;
        assert_eq!(settings, ["pg_catalog, context, public", "2s", "30s", "off"]);
        Ok(())
    })
    .await
}

/// Also what outlives a transaction.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_connection_keeps_nothing_for_its_next_user() -> Result<()> {
    isolated(async |db| {
        let pools = DbPools::connect(&PoolOptions {
            url: DatabaseUrl::try_new(db.prepare().await?.into())?,
            max_connections: 1,
            file_max_connections: 1,
            statement_timeout: Duration::from_secs(10),
            file_statement_timeout: Duration::from_secs(10),
            quotas: None,
        })
        .await?;
        let left = async || -> Result<(i32, String, String)> {
            Ok(sqlx::query_as(
                "SELECT pg_backend_pid(), current_user::text, coalesce(current_setting('myctx.actor', true), '')",
            )
            .fetch_one(pools.system())
            .await?)
        };
        let clean = left().await?;
        sqlx::query("SELECT set_config('role', 'myctx_request', false), set_config('myctx.actor', 'alice', false)")
            .execute(pools.system())
            .await?;
        assert_eq!(left().await?, clean);

        sqlx::query("SELECT pg_advisory_lock(42)")
            .execute(pools.system())
            .await?;
        // It gets the same connection, so that one is back in the pool.
        left().await?;
        let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(42)")
            .fetch_one(&db.admin)
            .await?;
        assert!(free);
        pools.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_lock_is_the_one_that_sql_takes_by_the_same_name() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let person = in_console(alice);
        let free = async |name: &str, seed: i64| -> Result<bool> {
            let sql = "SELECT pg_try_advisory_xact_lock(hashtextextended($1, $2))";
            Ok(sqlx::query_scalar(sql)
                .bind(name)
                .bind(seed)
                .fetch_one(&db.admin)
                .await?)
        };
        let mut user = pools.begin_write_tx(&person).await?;
        user.lock("garden", 7).await?;
        let mut system = pools.begin_system_tx().await?;
        system.lock("house", 0).await?;
        assert!(!free("garden", 7).await?);
        assert!(!free("house", 0).await?);
        assert!(free("garden", 0).await?);
        user.commit().await?;
        system.commit().await?;
        assert!(free("garden", 7).await?);
        assert!(free("house", 0).await?);

        pools.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_query_is_not_compiled() -> Result<()> {
    with_many_records(compilation).await
}

// Permission checks push cost estimates past the server's JIT threshold.
// Compiling took most of a search, so user transactions must not do it.
async fn compilation(env: &StoreFixture) -> Result<()> {
    let caller = caller(env.alice_id, EffectiveScopes::console_full(), "jit-test");
    let plan: Value = env
        .pools
        .with_read_tx(&caller, |tx| {
            Box::pin(async move {
                tx.execute("SET LOCAL jit_above_cost=0")
                    .await
                    .map_err(from_sqlx)?;
                sqlx::query_scalar(
                    "EXPLAIN (ANALYZE, FORMAT JSON) SELECT count(*) FROM context.records",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)
            })
        })
        .await?;
    assert_eq!(plan[0]["Plan"]["Actual Rows"].as_f64(), Some(1.0));
    assert!(plan[0]["JIT"].is_null(), "compiled {}", plan[0]["JIT"]);
    Ok(())
}

#[rstest::rstest]
#[case(sqlx::Error::PoolTimedOut, false, true)]
#[case(
    sqlx::Error::Io(std::io::Error::new(ErrorKind::ConnectionRefused, "demo-password")),
    false,
    true
)]
#[case(sqlx::Error::Io(ErrorKind::ConnectionReset.into()), false, true)]
#[case(sqlx::Error::Io(ErrorKind::NotFound.into()), true, true)]
#[case(sqlx::Error::Io(ErrorKind::NotFound.into()), false, false)]
#[case(sqlx::Error::Io(ErrorKind::PermissionDenied.into()), true, false)]
#[case(sqlx::Error::Protocol("demo-password".into()), false, false)]
#[case(sqlx::Error::Configuration("demo-password".into()), false, false)]
#[case(sqlx::Error::Tls("demo-password".into()), false, false)]
fn startup_error_is_redacted_and_only_unavailability_allows_retry(
    #[case] error: sqlx::Error,
    #[case] socket: bool,
    #[case] retry: bool,
) {
    let error =
        DatabaseUnreachable::redact(error, socket, "cannot connect").context("during startup");
    assert_eq!(error.is::<DatabaseUnreachable>(), retry);
    assert!(!error.is::<sqlx::Error>());
    assert!(!format!("{error:#} {error:?}").contains("demo-password"));
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_wrong_login_is_fatal_even_when_sqlx_reports_a_timeout() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let error = connect_pool(
            PgPoolOptions::new(),
            db.owner_url.parse()?,
            "cannot connect",
        )
        .await
        .err()
        .context("the owner connected as runtime")?;
        assert!(!error.is::<DatabaseUnreachable>());
        assert_eq!(format!("{error:#}"), "cannot connect");
        Ok(())
    })
    .await
}
