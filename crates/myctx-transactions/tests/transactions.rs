#![expect(clippy::disallowed_methods, reason = "callers of the tests")]

use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_caller::{Caller, SecretClient, ServiceError};
use myctx_schema_tests::isolated;
use myctx_transactions::db::DbPools;
use myctx_transactions::options::{DatabaseUrl, PoolOptions};
use myctx_transactions::tx::UserTx;
use myctx_types::{AgentId, AuthScope, EffectiveScopes, UserId};
use sqlx::postgres::PgPoolOptions;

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
        let assistant = Caller::new(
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
                "myctx_user",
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

        let worker = Caller::new(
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

        let person = Caller::new(alice, EffectiveScopes::console_full(), "console-ui");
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
                        .map_err(myctx_transactions::from_sqlx)?;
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
                        .map_err(myctx_transactions::from_sqlx)
                })
            })
            .await?;
        assert_eq!(count().await?, 1);

        sqlx::query("UPDATE context.users SET enabled = false WHERE id = $1")
            .bind(alice.as_uuid())
            .execute(&db.admin)
            .await?;
        // One after the other, because there is only one connection.
        let refused = |tx| matches!(tx, Err(ServiceError::NotAllowed(_)));
        assert!(refused(pools.begin_read_tx(&person).await));
        assert!(refused(pools.begin_write_tx(&person).await));
        assert!(refused(pools.begin_file_read_tx(&worker).await));
        assert!(refused(pools.begin_file_write_tx(&worker).await));
        pools.close().await;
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
            quotas: "{}".into(),
        })
        .await?;
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let person = Caller::new(alice, EffectiveScopes::console_full(), "console-ui");
        for (pools, expected) in [(pools.clone(), "11s"), (pools.with_file_timeout(), "47s")] {
            let seen = seen(&mut pools.begin_read_tx(&person).await?).await?;
            assert_eq!(seen.last().map(String::as_str), Some(expected));
            for mut tx in [
                pools.begin_read_tx(&person).await?,
                pools.begin_file_read_tx(&person).await?,
            ] {
                let quotas: String = sqlx::query_scalar("SELECT current_setting('myctx.quotas')")
                    .fetch_one(&mut *tx)
                    .await?;
                assert_eq!(quotas, "{}");
            }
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
            quotas: String::new(),
        })
        .await?;
        let left = async || -> Result<(String, String)> {
            Ok(sqlx::query_as(
                "SELECT current_user::text, coalesce(current_setting('myctx.actor', true), '')",
            )
            .fetch_one(pools.system())
            .await?)
        };
        let clean = left().await?;
        sqlx::query("SELECT set_config('role', 'myctx_user', false), set_config('myctx.actor', 'alice', false)")
            .execute(pools.system())
            .await?;
        assert_eq!(left().await?, clean);

        drop(pools.try_session_lock(42).await?.context("not free")?);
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
        let proxy = PgPoolOptions::new().connect(&db.prepare().await?).await?;
        let time = Duration::from_secs(5);
        let pools = DbPools::from_pools(proxy.clone(), proxy, time, time);
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        let person = Caller::new(alice, EffectiveScopes::console_full(), "console-ui");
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

        let held = pools.try_session_lock(42).await?.context("not free")?;
        assert!(pools.try_session_lock(42).await?.is_none());
        held.release().await;
        assert!(pools.try_session_lock(42).await?.is_some());
        pools.close().await;
        Ok(())
    })
    .await
}
