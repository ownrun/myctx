use anyhow::{Context, Result};
use myctx_schema::{KeyUse, check_access, check_and_open_keys};
use myctx_test_database::isolated;
use myctx_types::DatabaseKey;
use sqlx::{AssertSqlSafe, Executor, PgPool};

#[tokio::test]
async fn access_check_finds_every_wrong_right() -> Result<()> {
    isolated(async |db| {
        // The owner and the server get the same answer.
        let server = PgPool::connect(&db.prepare().await?).await?;
        check_access(&server).await?;
        check_access(&PgPool::connect(&db.owner_url).await?).await?;

        for (change, expected) in [
            ("ALTER ROLE myctx_request BYPASSRLS LOGIN", "myctx_request must not have BYPASSRLS, LOGIN"),
            ("ALTER ROLE myctx_runtime INHERIT", "myctx_runtime must not have INHERIT"),
            ("ALTER ROLE myctx_owner SUPERUSER", "myctx_owner must not have SUPERUSER"),
            ("REVOKE myctx_request FROM myctx_runtime", "myctx_runtime cannot switch to myctx_request"),
            ("GRANT myctx_request TO myctx_runtime WITH SET FALSE", "myctx_runtime cannot switch to myctx_request"),
            ("GRANT myctx_request TO myctx_runtime WITH ADMIN TRUE", "myctx_runtime must not grant myctx_request"),
            ("GRANT myctx_request TO myctx_runtime WITH INHERIT TRUE", "myctx_runtime must not inherit myctx_request"),
            ("GRANT myctx_owner TO myctx_runtime", "myctx_runtime must not be a member of myctx_owner"),
            ("GRANT pg_read_all_data TO myctx_request", "myctx_request must not be a member of pg_read_all_data"),
            ("ALTER DATABASE {db} OWNER TO CURRENT_USER", "the database must belong to myctx_owner"),
            ("GRANT TEMPORARY ON DATABASE {db} TO PUBLIC", "myctx_request must not have TEMPORARY on the database"),
            ("GRANT CREATE ON SCHEMA public TO PUBLIC", "myctx_runtime must not have CREATE on the schema public"),
            ("GRANT USAGE ON SCHEMA ingest TO PUBLIC", "PUBLIC must not have USAGE on the schema ingest"),
            ("GRANT USAGE ON SCHEMA context TO myctx_runtime", "myctx_runtime must not have USAGE on the schema context"),
            ("REVOKE USAGE ON SCHEMA context FROM myctx_request", "myctx_request lacks USAGE on the schema context"),
            ("CREATE SCHEMA vault", "the schema vault is left over"),
            ("GRANT SELECT ON mcp.database_key TO myctx_runtime", "myctx_runtime must not have direct access to mcp.database_key"),
            ("GRANT UPDATE ON mcp.database_key_id TO myctx_runtime", "myctx_runtime must not have direct access to mcp.database_key_id"),
            ("GRANT EXECUTE ON FUNCTION mcp.require_database_key(bytea) TO myctx_runtime", "myctx_runtime must not run mcp.require_database_key(bytea)"),
            ("GRANT SELECT ON ingest.connected_accounts TO myctx_runtime", "myctx_runtime must not have direct access to ingest.connected_accounts"),
            ("GRANT SELECT (username) ON context.users TO myctx_request", "myctx_request must not have direct access to context.users"),
            ("GRANT INSERT ON mcp.blob_uploads TO myctx_request", "myctx_request must not have direct access to mcp.blob_uploads"),
            ("GRANT INSERT ON context.records TO myctx_request", "myctx_request has SELECT, INSERT, UPDATE on context.records instead of SELECT, UPDATE"),
            ("GRANT UPDATE ON context.audit_log TO myctx_request", "myctx_request has SELECT, UPDATE on context.audit_log instead of SELECT"),
            ("GRANT SELECT ON context.audit_log TO myctx_request", "myctx_request must not read agent_id of context.audit_log"),
            ("GRANT UPDATE (details) ON mcp.auth_audit_log TO myctx_runtime", "myctx_runtime has SELECT, INSERT, UPDATE on mcp.auth_audit_log instead of SELECT, INSERT"),
            ("CREATE ROLE myctx_vault BYPASSRLS; GRANT myctx_vault TO myctx_runtime", "myctx_runtime must not be a member of myctx_vault"),
            ("REVOKE ALL ON mcp.web_sessions FROM myctx_runtime", "myctx_runtime has no rights on mcp.web_sessions"),
            ("ALTER VIEW mcp.users_ro RENAME TO other", "mcp.users_ro is missing"),
            ("GRANT EXECUTE ON FUNCTION mcp.check_file_published(uuid) TO myctx_request", "myctx_request must not run mcp.check_file_published(uuid)"),
            ("REVOKE EXECUTE ON FUNCTION ingest.connected_accounts_to_sync() FROM myctx_runtime", "myctx_runtime cannot run ingest.connected_accounts_to_sync()"),
            ("ALTER TABLE context.blobs DISABLE ROW LEVEL SECURITY", "row-level security is off for context.blobs"),
        ] {
            // Roles belong to the whole server. Other tests never see an open transaction.
            let mut tx = db.admin.begin().await?;
            tx.execute(AssertSqlSafe(change.replace("{db}", &db.name))).await?;
            let error = check_access(&mut *tx).await.err().context(change)?;
            assert!(error.to_string().contains(expected), "{change}: {error:#}");
            tx.rollback().await?;
        }
        check_access(&server).await
    })
    .await
}

#[tokio::test]
async fn a_server_gets_the_key_only_from_a_database_that_is_right() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?.into();
        assert!(
            check_and_open_keys(&url, None, KeyUse::Startup)
                .await?
                .id()
                .is_none()
        );

        let key = DatabaseKey::generate();
        let other = DatabaseKey::generate();
        assert!(
            check_and_open_keys(&url, Some(&key), KeyUse::Check)
                .await
                .is_err()
        );
        assert!(
            check_and_open_keys(&url, None, KeyUse::Check)
                .await?
                .id()
                .is_none()
        );
        let (first, second) = tokio::join!(
            check_and_open_keys(&url, Some(&key), KeyUse::Startup),
            check_and_open_keys(&url, Some(&other), KeyUse::Startup)
        );
        let (winner, loser, keys) = match (first, second) {
            (Ok(keys), Err(_)) => (&key, &other, keys),
            (Err(_), Ok(keys)) => (&other, &key, keys),
            result => anyhow::bail!("expected one registered key: {result:?}"),
        };
        keys.require_for_logins()?;
        assert!(keys.require_for_texts().is_err());
        let again = check_and_open_keys(&url, Some(winner), KeyUse::Startup).await?;
        assert_eq!(keys.id(), again.id());
        assert!(!again.copy_proved());

        for (candidate, expected) in [
            (None, "requires server.database_key"),
            (Some(loser), "does not match this database"),
        ] {
            let error = check_and_open_keys(&url, candidate, KeyUse::Startup)
                .await
                .err()
                .context(expected)?;
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }

        // Version checks precede privilege checks, and both precede registration.
        for (change, candidate, expected) in [
            (
                "GRANT DELETE ON context.records TO myctx_request",
                Some(winner),
                "instead of SELECT, UPDATE",
            ),
            (
                "UPDATE public._sqlx_migrations SET success = false",
                None,
                "Run `myctx db migrate`",
            ),
        ] {
            db.admin.execute(change).await?;
            let error = check_and_open_keys(&url, candidate, KeyUse::Startup)
                .await
                .err()
                .context(expected)?;
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
        Ok(())
    })
    .await
}
