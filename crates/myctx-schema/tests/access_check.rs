use anyhow::{Context, Result};
use myctx_schema::{check_access, check_and_open_keys};
use myctx_test_database::{isolated, new_data_key};
use sqlx::{AssertSqlSafe, Executor, PgPool};

#[tokio::test]
async fn access_check_finds_every_wrong_right() -> Result<()> {
    isolated(async |db| {
        // The owner and the server get the same answer.
        let server = PgPool::connect(&db.prepare().await?).await?;
        check_access(&server).await?;
        check_access(&PgPool::connect(&db.owner_url).await?).await?;

        for (change, expected) in [
            ("ALTER ROLE myctx_user BYPASSRLS LOGIN", "myctx_user must not have BYPASSRLS, LOGIN"),
            ("ALTER ROLE myctx_mcp INHERIT", "myctx_mcp must not have INHERIT"),
            ("ALTER ROLE context SUPERUSER", "context must not have SUPERUSER"),
            ("REVOKE myctx_user FROM myctx_mcp", "myctx_mcp cannot switch to myctx_user"),
            ("GRANT myctx_user TO myctx_mcp WITH SET FALSE", "myctx_mcp cannot switch to myctx_user"),
            ("GRANT myctx_user TO myctx_mcp WITH ADMIN TRUE", "myctx_mcp must not grant myctx_user"),
            ("GRANT myctx_user TO myctx_mcp WITH INHERIT TRUE", "myctx_mcp must not inherit myctx_user"),
            ("GRANT context TO myctx_mcp", "myctx_mcp must not be a member of context"),
            ("GRANT pg_read_all_data TO myctx_user", "myctx_user must not be a member of pg_read_all_data"),
            ("ALTER DATABASE {db} OWNER TO CURRENT_USER", "the database must belong to context"),
            ("GRANT TEMPORARY ON DATABASE {db} TO PUBLIC", "myctx_user must not have TEMPORARY on the database"),
            ("GRANT CREATE ON SCHEMA public TO PUBLIC", "myctx_mcp must not have CREATE on the schema public"),
            ("GRANT USAGE ON SCHEMA ingest TO PUBLIC", "PUBLIC must not have USAGE on the schema ingest"),
            ("GRANT USAGE ON SCHEMA context TO myctx_mcp", "myctx_mcp must not have USAGE on the schema context"),
            ("REVOKE USAGE ON SCHEMA context FROM myctx_user", "myctx_user lacks USAGE on the schema context"),
            ("CREATE SCHEMA vault", "the schema vault is left over"),
            ("GRANT SELECT ON ingest.connected_accounts TO myctx_mcp", "myctx_mcp must not have direct access to ingest.connected_accounts"),
            ("GRANT SELECT (username) ON context.users TO myctx_user", "myctx_user must not have direct access to context.users"),
            ("GRANT INSERT ON mcp.blob_uploads TO myctx_user", "myctx_user must not have direct access to mcp.blob_uploads"),
            ("GRANT INSERT ON context.records TO myctx_user", "myctx_user has SELECT, INSERT, UPDATE on context.records instead of SELECT, UPDATE"),
            ("GRANT UPDATE ON context.audit_log TO myctx_user", "myctx_user has SELECT, UPDATE on context.audit_log instead of SELECT"),
            ("GRANT SELECT ON context.audit_log TO myctx_user", "myctx_user must not read agent_id of context.audit_log"),
            ("GRANT UPDATE (details) ON mcp.auth_audit_log TO myctx_mcp", "myctx_mcp has SELECT, INSERT, UPDATE on mcp.auth_audit_log instead of SELECT, INSERT"),
            ("CREATE ROLE myctx_vault BYPASSRLS; GRANT myctx_vault TO myctx_mcp", "myctx_mcp must not be a member of myctx_vault"),
            ("REVOKE ALL ON mcp.web_sessions FROM myctx_mcp", "myctx_mcp has no rights on mcp.web_sessions"),
            ("ALTER VIEW mcp.users_ro RENAME TO other", "mcp.users_ro is missing"),
            ("GRANT EXECUTE ON FUNCTION mcp.check_file_published(uuid) TO myctx_user", "myctx_user must not run mcp.check_file_published(uuid)"),
            ("REVOKE EXECUTE ON FUNCTION ingest.connected_accounts_to_sync() FROM myctx_mcp", "myctx_mcp cannot run ingest.connected_accounts_to_sync()"),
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
        assert!(check_and_open_keys(&url, None).await?.id().is_none());

        let (sealed, opened, main_key) = new_data_key()?;
        sqlx::query("INSERT INTO mcp.database_key (sealed, proof) VALUES ($1, $2)")
            .bind(sealed.sealed)
            .bind(sealed.proof)
            .execute(&db.admin)
            .await?;
        let keys = check_and_open_keys(&url, Some(&main_key)).await?;
        assert_eq!(keys.id(), Some(opened.key.id().to_string()));

        // From the last check to the first, so each error hides those before it.
        for (change, main_key, expected) in [
            (
                "GRANT DELETE ON context.records TO myctx_user",
                Some(&main_key),
                "instead of SELECT, UPDATE",
            ),
            ("SELECT 1", None, "MYCTX_MAIN_KEY are missing"),
            (
                "UPDATE public._sqlx_migrations SET success = false",
                None,
                "Run `myctx db migrate`",
            ),
        ] {
            db.admin.execute(change).await?;
            let error = check_and_open_keys(&url, main_key)
                .await
                .err()
                .context(expected)?;
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
        Ok(())
    })
    .await
}
