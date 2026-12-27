//! Fail-closed startup checks of the database security boundary.
#![expect(
    clippy::disallowed_methods,
    reason = "the checks belong to no person and test what the server login itself can reach"
)]

use anyhow::{Context, Result};
use myctx_core::db::{DbPools, DbUser, roll_back};
use sqlx::Connection as _;

/// Check the login, its rights and that a request without a person gets nothing. Then return the
/// enabled users.
pub async fn boot_self_check(pools: &DbPools) -> Result<Vec<DbUser>> {
    let login: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(pools.main_pool())
        .await
        .context("failed to read the database login of the server")?;
    anyhow::ensure!(
        login == "myctx_mcp",
        "the server must log in to the database as myctx_mcp, not {login}"
    );
    myctx_database::check_access(pools.main_pool()).await?;
    refuse_unknown_caller(pools).await?;
    pools
        .list_enabled_users()
        .await
        .context("failed to read the enabled users")
}

/// Without a valid person and scope, the request role must find nothing and write nothing.
async fn refuse_unknown_caller(pools: &DbPools) -> Result<()> {
    for settings in [
        None,
        Some(("", "")),
        Some(("not-a-uuid", "")),
        Some(("", "vault:read")),
    ] {
        let mut tx = pools.main_pool().begin().await?;
        sqlx::query(
            "SELECT pg_catalog.set_config('role', 'myctx_user', true),
                    pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .execute(&mut *tx)
        .await
        .context("failed to switch to myctx_user")?;
        if let Some((user_id, scopes)) = settings {
            sqlx::query(
                "SELECT pg_catalog.set_config('myctx.user_id', $1, true),
                        pg_catalog.set_config('myctx.scopes', $2, true),
                        pg_catalog.set_config('myctx.caller', 'background', true)",
            )
            .bind(user_id)
            .bind(scopes)
            .execute(&mut *tx)
            .await?;
        }

        // Leave out context.audit_log: its policies run per row and it only grows, so
        // reading it would eventually hit the role's statement timeout. The rules have two forms, one for
        // single records and one for all at once. Large tables are only checked in the second one.
        let mut found: Vec<String> = Vec::new();
        for (all_at_once, checks) in [
            (
                "off",
                "SELECT name FROM (VALUES
                   ('a person', context.acting_user_id() IS NOT NULL OR context.acting_user() IS NOT NULL),
                   ('the scope context:read', context.has_scope('context:read')),
                   ('context.user_directory', EXISTS (SELECT FROM context.user_directory)),
                   ('context.records', EXISTS (SELECT FROM context.records)),
                   ('context.record_texts', EXISTS (SELECT FROM context.record_texts)),
                   ('context.record_versions', EXISTS (SELECT FROM context.record_versions)),
                   ('context.record_members', EXISTS (SELECT FROM context.record_members)),
                   ('context.record_circles', EXISTS (SELECT FROM context.record_circles)),
                   ('context.record_links', EXISTS (SELECT FROM context.record_links)),
                   ('context.record_grants', EXISTS (SELECT FROM context.record_grants)),
                   ('context.agents', EXISTS (SELECT FROM context.agents)),
                   ('context.circles', EXISTS (SELECT FROM context.circles))
                 ) AS checks (name, found) WHERE found IS NOT FALSE",
            ),
            (
                "on",
                "SELECT name FROM (VALUES
                   ('context.records', EXISTS (SELECT FROM context.records)),
                   ('context.record_texts', EXISTS (SELECT FROM context.record_texts)),
                   ('context.record_titles', EXISTS (SELECT FROM context.record_titles)),
                   ('context.record_versions', EXISTS (SELECT FROM context.record_versions)),
                   ('context.record_history', EXISTS (SELECT FROM context.record_history)),
                   ('context.record_pages', EXISTS (SELECT FROM context.record_pages)),
                   ('context.record_chunks', EXISTS (SELECT FROM context.record_chunks)),
                   ('context.preview_passages', EXISTS (SELECT FROM context.preview_passages)),
                   ('context.blobs', EXISTS (SELECT FROM context.blobs))
                 ) AS checks (name, found) WHERE found IS NOT FALSE",
            ),
        ] {
            sqlx::query("SELECT pg_catalog.set_config('myctx.keyword_search', $1, true)")
                .bind(all_at_once)
                .execute(&mut *tx)
                .await?;
            found.extend(
                sqlx::query_scalar::<_, String>(checks)
                    .fetch_all(&mut *tx)
                    .await
                    .context("failed to check what a request without a person can read")?,
            );
        }
        anyhow::ensure!(
            found.is_empty(),
            "a request without a person (user and scopes {settings:?}) can read {}",
            found.join(", ")
        );

        for insert in [
            "SELECT context.add_record('document', 'probe_empty_guc', 'probe')",
            "SELECT context.add_record('file', 'probe_empty_guc', 'probe', p_uri => 'paperless:doc/1')",
            "INSERT INTO context.circles (name) VALUES ('probe_empty_guc')",
        ] {
            let mut attempt = tx.begin().await?;
            let result = sqlx::query(insert).execute(&mut *attempt).await;
            attempt.rollback().await?;
            match result {
                Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => {}
                Err(error) => {
                    return Err(error)
                        .context("failed to check what a request without a person can write");
                }
                Ok(_) => anyhow::bail!(
                    "a request without a person (user and scopes {settings:?}) can write: {insert}"
                ),
            }
        }
        roll_back(tx).await;
    }
    Ok(())
}
