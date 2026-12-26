//! Fail-closed startup checks of the database security boundary.
#![expect(
    clippy::disallowed_methods,
    reason = "the checks belong to no person and test what the server login itself can reach"
)]

use anyhow::{Context, Result};
use sqlx::Row;
use uuid::Uuid;

use crate::db::{DbPools, DbUser, roll_back};

/// Check runtime privileges, empty identity settings and scope isolation before
/// returning enabled users. Fail startup if any check fails.
pub async fn boot_self_check(pools: &DbPools) -> Result<Vec<DbUser>> {
    // Stage 1: Verify runtime proxy role (`myctx_mcp`) firewall & mcp.* grants.
    let row = sqlx::query(
        "SELECT
           current_user::text AS usr,
           r.rolsuper,
           r.rolbypassrls,
           r.rolinherit,
           pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') AS has_context,
           pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')   AS has_vault,
           pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE')     AS has_mcp
         FROM pg_catalog.pg_roles r
         WHERE r.rolname = current_user",
    )
    .fetch_one(pools.main_pool())
    .await
    .context("boot self-check failed querying current proxy role")?;

    let current_usr: String = row.get("usr");
    let rolsuper: bool = row.get("rolsuper");
    let rolbypassrls: bool = row.get("rolbypassrls");
    let rolinherit: bool = row.get("rolinherit");
    let has_context: bool = row.get("has_context");
    let has_vault: bool = row.get("has_vault");
    let has_mcp: bool = row.get("has_mcp");

    if current_usr != "myctx_mcp" {
        anyhow::bail!(
            "boot self-check failed: expected current_user = 'myctx_mcp', got {current_usr:?}"
        );
    }
    if rolsuper || rolbypassrls || rolinherit {
        anyhow::bail!(
            "boot self-check failed: proxy role must be NOSUPERUSER, NOBYPASSRLS, NOINHERIT (got super={rolsuper}, bypassrls={rolbypassrls}, inherit={rolinherit})"
        );
    }
    if has_context || has_vault {
        anyhow::bail!(
            "boot self-check failed: proxy role must have ZERO grants on context/vault schemas (has_context={has_context}, has_vault={has_vault})"
        );
    }
    if !has_mcp {
        anyhow::bail!("boot self-check failed: proxy role lacks USAGE on schema mcp");
    }

    for tbl in [
        "mcp.web_sessions",
        "mcp.auth_transactions",
        "mcp.logout_token_jtis",
        "mcp.blob_uploads",
        "mcp.blob_upload_parts",
    ] {
        let ok: bool = sqlx::query_scalar(
            "SELECT bool_and(pg_catalog.has_table_privilege(current_user, $1, p))
             FROM pg_catalog.unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) p",
        )
        .bind(tbl)
        .fetch_one(pools.main_pool())
        .await
        .with_context(|| format!("boot self-check failed checking {tbl} privileges"))?;
        if !ok {
            anyhow::bail!(
                "boot self-check failed: proxy role lacks SELECT/INSERT/UPDATE/DELETE on {tbl}"
            );
        }
    }

    let mcp_can_check_pub = role_has_function_priv_oid(
        pools,
        "myctx_mcp",
        "mcp",
        "check_file_published",
        "uuid, text",
        "EXECUTE",
    )
    .await?;
    if !mcp_can_check_pub {
        anyhow::bail!(
            "boot self-check failed: proxy role lacks EXECUTE on mcp.check_file_published(uuid, text)"
        );
    }
    let mcp_can_assert_pub = role_has_function_priv_oid(
        pools,
        "myctx_mcp",
        "context",
        "assert_upload_publishable",
        "uuid, text",
        "EXECUTE",
    )
    .await?;
    if mcp_can_assert_pub {
        anyhow::bail!(
            "boot self-check failed: proxy role must NOT have EXECUTE on context.assert_upload_publishable(uuid, text)"
        );
    }

    // Verify myctx_mcp has SELECT/INSERT ONLY (no UPDATE/DELETE) on mcp.auth_audit_log.
    {
        let privs = sqlx::query(
            "SELECT
               pg_catalog.has_table_privilege(current_user, 'mcp.auth_audit_log', 'SELECT')
                 AND pg_catalog.has_table_privilege(current_user, 'mcp.auth_audit_log', 'INSERT') AS can_si,
               pg_catalog.has_table_privilege(current_user, 'mcp.auth_audit_log', 'UPDATE') AS can_update,
               pg_catalog.has_table_privilege(current_user, 'mcp.auth_audit_log', 'DELETE') AS can_delete",
        )
        .fetch_one(pools.main_pool())
        .await
        .context("boot self-check failed checking mcp.auth_audit_log privileges")?;
        let can_si: bool = privs.get("can_si");
        let can_ud = privs.get::<bool, _>("can_update") || privs.get::<bool, _>("can_delete");
        if !can_si || can_ud {
            anyhow::bail!(
                "boot self-check failed: myctx_mcp must have SELECT/INSERT ONLY on mcp.auth_audit_log (si={can_si}, ud={can_ud})"
            );
        }
    }

    // Verify myctx_mcp has SELECT ONLY on mcp.users_ro, mcp.user_identities, mcp.user_invites.
    for tbl in ["mcp.users_ro", "mcp.user_identities", "mcp.user_invites"] {
        let privs = sqlx::query(
            "SELECT
               pg_catalog.has_table_privilege(current_user, $1, 'SELECT') AS can_select,
               pg_catalog.has_table_privilege(current_user, $1, 'INSERT') AS can_insert,
               pg_catalog.has_table_privilege(current_user, $1, 'UPDATE') AS can_update,
               pg_catalog.has_table_privilege(current_user, $1, 'DELETE') AS can_delete",
        )
        .bind(tbl)
        .fetch_one(pools.main_pool())
        .await
        .with_context(|| format!("boot self-check failed checking {tbl} privileges"))?;

        let can_select: bool = privs.get("can_select");
        let can_write = privs.get::<bool, _>("can_insert")
            || privs.get::<bool, _>("can_update")
            || privs.get::<bool, _>("can_delete");
        if !can_select || can_write {
            anyhow::bail!(
                "boot self-check failed: myctx_mcp must have SELECT ONLY on {tbl} (select={can_select}, write={can_write})"
            );
        }
    }

    // Stage 2: O(1) verification of static capability roles (`myctx_user` & `myctx_vault`)
    // using OID overloads so zero schema USAGE on `context`/`vault` for `myctx_mcp` is preserved.
    for role_name in ["myctx_user", "myctx_vault"] {
        let target = sqlx::query(
            "SELECT
               r.rolsuper,
               r.rolbypassrls,
               r.rolcanlogin,
               pg_catalog.pg_has_role(current_user, r.oid, 'SET') AS can_set,
               COALESCE((
                 SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                 FROM pg_catalog.pg_namespace n WHERE n.nspname = 'context'
               ), FALSE) AS has_context,
               COALESCE((
                 SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                 FROM pg_catalog.pg_namespace n WHERE n.nspname = 'vault'
               ), FALSE) AS has_vault,
               COALESCE((
                 SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                 FROM pg_catalog.pg_namespace n WHERE n.nspname = 'mcp'
               ), FALSE) AS has_mcp
             FROM pg_catalog.pg_roles r
             WHERE r.rolname = $1",
        )
        .bind(role_name)
        .fetch_optional(pools.main_pool())
        .await
        .with_context(|| format!("boot self-check failed inspecting role {role_name:?}"))?
        .with_context(|| {
            format!(
                "boot self-check failed: static role {role_name:?} does not exist (run: myctx db setup-sql | psql -U postgres -d context -v ON_ERROR_STOP=1, then myctx db migrate)"
            )
        })?;

        let target_super: bool = target.get("rolsuper");
        let target_bypass: bool = target.get("rolbypassrls");
        let target_login: bool = target.get("rolcanlogin");
        let can_set: bool = target.get("can_set");
        let target_has_context: bool = target.get("has_context");
        let target_has_vault: bool = target.get("has_vault");
        let target_has_mcp: bool = target.get("has_mcp");

        if target_super || target_bypass || target_login {
            anyhow::bail!(
                "boot self-check failed: static role {role_name:?} must be NOSUPERUSER, NOBYPASSRLS, NOLOGIN (super={target_super}, bypassrls={target_bypass}, login={target_login})"
            );
        }
        if !can_set {
            anyhow::bail!(
                "boot self-check failed: myctx_mcp lacks SET membership on static role {role_name:?}"
            );
        }
        if !target_has_context {
            anyhow::bail!(
                "boot self-check failed: static role {role_name:?} lacks USAGE on schema context"
            );
        }
        if target_has_mcp {
            anyhow::bail!(
                "boot self-check failed: static role {role_name:?} must NOT have USAGE on schema mcp"
            );
        }
        let expect_vault = role_name == "myctx_vault";
        if target_has_vault != expect_vault {
            anyhow::bail!(
                "boot self-check failed: static role {role_name:?} vault USAGE mismatch (expected={expect_vault}, actual={target_has_vault})"
            );
        }

        // Neither capability role may hold direct grants on `context.users`.
        for priv_name in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
            if role_has_table_priv_oid(pools, role_name, "context", "users", priv_name).await? {
                anyhow::bail!(
                    "boot self-check failed: static role {role_name:?} must NOT have direct {priv_name} grant on context.users"
                );
            }
        }

        // Neither capability role may hold direct table grants on `mcp.blob_uploads` /
        // `mcp.blob_upload_parts` or EXECUTE on `mcp.check_file_published(uuid, text)`.
        for tbl in ["blob_uploads", "blob_upload_parts"] {
            for priv_name in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                if role_has_table_priv_oid(pools, role_name, "mcp", tbl, priv_name).await? {
                    anyhow::bail!(
                        "boot self-check failed: static role {role_name:?} must NOT have direct {priv_name} grant on mcp.{tbl}"
                    );
                }
            }
        }
        if role_has_function_priv_oid(
            pools,
            role_name,
            "mcp",
            "check_file_published",
            "uuid, text",
            "EXECUTE",
        )
        .await?
        {
            anyhow::bail!(
                "boot self-check failed: static role {role_name:?} must NOT have EXECUTE on mcp.check_file_published(uuid, text)"
            );
        }

        // Both capability roles must have EXECUTE on `context.assert_upload_publishable(uuid, text)`.
        if !role_has_function_priv_oid(
            pools,
            role_name,
            "context",
            "assert_upload_publishable",
            "uuid, text",
            "EXECUTE",
        )
        .await?
        {
            anyhow::bail!(
                "boot self-check failed: static role {role_name:?} lacks EXECUTE on context.assert_upload_publishable(uuid, text)"
            );
        }

        // Both capability roles must have SELECT ONLY (no write) on `context.user_directory`.
        let dir_sel =
            role_has_table_priv_oid(pools, role_name, "context", "user_directory", "SELECT")
                .await?;
        let dir_write =
            role_has_table_priv_oid(pools, role_name, "context", "user_directory", "INSERT")
                .await?
                || role_has_table_priv_oid(pools, role_name, "context", "user_directory", "UPDATE")
                    .await?
                || role_has_table_priv_oid(pools, role_name, "context", "user_directory", "DELETE")
                    .await?;
        if !dir_sel || dir_write {
            anyhow::bail!(
                "boot self-check failed: static role {role_name:?} must have SELECT ONLY on context.user_directory (select={dir_sel}, write={dir_write})"
            );
        }
    }

    // Verify `myctx_user` table grants (OID overloads).
    for tbl in ["documents", "circles"] {
        let rw = role_has_table_priv_oid(
            pools,
            "myctx_user",
            "context",
            tbl,
            "SELECT, INSERT, UPDATE",
        )
        .await?;
        let del = role_has_table_priv_oid(pools, "myctx_user", "context", tbl, "DELETE").await?;
        if !rw || del {
            anyhow::bail!(
                "boot self-check failed: myctx_user must have SELECT/INSERT/UPDATE and NO DELETE on context.{tbl} (rw={rw}, del={del})"
            );
        }
    }
    for tbl in [
        "circle_members",
        "document_members",
        "document_circles",
        "document_links",
    ] {
        let rw = role_has_table_priv_oid(
            pools,
            "myctx_user",
            "context",
            tbl,
            "SELECT, INSERT, UPDATE, DELETE",
        )
        .await?;
        if !rw {
            anyhow::bail!(
                "boot self-check failed: myctx_user lacks SELECT/INSERT/UPDATE/DELETE on context.{tbl}"
            );
        }
    }
    let audit_sel =
        role_has_table_priv_oid(pools, "myctx_user", "context", "audit_log", "SELECT").await?;
    let audit_ins =
        role_has_table_priv_oid(pools, "myctx_user", "context", "audit_log", "INSERT").await?;
    let audit_upd =
        role_has_table_priv_oid(pools, "myctx_user", "context", "audit_log", "UPDATE").await?;
    let audit_del =
        role_has_table_priv_oid(pools, "myctx_user", "context", "audit_log", "DELETE").await?;
    if !audit_sel || audit_ins || audit_upd || audit_del {
        anyhow::bail!(
            "boot self-check failed: myctx_user must have SELECT ONLY on context.audit_log"
        );
    }

    // Verify `myctx_vault` vault table grants (OID overloads).
    for tbl in ["secrets", "files"] {
        let rw =
            role_has_table_priv_oid(pools, "myctx_vault", "vault", tbl, "SELECT, INSERT, UPDATE")
                .await?;
        let del = role_has_table_priv_oid(pools, "myctx_vault", "vault", tbl, "DELETE").await?;
        if !rw || del {
            anyhow::bail!(
                "boot self-check failed: myctx_vault must have SELECT/INSERT/UPDATE and NO DELETE on vault.{tbl} (rw={rw}, del={del})"
            );
        }
    }
    let sv_sel =
        role_has_table_priv_oid(pools, "myctx_vault", "vault", "secret_versions", "SELECT").await?;
    let sv_ins =
        role_has_table_priv_oid(pools, "myctx_vault", "vault", "secret_versions", "INSERT").await?;
    let sv_upd =
        role_has_table_priv_oid(pools, "myctx_vault", "vault", "secret_versions", "UPDATE").await?;
    let sv_del =
        role_has_table_priv_oid(pools, "myctx_vault", "vault", "secret_versions", "DELETE").await?;
    if !sv_sel || sv_ins || sv_upd || sv_del {
        anyhow::bail!(
            "boot self-check failed: myctx_vault must have SELECT ONLY on vault.secret_versions"
        );
    }

    // Stage 3: Empty-GUC & scope-isolation fail-closed probes.
    probe_empty_guc_fail_closed(pools).await?;

    // Stage 4: Read enabled users from `mcp.users_ro`.
    let enabled_users = pools
        .list_enabled_users()
        .await
        .context("boot self-check failed reading enabled users from mcp.users_ro")?;

    Ok(enabled_users)
}

/// Whether the role holds every privilege in `priv_spec`. PostgreSQL itself accepts a
/// comma-separated list, but answers true if any one of them is granted.
async fn role_has_table_priv_oid(
    pools: &DbPools,
    role_name: &str,
    schema: &str,
    table: &str,
    priv_spec: &str,
) -> Result<bool> {
    let res: Option<bool> = sqlx::query_scalar(
        "SELECT (SELECT bool_and(pg_catalog.has_table_privilege(r.oid, c.oid, p))
                 FROM pg_catalog.string_to_table($4, ', ') p)
         FROM pg_catalog.pg_roles r
         JOIN pg_catalog.pg_namespace n ON n.nspname = $2
         JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = $3
         WHERE r.rolname = $1",
    )
    .bind(role_name)
    .bind(schema)
    .bind(table)
    .bind(priv_spec)
    .fetch_optional(pools.main_pool())
    .await
    .with_context(|| {
        format!("boot self-check failed checking {priv_spec} for {role_name} on {schema}.{table}")
    })?;

    res.with_context(|| {
        format!("boot self-check failed: relation {schema}.{table} or role {role_name} not found")
    })
}

async fn role_has_function_priv_oid(
    pools: &DbPools,
    role_name: &str,
    schema: &str,
    func_name: &str,
    arg_types: &str,
    priv_spec: &str,
) -> Result<bool> {
    let res: Option<bool> = sqlx::query_scalar(
        "SELECT pg_catalog.has_function_privilege(r.oid, p.oid, $5)
         FROM pg_catalog.pg_roles r
         JOIN pg_catalog.pg_namespace n ON n.nspname = $2
         JOIN pg_catalog.pg_proc p ON p.pronamespace = n.oid AND p.proname = $3
         WHERE r.rolname = $1
           AND pg_catalog.oidvectortypes(p.proargtypes) = $4",
    )
    .bind(role_name)
    .bind(schema)
    .bind(func_name)
    .bind(arg_types)
    .bind(priv_spec)
    .fetch_optional(pools.main_pool())
    .await
    .with_context(|| {
        format!(
            "boot self-check failed checking {priv_spec} for {role_name} on {schema}.{func_name}({arg_types})"
        )
    })?;

    res.with_context(|| {
        format!(
            "boot self-check failed: function {schema}.{func_name}({arg_types}) or role {role_name} not found"
        )
    })
}

async fn probe_empty_guc_fail_closed(pools: &DbPools) -> Result<()> {
    // 3a. READ ONLY probe as `myctx_user` with unset, empty `''`, and invalid `'not-a-uuid'`
    // `myctx.user_id`, plus empty `myctx.scopes`.
    {
        let mut tx = pools
            .main_pool()
            .begin_with("BEGIN TRANSACTION READ ONLY")
            .await
            .context("boot self-check empty-GUC probe failed to begin tx (myctx_user)")?;

        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'myctx_user', true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .execute(&mut *tx)
        .await
        .context("boot self-check empty-GUC probe failed switching to myctx_user")?;

        let acting_id: Option<Uuid> = sqlx::query_scalar("SELECT context.acting_user_id()")
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed calling context.acting_user_id()")?;
        let acting: Option<String> = sqlx::query_scalar("SELECT context.acting_user()")
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed calling context.acting_user()")?;
        if acting_id.is_some() || acting.is_some() {
            roll_back(tx).await;
            anyhow::bail!(
                "boot self-check failed: context.acting_user_id()/acting_user() must return NULL when GUC is unset (got id={acting_id:?}, user={acting:?})"
            );
        }

        let whoami_row = sqlx::query(
            "SELECT user_id, username, allowed_spaces, active_scopes FROM context.whoami()",
        )
        .fetch_one(&mut *tx)
        .await
        .context("boot self-check empty-GUC probe failed calling context.whoami()")?;
        let whoami_id: Option<Uuid> = whoami_row.get("user_id");
        let whoami_user: Option<String> = whoami_row.get("username");
        let whoami_spaces: Vec<String> = whoami_row.get("allowed_spaces");
        let whoami_scopes: Vec<String> = whoami_row.get("active_scopes");
        if whoami_id.is_some()
            || whoami_user.is_some()
            || !whoami_spaces.is_empty()
            || !whoami_scopes.is_empty()
        {
            roll_back(tx).await;
            anyhow::bail!(
                "boot self-check failed: context.whoami() must return (NULL, NULL, {{}}, {{}}) with unset GUC (got id={whoami_id:?}, user={whoami_user:?}, spaces={whoami_spaces:?}, scopes={whoami_scopes:?})"
            );
        }

        // Leave out context.audit_log: its policies run per row and it only grows, so
        // counting it would eventually hit the role's statement timeout.
        let counts = sqlx::query(
            "SELECT
               (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
               (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt,
               (SELECT count(*)::bigint FROM context.circles)        AS circles_cnt",
        )
        .fetch_one(&mut *tx)
        .await
        .context("boot self-check empty-GUC probe failed counting context.* rows")?;
        let dir_cnt: i64 = counts.get("dir_cnt");
        let documents_cnt: i64 = counts.get("documents_cnt");
        let circles_cnt: i64 = counts.get("circles_cnt");
        if dir_cnt != 0 || documents_cnt != 0 || circles_cnt != 0 {
            roll_back(tx).await;
            anyhow::bail!(
                "boot self-check failed: empty-GUC SELECT as myctx_user leaked rows (user_directory={dir_cnt}, documents={documents_cnt}, circles={circles_cnt})"
            );
        }

        // Explicitly verify clearing GUC to empty string '' still resolves to NULL and 0 rows.
        let probe_uuid = Uuid::now_v7().to_string();
        sqlx::query(
            "SELECT
               pg_catalog.set_config('myctx.user_id', $1, true),
               pg_catalog.set_config('myctx.user_id', '', true),
               pg_catalog.set_config('myctx.scopes', '', true)",
        )
        .bind(&probe_uuid)
        .execute(&mut *tx)
        .await
        .context("boot self-check empty-GUC probe failed clearing myctx.user_id")?;

        let cleared = sqlx::query(
            "SELECT
               context.acting_user_id() AS uid,
               context.acting_user()    AS uname,
               context.has_scope('context:read') AS has_read,
               (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
               (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt",
        )
        .fetch_one(&mut *tx)
        .await
        .context("boot self-check empty-GUC probe failed verifying cleared GUC")?;
        let cleared_uid: Option<Uuid> = cleared.get("uid");
        let cleared_uname: Option<String> = cleared.get("uname");
        let cleared_has_read: bool = cleared.get("has_read");
        let cleared_dir: i64 = cleared.get("dir_cnt");
        let cleared_documents: i64 = cleared.get("documents_cnt");
        if cleared_uid.is_some()
            || cleared_uname.is_some()
            || cleared_has_read
            || cleared_dir != 0
            || cleared_documents != 0
        {
            roll_back(tx).await;
            anyhow::bail!(
                "boot self-check failed: cleared GUC must fail closed (uid={cleared_uid:?}, uname={cleared_uname:?}, has_read={cleared_has_read}, user_directory={cleared_dir}, documents={cleared_documents})"
            );
        }

        // Explicitly verify invalid non-UUID GUC `'not-a-uuid'` fails closed cleanly (no 22P02 crash, 0 rows).
        sqlx::query("SELECT pg_catalog.set_config('myctx.user_id', 'not-a-uuid', true)")
            .execute(&mut *tx)
            .await
            .context("boot self-check invalid-GUC probe failed setting myctx.user_id")?;

        let invalid = sqlx::query(
            "SELECT
               context.acting_user_id() AS uid,
               context.acting_user()    AS uname,
               (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
               (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt",
        )
        .fetch_one(&mut *tx)
        .await
        .context("boot self-check invalid-GUC probe failed querying with invalid UUID")?;
        let invalid_uid: Option<Uuid> = invalid.get("uid");
        let invalid_uname: Option<String> = invalid.get("uname");
        let invalid_dir: i64 = invalid.get("dir_cnt");
        let invalid_documents: i64 = invalid.get("documents_cnt");
        roll_back(tx).await;
        if invalid_uid.is_some()
            || invalid_uname.is_some()
            || invalid_dir != 0
            || invalid_documents != 0
        {
            anyhow::bail!(
                "boot self-check failed: invalid myctx.user_id GUC must fail closed (uid={invalid_uid:?}, uname={invalid_uname:?}, user_directory={invalid_dir}, documents={invalid_documents})"
            );
        }
    }

    // 3b. READ ONLY probe as `myctx_vault`:
    //     - empty/invalid `myctx.user_id` sees 0 rows across context.* and vault.*
    //     - `myctx.scopes = 'vault:read'` cannot read `context.documents` or `context.user_directory`.
    for (bad_guc, scopes_val) in [("", ""), ("not-a-uuid", ""), ("", "vault:read")] {
        let mut tx = pools
            .main_pool()
            .begin_with("BEGIN TRANSACTION READ ONLY")
            .await
            .context("boot self-check empty-GUC probe failed to begin tx (myctx_vault)")?;

        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'myctx_vault', true),
               pg_catalog.set_config('myctx.user_id', $1, true),
               pg_catalog.set_config('myctx.scopes', $2, true),
               pg_catalog.set_config('myctx.caller', 'background', true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(bad_guc)
        .bind(scopes_val)
        .execute(&mut *tx)
        .await
        .context("boot self-check empty-GUC probe failed switching to myctx_vault")?;

        let has_ctx_read: bool = sqlx::query_scalar("SELECT context.has_scope('context:read')")
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check probe failed calling context.has_scope('context:read')")?;
        if has_ctx_read {
            roll_back(tx).await;
            anyhow::bail!(
                "boot self-check failed: context.has_scope('context:read') must return false for scopes={scopes_val:?}"
            );
        }

        let counts = sqlx::query(
            "SELECT
               (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
               (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt,
               (SELECT count(*)::bigint FROM vault.secrets)          AS secrets_cnt,
               (SELECT count(*)::bigint FROM vault.files)            AS files_cnt,
               (SELECT count(*)::bigint FROM vault.secret_versions)  AS secret_versions_cnt",
        )
        .fetch_one(&mut *tx)
        .await
        .context("boot self-check empty-GUC probe failed counting vault.* rows")?;
        let dir_cnt: i64 = counts.get("dir_cnt");
        let documents_cnt: i64 = counts.get("documents_cnt");
        let secrets_cnt: i64 = counts.get("secrets_cnt");
        let files_cnt: i64 = counts.get("files_cnt");
        let sv_cnt: i64 = counts.get("secret_versions_cnt");
        roll_back(tx).await;
        if dir_cnt != 0 || documents_cnt != 0 || secrets_cnt != 0 || files_cnt != 0 || sv_cnt != 0 {
            anyhow::bail!(
                "boot self-check failed: probe ({bad_guc:?}, scopes={scopes_val:?}) SELECT as myctx_vault leaked rows (user_directory={dir_cnt}, documents={documents_cnt}, secrets={secrets_cnt}, files={files_cnt}, secret_versions={sv_cnt})"
            );
        }
    }

    // 3c. READ WRITE probe as `myctx_vault` with empty/invalid GUC: INSERT into context.documents MUST fail with 42501.
    for bad_guc in ["", "not-a-uuid"] {
        let mut tx = pools
            .main_pool()
            .begin_with("BEGIN TRANSACTION READ WRITE")
            .await
            .context("boot self-check empty-GUC write probe failed to begin tx (documents)")?;

        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'myctx_vault', true),
               pg_catalog.set_config('myctx.user_id', $1, true),
               pg_catalog.set_config('myctx.scopes', '', true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(bad_guc)
        .execute(&mut *tx)
        .await
        .context("boot self-check empty-GUC write probe failed switching to myctx_vault")?;

        let insert_res = sqlx::query(
            "INSERT INTO context.documents (space, title, body) VALUES ('__lc_probe_empty_guc', 'probe', 'probe')",
        )
        .execute(&mut *tx)
        .await;
        roll_back(tx).await;

        match insert_res {
            Ok(_) => anyhow::bail!(
                "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.documents unexpectedly succeeded"
            ),
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42501") => {}
            Err(err) => anyhow::bail!(
                "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.documents returned unexpected error: {err}"
            ),
        }
    }

    // 3d. READ WRITE probe as `myctx_user` with empty/invalid GUC: INSERT into context.circles MUST fail with 42501.
    for bad_guc in ["", "not-a-uuid"] {
        let mut tx = pools
            .main_pool()
            .begin_with("BEGIN TRANSACTION READ WRITE")
            .await
            .context("boot self-check empty-GUC write probe failed to begin tx (circles)")?;

        sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'myctx_user', true),
               pg_catalog.set_config('myctx.user_id', $1, true),
               pg_catalog.set_config('myctx.scopes', '', true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
        )
        .bind(bad_guc)
        .execute(&mut *tx)
        .await
        .context("boot self-check empty-GUC write probe failed switching to myctx_user")?;

        let insert_res =
            sqlx::query("INSERT INTO context.circles (name) VALUES ('__lc_probe_empty_guc')")
                .execute(&mut *tx)
                .await;
        roll_back(tx).await;

        match insert_res {
            Ok(_) => anyhow::bail!(
                "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.circles unexpectedly succeeded"
            ),
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42501") => {}
            Err(err) => anyhow::bail!(
                "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.circles returned unexpected error: {err}"
            ),
        }
    }

    // 3e. Assert Row-Level Security (`relrowsecurity = TRUE`) is enabled on all
    // `context.*` (except `context.users`, unexposed to runtime capability roles) and `vault.*` tables.
    {
        let rls_rows = sqlx::query(
            "SELECT n.nspname AS schema_name, c.relname AS table_name, c.relrowsecurity
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind IN ('r', 'p')
               AND (
                 (n.nspname = 'context' AND c.relname <> 'users')
                 OR n.nspname = 'vault'
               )
             ORDER BY n.nspname, c.relname",
        )
        .fetch_all(pools.main_pool())
        .await
        .context("boot self-check failed querying pg_class.relrowsecurity")?;

        rls_rows.iter().try_for_each(|row| {
            let schema: String = row.get("schema_name");
            let table: String = row.get("table_name");
            let rls_enabled: bool = row.get("relrowsecurity");
            if !rls_enabled {
                anyhow::bail!(
                    "boot self-check failed: Row-Level Security is disabled on {schema}.{table}"
                );
            }
            Ok(())
        })?;
        let checked = rls_rows.len();
        if checked < 10 {
            anyhow::bail!(
                "boot self-check failed: expected at least 10 RLS-protected tables in context/vault, found {checked}"
            );
        }
    }

    Ok(())
}

/// Fail closed unless `ingest.*` is reachable only through its row rules
/// (called at startup and by `doctor` when `sources.enabled = true`).
pub async fn verify_ingest_schema(pools: &DbPools) -> Result<()> {
    let problems: Vec<String> = sqlx::query_scalar(
        "SELECT problem FROM (
           SELECT 'PUBLIC must not have USAGE on schema ingest' AS problem,
             pg_catalog.has_schema_privilege('public', 'ingest', 'USAGE') AS found
           UNION ALL
           SELECT 'myctx_user lacks access to ingest.sources',
             NOT (pg_catalog.has_schema_privilege('myctx_user', 'ingest', 'USAGE')
               AND pg_catalog.has_table_privilege('myctx_user', 'ingest.sources', 'SELECT'))
           UNION ALL
           SELECT 'the server login cannot run ingest.sources_to_sync()',
             NOT pg_catalog.has_function_privilege('ingest.sources_to_sync()', 'EXECUTE')
           UNION ALL
           SELECT c.oid::pg_catalog.regclass || ' has no row-level security', NOT c.relrowsecurity
           FROM pg_catalog.pg_class c
           WHERE c.relnamespace = 'ingest'::pg_catalog.regnamespace AND c.relkind = 'r'
           UNION ALL
           SELECT 'the server login must not have direct access to ' || c.oid::pg_catalog.regclass,
             pg_catalog.has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE')
           FROM pg_catalog.pg_class c
           WHERE c.relnamespace = 'ingest'::pg_catalog.regnamespace AND c.relkind = 'r'
         ) checks WHERE found",
    )
    .fetch_all(pools.main_pool())
    .await
    .context("ingest self-check failed (run `myctx db setup-sql | psql -U postgres -d context -v ON_ERROR_STOP=1`, then `myctx db migrate`)")?;
    if !problems.is_empty() {
        anyhow::bail!("ingest self-check failed: {}", problems.join("; "));
    }
    Ok(())
}
