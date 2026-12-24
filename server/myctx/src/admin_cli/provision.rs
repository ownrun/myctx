use std::env;
use std::fs;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use secrecy::{ExposeSecret, SecretString};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{Connection, PgConnection};

use super::bootstrap::{ROLES_SQL, cmd_check, cmd_migrate, owner_pool_options};

#[derive(Debug, Clone, Args)]
pub struct BootstrapArgs {
    /// Direct PostgreSQL TCP host, without a URL or port. Use password authentication.
    #[arg(long, env = "PGHOST", hide_env_values = true)]
    host: String,
    #[arg(long, env = "PGPORT", default_value_t = 5432, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
    /// TLS mode for all connections. For verified TLS use verify-full and PGSSLROOTCERT.
    #[arg(long, env = "PGSSLMODE", default_value = "prefer")]
    ssl_mode: PgSslMode,
    /// Maximum time to wait for the initial administrator connection
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u32).range(1..=3600))]
    wait_for_db_secs: u32,
    /// Connections allowed to the runtime login across all app instances. Unset keeps the current limit
    #[arg(long, env = "MYCTX_MCP_CONNECTION_LIMIT", value_parser = clap::value_parser!(u32).range(2..=10_000))]
    connection_limit: Option<u32>,
}

fn password(name: &str) -> Result<SecretString> {
    let value = match (env::var_os(name), env::var_os(format!("{name}_FILE"))) {
        (Some(_), Some(_)) => bail!("set only one of {name} and {name}_FILE"),
        (None, None) => bail!("missing {name} or {name}_FILE"),
        (Some(raw), None) => raw
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid {name}"))?,
        (None, Some(path)) => fs::read_to_string(path)
            .with_context(|| format!("cannot read {name}_FILE"))?
            .trim_end_matches(['\r', '\n'])
            .to_owned(),
    };
    ensure!(
        value.len() >= 24
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "{name} must contain at least 24 URL-safe letters, digits, underscores or hyphens"
    );
    Ok(value.into())
}

async fn wait_for_postgres(options: &PgConnectOptions, seconds: u32) -> Result<PgConnection> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds.into());
    loop {
        match tokio::time::timeout_at(deadline, PgConnection::connect_with(options))
            .await
            .context("timed out connecting to PostgreSQL")?
        {
            Ok(conn) => return Ok(conn),
            Err(error) => {
                if error
                    .as_database_error()
                    .is_some_and(|db| db.code().as_deref() != Some("57P03"))
                    || tokio::time::Instant::now() + Duration::from_secs(1) >= deadline
                {
                    return Err(error).context("cannot connect as postgres");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

// Keep the marker in a role comment. It needs CREATEROLE, so neither application
// role can forge it. Releases up to 0.1.8 used a setting only a superuser can write.
// Hold the session lock across owner migrations.
async fn prepare(admin: &mut PgConnection, owner: &str, runtime: &str) -> Result<bool> {
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended('myctx.bootstrap', 0))")
            .fetch_one(&mut *admin)
            .await?;
    ensure!(locked, "another bootstrap is already running");
    let mut tx = admin.begin().await?;
    let (state, empty, owned, login): (Option<String>, bool, bool, Option<bool>) = sqlx::query_as(
        "SELECT split_part(coalesce(
                  (SELECT shobj_description(oid, 'pg_authid') FROM pg_roles WHERE rolname = 'myctx_mcp'
                     AND shobj_description(oid, 'pg_authid') LIKE 'myctx.bootstrap=%'),
                  (SELECT setting
                   FROM pg_db_role_setting s, unnest(s.setconfig) setting
                   WHERE s.setdatabase = d.oid AND s.setrole = current_user::regrole
                     AND setting LIKE 'myctx.bootstrap=%')), 'myctx.bootstrap=', 2),
                pg_get_userbyid(d.datdba) = 'postgres'
                AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ('context', 'myctx_mcp', 'myctx_user', 'myctx_vault'))
                AND NOT EXISTS (SELECT FROM pg_namespace WHERE nspname !~ '^pg_'
                                AND nspname NOT IN ('information_schema', 'public'))
                AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace)
                AND NOT EXISTS (SELECT FROM pg_proc WHERE pronamespace = 'public'::regnamespace)
                AND NOT EXISTS (SELECT FROM pg_type WHERE typnamespace = 'public'::regnamespace),
                pg_get_userbyid(d.datdba) = 'context',
                (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_mcp')
         FROM pg_database d WHERE datname = 'context' AND current_database() = d.datname
           AND current_user = 'postgres' AND current_setting('server_version_num')::int / 10000 = 18"
    ).fetch_one(&mut *tx).await.context("expected PostgreSQL 18 and the dedicated context database")?;
    match (state.as_deref(), owned, login) {
        (None, false, None) if empty => {
            sqlx::raw_sql(ROLES_SQL).execute(&mut *tx).await?;
            // The server may log statements with their parameters, but never COPY data.
            sqlx::raw_sql(
                "CREATE TEMP TABLE bootstrap_passwords (role text, password text) ON COMMIT DROP",
            )
            .execute(&mut *tx)
            .await?;
            let mut copy = tx
                .copy_in_raw("COPY pg_temp.bootstrap_passwords FROM STDIN")
                .await?;
            copy.send(format!("context\t{owner}\nmyctx_mcp\t{runtime}\n").into_bytes())
                .await?;
            copy.finish().await?;
            // An error would put the inner ALTER ROLE into the server log, so report only its text.
            sqlx::raw_sql(
                "DO $$ DECLARE r record; BEGIN
                   FOR r IN SELECT role, password FROM pg_temp.bootstrap_passwords LOOP
                     EXECUTE format('ALTER ROLE %I PASSWORD %L', r.role, r.password);
                   END LOOP;
                 EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION '%', SQLERRM;
                 END $$",
            )
            .execute(&mut *tx)
            .await
            .context("failed to initialize role passwords")?;
            sqlx::raw_sql(
                "CREATE EXTENSION pg_trgm SCHEMA public;
                 CREATE EXTENSION unaccent SCHEMA public;
                 -- Managed services provide an administrator that is not a superuser.
                 GRANT context TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
                 ALTER DATABASE context OWNER TO context;
                 REVOKE context FROM CURRENT_USER;
                 ALTER ROLE context SET search_path = public;
                 ALTER ROLE myctx_mcp NOLOGIN;
                 COMMENT ON ROLE myctx_mcp IS 'myctx.bootstrap=pending';",
            )
            .execute(&mut *tx)
            .await?;
        }
        (Some("pending"), true, Some(false)) => {}
        (Some("ready"), true, Some(true)) => {
            tx.commit().await?;
            return Ok(false);
        }
        _ => bail!("refusing to adopt an existing database or change an unexpected login state"),
    }
    tx.commit().await?;
    Ok(true)
}

pub async fn cmd_bootstrap(args: BootstrapArgs) -> Result<()> {
    ensure!(
        !args.host.is_empty()
            && !args.host.contains(['/', '@', ',', '?'])
            && !args.host.contains(char::is_whitespace)
            && (!args.host.contains(':') || args.host.parse::<std::net::Ipv6Addr>().is_ok()),
        "expected a single PostgreSQL TCP host without a URL or port"
    );
    // SQLx honors PGHOSTADDR even after .host(), bypassing DNS for --host.
    ensure!(
        env::var_os("PGHOSTADDR").is_none(),
        "unset PGHOSTADDR and specify the intended server with --host or PGHOST"
    );
    let admin_password = password("POSTGRES_PASSWORD")?;
    let owner = password("CONTEXT_OWNER_PASSWORD")?;
    let runtime = password("MYCTX_MCP_PASSWORD")?;
    let (root, owner, runtime) = (
        admin_password.expose_secret(),
        owner.expose_secret(),
        runtime.expose_secret(),
    );
    ensure!(
        root != owner && root != runtime && owner != runtime,
        "database passwords must be distinct"
    );
    let options = |user: &str, pw: &str| {
        PgConnectOptions::new_without_pgpass()
            .host(&args.host)
            .port(args.port)
            .ssl_mode(args.ssl_mode)
            .database("context")
            .username(user)
            .password(pw)
    };
    // `context` owns the database, so it must not decide which functions the administrator calls.
    let admin_options = options("postgres", root).options([("search_path", "pg_catalog")]);
    let mut admin = wait_for_postgres(&admin_options, args.wait_for_db_secs).await?;
    let pending = prepare(&mut admin, owner, runtime).await?;
    if let Some(limit) = args.connection_limit {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE myctx_mcp CONNECTION LIMIT {limit}"
        )))
        .execute(&mut admin)
        .await?;
    }
    let runtime_options = options("myctx_mcp", runtime);
    if !pending {
        PgConnection::connect_with(&runtime_options)
            .await
            .context("runtime login failed")?
            .close()
            .await?;
    }
    let pool = owner_pool_options()
        .connect_with(options("context", owner))
        .await
        .context("owner login failed")?;
    cmd_migrate(&pool).await?;
    cmd_check(&pool).await?;
    pool.close().await;
    if pending {
        let mut tx = admin.begin().await?;
        sqlx::raw_sql(
            "ALTER ROLE myctx_mcp LOGIN;
             COMMENT ON ROLE myctx_mcp IS 'myctx.bootstrap=ready';",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        PgConnection::connect_with(&runtime_options)
            .await
            .context("runtime login failed")?
            .close()
            .await?;
    }
    admin.close().await?;
    println!("Database bootstrap complete.");
    Ok(())
}
