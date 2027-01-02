use std::env;
use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use clap::Args;
use hmac::{Hmac, KeyInit as _, Mac as _};
use myctx_secret::SecretText;
use nutype::nutype;
use sha2::{Digest as _, Sha256};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{ConnectOptions as _, Connection, PgConnection};
use zeroize::Zeroizing;

use crate::data_key::RestoreRecipientArg;
use crate::database::{cmd_check, cmd_migrate, owner_pool_options, refuse_old_roles};

#[derive(Debug, Clone, Args)]
pub struct BootstrapArgs {
    /// Direct PostgreSQL TCP host, without a URL or port. Use password authentication.
    #[arg(long, env = "PGHOST", hide_env_values = true)]
    host: String,
    #[arg(long, env = "PGPORT", default_value_t = 5432, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
    /// The empty database to set up, or the one that an earlier run set up
    #[arg(long, env = "PGDATABASE", default_value = "context")]
    database: String,
    /// The administrator that sets up a new database. Its password is in POSTGRES_PASSWORD.
    #[arg(long, env = "POSTGRES_USER", default_value = "postgres")]
    admin_user: String,
    /// TLS mode for all connections. For verified TLS use verify-full and PGSSLROOTCERT.
    #[arg(long, env = "PGSSLMODE", default_value = "prefer")]
    ssl_mode: PgSslMode,
    /// Maximum time to wait for the first connection
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u32).range(1..=3600))]
    wait_for_db_secs: u32,
    #[command(flatten)]
    restore: RestoreRecipientArg,
}

/// Of one of our two roles, or of the administrator.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, PartialEq))]
struct RolePassword(SecretText);

impl RolePassword {
    /// From the variable with this name, or from the file that the one with `_FILE` after it names.
    fn read(name: &str) -> Result<Self> {
        // Only a file may end with a line break.
        let (text, end): (_, &[char]) =
            match (env::var_os(name), env::var_os(format!("{name}_FILE"))) {
                (Some(_), Some(_)) => anyhow::bail!("set only one of {name} and {name}_FILE"),
                (None, None) => anyhow::bail!("missing {name} or {name}_FILE"),
                (Some(raw), None) => {
                    let text = raw
                        .into_string()
                        .map_err(|_secret| anyhow::anyhow!("invalid {name}"))?;
                    (Zeroizing::new(text), &[])
                }
                (None, Some(path)) => {
                    let text = fs::read_to_string(path)
                        .with_context(|| format!("cannot read {name}_FILE"))?;
                    (Zeroizing::new(text), &['\r', '\n'])
                }
            };
        let value = text.trim_end_matches(end);
        anyhow::ensure!(
            value.len() >= 24
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "{name} must contain at least 24 URL-safe letters, digits, underscores or hyphens"
        );
        Ok(Self::new(value.into()))
    }
}

async fn wait_for_postgres(options: &PgConnectOptions, timeout: Duration) -> Result<PgConnection> {
    let deadline = tokio::time::Instant::now() + timeout;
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
                    return Err(error).context("cannot connect to PostgreSQL");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

fn login_refused(error: &anyhow::Error) -> bool {
    // Class 28 covers a wrong password, a missing role and a rejecting pg_hba.conf rule.
    error
        .downcast_ref::<sqlx::Error>()
        .and_then(|error| error.as_database_error()?.code())
        .is_some_and(|code| code.starts_with("28"))
}

/// The form in which PostgreSQL stores a password, so that the password itself never reaches it
/// or its log. [`RolePassword::read`] allows only ASCII, which needs no SASLprep.
fn scram_verifier(password: &RolePassword) -> Result<String> {
    const ITERATIONS: u32 = 4096;
    let salt: [u8; 16] = rand::random();
    password.as_ref().expose_to(|password| {
        let salted: [u8; 32] =
            pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), &salt, ITERATIONS);
        let key = |label: &[u8]| -> Result<_> {
            Ok(Hmac::<Sha256>::new_from_slice(&salted)?
                .chain_update(label)
                .finalize()
                .into_bytes())
        };
        Ok(format!(
            "SCRAM-SHA-256${ITERATIONS}:{}${}:{}",
            BASE64_STANDARD.encode(salt),
            BASE64_STANDARD.encode(Sha256::digest(key(b"Client Key")?)),
            BASE64_STANDARD.encode(key(b"Server Key")?),
        ))
    })
}

/// Set up an empty database in one transaction. This is the only step of the administrator, which
/// may be a superuser or have just `CREATEROLE` and `CREATEDB`, as on managed services.
async fn set_up(
    admin: &mut PgConnection,
    owner: &RolePassword,
    runtime: &RolePassword,
) -> Result<()> {
    let mut tx = admin.begin().await?;
    refuse_old_roles(&mut tx).await?;
    let empty: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ('myctx_owner', 'myctx_runtime', 'myctx_request'))
                AND NOT EXISTS (SELECT FROM pg_namespace WHERE nspname !~ '^pg_'
                                AND nspname NOT IN ('information_schema', 'public'))
                AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace)
                AND NOT EXISTS (SELECT FROM pg_proc WHERE pronamespace = 'public'::regnamespace)
                AND NOT EXISTS (SELECT FROM pg_type WHERE typnamespace = 'public'::regnamespace)",
    )
    .fetch_one(&mut *tx)
    .await?;
    anyhow::ensure!(
        empty,
        "refusing to set up a database that is not empty, or a server that already has myctx roles. If myctx is installed here, check CONTEXT_OWNER_PASSWORD"
    );
    sqlx::raw_sql(myctx_schema::SETUP_SQL)
        .execute(&mut *tx)
        .await?;
    // Utility statements take no bind parameters. A verifier has no character that needs escaping.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE myctx_owner PASSWORD '{}';
         ALTER ROLE myctx_runtime PASSWORD '{}'",
        scram_verifier(owner)?,
        scram_verifier(runtime)?,
    )))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn cmd_bootstrap(args: BootstrapArgs) -> Result<()> {
    anyhow::ensure!(
        !args.host.is_empty()
            && !args.host.contains(['/', '@', ',', '?'])
            && !args.host.contains(char::is_whitespace)
            && (!args.host.contains(':') || args.host.parse::<std::net::Ipv6Addr>().is_ok()),
        "expected a single PostgreSQL TCP host without a URL or port"
    );
    // SQLx honors PGHOSTADDR even after .host(), bypassing DNS for --host.
    anyhow::ensure!(
        env::var_os("PGHOSTADDR").is_none(),
        "unset PGHOSTADDR and specify the intended server with --host or PGHOST"
    );
    let owner = RolePassword::read("CONTEXT_OWNER_PASSWORD")?;
    let runtime = RolePassword::read("MYCTX_MCP_PASSWORD")?;
    anyhow::ensure!(owner != runtime, "database passwords must be distinct");
    let options = |user: &str, password: &RolePassword| {
        PgConnectOptions::new_without_pgpass()
            .host(&args.host)
            .port(args.port)
            .ssl_mode(args.ssl_mode)
            .database(&args.database)
            .username(user)
            .password(password.as_ref().expose())
    };
    let owner_options = options("myctx_owner", &owner);
    match wait_for_postgres(
        &owner_options,
        Duration::from_secs(args.wait_for_db_secs.into()),
    )
    .await
    {
        Ok(mut conn) => {
            refuse_old_roles(&mut conn).await?;
            conn.close().await?;
        }
        Err(refused) if login_refused(&refused) => {
            let setup = async {
                let root = RolePassword::read("POSTGRES_PASSWORD")
                    .context("setting up a new database needs the administrator password. For an existing installation check the role rename in decision 0026 section 6.2")?;
                anyhow::ensure!(
                    root != owner && root != runtime,
                    "database passwords must be distinct"
                );
                // `myctx_owner` may own the database, so it must not decide which functions the
                // administrator calls. The statements contain password verifiers, so do not log them.
                let admin_options = options(&args.admin_user, &root)
                    .options([("search_path", "pg_catalog")])
                    .disable_statement_logging();
                let mut admin = PgConnection::connect_with(&admin_options)
                    .await
                    .with_context(|| format!("cannot connect as {}", args.admin_user))?;
                set_up(&mut admin, &owner, &runtime).await?;
                admin.close().await?;
                anyhow::Ok(())
            };
            // Another job may have finished the setup in the meantime.
            if let Err(error) = setup.await
                && PgConnection::connect_with(&owner_options).await.is_err()
            {
                return Err(
                    error.context(format!("the login as myctx_owner was refused: {refused:#}"))
                );
            }
        }
        Err(error) => return Err(error.context("cannot connect as myctx_owner")),
    }
    let pool = owner_pool_options()
        .connect_with(owner_options)
        .await
        .context("owner login failed")?;
    let owned: bool = sqlx::query_scalar(
        "SELECT pg_get_userbyid(datdba) = 'myctx_owner' FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(&pool)
    .await?;
    anyhow::ensure!(
        owned,
        "the database {} does not belong to myctx_owner. Check --database",
        args.database
    );
    let runtime_login: Option<bool> =
        sqlx::query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_runtime'")
            .fetch_optional(&pool)
            .await?;
    anyhow::ensure!(
        runtime_login != Some(false),
        "the login myctx_runtime is disabled. v0.1.9 and earlier left it disabled when their setup was interrupted. If nobody disabled it on purpose, run ALTER ROLE myctx_runtime LOGIN as the administrator and start this job again"
    );
    let mut service = PgConnection::connect_with(&options("myctx_runtime", &runtime))
        .await
        .context("runtime login failed")?;
    myctx_database::options::DatabaseLogin::Runtime
        .check(&mut service)
        .await?;
    service.close().await?;
    cmd_migrate(&pool, &args.restore).await?;
    cmd_check(&pool).await?;
    pool.close().await;
    println!("Database bootstrap complete.");
    Ok(())
}
