use std::collections::{BTreeSet, HashMap};
use std::fs;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use clap::{ArgAction, Args, Subcommand};
use lifecontext_core::{
    BootstrapTtlMinutes, CircleName, DisplayName, InviteTtlHours, OidcIssuer, OidcSubject, UserId,
    Username,
};
use rand::Rng as _;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Static 4-role PostgreSQL 18 cluster bootstrap SQL (`crates/lifecontext/sql/roles.sql`).
pub const ROLES_SQL: &str = include_str!("../sql/roles.sql");

const ADMIN_LOCK_KEY: i64 = 7102;
const INVITE_LOCK_KEY: i64 = 7103;
const REFRESH_FAMILY_LOCK_SEED: i64 = 0x6c63_5f72;

#[derive(Debug, Clone, Args)]
pub struct DatabaseUrlArg {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct RevertArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
    /// Number of most-recently applied migrations to revert (default: 1; conflicts with --to)
    #[arg(long, conflicts_with = "to")]
    pub steps: Option<usize>,
    /// Target migration version to revert down to (keeps this version applied; 0 reverts all; conflicts with --steps)
    #[arg(long, conflicts_with = "steps")]
    pub to: Option<i64>,
    /// Print planned reversions without modifying the database
    #[arg(long)]
    pub dry_run: bool,
    /// Confirm execution (required to modify the database; take a pg_dump backup first)
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Args)]
pub struct BootstrapArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
    /// Lowercase username slug (e.g. `alice`)
    #[arg(long)]
    pub username: String,
    /// Optional human-friendly display name (<= 120 chars)
    #[arg(long, default_value = "")]
    pub display_name: String,
    /// Grant vault access (`lifecontext_vault`) to this initial admin (default: true)
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub vault: bool,
    /// Invite token lifetime in minutes (1..=1440, default: 15)
    #[arg(long, default_value_t = 15)]
    pub ttl_minutes: u32,
    /// Optional public base URL (e.g. `https://ctx.example.com`) to print full invite URL
    #[arg(long)]
    pub public_base_url: Option<String>,
    /// Issue a fresh invite for an existing enabled admin who has zero linked identities
    #[arg(long)]
    pub force_invite: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, global = true, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,

    #[command(subcommand)]
    pub command: UsersCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum UsersCommand {
    /// List all SQL user accounts with identity and pending invite counts
    List(UsersListArgs),
    /// Create a new SQL user account (optionally binding an OIDC identity directly)
    Add(UsersAddArgs),
    /// Update display_name, username (--rename), vault access, or admin flag (enforces last-admin protection)
    Update(UsersUpdateArgs),
    /// Disable a user account and revoke all active sessions and pending invites
    Disable(UsersUsernameArg),
    /// Re-enable a disabled user account
    Enable(UsersUsernameArg),
    /// Bump tokens_valid_after and revoke active refresh tokens for a user or all users
    RevokeSessions(UsersRevokeSessionsArgs),
    /// Create a single-use /invite/<token> onboarding link for an existing enabled user
    Invite(UsersInviteArgs),
}

#[derive(Debug, Clone, Args)]
pub struct UsersListArgs {
    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersAddArgs {
    /// Unique lowercase username slug (e.g. `bob`)
    pub username: String,
    /// Optional human-friendly display name (<= 120 chars)
    #[arg(long, default_value = "")]
    pub display_name: String,
    /// Grant vault access (`lifecontext_vault`)
    #[arg(long, default_value_t = false, action = ArgAction::SetTrue)]
    pub vault: bool,
    /// Grant system administrator privileges
    #[arg(long, default_value_t = false, action = ArgAction::SetTrue)]
    pub admin: bool,
    /// Optional OIDC issuer URL for direct identity binding (must be paired with --oidc-sub)
    #[arg(long, requires = "oidc_sub")]
    pub oidc_issuer: Option<String>,
    /// Optional OIDC subject identifier for direct identity binding (must be paired with --oidc-issuer)
    #[arg(long, requires = "oidc_issuer")]
    pub oidc_sub: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct UsersUpdateArgs {
    /// Target username slug
    pub username: String,
    /// Rename this user to a new unique lowercase username slug (syncs personal space)
    #[arg(long)]
    pub rename: Option<String>,
    /// New human-friendly display name (<= 120 chars)
    #[arg(long)]
    pub display_name: Option<String>,
    /// Set vault access (`true` or `false`)
    #[arg(long)]
    pub vault: Option<bool>,
    /// Set administrator flag (`true` or `false`)
    #[arg(long)]
    pub admin: Option<bool>,
}

#[derive(Debug, Clone, Args)]
pub struct UsersUsernameArg {
    /// Target username slug
    pub username: String,
}

#[derive(Debug, Clone, Args)]
#[group(required = true, multiple = false)]
pub struct UsersRevokeSessionsArgs {
    /// Target username slug
    pub username: Option<String>,
    /// Revoke all sessions across every user
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersInviteArgs {
    /// Target enabled username slug
    pub username: String,
    /// Optional starter circle(s) to join on redemption (repeatable)
    #[arg(long = "circle")]
    pub circles: Vec<String>,
    /// Invite lifetime in hours (1..=168, default: 24)
    #[arg(long, default_value_t = 24)]
    pub ttl_hours: u32,
    /// Optional public base URL (e.g. `https://ctx.example.com`) to print full invite URL
    #[arg(long)]
    pub public_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserListItem {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub can_access_vault: bool,
    pub is_admin: bool,
    pub enabled: bool,
    pub tokens_valid_after: Option<DateTime<Utc>>,
    pub identity_count: i64,
    pub pending_invite_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreatedInvite {
    pub invite_id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub token: String,
    pub invite_url: String,
    pub starter_circles: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeSessionsOutcome {
    pub users_updated: u64,
    pub refresh_tokens_revoked: u64,
}

/// Normalize a PostgreSQL DSN so the same connection string works in both `libpq`/`psql` and
/// `sqlx`:
/// 1. Strips `sslrootcert=system` (used by `libpq`, rejected by `sqlx` + `rustls-webpki`).
/// 2. Rewrites Unix-socket peer URLs of the form `postgres(ql)://<user>[:<pass>]@/<db>?...host=/...`
///    into `postgres(ql):///<db>?user=<user>&...` because `url::Url` rejects userinfo with an empty host.
pub fn normalize_database_url(raw: &str) -> String {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.to_string();
    };

    let mut kept: Vec<String> = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let has_unix_socket_host = kept.iter().any(|kv| {
        kv.strip_prefix("host=")
            .is_some_and(|v| v.starts_with('/') || v.starts_with("%2F") || v.starts_with("%2f"))
    });

    let rewritten_base = if has_unix_socket_host {
        let scheme_split = base
            .strip_prefix("postgresql://")
            .map(|rest| ("postgresql://", rest))
            .or_else(|| {
                base.strip_prefix("postgres://")
                    .map(|rest| ("postgres://", rest))
            });
        if let Some((scheme, rest)) = scheme_split
            && let Some(slash_idx) = rest.find('/')
        {
            let authority = &rest[..slash_idx];
            let path = &rest[slash_idx..];
            if let Some(userinfo) = authority.strip_suffix('@')
                && !userinfo.is_empty()
            {
                let (user, pass) = match userinfo.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (userinfo, None),
                };
                let mut prefix = Vec::new();
                if !user.is_empty() && !kept.iter().any(|kv| kv.starts_with("user=")) {
                    prefix.push(format!("user={user}"));
                }
                if let Some(p) = pass
                    && !p.is_empty()
                    && !kept.iter().any(|kv| kv.starts_with("password="))
                {
                    prefix.push(format!("password={p}"));
                }
                if !prefix.is_empty() {
                    prefix.extend(kept);
                    kept = prefix;
                }
                Some(format!("{scheme}{path}"))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let final_base = rewritten_base.as_deref().unwrap_or(base);
    if kept.is_empty() {
        final_base.to_string()
    } else {
        format!("{final_base}?{}", kept.join("&"))
    }
}

/// Resolve an owner database URL from an explicit CLI option, `DATABASE_URL`, or `DATABASE_URL_FILE`.
pub fn resolve_owner_database_url(explicit: Option<&str>) -> Result<String> {
    if let Some(raw) = explicit
        && !raw.trim().is_empty()
    {
        return Ok(normalize_database_url(raw.trim()));
    }
    if let Ok(path) = std::env::var("DATABASE_URL_FILE")
        && !path.trim().is_empty()
    {
        let contents = fs::read_to_string(path.trim())
            .with_context(|| format!("failed to read DATABASE_URL_FILE at {}", path.trim()))?;
        let trimmed = contents.trim();
        if trimmed.is_empty() {
            bail!("DATABASE_URL_FILE at {} is empty", path.trim());
        }
        return Ok(normalize_database_url(trimmed));
    }
    if let Ok(raw) = std::env::var("DATABASE_URL")
        && !raw.trim().is_empty()
    {
        return Ok(normalize_database_url(raw.trim()));
    }
    bail!("missing --database-url, DATABASE_URL, or DATABASE_URL_FILE")
}

/// Validate and normalize a SQL username slug matching `context.users` and `DbRole::parse`.
pub fn validate_username(raw: &str) -> Result<String> {
    Ok(Username::try_new(raw)?.into_inner())
}

fn validate_display_name(raw: &str) -> Result<String> {
    Ok(DisplayName::try_new(raw)?.into_inner())
}

async fn lock_active_refresh_families_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Option<Uuid>,
) -> Result<()> {
    let family_ids: Vec<Uuid> = if let Some(uid) = user_id {
        sqlx::query_scalar(
            "SELECT DISTINCT family_id
             FROM mcp.refresh_tokens
             WHERE user_id = $1 AND revoked_at IS NULL
             ORDER BY family_id ASC",
        )
        .bind(uid)
        .fetch_all(&mut **tx)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT family_id
             FROM mcp.refresh_tokens
             WHERE revoked_at IS NULL
             ORDER BY family_id ASC",
        )
        .fetch_all(&mut **tx)
        .await?
    };

    for family_id in family_ids {
        sqlx::query(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::uuid::text, $2::bigint))",
        )
        .bind(family_id)
        .bind(REFRESH_FAMILY_LOCK_SEED)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

fn format_invite_url(public_base_url: Option<&str>, token: &str) -> Result<String> {
    match public_base_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => {
            if !base.starts_with("https://") && !base.starts_with("http://") {
                bail!("--public-base-url must start with https:// or http://");
            }
            Ok(format!("{}/invite/{token}", base.trim_end_matches('/')))
        }
        None => Ok(format!("/invite/{token}")),
    }
}

fn generate_invite_token() -> (String, [u8; 32]) {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let token = URL_SAFE_NO_PAD.encode(raw);
    let digest = Sha256::digest(token.as_bytes());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    (token, hash)
}

pub async fn connect(database_url: &str) -> Result<PgPool> {
    let url = normalize_database_url(database_url);
    PgPoolOptions::new()
        .max_connections(4)
        // Pin `public` ahead of `"$user"` (`context`) so sqlx's unqualified `_sqlx_migrations`
        // always resolves to `public._sqlx_migrations` and never creates a shadowing
        // `context._sqlx_migrations` once schema `context` exists.
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET search_path = public, context")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .context("failed to connect to PostgreSQL")
}

/// Fail-closed check ensuring offline owner maintenance commands run as `context` or `postgres`,
/// never accidentally as the runtime proxy `lifecontext_mcp`.
pub async fn assert_owner_role(pool: &PgPool) -> Result<String> {
    let usr: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(pool)
        .await
        .context("failed querying current_user")?;
    if usr != "context" && usr != "postgres" {
        bail!(
            "this command must run as database owner `context` (or `postgres`), got current_user = {usr:?}"
        );
    }
    Ok(usr)
}

pub async fn cmd_migrate(pool: &PgPool) -> Result<()> {
    MIGRATOR
        .run(pool)
        .await
        .context("failed to apply sqlx migrations")?;
    println!("Migrations are up to date.");
    cmd_status(pool).await
}

pub async fn cmd_status(pool: &PgPool) -> Result<()> {
    let applied_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;

    let applied: HashMap<i64, bool> = if applied_exists {
        sqlx::query("SELECT version, success FROM public._sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|r| (r.get::<i64, _>("version"), r.get::<bool, _>("success")))
            .collect()
    } else {
        HashMap::new()
    };

    for m in up_migrations() {
        let state = match applied.get(&m.version) {
            Some(true) => "applied",
            Some(false) => "FAILED",
            None => "pending",
        };
        println!("{:<8} {}  {}", state, m.version, m.description);
    }
    Ok(())
}

/// Iterator over embedded forward migrations only (excludes paired `.down.sql` entries).
pub fn up_migrations() -> impl Iterator<Item = &'static sqlx::migrate::Migration> {
    MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
}

/// Compute `(target_version, versions_to_revert_desc)` from ascending applied versions.
pub fn plan_revert(
    applied_versions_asc: &[i64],
    steps: Option<usize>,
    to: Option<i64>,
) -> Result<(i64, Vec<i64>)> {
    if steps.is_some() && to.is_some() {
        bail!("--steps and --to are mutually exclusive");
    }
    if let Some(0) = steps {
        bail!("--steps must be >= 1");
    }
    if let Some(target) = to
        && target < 0
    {
        bail!("--to must be >= 0");
    }
    if applied_versions_asc.is_empty() {
        return Ok((0, Vec::new()));
    }

    if let Some(target) = to {
        if target > 0 && !applied_versions_asc.contains(&target) {
            bail!(
                "target version {target} is not in applied migrations (pass 0 to revert all, or an applied version from `lifecontext status`)"
            );
        }
        let to_revert: Vec<i64> = applied_versions_asc
            .iter()
            .copied()
            .filter(|&v| v > target)
            .rev()
            .collect();
        return Ok((target, to_revert));
    }

    let count = steps.unwrap_or(1);
    if count >= applied_versions_asc.len() {
        let to_revert: Vec<i64> = applied_versions_asc.iter().copied().rev().collect();
        Ok((0, to_revert))
    } else {
        let keep_len = applied_versions_asc.len() - count;
        let target = applied_versions_asc[keep_len - 1];
        let to_revert: Vec<i64> = applied_versions_asc[keep_len..]
            .iter()
            .copied()
            .rev()
            .collect();
        Ok((target, to_revert))
    }
}

pub async fn cmd_revert(pool: &PgPool, args: &RevertArgs) -> Result<()> {
    let _owner = assert_owner_role(pool).await?;

    let applied_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;

    if !applied_exists {
        println!("Nothing to revert (_sqlx_migrations table does not exist).");
        return Ok(());
    }

    let rows =
        sqlx::query("SELECT version, success FROM public._sqlx_migrations ORDER BY version ASC")
            .fetch_all(pool)
            .await?;

    let mut applied_versions = Vec::with_capacity(rows.len());
    for row in rows {
        let ver: i64 = row.get("version");
        let ok: bool = row.get("success");
        if !ok {
            bail!(
                "cannot revert while migration {ver} is recorded as FAILED in _sqlx_migrations; resolve it manually first"
            );
        }
        applied_versions.push(ver);
    }

    let (target, to_revert) = plan_revert(&applied_versions, args.steps, args.to)?;
    if to_revert.is_empty() {
        println!("Nothing to revert.");
        return Ok(());
    }

    let down_by_version: HashMap<i64, &sqlx::migrate::Migration> = MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_down_migration())
        .map(|m| (m.version, m))
        .collect();

    for &ver in &to_revert {
        if !down_by_version.contains_key(&ver) {
            bail!(
                "cannot revert migration {ver}: no paired .down.sql migration is embedded in this binary"
            );
        }
    }

    println!("Planned migration reversions (newest first):");
    for &ver in &to_revert {
        if let Some(m) = down_by_version.get(&ver) {
            println!("  revert  {}  {}", m.version, m.description);
        }
    }

    if args.dry_run {
        println!("Dry run: no changes made (target version: {target}).");
        return Ok(());
    }

    if !args.yes {
        bail!(
            "Refusing to revert without --yes. Take a pg_dump backup first, then re-run with --yes."
        );
    }

    MIGRATOR
        .undo(pool, target)
        .await
        .context("failed to revert sqlx migrations")?;
    println!(
        "Reverted {} migration(s) down to version {target}.",
        to_revert.len()
    );
    cmd_status(pool).await
}

pub async fn cmd_check(pool: &PgPool) -> Result<()> {
    let row = sqlx::query(
        "SELECT current_user::text AS usr, current_database()::text AS db, version() AS ver",
    )
    .fetch_one(pool)
    .await?;
    println!("User:     {}", row.get::<String, _>("usr"));
    println!("Database: {}", row.get::<String, _>("db"));
    println!("Version:  {}", row.get::<String, _>("ver"));

    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text
         FROM pg_catalog.pg_roles
         WHERE rolname IN ('context', 'lifecontext_user', 'lifecontext_vault', 'lifecontext_mcp')
         ORDER BY rolname",
    )
    .fetch_all(pool)
    .await?;
    let expected_roles = [
        "context",
        "lifecontext_mcp",
        "lifecontext_user",
        "lifecontext_vault",
    ];
    let missing: Vec<&str> = expected_roles
        .iter()
        .copied()
        .filter(|r| !roles.iter().any(|present| present == r))
        .collect();
    if missing.is_empty() {
        println!("Roles:    OK (all 4 static roles present)");
    } else {
        println!(
            "Roles:    MISSING [{}] (run: lifecontext roles-sql | psql -U postgres -d context -v ON_ERROR_STOP=1)",
            missing.join(", ")
        );
    }

    let tables = sqlx::query(
        "SELECT table_schema, table_name, table_type FROM information_schema.tables
         WHERE table_schema IN ('context', 'vault', 'mcp', 'ingest')
         ORDER BY table_type, table_schema, table_name",
    )
    .fetch_all(pool)
    .await?;

    let mut has_users_table = false;
    let mut has_user_directory = false;
    let mut has_users_ro = false;
    for t in &tables {
        let schema: String = t.get("table_schema");
        let name: String = t.get("table_name");
        if schema == "context" && name == "users" {
            has_users_table = true;
        } else if schema == "context" && name == "user_directory" {
            has_user_directory = true;
        } else if schema == "mcp" && name == "users_ro" {
            has_users_ro = true;
        }
    }

    if has_users_table {
        let mut identity_issues: Vec<String> = Vec::new();
        if !has_user_directory {
            identity_issues.push("missing view context.user_directory".to_string());
        }
        if !has_users_ro {
            identity_issues.push("missing view mcp.users_ro".to_string());
        }

        if has_user_directory && missing.is_empty() {
            for role_name in ["lifecontext_user", "lifecontext_vault"] {
                let privs = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'SELECT') AS can_select,
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'INSERT') AS can_insert,
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'UPDATE') AS can_update,
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'DELETE') AS can_delete",
                )
                .bind(role_name)
                .fetch_one(pool)
                .await?;
                let can_select: bool = privs.get("can_select");
                let can_write = privs.get::<bool, _>("can_insert")
                    || privs.get::<bool, _>("can_update")
                    || privs.get::<bool, _>("can_delete");
                if !can_select || can_write {
                    identity_issues.push(format!(
                        "{role_name} must have SELECT ONLY on context.user_directory (select={can_select}, write={can_write})"
                    ));
                }
            }
        }

        // Verify `lifecontext.user_id` GUC & `context.acting_user_id()` fail closed on unset/empty/invalid values.
        let mut probe_tx = pool.begin_with("BEGIN TRANSACTION READ ONLY").await?;
        for bad_guc in ["", "not-a-uuid"] {
            sqlx::query("SELECT pg_catalog.set_config('lifecontext.user_id', $1, true)")
                .bind(bad_guc)
                .execute(&mut *probe_tx)
                .await?;
            let uid: Option<Uuid> = sqlx::query_scalar("SELECT context.acting_user_id()")
                .fetch_one(&mut *probe_tx)
                .await?;
            let uname: Option<String> = sqlx::query_scalar("SELECT context.acting_user()")
                .fetch_one(&mut *probe_tx)
                .await?;
            if uid.is_some() || uname.is_some() {
                identity_issues.push(format!(
                    "lifecontext.user_id={bad_guc:?} did not fail closed (uid={uid:?}, user={uname:?})"
                ));
            }
            if has_user_directory {
                let dir_cnt: i64 =
                    sqlx::query_scalar("SELECT count(*)::bigint FROM context.user_directory")
                        .fetch_one(&mut *probe_tx)
                        .await?;
                if dir_cnt != 0 {
                    identity_issues.push(format!(
                        "context.user_directory returned {dir_cnt} row(s) with lifecontext.user_id={bad_guc:?}"
                    ));
                }
            }
        }
        let _ = probe_tx.rollback().await;

        if identity_issues.is_empty() {
            println!(
                "Identity: OK (lifecontext.user_id fail-closed, context.user_directory & mcp.users_ro verified)"
            );
        } else {
            println!("Identity: ISSUES [{}]", identity_issues.join("; "));
        }
    }

    if tables.is_empty() {
        println!("Objects:  (none yet - run `lifecontext migrate`)");
    } else {
        println!("Objects:");
        for t in tables {
            let table_type: String = t.get("table_type");
            let kind = match table_type.as_str() {
                "BASE TABLE" => "table",
                "VIEW" => "view ",
                other => other,
            };
            println!(
                "  [{kind}] {}.{}",
                t.get::<String, _>("table_schema"),
                t.get::<String, _>("table_name")
            );
        }
    }
    Ok(())
}

/// Create the initial admin user (when zero enabled admins exist) and issue a one-time invite URL.
pub async fn bootstrap_admin(pool: &PgPool, args: &BootstrapArgs) -> Result<CreatedInvite> {
    let owner = assert_owner_role(pool).await?;
    let username = Username::try_new(&args.username)?.into_inner();
    let display_name = DisplayName::try_new(&args.display_name)?.into_inner();
    let ttl_minutes = BootstrapTtlMinutes::try_new(args.ttl_minutes)?;

    let (token, token_hash) = generate_invite_token();
    let invite_url = format_invite_url(args.public_base_url.as_deref(), &token)?;

    let mut tx = pool
        .begin()
        .await
        .context("failed starting bootstrap transaction")?;

    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI bootstrap admin', true)")
        .execute(&mut *tx)
        .await?;

    // Shared transaction advisory locks in canonical order: 7102 (admin set) -> 7103 (invite cap)
    // before touching context.users rows, matching Migration 12 admin RPCs and preventing deadlocks.
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(ADMIN_LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(INVITE_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let enabled_admins: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM context.users WHERE is_admin = TRUE AND enabled = TRUE",
    )
    .fetch_one(&mut *tx)
    .await?;

    let user_id: Uuid = if enabled_admins > 0 {
        if !args.force_invite {
            bail!(
                "bootstrap refused: {enabled_admins} enabled admin(s) already exist (use `users invite` or pass `--force-invite` for an unlinked admin)"
            );
        }
        let existing = sqlx::query(
            "SELECT
               u.id,
               u.is_admin,
               u.enabled,
               (SELECT COUNT(*)::bigint FROM mcp.user_identities ui WHERE ui.user_id = u.id) AS id_cnt
             FROM context.users u
             WHERE u.username = $1
             FOR UPDATE",
        )
        .bind(&username)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(existing) = existing else {
            bail!("--force-invite refused: admin user {username:?} does not exist");
        };
        let is_admin: bool = existing.get("is_admin");
        let enabled: bool = existing.get("enabled");
        let id_cnt: i64 = existing.get("id_cnt");
        if !is_admin || !enabled {
            bail!("--force-invite refused: user {username:?} is not an enabled admin");
        }
        if id_cnt > 0 {
            bail!(
                "--force-invite refused: admin {username:?} already has {id_cnt} linked identity(ies)"
            );
        }
        existing.get("id")
    } else {
        let already_exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM context.users WHERE username = $1)")
                .bind(&username)
                .fetch_one(&mut *tx)
                .await?;
        if already_exists {
            bail!(
                "bootstrap refused: user {username:?} already exists with 0 enabled admins (likely after upgrading from an earlier schema). Promote an existing user instead: `lifecontext users update {username} --admin true`"
            );
        }
        sqlx::query_scalar(
            "INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
             VALUES ($1, $2, $3, TRUE, TRUE)
             RETURNING id",
        )
        .bind(&username)
        .bind(&display_name)
        .bind(args.vault)
        .fetch_one(&mut *tx)
        .await
        .with_context(|| format!("failed creating bootstrap admin user {username:?}"))?
    };

    let validated_user_id = UserId::from_non_nil(user_id)?;

    let counts = sqlx::query(
        "SELECT
           COUNT(*) FILTER (WHERE user_id = $1)::bigint AS user_cnt,
           COUNT(*)::bigint AS global_cnt
         FROM mcp.user_invites
         WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    let user_cnt: i64 = counts.get("user_cnt");
    let global_cnt: i64 = counts.get("global_cnt");
    if user_cnt >= 5 || global_cnt >= 100 {
        bail!("active invite limit exceeded (user={user_cnt}/5, global={global_cnt}/100)");
    }

    let ttl_secs = ttl_minutes.as_secs_i32();

    let inv_row = sqlx::query(
        "INSERT INTO mcp.user_invites (token_hash, user_id, created_by, starter_circles, expires_at)
         VALUES ($1, $2, 'context', '{}'::text[], now() + make_interval(secs => $3))
         RETURNING id, expires_at",
    )
    .bind(token_hash.as_slice())
    .bind(user_id)
    .bind(ttl_secs)
    .fetch_one(&mut *tx)
    .await
    .context("failed inserting bootstrap invite")?;

    let invite_id: Uuid = inv_row.get("id");
    let expires_at: DateTime<Utc> = inv_row.get("expires_at");

    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, item_id, item_version, space,
           changed_by, actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'mcp.user_invites', 'INSERT', NULL, NULL, $1,
           $2, 'lifecontext-cli', 'CLI bootstrap invite',
           ARRAY['expires_at', 'invite_id', 'starter_circles', 'status', 'user_id'],
           NULL,
           jsonb_build_object(
             'user_id',         $5,
             'invite_id',       $3,
             'starter_circles', '[]'::jsonb,
             'expires_at',      $4,
             'status',          'pending'
           )
         )",
    )
    .bind(&username)
    .bind(&owner)
    .bind(invite_id)
    .bind(expires_at)
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .context("failed writing audit row for bootstrap invite")?;

    tx.commit().await.context("failed committing bootstrap")?;

    Ok(CreatedInvite {
        invite_id,
        user_id: validated_user_id,
        username,
        token,
        invite_url,
        starter_circles: Vec::new(),
        expires_at,
    })
}

pub async fn list_users(pool: &PgPool) -> Result<Vec<UserListItem>> {
    let _ = assert_owner_role(pool).await?;
    let rows = sqlx::query(
        "SELECT
           u.id,
           u.username,
           u.display_name,
           u.can_access_vault,
           u.is_admin,
           u.enabled,
           NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
           u.created_at,
           u.updated_at,
           (SELECT COUNT(*)::bigint FROM mcp.user_identities ui WHERE ui.user_id = u.id) AS identity_count,
           (
             SELECT COUNT(*)::bigint
             FROM mcp.user_invites inv
             WHERE inv.user_id = u.id
               AND inv.redeemed_at IS NULL
               AND inv.revoked_at IS NULL
               AND inv.expires_at > now()
           ) AS pending_invite_count
         FROM context.users u
         ORDER BY u.username ASC",
    )
    .fetch_all(pool)
    .await
    .context("failed listing context.users")?;

    rows.into_iter()
        .map(|r| {
            let raw_id: Uuid = r.get("id");
            let id = UserId::from_non_nil(raw_id)?;
            Ok(UserListItem {
                id,
                username: r.get("username"),
                display_name: r.get("display_name"),
                can_access_vault: r.get("can_access_vault"),
                is_admin: r.get("is_admin"),
                enabled: r.get("enabled"),
                tokens_valid_after: r.get("tokens_valid_after"),
                identity_count: r.get("identity_count"),
                pending_invite_count: r.get("pending_invite_count"),
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
        })
        .collect()
}

pub async fn add_user(pool: &PgPool, args: &UsersAddArgs) -> Result<()> {
    let owner = assert_owner_role(pool).await?;
    let username = Username::try_new(&args.username)?.into_inner();
    let display_name = DisplayName::try_new(&args.display_name)?.into_inner();

    let oidc_pair = match (args.oidc_issuer.as_deref(), args.oidc_sub.as_deref()) {
        (Some(iss), Some(sub)) => {
            let issuer = OidcIssuer::try_new(iss)?;
            let subject = OidcSubject::try_new(sub)?;
            Some((issuer.into_inner(), subject.into_inner()))
        }
        (None, None) => None,
        _ => bail!("--oidc-issuer and --oidc-sub must be provided together"),
    };

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users add', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(ADMIN_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.users (username, display_name, can_access_vault, is_admin, enabled)
         VALUES ($1, $2, $3, $4, TRUE)
         RETURNING id",
    )
    .bind(&username)
    .bind(&display_name)
    .bind(args.vault)
    .bind(args.admin)
    .fetch_one(&mut *tx)
    .await
    .with_context(|| format!("failed inserting user {username:?}"))?;

    if let Some((issuer, subject)) = oidc_pair {
        sqlx::query(
            "INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
             VALUES ($1, $2, $3, '')",
        )
        .bind(&issuer)
        .bind(&subject)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("failed linking OIDC identity for {username:?}"))?;

        sqlx::query(
            "INSERT INTO context.audit_log (
               table_name, action, item_id, item_version, space,
               changed_by, actor_app, change_reason, changed_fields, old_data, new_data
             )
             VALUES (
               'mcp.user_identities', 'INSERT', NULL, NULL, $1,
               $2, 'lifecontext-cli', 'CLI users add',
               ARRAY['issuer', 'subject'],
               NULL,
               jsonb_build_object('user_id', $5, 'issuer', $3, 'subject', $4)
             )",
        )
        .bind(&username)
        .bind(&owner)
        .bind(&issuer)
        .bind(&subject)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(())
}

pub async fn update_user(pool: &PgPool, args: &UsersUpdateArgs) -> Result<()> {
    let _ = assert_owner_role(pool).await?;
    let username = validate_username(&args.username)?;
    let new_username = args.rename.as_deref().map(validate_username).transpose()?;
    let display_name = args
        .display_name
        .as_deref()
        .map(validate_display_name)
        .transpose()?;

    if new_username.is_none()
        && display_name.is_none()
        && args.vault.is_none()
        && args.admin.is_none()
    {
        bail!("specify at least one of --rename, --display-name, --vault, or --admin");
    }

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users update', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(ADMIN_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let row = sqlx::query(
        "SELECT id, display_name, can_access_vault, is_admin, enabled
         FROM context.users
         WHERE username = $1
         FOR UPDATE",
    )
    .bind(&username)
    .fetch_optional(&mut *tx)
    .await?
    .with_context(|| format!("user {username:?} not found"))?;

    let user_id: Uuid = row.get("id");
    let old_display: String = row.get("display_name");
    let old_vault: bool = row.get("can_access_vault");
    let old_admin: bool = row.get("is_admin");
    let enabled: bool = row.get("enabled");

    let final_username = new_username.as_deref().unwrap_or(&username);
    let new_display = display_name.unwrap_or(old_display);
    let new_vault = args.vault.unwrap_or(old_vault);
    let new_admin = args.admin.unwrap_or(old_admin);

    if old_admin && enabled && !new_admin {
        let other_admins: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint
             FROM context.users
             WHERE is_admin = TRUE AND enabled = TRUE AND id <> $1",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        if other_admins == 0 {
            bail!(
                "cannot demote the last enabled admin ({username:?}); promote another admin first"
            );
        }
    }

    // Updating `username` fires `trg_users_after_rename_space_sync` to sync personal `context.items.space`.
    sqlx::query(
        "UPDATE context.users
         SET username = $2, display_name = $3, can_access_vault = $4, is_admin = $5
         WHERE id = $1",
    )
    .bind(user_id)
    .bind(final_username)
    .bind(&new_display)
    .bind(new_vault)
    .bind(new_admin)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub async fn disable_user(pool: &PgPool, raw_username: &str) -> Result<u64> {
    let owner = assert_owner_role(pool).await?;
    let username = validate_username(raw_username)?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users disable', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(ADMIN_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let row = sqlx::query(
        "SELECT id, is_admin, enabled
         FROM context.users
         WHERE username = $1
         FOR UPDATE",
    )
    .bind(&username)
    .fetch_optional(&mut *tx)
    .await?
    .with_context(|| format!("user {username:?} not found"))?;

    let user_id: Uuid = row.get("id");
    let is_admin: bool = row.get("is_admin");
    let enabled: bool = row.get("enabled");

    if is_admin && enabled {
        let other_admins: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint
             FROM context.users
             WHERE is_admin = TRUE AND enabled = TRUE AND id <> $1",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        if other_admins == 0 {
            bail!(
                "cannot disable the last enabled admin ({username:?}); promote another admin first"
            );
        }
    }

    sqlx::query(
        "UPDATE context.users
         SET enabled = FALSE,
             tokens_valid_after = CASE
               WHEN tokens_valid_after >= date_trunc('second', now())
               THEN GREATEST(date_trunc('second', tokens_valid_after) + interval '1 second', now())
               ELSE GREATEST(COALESCE(tokens_valid_after, '-infinity'::TIMESTAMPTZ), now())
             END
         WHERE id = $1",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;

    lock_active_refresh_families_in_tx(&mut tx, Some(user_id)).await?;

    let revoked_tokens = sqlx::query(
        "UPDATE mcp.refresh_tokens
         SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let revoked_invites = sqlx::query(
        "UPDATE mcp.user_invites
         SET revoked_at = now()
         WHERE user_id = $1 AND redeemed_at IS NULL AND revoked_at IS NULL
         RETURNING id, starter_circles, expires_at",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;

    for inv in revoked_invites {
        let inv_id: Uuid = inv.get("id");
        let starter_circles: Vec<String> = inv.get("starter_circles");
        let expires_at: DateTime<Utc> = inv.get("expires_at");
        sqlx::query(
            "INSERT INTO context.audit_log (
               table_name, action, item_id, item_version, space,
               changed_by, actor_app, change_reason, changed_fields, old_data, new_data
             )
             VALUES (
               'mcp.user_invites', 'UPDATE', NULL, NULL, $1,
               $2, 'lifecontext-cli', 'Revoked when user disabled',
               ARRAY['status'],
               jsonb_build_object('user_id', $6, 'invite_id', $3, 'status', 'pending'),
               jsonb_build_object(
                 'user_id',         $6,
                 'invite_id',       $3,
                 'starter_circles', to_jsonb($4::text[]),
                 'expires_at',      $5,
                 'status',          'revoked'
               )
             )",
        )
        .bind(&username)
        .bind(&owner)
        .bind(inv_id)
        .bind(&starter_circles)
        .bind(expires_at)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(revoked_tokens)
}

pub async fn enable_user(pool: &PgPool, raw_username: &str) -> Result<()> {
    let _ = assert_owner_role(pool).await?;
    let username = validate_username(raw_username)?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users enable', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(ADMIN_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let res = sqlx::query("UPDATE context.users SET enabled = TRUE WHERE username = $1")
        .bind(&username)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() == 0 {
        bail!("user {username:?} not found");
    }
    tx.commit().await?;
    Ok(())
}

/// Bump `tokens_valid_after` (whole-second precision) and revoke active `mcp.refresh_tokens`
/// for either one user or all users (requires owner role `context` or `postgres`).
pub async fn revoke_user_sessions(
    pool: &PgPool,
    username: Option<&str>,
) -> Result<RevokeSessionsOutcome> {
    let _ = assert_owner_role(pool).await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI revoke sessions', true)")
        .execute(&mut *tx)
        .await?;

    let outcome = if let Some(raw) = username {
        let user = validate_username(raw)?;
        let user_id: Option<Uuid> = sqlx::query_scalar(
            "UPDATE context.users
             SET tokens_valid_after = CASE
               WHEN tokens_valid_after >= date_trunc('second', now())
               THEN GREATEST(date_trunc('second', tokens_valid_after) + interval '1 second', now())
               ELSE GREATEST(COALESCE(tokens_valid_after, '-infinity'::TIMESTAMPTZ), now())
             END
             WHERE username = $1
             RETURNING id",
        )
        .bind(&user)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(user_id) = user_id else {
            bail!("user {user:?} not found");
        };
        lock_active_refresh_families_in_tx(&mut tx, Some(user_id)).await?;
        let revoked = sqlx::query(
            "UPDATE mcp.refresh_tokens
             SET revoked_at = now()
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        RevokeSessionsOutcome {
            users_updated: 1,
            refresh_tokens_revoked: revoked,
        }
    } else {
        let updated = sqlx::query(
            "UPDATE context.users
             SET tokens_valid_after = CASE
               WHEN tokens_valid_after >= date_trunc('second', now())
               THEN GREATEST(date_trunc('second', tokens_valid_after) + interval '1 second', now())
               ELSE GREATEST(COALESCE(tokens_valid_after, '-infinity'::TIMESTAMPTZ), now())
             END",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        lock_active_refresh_families_in_tx(&mut tx, None).await?;
        let revoked = sqlx::query(
            "UPDATE mcp.refresh_tokens
             SET revoked_at = now()
             WHERE revoked_at IS NULL",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        RevokeSessionsOutcome {
            users_updated: updated,
            refresh_tokens_revoked: revoked,
        }
    };

    tx.commit().await?;
    Ok(outcome)
}

pub async fn create_user_invite(pool: &PgPool, args: &UsersInviteArgs) -> Result<CreatedInvite> {
    let owner = assert_owner_role(pool).await?;
    let username = Username::try_new(&args.username)?.into_inner();
    let ttl_hours = InviteTtlHours::try_new(args.ttl_hours)?;

    let mut circle_set = BTreeSet::new();
    for raw in &args.circles {
        if raw.trim().is_empty() {
            continue;
        }
        circle_set.insert(CircleName::try_new(raw)?.into_inner());
    }
    let circles: Vec<String> = circle_set.into_iter().collect();

    let (token, token_hash) = generate_invite_token();
    let invite_url = format_invite_url(args.public_base_url.as_deref(), &token)?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users invite', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(INVITE_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let user_row =
        sqlx::query("SELECT id, enabled FROM context.users WHERE username = $1 FOR SHARE")
            .bind(&username)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(user_row) = user_row else {
        bail!("user {username:?} not found");
    };
    let user_id: Uuid = user_row.get("id");
    let enabled: bool = user_row.get("enabled");
    if !enabled {
        bail!("cannot create invite for disabled user {username:?}");
    }
    let validated_user_id = UserId::from_non_nil(user_id)?;

    let counts = sqlx::query(
        "SELECT
           COUNT(*) FILTER (WHERE user_id = $1)::bigint AS user_cnt,
           COUNT(*)::bigint AS global_cnt
         FROM mcp.user_invites
         WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    let user_cnt: i64 = counts.get("user_cnt");
    let global_cnt: i64 = counts.get("global_cnt");
    if user_cnt >= 5 || global_cnt >= 100 {
        bail!("active invite limit exceeded (user={user_cnt}/5, global={global_cnt}/100)");
    }

    for circle in &circles {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM context.circles WHERE name = $1 AND archived_at IS NULL
             )",
        )
        .bind(circle)
        .fetch_one(&mut *tx)
        .await?;
        if !active {
            bail!("starter circle {circle:?} does not exist or is archived");
        }
    }

    let ttl_secs = ttl_hours.as_secs_i32();

    let inv_row = sqlx::query(
        "INSERT INTO mcp.user_invites (token_hash, user_id, created_by, starter_circles, expires_at)
         VALUES ($1, $2, 'context', $3, now() + make_interval(secs => $4))
         RETURNING id, expires_at",
    )
    .bind(token_hash.as_slice())
    .bind(user_id)
    .bind(&circles)
    .bind(ttl_secs)
    .fetch_one(&mut *tx)
    .await
    .context("failed inserting invite")?;

    let invite_id: Uuid = inv_row.get("id");
    let expires_at: DateTime<Utc> = inv_row.get("expires_at");

    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, item_id, item_version, space,
           changed_by, actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'mcp.user_invites', 'INSERT', NULL, NULL, $1,
           $2, 'lifecontext-cli', 'CLI users invite',
           ARRAY['expires_at', 'invite_id', 'starter_circles', 'status', 'user_id'],
           NULL,
           jsonb_build_object(
             'user_id',         $6,
             'invite_id',       $3,
             'starter_circles', to_jsonb($4::text[]),
             'expires_at',      $5,
             'status',          'pending'
           )
         )",
    )
    .bind(&username)
    .bind(&owner)
    .bind(invite_id)
    .bind(&circles)
    .bind(expires_at)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(CreatedInvite {
        invite_id,
        user_id: validated_user_id,
        username,
        token,
        invite_url,
        starter_circles: circles,
        expires_at,
    })
}

pub async fn run_bootstrap_cmd(args: BootstrapArgs, fallback_url: Option<&str>) -> Result<()> {
    let url = resolve_owner_database_url(args.database_url.as_deref().or(fallback_url))?;
    let pool = connect(&url).await?;
    let res = bootstrap_admin(&pool, &args).await;
    pool.close().await;
    let inv = res?;
    println!("Bootstrap admin user: {}", inv.username);
    println!("User ID:              {}", inv.user_id);
    println!("Invite ID:            {}", inv.invite_id);
    println!("Expires at:           {}", inv.expires_at.to_rfc3339());
    println!("One-time invite URL:  {}", inv.invite_url);
    Ok(())
}

pub async fn run_users_cmd(args: UsersArgs, fallback_url: Option<&str>) -> Result<()> {
    let url = resolve_owner_database_url(args.database_url.as_deref().or(fallback_url))?;
    let pool = connect(&url).await?;
    let res = match args.command {
        UsersCommand::List(list_args) => {
            let users = list_users(&pool).await?;
            if list_args.json {
                println!("{}", serde_json::to_string_pretty(&users)?);
            } else if users.is_empty() {
                println!("No users registered yet. Run `lifecontext bootstrap --username <name>`.");
            } else {
                println!(
                    "{:<36} {:<20} {:<18} {:<6} {:<6} {:<8} {:<4} {:<4}",
                    "ID", "USERNAME", "DISPLAY_NAME", "VAULT", "ADMIN", "ENABLED", "IDS", "INV"
                );
                for u in users {
                    println!(
                        "{:<36} {:<20} {:<18} {:<6} {:<6} {:<8} {:<4} {:<4}",
                        u.id,
                        u.username,
                        u.display_name,
                        u.can_access_vault,
                        u.is_admin,
                        u.enabled,
                        u.identity_count,
                        u.pending_invite_count
                    );
                }
            }
            Ok(())
        }
        UsersCommand::Add(add_args) => {
            let username = add_args.username.clone();
            add_user(&pool, &add_args).await?;
            println!("Created user {username}.");
            Ok(())
        }
        UsersCommand::Update(upd_args) => {
            let username = upd_args.username.clone();
            let renamed = upd_args.rename.clone();
            update_user(&pool, &upd_args).await?;
            if let Some(new_name) = renamed {
                println!("Updated user {username} (renamed to {new_name}).");
            } else {
                println!("Updated user {username}.");
            }
            Ok(())
        }
        UsersCommand::Disable(user_arg) => {
            let revoked = disable_user(&pool, &user_arg.username).await?;
            println!(
                "Disabled user {} (revoked {revoked} active refresh token(s)).",
                user_arg.username
            );
            Ok(())
        }
        UsersCommand::Enable(user_arg) => {
            enable_user(&pool, &user_arg.username).await?;
            println!("Enabled user {}.", user_arg.username);
            Ok(())
        }
        UsersCommand::RevokeSessions(rev_args) => {
            let target = if rev_args.all {
                None
            } else {
                rev_args.username.as_deref()
            };
            let outcome = revoke_user_sessions(&pool, target).await?;
            println!(
                "Invalidated sessions for {} user(s) and revoked {} active refresh token(s).",
                outcome.users_updated, outcome.refresh_tokens_revoked
            );
            Ok(())
        }
        UsersCommand::Invite(inv_args) => {
            let inv = create_user_invite(&pool, &inv_args).await?;
            println!("Invite for user:      {}", inv.username);
            println!("User ID:              {}", inv.user_id);
            println!("Invite ID:            {}", inv.invite_id);
            if !inv.starter_circles.is_empty() {
                println!("Starter circles:      {}", inv.starter_circles.join(", "));
            }
            println!("Expires at:           {}", inv.expires_at.to_rfc3339());
            println!("One-time invite URL:  {}", inv.invite_url);
            Ok(())
        }
    };
    pool.close().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case::no_query(
        "postgresql://user:pass@db.example:5432/context",
        "postgresql://user:pass@db.example:5432/context"
    )]
    #[case::only_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslrootcert=system",
        "postgresql://user:pass@db.example:5432/context"
    )]
    #[case::strips_trailing_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=system",
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full"
    )]
    #[case::strips_leading_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslrootcert=system&connect_timeout=10",
        "postgresql://user:pass@db.example:5432/context?connect_timeout=10"
    )]
    #[case::preserves_custom_sslrootcert_path(
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem",
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem"
    )]
    #[case::drops_empty_query_segments(
        "postgresql://user:pass@db.example:5432/context?&&sslrootcert=system&&sslmode=require&",
        "postgresql://user:pass@db.example:5432/context?sslmode=require"
    )]
    #[case::unix_socket_peer_dsn(
        "postgresql://context@/context?host=/run/postgresql",
        "postgresql:///context?user=context&host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_strips_sslrootcert(
        "postgres://lifecontext_mcp@/context?host=/run/postgresql&sslrootcert=system",
        "postgres:///context?user=lifecontext_mcp&host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_encoded_host(
        "postgresql://alice@/context?host=%2Frun%2Fpostgresql",
        "postgresql:///context?user=alice&host=%2Frun%2Fpostgresql"
    )]
    #[case::non_socket_empty_host_untouched(
        "postgresql://context@/context",
        "postgresql://context@/context"
    )]
    fn normalize_database_url_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(normalize_database_url(raw), expected);
    }

    #[test]
    fn validate_display_name_rejects_control_chars() -> Result<()> {
        assert_eq!(validate_display_name("  Alice Smith  ")?, "Alice Smith");
        assert!(validate_display_name("Alice\nBob").is_err());
        assert!(validate_display_name("Alice\0").is_err());
        assert!(validate_display_name("Alice\x1b[31m").is_err());
        Ok(())
    }

    #[rstest]
    #[case::valid("alice", true)]
    #[case::valid_digits("kid_1", true)]
    #[case::rejects_postgres("postgres", false)]
    #[case::rejects_context("context", false)]
    #[case::rejects_mcp("lifecontext_mcp", false)]
    #[case::rejects_user("lifecontext_user", false)]
    #[case::rejects_vault("lifecontext_vault", false)]
    #[case::rejects_app("lifecontext_app", false)]
    #[case::rejects_public("public", false)]
    #[case::rejects_space("space_family", false)]
    #[case::rejects_pg("pg_stat", false)]
    #[case::rejects_uppercase("Alice", false)]
    fn validate_username_cases(#[case] raw: &str, #[case] valid: bool) {
        assert_eq!(validate_username(raw).is_ok(), valid);
    }

    #[test]
    fn roles_sql_is_embedded_and_non_empty() {
        assert!(!ROLES_SQL.trim().is_empty());
        assert!(ROLES_SQL.contains("lifecontext_mcp"));
        assert!(ROLES_SQL.contains("lifecontext_user"));
        assert!(ROLES_SQL.contains("lifecontext_vault"));
    }

    #[test]
    fn migrator_has_exact_one_to_one_up_and_down_pairs() {
        let up: Vec<(i64, &str)> = up_migrations()
            .map(|m| (m.version, m.description.as_ref()))
            .collect();
        let down: Vec<(i64, &str)> = MIGRATOR
            .iter()
            .filter(|m| m.migration_type.is_down_migration())
            .map(|m| (m.version, m.description.as_ref()))
            .collect();
        assert_eq!(up.len(), 13, "expected 13 forward migrations");
        assert_eq!(down.len(), 13, "expected 13 paired down migrations");
        assert_eq!(
            up, down,
            "every .up.sql migration must have a matching .down.sql with identical version and description"
        );
        assert_eq!(
            MIGRATOR.iter().count(),
            up.len() + down.len(),
            "no unpaired simple .sql migrations allowed"
        );
    }

    #[test]
    fn plan_revert_calculates_target_and_validates_inputs() -> Result<()> {
        let applied = vec![101, 102, 103];

        // Default steps = 1
        assert_eq!(plan_revert(&applied, None, None)?, (102, vec![103]));
        // Explicit steps = 2
        assert_eq!(plan_revert(&applied, Some(2), None)?, (101, vec![103, 102]));
        // Steps >= len reverts all (target = 0)
        assert_eq!(
            plan_revert(&applied, Some(3), None)?,
            (0, vec![103, 102, 101])
        );
        assert_eq!(
            plan_revert(&applied, Some(99), None)?,
            (0, vec![103, 102, 101])
        );
        // Explicit --to
        assert_eq!(
            plan_revert(&applied, None, Some(101))?,
            (101, vec![103, 102])
        );
        assert_eq!(plan_revert(&applied, None, Some(103))?, (103, Vec::new()));
        assert_eq!(
            plan_revert(&applied, None, Some(0))?,
            (0, vec![103, 102, 101])
        );
        // Empty applied list
        assert_eq!(plan_revert(&[], None, None)?, (0, Vec::new()));

        // Reject invalid inputs
        assert!(plan_revert(&applied, Some(0), None).is_err());
        assert!(plan_revert(&applied, None, Some(-1)).is_err());
        assert!(plan_revert(&applied, None, Some(999)).is_err());
        assert!(plan_revert(&applied, Some(1), Some(101)).is_err());
        Ok(())
    }
}
