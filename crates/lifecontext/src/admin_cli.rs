use std::collections::{BTreeSet, HashMap};
use std::fs;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use clap::{Args, Subcommand, ValueEnum};
use lifecontext_core::config::parse_32_byte_key;
use lifecontext_core::{
    CircleName, DisplayName, InviteTtlHours, OidcIssuer, OidcSubject, UserId, Username,
};
use lifecontext_sources::{
    CredentialKeyVersion, SourceCipher, SourceConfig, SourceKind, SourceRecord,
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

const INVITE_LOCK_KEY: i64 = 7103;
const USERS_LOCK_KEY: i64 = 7104;

#[derive(Debug, Clone, Args)]
pub struct DatabaseUrlArg {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct SearchLanguagesArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
    /// Replace the search languages with this comma-separated list of PostgreSQL text search
    /// configurations and reindex every item (pass an empty value for unstemmed matching only)
    #[arg(long, value_delimiter = ',')]
    pub set: Option<Vec<String>>,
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
pub struct UsersArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, global = true, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,

    #[command(subcommand)]
    pub command: UsersCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum UsersCommand {
    /// List all SQL user accounts with identity, session, invite, and merge status
    List(UsersListArgs),
    /// Create a new SQL user account (optionally binding an OIDC identity directly)
    Add(UsersAddArgs),
    /// Update display_name or username (--rename)
    Update(UsersUpdateArgs),
    /// Disable a user account and revoke all active sessions and pending invites
    Disable(UsersUserArg),
    /// Re-enable a disabled user account (rejects retired merged source accounts)
    Enable(UsersUserArg),
    /// Advance tokens_valid_after and revoke active browser sessions for a user or all users
    RevokeSessions(UsersRevokeSessionsArgs),
    /// Create a single-use /invite/<token> onboarding link for an existing enabled user
    Invite(UsersInviteArgs),
    /// List linked OIDC identities for a user
    Identities(UsersIdentitiesArgs),
    /// Link an OIDC (issuer, subject) identity to an enabled user
    Link(UsersLinkArgs),
    /// Unlink an OIDC (issuer, subject) identity from a user
    Unlink(UsersUnlinkArgs),
    /// Atomically merge a source user account into a destination user account
    Merge(UsersMergeArgs),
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
    /// Optional OIDC issuer URL for direct identity binding (must be paired with --oidc-sub)
    #[arg(long, requires = "oidc_sub")]
    pub oidc_issuer: Option<String>,
    /// Optional OIDC subject identifier for direct identity binding (must be paired with --oidc-issuer)
    #[arg(long, requires = "oidc_issuer")]
    pub oidc_sub: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct UsersUpdateArgs {
    /// Target username slug or UUID
    pub user: String,
    /// Rename this user to a new unique lowercase username slug (syncs personal space)
    #[arg(long)]
    pub rename: Option<String>,
    /// New human-friendly display name (<= 120 chars)
    #[arg(long)]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct UsersUserArg {
    /// Target username slug or UUID
    pub user: String,
}

#[derive(Debug, Clone, Args)]
#[group(required = true, multiple = false)]
pub struct UsersRevokeSessionsArgs {
    /// Target username slug or UUID
    pub user: Option<String>,
    /// Revoke all sessions across every user
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersInviteArgs {
    /// Target enabled username slug or UUID
    pub user: String,
    /// Optional allowed OIDC issuer URL that must redeem this invite
    #[arg(long)]
    pub provider: Option<String>,
    /// Optional expected verified email address required on redemption
    #[arg(long)]
    pub email: Option<String>,
    /// Optional starter circle(s) to join on redemption (repeatable)
    #[arg(long = "circle")]
    pub circles: Vec<String>,
    /// Invite lifetime in hours (1..=168, default: 72)
    #[arg(long, default_value_t = 72)]
    pub ttl_hours: u32,
    /// Optional public base URL (e.g. `https://ctx.example.com`) to print full invite URL
    #[arg(long)]
    pub public_base_url: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct UsersIdentitiesArgs {
    /// Target username slug or UUID
    pub user: String,
    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersLinkArgs {
    /// Target enabled username slug or UUID
    pub user: String,
    /// OIDC issuer URL
    #[arg(long)]
    pub issuer: String,
    /// OIDC subject identifier
    #[arg(long)]
    pub sub: String,
    /// Optional email address associated with this identity
    #[arg(long, default_value = "")]
    pub email: String,
    /// Mark the supplied email address as verified by the IdP
    #[arg(long)]
    pub email_verified: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersUnlinkArgs {
    /// Target username slug or UUID
    pub user: String,
    /// OIDC issuer URL
    #[arg(long)]
    pub issuer: String,
    /// OIDC subject identifier
    #[arg(long)]
    pub sub: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MergePersonalItemsPolicy {
    Move,
    Archive,
}

#[derive(Debug, Clone, Args)]
pub struct UsersMergeArgs {
    /// Source user (username or UUID) to retire into `--into`
    #[arg(long)]
    pub from: String,
    /// Destination enabled user (username or UUID) receiving merged data and identities
    #[arg(long)]
    pub into: String,
    /// How to handle source user's personal-space items (`move` or `archive`)
    #[arg(long, value_enum, default_value_t = MergePersonalItemsPolicy::Move)]
    pub personal_items: MergePersonalItemsPolicy,
    /// Preflight and print planned changes without modifying the database
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OwnershipArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, global = true, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,

    #[command(subcommand)]
    pub command: OwnershipCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum OwnershipCommand {
    /// List active circles and items with zero reachable enabled owners
    Orphans(OwnershipOrphansArgs),
    /// Inspect personal items, owned circles, owned shared items, and identities for a user
    Inspect(OwnershipInspectArgs),
    /// Atomically add or promote a target user to circle owner
    TransferCircle(OwnershipTransferCircleArgs),
    /// Atomically add or promote a target user to item owner
    TransferItem(OwnershipTransferItemArgs),
}

#[derive(Debug, Clone, Args)]
pub struct OwnershipOrphansArgs {
    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OwnershipInspectArgs {
    /// Target username slug or UUID
    pub user: String,
    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OwnershipTransferCircleArgs {
    /// Active circle name
    pub circle: String,
    /// Destination enabled username slug or UUID
    #[arg(long)]
    pub to: String,
    /// Print planned change without modifying the database
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OwnershipTransferItemArgs {
    /// Active item UUID
    pub item_id: Uuid,
    /// Destination enabled username slug or UUID
    #[arg(long)]
    pub to: String,
    /// Print planned change without modifying the database
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserListItem {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub enabled: bool,
    pub merged_into_user_id: Option<UserId>,
    pub tokens_valid_after: Option<DateTime<Utc>>,
    pub identity_count: i64,
    pub active_session_count: i64,
    pub pending_invite_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserIdentityListItem {
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub tokens_valid_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct CreatedInvite {
    pub invite_id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub token: String,
    pub invite_url: String,
    pub allowed_issuer: Option<String>,
    pub expected_email: Option<String>,
    pub starter_circles: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeSessionsOutcome {
    pub users_updated: u64,
    pub web_sessions_revoked: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleUpgrade {
    pub target: String,
    pub previous_role: Option<String>,
    pub new_role: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MergeReport {
    pub dry_run: bool,
    pub from_user_id: UserId,
    pub from_username: String,
    pub into_user_id: UserId,
    pub into_username: String,
    pub personal_items_policy: MergePersonalItemsPolicy,
    pub personal_items_affected: usize,
    pub circle_memberships_reconciled: usize,
    pub item_memberships_reconciled: usize,
    pub circle_role_upgrades: Vec<RoleUpgrade>,
    pub item_role_upgrades: Vec<RoleUpgrade>,
    pub sources_reassigned: usize,
    pub sources_verified_decryptable: usize,
    pub identities_reparented: usize,
    pub web_sessions_revoked: u64,
    pub invites_revoked: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanCircleEntry {
    pub circle: String,
    pub total_owners: i64,
    pub reachable_owners: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanItemEntry {
    pub item_id: Uuid,
    pub space: String,
    pub title: String,
    pub total_owners: i64,
    pub reachable_owners: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphansReport {
    pub circles: Vec<OrphanCircleEntry>,
    pub items: Vec<OrphanItemEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectItemSummary {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub archived: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnershipInspectReport {
    pub user_id: UserId,
    pub username: String,
    pub enabled: bool,
    pub merged_into_user_id: Option<UserId>,
    pub identities: Vec<UserIdentityListItem>,
    pub personal_items: Vec<InspectItemSummary>,
    pub owned_circles: Vec<String>,
    pub owned_shared_items: Vec<InspectItemSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferOutcome {
    pub dry_run: bool,
    pub resource_kind: &'static str,
    pub resource_id: String,
    pub target_user_id: UserId,
    pub target_username: String,
    pub previous_role: Option<String>,
    pub new_role: &'static str,
}

#[derive(Debug, Clone)]
struct ResolvedUser {
    id: UserId,
    username: String,
    display_name: String,
    enabled: bool,
    merged_into_user_id: Option<UserId>,
}

/// Normalize a PostgreSQL DSN so the same connection string works in both `libpq`/`psql` and
/// `sqlx`:
/// 1. Strips `sslrootcert=system` (used by `libpq`, rejected by `sqlx` + `rustls-webpki`).
/// 2. Rewrites Unix-socket peer URLs of the form `postgres(ql)://<user>[:<pass>]@/<db>?...host=/...`
///    into `postgres(ql):///<db>?user=<user>&...` because `url::Url` rejects userinfo with an empty host.
pub fn normalize_database_url(raw: &str) -> String {
    lifecontext_core::config::normalize_database_url(raw)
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

fn role_rank(role: &str) -> u8 {
    match role {
        "owner" => 3,
        "write" => 2,
        "read" => 1,
        _ => 0,
    }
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

fn load_optional_sources_cipher_from_env() -> Result<Option<SourceCipher>> {
    if let Ok(path) = std::env::var("LIFECONTEXT_SOURCES_KEY_FILE")
        && !path.trim().is_empty()
    {
        let raw = fs::read_to_string(path.trim()).with_context(|| {
            format!(
                "failed reading LIFECONTEXT_SOURCES_KEY_FILE at {}",
                path.trim()
            )
        })?;
        let key = parse_32_byte_key(&raw)?;
        return Ok(Some(SourceCipher::new(&key)?));
    }
    if let Ok(raw) = std::env::var("LIFECONTEXT_SOURCES_KEY")
        && !raw.trim().is_empty()
    {
        let key = parse_32_byte_key(&raw)?;
        return Ok(Some(SourceCipher::new(&key)?));
    }
    Ok(None)
}

async fn resolve_user_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    raw: &str,
    for_update: bool,
) -> Result<ResolvedUser> {
    let trimmed = raw.trim();
    let row = if let Ok(uid) = UserId::parse(trimmed) {
        if for_update {
            sqlx::query(
                "SELECT id, username, display_name, enabled, merged_into_user_id
                 FROM context.users
                 WHERE id = $1
                 FOR UPDATE",
            )
            .bind(uid.as_uuid())
            .fetch_optional(&mut **tx)
            .await?
        } else {
            sqlx::query(
                "SELECT id, username, display_name, enabled, merged_into_user_id
                 FROM context.users
                 WHERE id = $1",
            )
            .bind(uid.as_uuid())
            .fetch_optional(&mut **tx)
            .await?
        }
    } else {
        let uname = validate_username(trimmed)?;
        if for_update {
            sqlx::query(
                "SELECT id, username, display_name, enabled, merged_into_user_id
                 FROM context.users
                 WHERE username = $1
                 FOR UPDATE",
            )
            .bind(&uname)
            .fetch_optional(&mut **tx)
            .await?
        } else {
            sqlx::query(
                "SELECT id, username, display_name, enabled, merged_into_user_id
                 FROM context.users
                 WHERE username = $1",
            )
            .bind(&uname)
            .fetch_optional(&mut **tx)
            .await?
        }
    };

    let Some(row) = row else {
        bail!("user {trimmed:?} not found");
    };
    let id = UserId::from_non_nil(row.get::<Uuid, _>("id"))?;
    let merged_into_user_id = row
        .get::<Option<Uuid>, _>("merged_into_user_id")
        .map(UserId::from_non_nil)
        .transpose()?;
    Ok(ResolvedUser {
        id,
        username: row.get("username"),
        display_name: row.get("display_name"),
        enabled: row.get("enabled"),
        merged_into_user_id,
    })
}

async fn resolve_user_pool(pool: &PgPool, raw: &str) -> Result<ResolvedUser> {
    let trimmed = raw.trim();
    let row = if let Ok(uid) = UserId::parse(trimmed) {
        sqlx::query(
            "SELECT id, username, display_name, enabled, merged_into_user_id
             FROM context.users
             WHERE id = $1",
        )
        .bind(uid.as_uuid())
        .fetch_optional(pool)
        .await?
    } else {
        let uname = validate_username(trimmed)?;
        sqlx::query(
            "SELECT id, username, display_name, enabled, merged_into_user_id
             FROM context.users
             WHERE username = $1",
        )
        .bind(&uname)
        .fetch_optional(pool)
        .await?
    };

    let Some(row) = row else {
        bail!("user {trimmed:?} not found");
    };
    let id = UserId::from_non_nil(row.get::<Uuid, _>("id"))?;
    let merged_into_user_id = row
        .get::<Option<Uuid>, _>("merged_into_user_id")
        .map(UserId::from_non_nil)
        .transpose()?;
    Ok(ResolvedUser {
        id,
        username: row.get("username"),
        display_name: row.get("display_name"),
        enabled: row.get("enabled"),
        merged_into_user_id,
    })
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

/// Show the deployment's search languages, or with `--set` replace them and reindex every item.
pub async fn cmd_search_languages(pool: &PgPool, args: &SearchLanguagesArgs) -> Result<()> {
    if let Some(set) = &args.set {
        let names: Vec<String> = set
            .iter()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect();
        let items: i64 = sqlx::query_scalar(
            "SELECT context.search_set_languages($1::text[]::regconfig[])",
        )
        .bind(&names)
        .fetch_one(pool)
        .await
        .context(
            "failed to set search languages (each must be an existing text search configuration)",
        )?;
        sqlx::query("ANALYZE context.search_vocab")
            .execute(pool)
            .await
            .context("failed to analyze context.search_vocab")?;
        println!("Reindexed {items} items.");
    }

    let current: Vec<String> = sqlx::query_scalar(
        "SELECT u.cfg::text
         FROM context.search_settings s
         CROSS JOIN LATERAL unnest(s.languages) WITH ORDINALITY AS u(cfg, ord)
         ORDER BY u.ord",
    )
    .fetch_all(pool)
    .await
    .context("failed to read context.search_settings")?;
    if current.is_empty() {
        println!("Search languages: (none, unstemmed matching only)");
    } else {
        println!("Search languages: {}", current.join(", "));
    }

    if args.set.is_none() {
        let available: Vec<String> = sqlx::query_scalar(
            "SELECT c.oid::regconfig::text
             FROM pg_catalog.pg_ts_config c
             WHERE c.cfgname <> 'simple'
             ORDER BY 1",
        )
        .fetch_all(pool)
        .await
        .context("failed to list text search configurations")?;
        println!(
            "Available text search configurations: {}",
            available.join(", ")
        );
    }
    Ok(())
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

pub async fn list_users(pool: &PgPool) -> Result<Vec<UserListItem>> {
    let _ = assert_owner_role(pool).await?;
    let rows = sqlx::query(
        "SELECT
           u.id,
           u.username,
           u.display_name,
           u.enabled,
           u.merged_into_user_id,
           NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
           u.created_at,
           u.updated_at,
           (SELECT COUNT(*)::bigint FROM mcp.user_identities ui WHERE ui.user_id = u.id) AS identity_count,
           (
             SELECT COUNT(*)::bigint
             FROM mcp.web_sessions ws
             WHERE ws.user_id = u.id
               AND ws.revoked_at IS NULL
               AND ws.idle_expires_at > now()
               AND ws.absolute_expires_at > now()
           ) AS active_session_count,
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
            let id = UserId::from_non_nil(r.get::<Uuid, _>("id"))?;
            let merged_into_user_id = r
                .get::<Option<Uuid>, _>("merged_into_user_id")
                .map(UserId::from_non_nil)
                .transpose()?;
            Ok(UserListItem {
                id,
                username: r.get("username"),
                display_name: r.get("display_name"),
                enabled: r.get("enabled"),
                merged_into_user_id,
                tokens_valid_after: r.get("tokens_valid_after"),
                identity_count: r.get("identity_count"),
                active_session_count: r.get("active_session_count"),
                pending_invite_count: r.get("pending_invite_count"),
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
        })
        .collect()
}

pub async fn add_user(pool: &PgPool, args: &UsersAddArgs) -> Result<UserId> {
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
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.users (username, display_name, enabled)
         VALUES ($1, $2, TRUE)
         RETURNING id",
    )
    .bind(&username)
    .bind(&display_name)
    .fetch_one(&mut *tx)
    .await
    .with_context(|| format!("failed inserting user {username:?}"))?;

    if let Some((issuer, subject)) = oidc_pair {
        sqlx::query(
            "INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
             VALUES ($1, $2, $3, '', FALSE)",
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
    Ok(UserId::from_non_nil(user_id)?)
}

pub async fn update_user(pool: &PgPool, args: &UsersUpdateArgs) -> Result<()> {
    let _ = assert_owner_role(pool).await?;
    let new_username = args.rename.as_deref().map(validate_username).transpose()?;
    let display_name = args
        .display_name
        .as_deref()
        .map(validate_display_name)
        .transpose()?;

    if new_username.is_none() && display_name.is_none() {
        bail!("specify at least one of --rename or --display-name");
    }

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users update', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user_in_tx(&mut tx, &args.user, true).await?;
    if let Some(merged_into) = target.merged_into_user_id {
        bail!(
            "cannot update retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    let final_username = new_username.as_deref().unwrap_or(&target.username);
    let new_display = display_name.unwrap_or(target.display_name);

    // Updating `username` fires `trg_users_after_rename_space_sync` to sync personal `context.items.space`.
    sqlx::query(
        "UPDATE context.users
         SET username = $2, display_name = $3
         WHERE id = $1",
    )
    .bind(target.id.as_uuid())
    .bind(final_username)
    .bind(&new_display)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub async fn disable_user(pool: &PgPool, raw_user: &str) -> Result<u64> {
    let owner = assert_owner_role(pool).await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users disable', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user_in_tx(&mut tx, raw_user, true).await?;

    sqlx::query(
        "UPDATE context.users
         SET enabled = FALSE,
             tokens_valid_after = GREATEST(
               date_trunc('second', now()) + interval '1 second',
               CASE
                 WHEN tokens_valid_after = '-infinity'::TIMESTAMPTZ THEN '-infinity'::TIMESTAMPTZ
                 ELSE date_trunc('second', tokens_valid_after) + interval '1 second'
               END
             )
         WHERE id = $1",
    )
    .bind(target.id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let revoked_sessions: i64 = sqlx::query_scalar(
        "WITH revoked AS (
           UPDATE mcp.web_sessions
           SET revoked_at = now()
           WHERE user_id = $1 AND revoked_at IS NULL
           RETURNING (idle_expires_at > now() AND absolute_expires_at > now()) AS was_active
         )
         SELECT COUNT(*) FILTER (WHERE was_active)::bigint FROM revoked",
    )
    .bind(target.id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    let revoked_sessions = revoked_sessions.max(0) as u64;

    let revoked_invites = sqlx::query(
        "UPDATE mcp.user_invites
         SET revoked_at = now()
         WHERE user_id = $1 AND redeemed_at IS NULL AND revoked_at IS NULL
         RETURNING id, starter_circles, expires_at",
    )
    .bind(target.id.as_uuid())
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
        .bind(&target.username)
        .bind(&owner)
        .bind(inv_id)
        .bind(&starter_circles)
        .bind(expires_at)
        .bind(target.id.as_uuid())
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(revoked_sessions)
}

pub async fn enable_user(pool: &PgPool, raw_user: &str) -> Result<()> {
    let _ = assert_owner_role(pool).await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users enable', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user_in_tx(&mut tx, raw_user, true).await?;
    if let Some(merged_into) = target.merged_into_user_id {
        bail!(
            "cannot re-enable retired user {:?}: account was merged into {merged_into}",
            target.username
        );
    }

    sqlx::query("UPDATE context.users SET enabled = TRUE WHERE id = $1")
        .bind(target.id.as_uuid())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Advance `tokens_valid_after` (whole-second precision) and revoke active `mcp.web_sessions`
/// for either one user or all users (requires owner role `context` or `postgres`).
pub async fn revoke_user_sessions(
    pool: &PgPool,
    target_user: Option<&str>,
) -> Result<RevokeSessionsOutcome> {
    let _ = assert_owner_role(pool).await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI revoke sessions', true)")
        .execute(&mut *tx)
        .await?;

    let outcome = if let Some(raw) = target_user {
        let user = resolve_user_in_tx(&mut tx, raw, true).await?;
        sqlx::query(
            "UPDATE context.users
             SET tokens_valid_after = GREATEST(
               date_trunc('second', now()) + interval '1 second',
               CASE
                 WHEN tokens_valid_after = '-infinity'::TIMESTAMPTZ THEN '-infinity'::TIMESTAMPTZ
                 ELSE date_trunc('second', tokens_valid_after) + interval '1 second'
               END
             )
             WHERE id = $1",
        )
        .bind(user.id.as_uuid())
        .execute(&mut *tx)
        .await?;
        let revoked: i64 = sqlx::query_scalar(
            "WITH revoked AS (
               UPDATE mcp.web_sessions
               SET revoked_at = now()
               WHERE user_id = $1 AND revoked_at IS NULL
               RETURNING (idle_expires_at > now() AND absolute_expires_at > now()) AS was_active
             )
             SELECT COUNT(*) FILTER (WHERE was_active)::bigint FROM revoked",
        )
        .bind(user.id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        RevokeSessionsOutcome {
            users_updated: 1,
            web_sessions_revoked: revoked.max(0) as u64,
        }
    } else {
        let updated = sqlx::query(
            "UPDATE context.users
             SET tokens_valid_after = GREATEST(
               date_trunc('second', now()) + interval '1 second',
               CASE
                 WHEN tokens_valid_after = '-infinity'::TIMESTAMPTZ THEN '-infinity'::TIMESTAMPTZ
                 ELSE date_trunc('second', tokens_valid_after) + interval '1 second'
               END
             )",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let revoked: i64 = sqlx::query_scalar(
            "WITH revoked AS (
               UPDATE mcp.web_sessions
               SET revoked_at = now()
               WHERE revoked_at IS NULL
               RETURNING (idle_expires_at > now() AND absolute_expires_at > now()) AS was_active
             )
             SELECT COUNT(*) FILTER (WHERE was_active)::bigint FROM revoked",
        )
        .fetch_one(&mut *tx)
        .await?;
        RevokeSessionsOutcome {
            users_updated: updated,
            web_sessions_revoked: revoked.max(0) as u64,
        }
    };

    tx.commit().await?;
    Ok(outcome)
}

pub async fn create_user_invite(pool: &PgPool, args: &UsersInviteArgs) -> Result<CreatedInvite> {
    let owner = assert_owner_role(pool).await?;
    let ttl_hours = InviteTtlHours::try_new(args.ttl_hours)?;

    let allowed_issuer = match args.provider.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(OidcIssuer::try_new(raw)?.into_inner()),
        _ => None,
    };
    let expected_email = match args.email.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            if !raw.contains('@') || raw.len() > 320 {
                bail!("invalid --email value {raw:?}");
            }
            Some(raw.to_ascii_lowercase())
        }
        _ => None,
    };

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

    let target = resolve_user_in_tx(&mut tx, &args.user, false).await?;
    if !target.enabled {
        bail!(
            "cannot create invite for disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        bail!(
            "cannot create invite for retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    let counts = sqlx::query(
        "SELECT
           COUNT(*) FILTER (WHERE user_id = $1)::bigint AS user_cnt,
           COUNT(*)::bigint AS global_cnt
         FROM mcp.user_invites
         WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(target.id.as_uuid())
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
        "INSERT INTO mcp.user_invites (
           token_hash, user_id, created_by, starter_circles, allowed_issuer, expected_email, expires_at
         )
         VALUES ($1, $2, 'context', $3, $4, $5, now() + make_interval(secs => $6))
         RETURNING id, expires_at",
    )
    .bind(token_hash.as_slice())
    .bind(target.id.as_uuid())
    .bind(&circles)
    .bind(allowed_issuer.as_deref())
    .bind(expected_email.as_deref())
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
           ARRAY['allowed_issuer', 'expected_email', 'expires_at', 'invite_id', 'starter_circles', 'status', 'user_id'],
           NULL,
           jsonb_build_object(
             'user_id',         $6,
             'invite_id',       $3,
             'starter_circles', to_jsonb($4::text[]),
             'allowed_issuer',  $7,
             'expected_email',  $8,
             'expires_at',      $5,
             'status',          'pending'
           )
         )",
    )
    .bind(&target.username)
    .bind(&owner)
    .bind(invite_id)
    .bind(&circles)
    .bind(expires_at)
    .bind(target.id.as_uuid())
    .bind(allowed_issuer.as_deref())
    .bind(expected_email.as_deref())
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(CreatedInvite {
        invite_id,
        user_id: target.id,
        username: target.username,
        token,
        invite_url,
        allowed_issuer,
        expected_email,
        starter_circles: circles,
        expires_at,
    })
}

pub async fn list_user_identities(
    pool: &PgPool,
    raw_user: &str,
) -> Result<(UserId, String, Vec<UserIdentityListItem>)> {
    let _ = assert_owner_role(pool).await?;
    let target = resolve_user_pool(pool, raw_user).await?;
    let rows = sqlx::query(
        "SELECT issuer, subject, email, email_verified, tokens_valid_after, created_at, last_login_at
         FROM mcp.user_identities
         WHERE user_id = $1
         ORDER BY created_at ASC, issuer ASC, subject ASC",
    )
    .bind(target.id.as_uuid())
    .fetch_all(pool)
    .await?;

    let items = rows
        .into_iter()
        .map(|r| UserIdentityListItem {
            issuer: r.get("issuer"),
            subject: r.get("subject"),
            email: r.get("email"),
            email_verified: r.get("email_verified"),
            tokens_valid_after: r.get("tokens_valid_after"),
            created_at: r.get("created_at"),
            last_login_at: r.get("last_login_at"),
        })
        .collect();
    Ok((target.id, target.username, items))
}

pub async fn link_user_identity(pool: &PgPool, args: &UsersLinkArgs) -> Result<()> {
    let owner = assert_owner_role(pool).await?;
    let issuer = OidcIssuer::try_new(&args.issuer)?.into_inner();
    let subject = OidcSubject::try_new(&args.sub)?.into_inner();
    let email = args.email.trim().to_string();
    if args.email_verified && email.is_empty() {
        bail!("--email-verified requires a non-empty --email");
    }

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users link', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user_in_tx(&mut tx, &args.user, true).await?;
    if !target.enabled {
        bail!(
            "cannot link identity to disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        bail!(
            "cannot link identity to retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    if args.email_verified {
        let conflicting: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id
             FROM mcp.user_identities
             WHERE email_verified = TRUE
               AND lower(btrim(email)) = lower(btrim($1))
               AND user_id <> $2
             LIMIT 1",
        )
        .bind(&email)
        .bind(target.id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(other_uid) = conflicting {
            bail!(
                "verified email {email:?} is already linked to another user ({other_uid}); use `lifecontext users merge` instead"
            );
        }
    }

    sqlx::query(
        "INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&issuer)
    .bind(&subject)
    .bind(target.id.as_uuid())
    .bind(&email)
    .bind(args.email_verified)
    .execute(&mut *tx)
    .await
    .with_context(|| format!("failed linking OIDC identity ({issuer}, {subject})"))?;

    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, item_id, item_version, space,
           changed_by, actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'mcp.user_identities', 'INSERT', NULL, NULL, $1,
           $2, 'lifecontext-cli', 'CLI users link',
           ARRAY['email', 'email_verified', 'issuer', 'subject'],
           NULL,
           jsonb_build_object(
             'user_id', $3, 'issuer', $4, 'subject', $5, 'email', $6, 'email_verified', $7
           )
         )",
    )
    .bind(&target.username)
    .bind(&owner)
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .bind(&email)
    .bind(args.email_verified)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub async fn unlink_user_identity(pool: &PgPool, args: &UsersUnlinkArgs) -> Result<u64> {
    let owner = assert_owner_role(pool).await?;
    let issuer = OidcIssuer::try_new(&args.issuer)?.into_inner();
    let subject = OidcSubject::try_new(&args.sub)?.into_inner();

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users unlink', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user_in_tx(&mut tx, &args.user, true).await?;

    let deleted = sqlx::query(
        "DELETE FROM mcp.user_identities
         WHERE user_id = $1 AND issuer = $2 AND subject = $3",
    )
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if deleted == 0 {
        bail!(
            "identity ({issuer}, {subject}) is not linked to user {:?}",
            target.username
        );
    }

    let revoked_sessions: i64 = sqlx::query_scalar(
        "WITH revoked AS (
           UPDATE mcp.web_sessions
           SET revoked_at = now()
           WHERE user_id = $1
             AND identity_issuer = $2
             AND identity_subject = $3
             AND revoked_at IS NULL
           RETURNING (idle_expires_at > now() AND absolute_expires_at > now()) AS was_active
         )
         SELECT COUNT(*) FILTER (WHERE was_active)::bigint FROM revoked",
    )
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .fetch_one(&mut *tx)
    .await?;
    let revoked_sessions = revoked_sessions.max(0) as u64;

    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, item_id, item_version, space,
           changed_by, actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'mcp.user_identities', 'DELETE', NULL, NULL, $1,
           $2, 'lifecontext-cli', 'CLI users unlink',
           ARRAY['issuer', 'subject'],
           jsonb_build_object('user_id', $3, 'issuer', $4, 'subject', $5),
           NULL
         )",
    )
    .bind(&target.username)
    .bind(&owner)
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(revoked_sessions)
}

fn decode_source_row(row: &sqlx::postgres::PgRow) -> Result<SourceRecord> {
    let owner_user_id = UserId::from_non_nil(row.get::<Uuid, _>("owner_user_id"))?;
    let raw_kind: String = row.get("kind");
    let kind = SourceKind::parse(&raw_kind).map_err(|e| anyhow::anyhow!("{e}"))?;
    let raw_key_version: i16 = row.get("key_version");
    let key_version = CredentialKeyVersion::try_from(raw_key_version)?;
    let config_val: serde_json::Value = row.get("config");
    let config =
        SourceConfig::from_kind_and_json(kind, config_val).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(SourceRecord {
        id: row.get("id"),
        owner_user_id,
        aad_owner: row.get("aad_owner"),
        name: row.get("name"),
        kind,
        config,
        credentials_enc: row.get("credentials_enc"),
        credentials_nonce: row.get("credentials_nonce"),
        key_version,
        enabled: row.get("enabled"),
        last_sync_at: row.get("last_sync_at"),
        last_success_at: row.get("last_success_at"),
        next_sync_at: row.get("next_sync_at"),
        last_sync_count: row.get("last_sync_count"),
        consecutive_errors: row.get("consecutive_errors"),
        last_error: row.get("last_error"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

/// Atomically merge source user `--from` into destination user `--into`.
/// Optional `sources_cipher` overrides env-based `LIFECONTEXT_SOURCES_KEY` decryptability check.
pub async fn merge_users(
    pool: &PgPool,
    args: &UsersMergeArgs,
    sources_cipher_override: Option<&SourceCipher>,
) -> Result<MergeReport> {
    let owner = assert_owner_role(pool).await?;

    let env_cipher = if sources_cipher_override.is_none() {
        load_optional_sources_cipher_from_env()?
    } else {
        None
    };
    let cipher = sources_cipher_override.or(env_cipher.as_ref());

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'CLI users merge', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let src_pre = resolve_user_in_tx(&mut tx, &args.from, false).await?;
    let dst_pre = resolve_user_in_tx(&mut tx, &args.into, false).await?;
    if src_pre.id == dst_pre.id {
        bail!(
            "--from and --into refer to the same user ({})",
            src_pre.username
        );
    }

    // Lock both user rows in canonical UUID ascending order to prevent deadlocks.
    let (first_id, second_id) = if src_pre.id.as_uuid() < dst_pre.id.as_uuid() {
        (src_pre.id.as_uuid(), dst_pre.id.as_uuid())
    } else {
        (dst_pre.id.as_uuid(), src_pre.id.as_uuid())
    };
    let locked_rows = sqlx::query(
        "SELECT id, username, display_name, enabled, merged_into_user_id
         FROM context.users
         WHERE id IN ($1, $2)
         ORDER BY id ASC
         FOR UPDATE",
    )
    .bind(first_id)
    .bind(second_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut locked_map = HashMap::with_capacity(2);
    for r in locked_rows {
        let id = UserId::from_non_nil(r.get::<Uuid, _>("id"))?;
        let merged_into_user_id = r
            .get::<Option<Uuid>, _>("merged_into_user_id")
            .map(UserId::from_non_nil)
            .transpose()?;
        locked_map.insert(
            id,
            ResolvedUser {
                id,
                username: r.get("username"),
                display_name: r.get("display_name"),
                enabled: r.get("enabled"),
                merged_into_user_id,
            },
        );
    }
    let src = locked_map
        .remove(&src_pre.id)
        .context("source user disappeared during merge lock")?;
    let dst = locked_map
        .remove(&dst_pre.id)
        .context("destination user disappeared during merge lock")?;

    if let Some(prev) = src.merged_into_user_id {
        bail!(
            "source user {:?} was already merged into {prev}",
            src.username
        );
    }
    if let Some(prev) = dst.merged_into_user_id {
        bail!(
            "destination user {:?} was already merged into {prev}",
            dst.username
        );
    }
    if !dst.enabled {
        bail!(
            "destination user {:?} is disabled; enable it before merging into it",
            dst.username
        );
    }

    // 1. Preflight external_key collisions when moving personal items.
    if args.personal_items == MergePersonalItemsPolicy::Move {
        let collisions: Vec<String> = sqlx::query_scalar(
            "SELECT s.external_key
             FROM context.items s
             JOIN context.items d
               ON d.space = $2
              AND d.external_key = s.external_key
              AND d.archived_at IS NULL
             WHERE s.space = $1
               AND s.external_key IS NOT NULL
               AND s.archived_at IS NULL
             ORDER BY s.external_key ASC",
        )
        .bind(&src.username)
        .bind(&dst.username)
        .fetch_all(&mut *tx)
        .await?;
        if !collisions.is_empty() {
            bail!(
                "merge aborted: {} active personal item external_key collision(s) between {:?} and {:?}: [{}]; resolve collisions or pass --personal-items archive",
                collisions.len(),
                src.username,
                dst.username,
                collisions.join(", ")
            );
        }
    }

    // 2. Preflight ingest.sources name collisions & credential decryptability (preserving aad_owner).
    let src_source_rows = sqlx::query(
        "SELECT id, owner_user_id, aad_owner, name, kind, config,
                credentials_enc, credentials_nonce, key_version, enabled,
                last_sync_at, last_success_at, next_sync_at, last_sync_count,
                consecutive_errors, last_error, created_at, updated_at
         FROM ingest.sources
         WHERE owner_user_id = $1
         ORDER BY id ASC
         FOR UPDATE",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    let dst_source_names: Vec<String> =
        sqlx::query_scalar("SELECT lower(name) FROM ingest.sources WHERE owner_user_id = $1")
            .bind(dst.id.as_uuid())
            .fetch_all(&mut *tx)
            .await?;
    let mut source_name_collisions = Vec::new();
    let mut sources_verified_decryptable = 0usize;
    for row in &src_source_rows {
        let name: String = row.get("name");
        if dst_source_names.iter().any(|d| d == &name.to_lowercase()) {
            source_name_collisions.push(name.clone());
        }
        if let Some(c) = cipher {
            let rec = decode_source_row(row)
                .with_context(|| format!("failed decoding ingest.sources row {name:?}"))?;
            rec.verify_credentials_decryptable(c).with_context(|| {
                format!(
                    "preflight decryptability check failed for source {:?} ({})",
                    rec.name, rec.id
                )
            })?;
            sources_verified_decryptable += 1;
        }
    }
    if !source_name_collisions.is_empty() {
        bail!(
            "merge aborted: source name collision(s) between {:?} and {:?}: [{}]",
            src.username,
            dst.username,
            source_name_collisions.join(", ")
        );
    }

    // 3. Plan personal items, circle memberships, item memberships, and identities.
    let personal_items_affected: i64 = if args.personal_items == MergePersonalItemsPolicy::Move {
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.items WHERE space = $1")
            .bind(&src.username)
            .fetch_one(&mut *tx)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM context.items WHERE space = $1 AND archived_at IS NULL",
        )
        .bind(&src.username)
        .fetch_one(&mut *tx)
        .await?
    };

    let src_circles = sqlx::query(
        "SELECT circle, role, joined_at
         FROM context.circle_members
         WHERE user_id = $1
         ORDER BY circle ASC",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    let dst_circle_roles: HashMap<String, (String, DateTime<Utc>)> = sqlx::query(
        "SELECT circle, role, joined_at FROM context.circle_members WHERE user_id = $1",
    )
    .bind(dst.id.as_uuid())
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| (r.get("circle"), (r.get("role"), r.get("joined_at"))))
    .collect();

    let mut circle_role_upgrades = Vec::new();
    for r in &src_circles {
        let circle: String = r.get("circle");
        let s_role: String = r.get("role");
        match dst_circle_roles.get(&circle) {
            Some((d_role, _)) if role_rank(&s_role) > role_rank(d_role) => {
                circle_role_upgrades.push(RoleUpgrade {
                    target: circle,
                    previous_role: Some(d_role.clone()),
                    new_role: s_role,
                });
            }
            None => {
                circle_role_upgrades.push(RoleUpgrade {
                    target: circle,
                    previous_role: None,
                    new_role: s_role,
                });
            }
            _ => {}
        }
    }

    let src_items = sqlx::query(
        "SELECT item_id, role, from_version, from_secret_version, added_at
         FROM context.item_members
         WHERE user_id = $1
         ORDER BY item_id ASC",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    let dst_item_roles: HashMap<Uuid, (String, i32, i32, DateTime<Utc>)> = sqlx::query(
        "SELECT item_id, role, from_version, from_secret_version, added_at
         FROM context.item_members
         WHERE user_id = $1",
    )
    .bind(dst.id.as_uuid())
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| {
        (
            r.get("item_id"),
            (
                r.get("role"),
                r.get("from_version"),
                r.get("from_secret_version"),
                r.get("added_at"),
            ),
        )
    })
    .collect();

    let mut item_role_upgrades = Vec::new();
    for r in &src_items {
        let item_id: Uuid = r.get("item_id");
        let s_role: String = r.get("role");
        match dst_item_roles.get(&item_id) {
            Some((d_role, _, _, _)) if role_rank(&s_role) > role_rank(d_role) => {
                item_role_upgrades.push(RoleUpgrade {
                    target: item_id.to_string(),
                    previous_role: Some(d_role.clone()),
                    new_role: s_role,
                });
            }
            None => {
                item_role_upgrades.push(RoleUpgrade {
                    target: item_id.to_string(),
                    previous_role: None,
                    new_role: s_role,
                });
            }
            _ => {}
        }
    }

    let identities_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM mcp.user_identities WHERE user_id = $1")
            .bind(src.id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;

    let active_web_sessions_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM mcp.web_sessions
         WHERE user_id = $1
           AND revoked_at IS NULL
           AND idle_expires_at > now()
           AND absolute_expires_at > now()",
    )
    .bind(src.id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let pending_invites_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM mcp.user_invites
         WHERE user_id = $1
           AND redeemed_at IS NULL
           AND revoked_at IS NULL
           AND expires_at > now()",
    )
    .bind(src.id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    if args.dry_run {
        tx.rollback().await?;
        return Ok(MergeReport {
            dry_run: true,
            from_user_id: src.id,
            from_username: src.username,
            into_user_id: dst.id,
            into_username: dst.username,
            personal_items_policy: args.personal_items,
            personal_items_affected: personal_items_affected.max(0) as usize,
            circle_memberships_reconciled: src_circles.len(),
            item_memberships_reconciled: src_items.len(),
            circle_role_upgrades,
            item_role_upgrades,
            sources_reassigned: src_source_rows.len(),
            sources_verified_decryptable,
            identities_reparented: identities_count.max(0) as usize,
            web_sessions_revoked: active_web_sessions_count.max(0) as u64,
            invites_revoked: pending_invites_count.max(0) as usize,
        });
    }

    // 4. Temporarily disable only the runtime before-write ACL guards on item_members and
    //    circle_members inside this atomic owner transaction (keeping audit triggers and
    //    `trg_circle_members_after_delete_detach` active) so owner merge works for disabled
    //    source accounts and accurately preserves earliest `from_version` / `added_at` / `joined_at`.
    sqlx::query("ALTER TABLE context.item_members DISABLE TRIGGER trg_item_members_before_write")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "ALTER TABLE context.circle_members DISABLE TRIGGER trg_circle_members_before_write",
    )
    .execute(&mut *tx)
    .await?;

    // Reconcile `context.item_members` FIRST (ensuring dst already owns all src-owned items
    // before we touch `circle_members`, preventing `trg_circle_members_after_delete_detach`!).
    for r in &src_items {
        let item_id: Uuid = r.get("item_id");
        let s_role: String = r.get("role");
        let s_fv: i32 = r.get("from_version");
        let s_fsv: i32 = r.get("from_secret_version");
        let s_added: DateTime<Utc> = r.get("added_at");

        if let Some((d_role, d_fv, d_fsv, d_added)) = dst_item_roles.get(&item_id) {
            let best_role = if role_rank(&s_role) > role_rank(d_role) {
                s_role.as_str()
            } else {
                d_role.as_str()
            };
            let best_fv = s_fv.min(*d_fv);
            let best_fsv = s_fsv.min(*d_fsv);
            let best_added = s_added.min(*d_added);
            sqlx::query(
                "UPDATE context.item_members
                 SET role = $3, from_version = $4, from_secret_version = $5, added_at = $6
                 WHERE item_id = $1 AND user_id = $2",
            )
            .bind(item_id)
            .bind(dst.id.as_uuid())
            .bind(best_role)
            .bind(best_fv)
            .bind(best_fsv)
            .bind(best_added)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO context.item_members
                   (item_id, user_id, role, from_version, from_secret_version, added_by, added_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(item_id)
            .bind(dst.id.as_uuid())
            .bind(&s_role)
            .bind(s_fv)
            .bind(s_fsv)
            .bind(&owner)
            .bind(s_added)
            .execute(&mut *tx)
            .await?;
        }
    }

    // 5. Reconcile `context.circle_members`, then remove `src` from circle_members & item_members.
    for r in &src_circles {
        let circle: String = r.get("circle");
        let s_role: String = r.get("role");
        let s_joined: DateTime<Utc> = r.get("joined_at");
        if let Some((d_role, d_joined)) = dst_circle_roles.get(&circle) {
            let best_role = if role_rank(&s_role) > role_rank(d_role) {
                s_role.as_str()
            } else {
                d_role.as_str()
            };
            let best_joined = s_joined.min(*d_joined);
            sqlx::query(
                "UPDATE context.circle_members
                 SET role = $3, joined_at = $4
                 WHERE circle = $1 AND user_id = $2",
            )
            .bind(&circle)
            .bind(dst.id.as_uuid())
            .bind(best_role)
            .bind(best_joined)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO context.circle_members (circle, user_id, role, invited_by, joined_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&circle)
            .bind(dst.id.as_uuid())
            .bind(&s_role)
            .bind(&owner)
            .bind(s_joined)
            .execute(&mut *tx)
            .await?;
        }
    }

    sqlx::query("DELETE FROM context.circle_members WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM context.item_members WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "ALTER TABLE context.circle_members ENABLE TRIGGER trg_circle_members_before_write",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("ALTER TABLE context.item_members ENABLE TRIGGER trg_item_members_before_write")
        .execute(&mut *tx)
        .await?;

    // 6. Move or archive `src`'s personal-space items.
    match args.personal_items {
        MergePersonalItemsPolicy::Move => {
            sqlx::query("UPDATE context.items SET space = $2 WHERE space = $1")
                .bind(&src.username)
                .bind(&dst.username)
                .execute(&mut *tx)
                .await?;
        }
        MergePersonalItemsPolicy::Archive => {
            sqlx::query(
                "UPDATE context.items
                 SET archived_at = COALESCE(archived_at, now())
                 WHERE space = $1 AND archived_at IS NULL",
            )
            .bind(&src.username)
            .execute(&mut *tx)
            .await?;
        }
    }

    // 7. Reassign `ingest.sources` (preserving `aad_owner` verbatim!) and `ingest.email_triage`.
    sqlx::query(
        "UPDATE ingest.sources
         SET owner_user_id = $2, updated_at = now()
         WHERE owner_user_id = $1",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .execute(&mut *tx)
    .await?;

    sqlx::query("UPDATE ingest.email_triage SET owner_user_id = $2 WHERE owner_user_id = $1")
        .bind(src.id.as_uuid())
        .bind(dst.id.as_uuid())
        .execute(&mut *tx)
        .await?;

    // Verify reassigned sources still decrypt post-UPDATE when cipher is available.
    if let Some(c) = cipher
        && !src_source_rows.is_empty()
    {
        let moved_ids: Vec<Uuid> = src_source_rows.iter().map(|r| r.get("id")).collect();
        let moved_rows = sqlx::query(
            "SELECT id, owner_user_id, aad_owner, name, kind, config,
                    credentials_enc, credentials_nonce, key_version, enabled,
                    last_sync_at, last_success_at, next_sync_at, last_sync_count,
                    consecutive_errors, last_error, created_at, updated_at
             FROM ingest.sources
             WHERE id = ANY($1)",
        )
        .bind(&moved_ids)
        .fetch_all(&mut *tx)
        .await?;
        for row in &moved_rows {
            let rec = decode_source_row(row).context("failed decoding moved source")?;
            rec.verify_credentials_decryptable(c).with_context(|| {
                format!(
                    "post-merge decryptability check failed for source {:?} ({})",
                    rec.name, rec.id
                )
            })?;
        }
    }

    // 8. Reparent `mcp.user_identities`.
    sqlx::query("UPDATE mcp.user_identities SET user_id = $2 WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .bind(dst.id.as_uuid())
        .execute(&mut *tx)
        .await?;

    // 9. Revoke all `src` sessions & pending invites, advance `tokens_valid_after`, and retire `src`.
    let web_sessions_revoked: i64 = sqlx::query_scalar(
        "WITH revoked AS (
           UPDATE mcp.web_sessions
           SET revoked_at = now()
           WHERE user_id = $1 AND revoked_at IS NULL
           RETURNING (idle_expires_at > now() AND absolute_expires_at > now()) AS was_active
         )
         SELECT COUNT(*) FILTER (WHERE was_active)::bigint FROM revoked",
    )
    .bind(src.id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    let web_sessions_revoked = web_sessions_revoked.max(0) as u64;

    let revoked_invites: i64 = sqlx::query_scalar(
        "WITH revoked AS (
           UPDATE mcp.user_invites
           SET revoked_at = now()
           WHERE user_id = $1 AND redeemed_at IS NULL AND revoked_at IS NULL
           RETURNING (expires_at > now()) AS was_pending
         )
         SELECT COUNT(*) FILTER (WHERE was_pending)::bigint FROM revoked",
    )
    .bind(src.id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    let invites_revoked = revoked_invites.max(0) as usize;

    sqlx::query(
        "UPDATE context.users
         SET enabled = FALSE,
             merged_into_user_id = $2,
             tokens_valid_after = GREATEST(
               date_trunc('second', now()) + interval '1 second',
               CASE
                 WHEN tokens_valid_after = '-infinity'::TIMESTAMPTZ THEN '-infinity'::TIMESTAMPTZ
                 ELSE date_trunc('second', tokens_valid_after) + interval '1 second'
               END
             )
         WHERE id = $1",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .execute(&mut *tx)
    .await?;

    // 10. Record explicit merge audit event (preserving all historical audit_log rows intact).
    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, item_id, item_version, space,
           changed_by, actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'context.users', 'UPDATE', NULL, NULL, $1,
           $2, 'lifecontext-cli', 'CLI users merge',
           ARRAY['enabled', 'merged_into_user_id'],
           jsonb_build_object('from_user_id', $3, 'from_username', $4),
           jsonb_build_object(
             'from_user_id', $3,
             'into_user_id', $5,
             'into_username', $1,
             'personal_items_policy', $6,
             'personal_items_affected', $7,
             'sources_reassigned', $8,
             'identities_reparented', $9
           )
         )",
    )
    .bind(&dst.username)
    .bind(&owner)
    .bind(src.id.as_uuid())
    .bind(&src.username)
    .bind(dst.id.as_uuid())
    .bind(match args.personal_items {
        MergePersonalItemsPolicy::Move => "move",
        MergePersonalItemsPolicy::Archive => "archive",
    })
    .bind(personal_items_affected)
    .bind(src_source_rows.len() as i64)
    .bind(identities_count)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(MergeReport {
        dry_run: false,
        from_user_id: src.id,
        from_username: src.username,
        into_user_id: dst.id,
        into_username: dst.username,
        personal_items_policy: args.personal_items,
        personal_items_affected: personal_items_affected.max(0) as usize,
        circle_memberships_reconciled: src_circles.len(),
        item_memberships_reconciled: src_items.len(),
        circle_role_upgrades,
        item_role_upgrades,
        sources_reassigned: src_source_rows.len(),
        sources_verified_decryptable,
        identities_reparented: identities_count.max(0) as usize,
        web_sessions_revoked,
        invites_revoked,
    })
}

pub async fn ownership_orphans(pool: &PgPool) -> Result<OrphansReport> {
    let _ = assert_owner_role(pool).await?;

    let circle_rows = sqlx::query(
        "SELECT
           c.name AS circle,
           COUNT(cm.user_id) FILTER (WHERE cm.role = 'owner')::bigint AS total_owners,
           COUNT(cm.user_id) FILTER (
             WHERE cm.role = 'owner'
               AND u.enabled = TRUE
               AND EXISTS (SELECT 1 FROM mcp.user_identities ui WHERE ui.user_id = u.id)
           )::bigint AS reachable_owners
         FROM context.circles c
         LEFT JOIN context.circle_members cm ON cm.circle = c.name
         LEFT JOIN context.users u ON u.id = cm.user_id
         WHERE c.archived_at IS NULL
         GROUP BY c.name
         HAVING COUNT(cm.user_id) FILTER (
           WHERE cm.role = 'owner'
             AND u.enabled = TRUE
             AND EXISTS (SELECT 1 FROM mcp.user_identities ui WHERE ui.user_id = u.id)
         ) = 0
         ORDER BY c.name ASC",
    )
    .fetch_all(pool)
    .await?;

    let circles = circle_rows
        .into_iter()
        .map(|r| {
            let total_owners: i64 = r.get("total_owners");
            let reachable_owners: i64 = r.get("reachable_owners");
            let reason = if total_owners == 0 {
                "no_owners".to_string()
            } else {
                "owners_disabled_or_unlinked".to_string()
            };
            OrphanCircleEntry {
                circle: r.get("circle"),
                total_owners,
                reachable_owners,
                reason,
            }
        })
        .collect();

    let item_rows = sqlx::query(
        "SELECT
           i.id AS item_id,
           i.space,
           i.title,
           COUNT(im.user_id) FILTER (WHERE im.role = 'owner')::bigint AS total_owners,
           COUNT(im.user_id) FILTER (
             WHERE im.role = 'owner'
               AND u.enabled = TRUE
               AND EXISTS (SELECT 1 FROM mcp.user_identities ui WHERE ui.user_id = u.id)
           )::bigint AS reachable_owners
         FROM context.items i
         LEFT JOIN context.item_members im ON im.item_id = i.id
         LEFT JOIN context.users u ON u.id = im.user_id
         WHERE i.archived_at IS NULL
         GROUP BY i.id, i.space, i.title
         HAVING COUNT(im.user_id) FILTER (
           WHERE im.role = 'owner'
             AND u.enabled = TRUE
             AND EXISTS (SELECT 1 FROM mcp.user_identities ui WHERE ui.user_id = u.id)
         ) = 0
         ORDER BY i.space ASC, i.id ASC",
    )
    .fetch_all(pool)
    .await?;

    let items = item_rows
        .into_iter()
        .map(|r| {
            let total_owners: i64 = r.get("total_owners");
            let reachable_owners: i64 = r.get("reachable_owners");
            let reason = if total_owners == 0 {
                "no_owners".to_string()
            } else {
                "owners_disabled_or_unlinked".to_string()
            };
            OrphanItemEntry {
                item_id: r.get("item_id"),
                space: r.get("space"),
                title: r.get("title"),
                total_owners,
                reachable_owners,
                reason,
            }
        })
        .collect();

    Ok(OrphansReport { circles, items })
}

pub async fn ownership_inspect(pool: &PgPool, raw_user: &str) -> Result<OwnershipInspectReport> {
    let _ = assert_owner_role(pool).await?;
    let user = resolve_user_pool(pool, raw_user).await?;
    let (_, _, identities) = list_user_identities(pool, &user.id.to_string()).await?;

    let personal_items = sqlx::query(
        "SELECT id, space, title, archived_at IS NOT NULL AS archived
         FROM context.items
         WHERE space = $1
         ORDER BY updated_at DESC, id ASC",
    )
    .bind(&user.username)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| InspectItemSummary {
        id: r.get("id"),
        space: r.get("space"),
        title: r.get("title"),
        archived: r.get("archived"),
    })
    .collect();

    let owned_circles: Vec<String> = sqlx::query_scalar(
        "SELECT cm.circle
         FROM context.circle_members cm
         JOIN context.circles c ON c.name = cm.circle
         WHERE cm.user_id = $1 AND cm.role = 'owner' AND c.archived_at IS NULL
         ORDER BY cm.circle ASC",
    )
    .bind(user.id.as_uuid())
    .fetch_all(pool)
    .await?;

    let owned_shared_items = sqlx::query(
        "SELECT i.id, i.space, i.title, i.archived_at IS NOT NULL AS archived
         FROM context.item_members im
         JOIN context.items i ON i.id = im.item_id
         WHERE im.user_id = $1 AND im.role = 'owner' AND i.space <> $2
         ORDER BY i.space ASC, i.id ASC",
    )
    .bind(user.id.as_uuid())
    .bind(&user.username)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| InspectItemSummary {
        id: r.get("id"),
        space: r.get("space"),
        title: r.get("title"),
        archived: r.get("archived"),
    })
    .collect();

    Ok(OwnershipInspectReport {
        user_id: user.id,
        username: user.username,
        enabled: user.enabled,
        merged_into_user_id: user.merged_into_user_id,
        identities,
        personal_items,
        owned_circles,
        owned_shared_items,
    })
}

pub async fn ownership_transfer_circle(
    pool: &PgPool,
    args: &OwnershipTransferCircleArgs,
) -> Result<TransferOutcome> {
    let owner = assert_owner_role(pool).await?;
    let circle = CircleName::try_new(&args.circle)?.into_inner();

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('lifecontext.reason', 'CLI ownership transfer-circle', true)",
    )
    .execute(&mut *tx)
    .await?;

    let active: Option<bool> = sqlx::query_scalar(
        "SELECT archived_at IS NULL FROM context.circles WHERE name = $1 FOR UPDATE",
    )
    .bind(&circle)
    .fetch_optional(&mut *tx)
    .await?;
    match active {
        None => bail!("circle {circle:?} not found"),
        Some(false) => bail!("circle {circle:?} is archived"),
        Some(true) => {}
    }

    let target = resolve_user_in_tx(&mut tx, &args.to, true).await?;
    if !target.enabled {
        bail!(
            "cannot transfer ownership to disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        bail!(
            "cannot transfer ownership to retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    let previous_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM context.circle_members WHERE circle = $1 AND user_id = $2",
    )
    .bind(&circle)
    .bind(target.id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    if args.dry_run {
        tx.rollback().await?;
        return Ok(TransferOutcome {
            dry_run: true,
            resource_kind: "circle",
            resource_id: circle,
            target_user_id: target.id,
            target_username: target.username,
            previous_role,
            new_role: "owner",
        });
    }

    if previous_role.as_deref() != Some("owner") {
        // `trg_audit_acl()` automatically records the exact INSERT or UPDATE in `context.audit_log`.
        sqlx::query(
            "INSERT INTO context.circle_members (circle, user_id, role, invited_by)
             VALUES ($1, $2, 'owner', $3)
             ON CONFLICT (circle, user_id) DO UPDATE SET role = 'owner'",
        )
        .bind(&circle)
        .bind(target.id.as_uuid())
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(TransferOutcome {
        dry_run: false,
        resource_kind: "circle",
        resource_id: circle,
        target_user_id: target.id,
        target_username: target.username,
        previous_role,
        new_role: "owner",
    })
}

pub async fn ownership_transfer_item(
    pool: &PgPool,
    args: &OwnershipTransferItemArgs,
) -> Result<TransferOutcome> {
    let owner = assert_owner_role(pool).await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('lifecontext.reason', 'CLI ownership transfer-item', true)",
    )
    .execute(&mut *tx)
    .await?;

    let item_row = sqlx::query(
        "SELECT archived_at IS NULL AS active
         FROM context.items
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(args.item_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(item_row) = item_row else {
        bail!("item {} not found", args.item_id);
    };
    let active: bool = item_row.get("active");
    if !active {
        bail!("item {} is archived", args.item_id);
    }

    let target = resolve_user_in_tx(&mut tx, &args.to, true).await?;
    if !target.enabled {
        bail!(
            "cannot transfer ownership to disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        bail!(
            "cannot transfer ownership to retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    let previous_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM context.item_members WHERE item_id = $1 AND user_id = $2",
    )
    .bind(args.item_id)
    .bind(target.id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    if args.dry_run {
        tx.rollback().await?;
        return Ok(TransferOutcome {
            dry_run: true,
            resource_kind: "item",
            resource_id: args.item_id.to_string(),
            target_user_id: target.id,
            target_username: target.username,
            previous_role,
            new_role: "owner",
        });
    }

    if previous_role.as_deref() != Some("owner") {
        // `trg_item_members_before_write` preserves original version bounds on updates,
        // and `trg_audit_acl()` automatically records the exact INSERT or UPDATE in `context.audit_log`.
        sqlx::query(
            "INSERT INTO context.item_members
               (item_id, user_id, role, from_version, from_secret_version, added_by)
             VALUES ($1, $2, 'owner', 1, 1, $3)
             ON CONFLICT (item_id, user_id)
             DO UPDATE SET role = 'owner'",
        )
        .bind(args.item_id)
        .bind(target.id.as_uuid())
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(TransferOutcome {
        dry_run: false,
        resource_kind: "item",
        resource_id: args.item_id.to_string(),
        target_user_id: target.id,
        target_username: target.username,
        previous_role,
        new_role: "owner",
    })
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
                println!("No users registered yet.");
            } else {
                println!(
                    "{:<36} {:<20} {:<18} {:<8} {:<4} {:<5} {:<4} {:<36}",
                    "ID",
                    "USERNAME",
                    "DISPLAY_NAME",
                    "ENABLED",
                    "IDS",
                    "SESS",
                    "INV",
                    "MERGED_INTO"
                );
                for u in users {
                    let merged = u
                        .merged_into_user_id
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<36} {:<20} {:<18} {:<8} {:<4} {:<5} {:<4} {:<36}",
                        u.id,
                        u.username,
                        u.display_name,
                        u.enabled,
                        u.identity_count,
                        u.active_session_count,
                        u.pending_invite_count,
                        merged
                    );
                }
            }
            Ok(())
        }
        UsersCommand::Add(add_args) => {
            let username = add_args.username.clone();
            let uid = add_user(&pool, &add_args).await?;
            println!("Created user {username} ({uid}).");
            Ok(())
        }
        UsersCommand::Update(upd_args) => {
            let user = upd_args.user.clone();
            let renamed = upd_args.rename.clone();
            update_user(&pool, &upd_args).await?;
            if let Some(new_name) = renamed {
                println!("Updated user {user} (renamed to {new_name}).");
            } else {
                println!("Updated user {user}.");
            }
            Ok(())
        }
        UsersCommand::Disable(user_arg) => {
            let revoked = disable_user(&pool, &user_arg.user).await?;
            println!(
                "Disabled user {} (revoked {revoked} active browser session(s)).",
                user_arg.user
            );
            Ok(())
        }
        UsersCommand::Enable(user_arg) => {
            enable_user(&pool, &user_arg.user).await?;
            println!("Enabled user {}.", user_arg.user);
            Ok(())
        }
        UsersCommand::RevokeSessions(rev_args) => {
            let target = if rev_args.all {
                None
            } else {
                rev_args.user.as_deref()
            };
            let outcome = revoke_user_sessions(&pool, target).await?;
            println!(
                "Advanced tokens_valid_after for {} user(s) and revoked {} active browser session(s).",
                outcome.users_updated, outcome.web_sessions_revoked
            );
            Ok(())
        }
        UsersCommand::Invite(inv_args) => {
            let inv = create_user_invite(&pool, &inv_args).await?;
            println!("Invite for user:      {}", inv.username);
            println!("User ID:              {}", inv.user_id);
            println!("Invite ID:            {}", inv.invite_id);
            if let Some(ref iss) = inv.allowed_issuer {
                println!("Allowed issuer:       {iss}");
            }
            if let Some(ref email) = inv.expected_email {
                println!("Expected email:       {email}");
            }
            if !inv.starter_circles.is_empty() {
                println!("Starter circles:      {}", inv.starter_circles.join(", "));
            }
            println!("Expires at:           {}", inv.expires_at.to_rfc3339());
            println!("One-time invite URL:  {}", inv.invite_url);
            Ok(())
        }
        UsersCommand::Identities(id_args) => {
            let (uid, username, items) = list_user_identities(&pool, &id_args.user).await?;
            if id_args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "user_id": uid,
                        "username": username,
                        "identities": items,
                    }))?
                );
            } else if items.is_empty() {
                println!("No OIDC identities linked to {username} ({uid}).");
            } else {
                println!(
                    "{:<44} {:<28} {:<26} {:<8}",
                    "ISSUER", "SUBJECT", "EMAIL", "VERIFIED"
                );
                for it in items {
                    println!(
                        "{:<44} {:<28} {:<26} {:<8}",
                        it.issuer, it.subject, it.email, it.email_verified
                    );
                }
            }
            Ok(())
        }
        UsersCommand::Link(link_args) => {
            link_user_identity(&pool, &link_args).await?;
            println!(
                "Linked ({}, {}) to user {}.",
                link_args.issuer, link_args.sub, link_args.user
            );
            Ok(())
        }
        UsersCommand::Unlink(unlink_args) => {
            let revoked = unlink_user_identity(&pool, &unlink_args).await?;
            println!(
                "Unlinked ({}, {}) from user {} (revoked {revoked} active session(s)).",
                unlink_args.issuer, unlink_args.sub, unlink_args.user
            );
            Ok(())
        }
        UsersCommand::Merge(merge_args) => {
            let report = merge_users(&pool, &merge_args, None).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    };
    pool.close().await;
    res
}

pub async fn run_ownership_cmd(args: OwnershipArgs, fallback_url: Option<&str>) -> Result<()> {
    let url = resolve_owner_database_url(args.database_url.as_deref().or(fallback_url))?;
    let pool = connect(&url).await?;
    let res = match args.command {
        OwnershipCommand::Orphans(o_args) => {
            let report = ownership_orphans(&pool).await?;
            if o_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                if report.circles.is_empty() && report.items.is_empty() {
                    println!("No orphaned circles or items found.");
                } else {
                    for c in &report.circles {
                        println!(
                            "[circle] {} (owners={}, reachable={}, reason={})",
                            c.circle, c.total_owners, c.reachable_owners, c.reason
                        );
                    }
                    for i in &report.items {
                        println!(
                            "[item]   {} space={} title={:?} (owners={}, reachable={}, reason={})",
                            i.item_id,
                            i.space,
                            i.title,
                            i.total_owners,
                            i.reachable_owners,
                            i.reason
                        );
                    }
                }
            }
            Ok(())
        }
        OwnershipCommand::Inspect(i_args) => {
            let report = ownership_inspect(&pool, &i_args.user).await?;
            if i_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "User: {} ({}) enabled={}",
                    report.username, report.user_id, report.enabled
                );
                println!("Identities:         {}", report.identities.len());
                println!("Personal items:     {}", report.personal_items.len());
                println!(
                    "Owned circles:      {}",
                    if report.owned_circles.is_empty() {
                        "(none)".to_string()
                    } else {
                        report.owned_circles.join(", ")
                    }
                );
                println!("Owned shared items: {}", report.owned_shared_items.len());
            }
            Ok(())
        }
        OwnershipCommand::TransferCircle(tc_args) => {
            let outcome = ownership_transfer_circle(&pool, &tc_args).await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
        OwnershipCommand::TransferItem(ti_args) => {
            let outcome = ownership_transfer_item(&pool, &ti_args).await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
    };
    pool.close().await;
    res
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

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
        assert!(!up.is_empty(), "expected at least one forward migration");
        assert_eq!(
            up.len(),
            down.len(),
            "every forward migration must have a paired down migration"
        );
        for pair in up.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "migration versions must be strictly increasing and unique: {} vs {}",
                pair[0].0,
                pair[1].0
            );
        }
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

        assert_eq!(plan_revert(&applied, None, None)?, (102, vec![103]));
        assert_eq!(plan_revert(&applied, Some(2), None)?, (101, vec![103, 102]));
        assert_eq!(
            plan_revert(&applied, Some(3), None)?,
            (0, vec![103, 102, 101])
        );
        assert_eq!(
            plan_revert(&applied, Some(99), None)?,
            (0, vec![103, 102, 101])
        );
        assert_eq!(
            plan_revert(&applied, None, Some(101))?,
            (101, vec![103, 102])
        );
        assert_eq!(plan_revert(&applied, None, Some(103))?, (103, Vec::new()));
        assert_eq!(
            plan_revert(&applied, None, Some(0))?,
            (0, vec![103, 102, 101])
        );
        assert_eq!(plan_revert(&[], None, None)?, (0, Vec::new()));

        assert!(plan_revert(&applied, Some(0), None).is_err());
        assert!(plan_revert(&applied, None, Some(-1)).is_err());
        assert!(plan_revert(&applied, None, Some(999)).is_err());
        assert!(plan_revert(&applied, Some(1), Some(101)).is_err());
        Ok(())
    }
}
