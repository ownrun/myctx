use std::collections::HashMap;
use std::fs;

use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_core::RowTimestamp;
use myctx_core::config::parse_32_byte_key;
use myctx_core::format_ts;
use myctx_sources::{CredentialKeyVersion, SourceCipher, SourceConfig, SourceKind, SourceRecord};
use myctx_types::{CircleName, DisplayName, OidcIssuer, OidcSubject, UserId, Username};
use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::auth::{
    UserIdentityListItem, UsersIdentitiesArgs, UsersInviteArgs, UsersLinkArgs,
    UsersRevokeSessionsArgs, UsersUnlinkArgs, create_user_invite, link_user_identity,
    list_user_identities, revoke_user_sessions, unlink_user_identity,
};
use super::bootstrap::{assert_owner_role, connect, resolve_owner_database_url};

pub const USERS_LOCK_KEY: i64 = 7104;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MergePersonalDocumentsPolicy {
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
    /// How to handle source user's personal-space documents (`move` or `archive`)
    #[arg(long, value_enum, default_value_t = MergePersonalDocumentsPolicy::Move)]
    pub personal_documents: MergePersonalDocumentsPolicy,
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
    /// List active circles and documents with zero reachable enabled owners
    Orphans(OwnershipOrphansArgs),
    /// Inspect personal documents, owned circles, owned shared documents, and identities for a user
    Inspect(OwnershipInspectArgs),
    /// Atomically add or promote a target user to circle owner
    TransferCircle(OwnershipTransferCircleArgs),
    /// Atomically add or promote a target user to document owner
    TransferDocument(OwnershipTransferDocumentArgs),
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
pub struct OwnershipTransferDocumentArgs {
    /// Active document UUID
    pub document_id: Uuid,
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
    pub tokens_valid_after: Option<Timestamp>,
    pub identity_count: i64,
    pub active_session_count: i64,
    pub pending_invite_count: i64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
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
    pub personal_documents_policy: MergePersonalDocumentsPolicy,
    pub personal_documents_affected: usize,
    pub circle_memberships_reconciled: usize,
    pub document_memberships_reconciled: usize,
    pub circle_role_upgrades: Vec<RoleUpgrade>,
    pub document_role_upgrades: Vec<RoleUpgrade>,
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
pub struct OrphanDocumentEntry {
    pub document_id: Uuid,
    pub space: String,
    pub title: String,
    pub total_owners: i64,
    pub reachable_owners: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphansReport {
    pub circles: Vec<OrphanCircleEntry>,
    pub documents: Vec<OrphanDocumentEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectDocumentSummary {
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
    pub personal_documents: Vec<InspectDocumentSummary>,
    pub owned_circles: Vec<String>,
    pub owned_shared_documents: Vec<InspectDocumentSummary>,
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
pub struct ResolvedUser {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub enabled: bool,
    pub merged_into_user_id: Option<UserId>,
}

/// Validate and normalize a SQL username slug matching `context.users` and `DbRole::parse`.
pub fn validate_username(raw: &str) -> Result<String> {
    Ok(Username::try_new(raw)?.into_inner())
}

pub fn validate_display_name(raw: &str) -> Result<String> {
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

fn load_optional_sources_cipher_from_env() -> Result<Option<SourceCipher>> {
    if let Ok(path) = std::env::var("MYCTX_SOURCES_KEY_FILE")
        && !path.trim().is_empty()
    {
        let raw = fs::read_to_string(path.trim())
            .with_context(|| format!("failed reading MYCTX_SOURCES_KEY_FILE at {}", path.trim()))?;
        let key = parse_32_byte_key(&raw)?;
        return Ok(Some(SourceCipher::new(&key)?));
    }
    if let Ok(raw) = std::env::var("MYCTX_SOURCES_KEY")
        && !raw.trim().is_empty()
    {
        let key = parse_32_byte_key(&raw)?;
        return Ok(Some(SourceCipher::new(&key)?));
    }
    Ok(None)
}

/// Resolve a `<uuid|username>` CLI argument to a `context.users` row (optionally `FOR UPDATE`).
pub async fn resolve_user<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    raw: &str,
    for_update: bool,
) -> Result<ResolvedUser> {
    let trimmed = raw.trim();
    macro_rules! select_user {
        ($filter:literal) => {
            concat!(
                "SELECT id, username, display_name, enabled, merged_into_user_id
                 FROM context.users
                 WHERE ",
                $filter
            )
        };
    }
    let (by_id_sql, by_username_sql) = if for_update {
        (
            select_user!("id = $1 FOR UPDATE"),
            select_user!("username = $1 FOR UPDATE"),
        )
    } else {
        (select_user!("id = $1"), select_user!("username = $1"))
    };
    let row = if let Ok(uid) = UserId::parse(trimmed) {
        sqlx::query(by_id_sql)
            .bind(uid.as_uuid())
            .fetch_optional(executor)
            .await?
    } else {
        let uname = validate_username(trimmed)?;
        sqlx::query(by_username_sql)
            .bind(&uname)
            .fetch_optional(executor)
            .await?
    };

    let Some(row) = row else {
        anyhow::bail!("user {trimmed:?} not found");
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
                tokens_valid_after: r.opt_timestamp("tokens_valid_after"),
                identity_count: r.get("identity_count"),
                active_session_count: r.get("active_session_count"),
                pending_invite_count: r.get("pending_invite_count"),
                created_at: r.timestamp("created_at"),
                updated_at: r.timestamp("updated_at"),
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
        _ => anyhow::bail!("--oidc-issuer and --oidc-sub must be provided together"),
    };

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'CLI users add', true)")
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
               table_name, action, document_id, document_version, space,
               changed_by, actor_app, change_reason, changed_fields, old_data, new_data
             )
             VALUES (
               'mcp.user_identities', 'INSERT', NULL, NULL, $1,
               $2, 'myctx-cli', 'CLI users add',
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
        anyhow::bail!("specify at least one of --rename or --display-name");
    }

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'CLI users update', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user(&mut *tx, &args.user, true).await?;
    if let Some(merged_into) = target.merged_into_user_id {
        anyhow::bail!(
            "cannot update retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    let final_username = new_username.as_deref().unwrap_or(&target.username);
    let new_display = display_name.unwrap_or(target.display_name);

    // Updating `username` fires `trg_users_after_rename_space_sync` to sync personal `context.documents.space`.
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
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'CLI users disable', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user(&mut *tx, raw_user, true).await?;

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
        let expires_at: Timestamp = inv.timestamp("expires_at");
        sqlx::query(
            "INSERT INTO context.audit_log (
               table_name, action, document_id, document_version, space,
               changed_by, actor_app, change_reason, changed_fields, old_data, new_data
             )
             VALUES (
               'mcp.user_invites', 'UPDATE', NULL, NULL, $1,
               $2, 'myctx-cli', 'Revoked when user disabled',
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
        .bind(expires_at.to_sqlx())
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
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'CLI users enable', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user(&mut *tx, raw_user, true).await?;
    if let Some(merged_into) = target.merged_into_user_id {
        anyhow::bail!(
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

fn decode_source_row(row: &sqlx::postgres::PgRow) -> Result<SourceRecord> {
    let owner_user_id = UserId::from_non_nil(row.get::<Uuid, _>("owner_user_id"))?;
    let raw_kind: String = row.get("kind");
    let kind = raw_kind
        .parse::<SourceKind>()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let raw_key_version: i16 = row.get("key_version");
    let key_version = CredentialKeyVersion::try_from(raw_key_version)?;
    let config_val: serde_json::Value = row.get("config");
    let config =
        SourceConfig::from_kind_and_json(kind, config_val).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(SourceRecord {
        id: myctx_types::SourceUuid::from_non_nil(row.get::<Uuid, _>("id"))?,
        owner_user_id,
        aad_owner: row.get("aad_owner"),
        name: myctx_types::SourceName::try_new(row.get::<String, _>("name"))?,
        kind,
        config,
        credentials_enc: row.get("credentials_enc"),
        credentials_nonce: row.get("credentials_nonce"),
        key_version,
        enabled: row.get("enabled"),
        last_sync_at: row.opt_timestamp("last_sync_at"),
        last_success_at: row.opt_timestamp("last_success_at"),
        next_sync_at: row.opt_timestamp("next_sync_at"),
        last_sync_count: row.get("last_sync_count"),
        consecutive_errors: row.get("consecutive_errors"),
        last_error: row.get("last_error"),
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
    })
}

struct SrcCircleMembership {
    circle: String,
    role: String,
    joined_at: Timestamp,
}

struct SrcDocumentMembership {
    document_id: Uuid,
    role: String,
    from_version: i32,
    from_secret_version: i32,
    added_at: Timestamp,
}

struct MergeMembershipPlan {
    personal_documents_affected: i64,
    src_circles: Vec<SrcCircleMembership>,
    dst_circle_roles: HashMap<String, (String, Timestamp)>,
    circle_role_upgrades: Vec<RoleUpgrade>,
    src_documents: Vec<SrcDocumentMembership>,
    dst_document_roles: HashMap<Uuid, (String, i32, i32, Timestamp)>,
    document_role_upgrades: Vec<RoleUpgrade>,
    identities_count: i64,
    active_web_sessions_count: i64,
    pending_invites_count: i64,
}

async fn lock_merge_users_pair(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    from_spec: &str,
    into_spec: &str,
) -> Result<(ResolvedUser, ResolvedUser)> {
    let src_pre = resolve_user(&mut **tx, from_spec, false).await?;
    let dst_pre = resolve_user(&mut **tx, into_spec, false).await?;
    if src_pre.id == dst_pre.id {
        anyhow::bail!(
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
    .fetch_all(&mut **tx)
    .await?;
    let mut locked_map = HashMap::with_capacity(2);
    locked_rows.into_iter().try_for_each(|r| {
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
        anyhow::Ok(())
    })?;
    let src = locked_map
        .remove(&src_pre.id)
        .context("source user disappeared during merge lock")?;
    let dst = locked_map
        .remove(&dst_pre.id)
        .context("destination user disappeared during merge lock")?;

    if let Some(prev) = src.merged_into_user_id {
        anyhow::bail!(
            "source user {:?} was already merged into {prev}",
            src.username
        );
    }
    if let Some(prev) = dst.merged_into_user_id {
        anyhow::bail!(
            "destination user {:?} was already merged into {prev}",
            dst.username
        );
    }
    if !dst.enabled {
        anyhow::bail!(
            "destination user {:?} is disabled; enable it before merging into it",
            dst.username
        );
    }
    Ok((src, dst))
}

async fn preflight_merge_collisions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
    cipher: Option<&SourceCipher>,
) -> Result<(Vec<Uuid>, usize)> {
    // 1. Preflight import key collisions when moving personal documents.
    if personal_documents_policy == MergePersonalDocumentsPolicy::Move {
        let collisions: Vec<String> = sqlx::query_scalar(
            "SELECT s.external_key
             FROM context.documents s
             JOIN context.documents d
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
        .fetch_all(&mut **tx)
        .await?;
        if !collisions.is_empty() {
            anyhow::bail!(
                "merge aborted: {} active personal document external_key collision(s) between {:?} and {:?}: [{}]; resolve collisions or pass --personal-documents archive",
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
    .fetch_all(&mut **tx)
    .await?;

    let dst_source_names: Vec<String> =
        sqlx::query_scalar("SELECT lower(name) FROM ingest.sources WHERE owner_user_id = $1")
            .bind(dst.id.as_uuid())
            .fetch_all(&mut **tx)
            .await?;
    let mut source_name_collisions = Vec::new();
    let mut sources_verified_decryptable = 0usize;
    src_source_rows.iter().try_for_each(|row| {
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
        anyhow::Ok(())
    })?;
    if !source_name_collisions.is_empty() {
        anyhow::bail!(
            "merge aborted: source name collision(s) between {:?} and {:?}: [{}]",
            src.username,
            dst.username,
            source_name_collisions.join(", ")
        );
    }

    let src_source_ids = src_source_rows.iter().map(|r| r.get("id")).collect();
    Ok((src_source_ids, sources_verified_decryptable))
}

async fn load_merge_membership_plan(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
) -> Result<MergeMembershipPlan> {
    let personal_documents_affected: i64 = if personal_documents_policy
        == MergePersonalDocumentsPolicy::Move
    {
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.documents WHERE space = $1")
            .bind(&src.username)
            .fetch_one(&mut **tx)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM context.documents WHERE space = $1 AND archived_at IS NULL",
        )
        .bind(&src.username)
        .fetch_one(&mut **tx)
        .await?
    };

    let src_circles: Vec<SrcCircleMembership> = sqlx::query(
        "SELECT circle, role, joined_at
         FROM context.circle_members
         WHERE user_id = $1
         ORDER BY circle ASC",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| SrcCircleMembership {
        circle: r.get("circle"),
        role: r.get("role"),
        joined_at: r.timestamp("joined_at"),
    })
    .collect();

    let dst_circle_roles: HashMap<String, (String, Timestamp)> = sqlx::query(
        "SELECT circle, role, joined_at FROM context.circle_members WHERE user_id = $1",
    )
    .bind(dst.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| (r.get("circle"), (r.get("role"), r.timestamp("joined_at"))))
    .collect();

    let mut circle_role_upgrades = Vec::new();
    src_circles
        .iter()
        .for_each(|m| match dst_circle_roles.get(&m.circle) {
            Some((d_role, _)) if role_rank(&m.role) > role_rank(d_role) => {
                circle_role_upgrades.push(RoleUpgrade {
                    target: m.circle.clone(),
                    previous_role: Some(d_role.clone()),
                    new_role: m.role.clone(),
                });
            }
            None => {
                circle_role_upgrades.push(RoleUpgrade {
                    target: m.circle.clone(),
                    previous_role: None,
                    new_role: m.role.clone(),
                });
            }
            _ => {}
        });

    let src_documents: Vec<SrcDocumentMembership> = sqlx::query(
        "SELECT document_id, role, from_version, from_secret_version, added_at
         FROM context.document_members
         WHERE user_id = $1
         ORDER BY document_id ASC",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| SrcDocumentMembership {
        document_id: r.get("document_id"),
        role: r.get("role"),
        from_version: r.get("from_version"),
        from_secret_version: r.get("from_secret_version"),
        added_at: r.timestamp("added_at"),
    })
    .collect();

    let dst_document_roles: HashMap<Uuid, (String, i32, i32, Timestamp)> = sqlx::query(
        "SELECT document_id, role, from_version, from_secret_version, added_at
         FROM context.document_members
         WHERE user_id = $1",
    )
    .bind(dst.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| {
        (
            r.get("document_id"),
            (
                r.get("role"),
                r.get("from_version"),
                r.get("from_secret_version"),
                r.timestamp("added_at"),
            ),
        )
    })
    .collect();

    let mut document_role_upgrades = Vec::new();
    src_documents
        .iter()
        .for_each(|m| match dst_document_roles.get(&m.document_id) {
            Some((d_role, _, _, _)) if role_rank(&m.role) > role_rank(d_role) => {
                document_role_upgrades.push(RoleUpgrade {
                    target: m.document_id.to_string(),
                    previous_role: Some(d_role.clone()),
                    new_role: m.role.clone(),
                });
            }
            None => {
                document_role_upgrades.push(RoleUpgrade {
                    target: m.document_id.to_string(),
                    previous_role: None,
                    new_role: m.role.clone(),
                });
            }
            _ => {}
        });

    let identities_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM mcp.user_identities WHERE user_id = $1")
            .bind(src.id.as_uuid())
            .fetch_one(&mut **tx)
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
    .fetch_one(&mut **tx)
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
    .fetch_one(&mut **tx)
    .await?;

    Ok(MergeMembershipPlan {
        personal_documents_affected,
        src_circles,
        dst_circle_roles,
        circle_role_upgrades,
        src_documents,
        dst_document_roles,
        document_role_upgrades,
        identities_count,
        active_web_sessions_count,
        pending_invites_count,
    })
}

async fn reconcile_merge_memberships(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    owner: &str,
    plan: &MergeMembershipPlan,
) -> Result<()> {
    // Temporarily disable only the runtime before-write ACL guards on document_members and
    // circle_members inside this atomic owner transaction (keeping audit triggers and
    // `trg_circle_members_after_delete_detach` active) so owner merge works for disabled
    // source accounts. `version_history_start` would replace the copied `added_at` / `joined_at`
    // with the current time and hide older versions.
    sqlx::query(
        "ALTER TABLE context.document_members DISABLE TRIGGER trg_document_members_before_write,
                                             DISABLE TRIGGER version_history_start",
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "ALTER TABLE context.circle_members DISABLE TRIGGER trg_circle_members_before_write,
                                           DISABLE TRIGGER version_history_start",
    )
    .execute(&mut **tx)
    .await?;

    // Reconcile `context.document_members` FIRST (ensuring dst already owns all src-owned documents
    // before we touch `circle_members`, preventing `trg_circle_members_after_delete_detach`!).
    for m in &plan.src_documents {
        if let Some((d_role, d_fv, d_fsv, d_added)) = plan.dst_document_roles.get(&m.document_id) {
            let best_role = if role_rank(&m.role) > role_rank(d_role) {
                m.role.as_str()
            } else {
                d_role.as_str()
            };
            sqlx::query(
                "UPDATE context.document_members
                 SET role = $3, from_version = $4, from_secret_version = $5, added_at = $6
                 WHERE document_id = $1 AND user_id = $2",
            )
            .bind(m.document_id)
            .bind(dst.id.as_uuid())
            .bind(best_role)
            .bind(m.from_version.min(*d_fv))
            .bind(m.from_secret_version.min(*d_fsv))
            .bind(m.added_at.min(*d_added).to_sqlx())
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO context.document_members
                   (document_id, user_id, role, from_version, from_secret_version, added_by, added_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(m.document_id)
            .bind(dst.id.as_uuid())
            .bind(&m.role)
            .bind(m.from_version)
            .bind(m.from_secret_version)
            .bind(owner)
            .bind(m.added_at.to_sqlx())
            .execute(&mut **tx)
            .await?;
        }
    }

    // Reconcile `context.circle_members`, then remove `src` from circle_members & document_members.
    for m in &plan.src_circles {
        if let Some((d_role, d_joined)) = plan.dst_circle_roles.get(&m.circle) {
            let best_role = if role_rank(&m.role) > role_rank(d_role) {
                m.role.as_str()
            } else {
                d_role.as_str()
            };
            sqlx::query(
                "UPDATE context.circle_members
                 SET role = $3, joined_at = $4
                 WHERE circle = $1 AND user_id = $2",
            )
            .bind(&m.circle)
            .bind(dst.id.as_uuid())
            .bind(best_role)
            .bind(m.joined_at.min(*d_joined).to_sqlx())
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO context.circle_members (circle, user_id, role, invited_by, joined_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&m.circle)
            .bind(dst.id.as_uuid())
            .bind(&m.role)
            .bind(owner)
            .bind(m.joined_at.to_sqlx())
            .execute(&mut **tx)
            .await?;
        }
    }

    sqlx::query("DELETE FROM context.circle_members WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM context.document_members WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut **tx)
        .await?;

    sqlx::query(
        "ALTER TABLE context.circle_members ENABLE TRIGGER trg_circle_members_before_write,
                                           ENABLE TRIGGER version_history_start",
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "ALTER TABLE context.document_members ENABLE TRIGGER trg_document_members_before_write,
                                             ENABLE TRIGGER version_history_start",
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Give `dst` the keys of `src`. Where both use a key for an active document, `dst` keeps its own.
/// Runs before the documents move, because a document that changes its space ends its keys.
async fn hand_over_document_keys(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
) -> Result<()> {
    let personal_space = match personal_documents_policy {
        MergePersonalDocumentsPolicy::Move => &dst.username,
        MergePersonalDocumentsPolicy::Archive => &src.username,
    };
    // One person has one key per document. Drop a key of `dst` that has ended, or that ends when the
    // document moves, if `src` has a working one.
    sqlx::query(
        "DELETE FROM context.document_keys k USING context.document_keys s
         WHERE k.user_id = $2 AND s.user_id = $1 AND s.document_id = k.document_id AND s.current
           AND (NOT k.current OR (k.space = $3 AND k.space <> $4))",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .bind(&src.username)
    .bind(personal_space)
    .execute(&mut **tx)
    .await?;
    // An archived document of `dst` gives the key up, as it would on the next save.
    sqlx::query(
        "UPDATE context.document_keys k SET current = false
         FROM context.documents d
         WHERE d.id = k.document_id AND d.archived_at IS NOT NULL AND k.user_id = $2 AND k.current
           AND EXISTS (
             SELECT FROM context.document_keys s
             JOIN context.documents sd ON sd.id = s.document_id AND sd.archived_at IS NULL
             WHERE s.user_id = $1 AND s.current AND s.key = k.key
               AND CASE WHEN s.space = $3 THEN $4 ELSE s.space END = k.space)",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .bind(&src.username)
    .bind(personal_space)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.document_keys (document_id, user_id, space, key, current)
         SELECT k.document_id, $2, CASE WHEN k.space = $3 THEN $4 ELSE k.space END, k.key, k.current
         FROM context.document_keys k JOIN context.documents d ON d.id = k.document_id
         WHERE k.user_id = $1
         -- The first row wins if `src` used a key in both personal spaces.
         ORDER BY d.archived_at IS NOT NULL
         ON CONFLICT DO NOTHING",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .bind(&src.username)
    .bind(personal_space)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM context.document_keys WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn apply_merge_documents_sources_and_identities(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
    src_source_ids: &[Uuid],
    cipher: Option<&SourceCipher>,
) -> Result<()> {
    hand_over_document_keys(tx, src, dst, personal_documents_policy).await?;

    // Move or archive `src`'s personal-space documents.
    match personal_documents_policy {
        MergePersonalDocumentsPolicy::Move => {
            sqlx::query("UPDATE context.documents SET space = $2 WHERE space = $1")
                .bind(&src.username)
                .bind(&dst.username)
                .execute(&mut **tx)
                .await?;
        }
        MergePersonalDocumentsPolicy::Archive => {
            sqlx::query(
                "UPDATE context.documents
                 SET archived_at = COALESCE(archived_at, now())
                 WHERE space = $1 AND archived_at IS NULL",
            )
            .bind(&src.username)
            .execute(&mut **tx)
            .await?;
        }
    }

    // Reassign `ingest.sources` (preserving `aad_owner` verbatim!) and `ingest.email_triage`.
    sqlx::query(
        "UPDATE ingest.sources
         SET owner_user_id = $2, updated_at = now()
         WHERE owner_user_id = $1",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .execute(&mut **tx)
    .await?;

    sqlx::query("UPDATE ingest.email_triage SET owner_user_id = $2 WHERE owner_user_id = $1")
        .bind(src.id.as_uuid())
        .bind(dst.id.as_uuid())
        .execute(&mut **tx)
        .await?;

    // Verify reassigned sources still decrypt post-UPDATE when cipher is available.
    if let Some(c) = cipher
        && !src_source_ids.is_empty()
    {
        let moved_rows = sqlx::query(
            "SELECT id, owner_user_id, aad_owner, name, kind, config,
                    credentials_enc, credentials_nonce, key_version, enabled,
                    last_sync_at, last_success_at, next_sync_at, last_sync_count,
                    consecutive_errors, last_error, created_at, updated_at
             FROM ingest.sources
             WHERE id = ANY($1)",
        )
        .bind(src_source_ids)
        .fetch_all(&mut **tx)
        .await?;
        moved_rows.iter().try_for_each(|row| {
            let rec = decode_source_row(row).context("failed decoding moved source")?;
            rec.verify_credentials_decryptable(c).with_context(|| {
                format!(
                    "post-merge decryptability check failed for source {:?} ({})",
                    rec.name, rec.id
                )
            })?;
            anyhow::Ok(())
        })?;
    }

    // Reparent `mcp.user_identities`.
    sqlx::query("UPDATE mcp.user_identities SET user_id = $2 WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .bind(dst.id.as_uuid())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn retire_merged_source_user_and_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    owner: &str,
    personal_documents_policy: MergePersonalDocumentsPolicy,
    plan: &MergeMembershipPlan,
    sources_reassigned: usize,
) -> Result<(u64, usize)> {
    // Revoke all `src` sessions & pending invites, advance `tokens_valid_after`, and retire `src`.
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
    .fetch_one(&mut **tx)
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
    .fetch_one(&mut **tx)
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
    .execute(&mut **tx)
    .await?;

    // Record explicit merge audit event (preserving all historical audit_log rows intact).
    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, document_id, document_version, space,
           changed_by, actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'context.users', 'UPDATE', NULL, NULL, $1,
           $2, 'myctx-cli', 'CLI users merge',
           ARRAY['enabled', 'merged_into_user_id'],
           jsonb_build_object('from_user_id', $3, 'from_username', $4),
           jsonb_build_object(
             'from_user_id', $3,
             'into_user_id', $5,
             'into_username', $1,
             'personal_documents_policy', $6,
             'personal_documents_affected', $7,
             'sources_reassigned', $8,
             'identities_reparented', $9
           )
         )",
    )
    .bind(&dst.username)
    .bind(owner)
    .bind(src.id.as_uuid())
    .bind(&src.username)
    .bind(dst.id.as_uuid())
    .bind(match personal_documents_policy {
        MergePersonalDocumentsPolicy::Move => "move",
        MergePersonalDocumentsPolicy::Archive => "archive",
    })
    .bind(plan.personal_documents_affected)
    .bind(sources_reassigned as i64)
    .bind(plan.identities_count)
    .execute(&mut **tx)
    .await?;

    Ok((web_sessions_revoked, invites_revoked))
}

/// Atomically merge source user `--from` into destination user `--into`.
/// Optional `sources_cipher` overrides env-based `MYCTX_SOURCES_KEY` decryptability check.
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
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'CLI users merge', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let (src, dst) = lock_merge_users_pair(&mut tx, &args.from, &args.into).await?;
    let (src_source_ids, sources_verified_decryptable) =
        preflight_merge_collisions(&mut tx, &src, &dst, args.personal_documents, cipher).await?;
    let plan = load_merge_membership_plan(&mut tx, &src, &dst, args.personal_documents).await?;

    if args.dry_run {
        tx.rollback().await?;
        return Ok(MergeReport {
            dry_run: true,
            from_user_id: src.id,
            from_username: src.username,
            into_user_id: dst.id,
            into_username: dst.username,
            personal_documents_policy: args.personal_documents,
            personal_documents_affected: plan.personal_documents_affected.max(0) as usize,
            circle_memberships_reconciled: plan.src_circles.len(),
            document_memberships_reconciled: plan.src_documents.len(),
            circle_role_upgrades: plan.circle_role_upgrades,
            document_role_upgrades: plan.document_role_upgrades,
            sources_reassigned: src_source_ids.len(),
            sources_verified_decryptable,
            identities_reparented: plan.identities_count.max(0) as usize,
            web_sessions_revoked: plan.active_web_sessions_count.max(0) as u64,
            invites_revoked: plan.pending_invites_count.max(0) as usize,
        });
    }

    reconcile_merge_memberships(&mut tx, &src, &dst, &owner, &plan).await?;
    apply_merge_documents_sources_and_identities(
        &mut tx,
        &src,
        &dst,
        args.personal_documents,
        &src_source_ids,
        cipher,
    )
    .await?;
    let (web_sessions_revoked, invites_revoked) = retire_merged_source_user_and_audit(
        &mut tx,
        &src,
        &dst,
        &owner,
        args.personal_documents,
        &plan,
        src_source_ids.len(),
    )
    .await?;

    tx.commit().await?;

    Ok(MergeReport {
        dry_run: false,
        from_user_id: src.id,
        from_username: src.username,
        into_user_id: dst.id,
        into_username: dst.username,
        personal_documents_policy: args.personal_documents,
        personal_documents_affected: plan.personal_documents_affected.max(0) as usize,
        circle_memberships_reconciled: plan.src_circles.len(),
        document_memberships_reconciled: plan.src_documents.len(),
        circle_role_upgrades: plan.circle_role_upgrades,
        document_role_upgrades: plan.document_role_upgrades,
        sources_reassigned: src_source_ids.len(),
        sources_verified_decryptable,
        identities_reparented: plan.identities_count.max(0) as usize,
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

    let document_rows = sqlx::query(
        "SELECT
           i.id AS document_id,
           i.space,
           i.title,
           COUNT(im.user_id) FILTER (WHERE im.role = 'owner')::bigint AS total_owners,
           COUNT(im.user_id) FILTER (
             WHERE im.role = 'owner'
               AND u.enabled = TRUE
               AND EXISTS (SELECT 1 FROM mcp.user_identities ui WHERE ui.user_id = u.id)
           )::bigint AS reachable_owners
         FROM context.documents i
         LEFT JOIN context.document_members im ON im.document_id = i.id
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

    let documents = document_rows
        .into_iter()
        .map(|r| {
            let total_owners: i64 = r.get("total_owners");
            let reachable_owners: i64 = r.get("reachable_owners");
            let reason = if total_owners == 0 {
                "no_owners".to_string()
            } else {
                "owners_disabled_or_unlinked".to_string()
            };
            OrphanDocumentEntry {
                document_id: r.get("document_id"),
                space: r.get("space"),
                title: r.get("title"),
                total_owners,
                reachable_owners,
                reason,
            }
        })
        .collect();

    Ok(OrphansReport { circles, documents })
}

pub async fn ownership_inspect(pool: &PgPool, raw_user: &str) -> Result<OwnershipInspectReport> {
    let _ = assert_owner_role(pool).await?;
    let user = resolve_user(pool, raw_user, false).await?;
    let (_, _, identities) = list_user_identities(pool, &user.id.to_string()).await?;

    let personal_documents = sqlx::query(
        "SELECT id, space, title, archived_at IS NOT NULL AS archived
         FROM context.documents
         WHERE space = $1
         ORDER BY updated_at DESC, id ASC",
    )
    .bind(&user.username)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| InspectDocumentSummary {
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

    let owned_shared_documents = sqlx::query(
        "SELECT i.id, i.space, i.title, i.archived_at IS NOT NULL AS archived
         FROM context.document_members im
         JOIN context.documents i ON i.id = im.document_id
         WHERE im.user_id = $1 AND im.role = 'owner' AND i.space <> $2
         ORDER BY i.space ASC, i.id ASC",
    )
    .bind(user.id.as_uuid())
    .bind(&user.username)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| InspectDocumentSummary {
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
        personal_documents,
        owned_circles,
        owned_shared_documents,
    })
}

pub async fn ownership_transfer_circle(
    pool: &PgPool,
    args: &OwnershipTransferCircleArgs,
) -> Result<TransferOutcome> {
    let owner = assert_owner_role(pool).await?;
    let circle = CircleName::try_new(&args.circle)?.into_inner();

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('myctx.reason', 'CLI ownership transfer-circle', true)",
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
        None => anyhow::bail!("circle {circle:?} not found"),
        Some(false) => anyhow::bail!("circle {circle:?} is archived"),
        Some(true) => {}
    }

    let target = resolve_user(&mut *tx, &args.to, true).await?;
    if !target.enabled {
        anyhow::bail!(
            "cannot transfer ownership to disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        anyhow::bail!(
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

pub async fn ownership_transfer_document(
    pool: &PgPool,
    args: &OwnershipTransferDocumentArgs,
) -> Result<TransferOutcome> {
    let owner = assert_owner_role(pool).await?;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('myctx.reason', 'CLI ownership transfer-document', true)",
    )
    .execute(&mut *tx)
    .await?;

    let document_row = sqlx::query(
        "SELECT archived_at IS NULL AS active
         FROM context.documents
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(args.document_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(document_row) = document_row else {
        anyhow::bail!("document {} not found", args.document_id);
    };
    let active: bool = document_row.get("active");
    if !active {
        anyhow::bail!("document {} is archived", args.document_id);
    }

    let target = resolve_user(&mut *tx, &args.to, true).await?;
    if !target.enabled {
        anyhow::bail!(
            "cannot transfer ownership to disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        anyhow::bail!(
            "cannot transfer ownership to retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    let previous_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM context.document_members WHERE document_id = $1 AND user_id = $2",
    )
    .bind(args.document_id)
    .bind(target.id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    if args.dry_run {
        tx.rollback().await?;
        return Ok(TransferOutcome {
            dry_run: true,
            resource_kind: "document",
            resource_id: args.document_id.to_string(),
            target_user_id: target.id,
            target_username: target.username,
            previous_role,
            new_role: "owner",
        });
    }

    if previous_role.as_deref() != Some("owner") {
        // `trg_document_members_before_write` preserves original version bounds on updates,
        // and `trg_audit_acl()` automatically records the exact INSERT or UPDATE in `context.audit_log`.
        sqlx::query(
            "INSERT INTO context.document_members
               (document_id, user_id, role, from_version, from_secret_version, added_by)
             VALUES ($1, $2, 'owner', 1, 1, $3)
             ON CONFLICT (document_id, user_id)
             DO UPDATE SET role = 'owner'",
        )
        .bind(args.document_id)
        .bind(target.id.as_uuid())
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(TransferOutcome {
        dry_run: false,
        resource_kind: "document",
        resource_id: args.document_id.to_string(),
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
                users.into_iter().for_each(|u| {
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
                });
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
            println!("Expires at:           {}", format_ts(inv.expires_at));
            println!("One-time invite URL:  {}", inv.invite_url);
            Ok(())
        }
        UsersCommand::Identities(id_args) => {
            let (uid, username, documents) = list_user_identities(&pool, &id_args.user).await?;
            if id_args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "user_id": uid,
                        "username": username,
                        "identities": documents,
                    }))?
                );
            } else if documents.is_empty() {
                println!("No OIDC identities linked to {username} ({uid}).");
            } else {
                println!(
                    "{:<44} {:<28} {:<26} {:<8}",
                    "ISSUER", "SUBJECT", "EMAIL", "VERIFIED"
                );
                documents.into_iter().for_each(|it| {
                    println!(
                        "{:<44} {:<28} {:<26} {:<8}",
                        it.issuer, it.subject, it.email, it.email_verified
                    );
                });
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
                if report.circles.is_empty() && report.documents.is_empty() {
                    println!("No orphaned circles or documents found.");
                } else {
                    report.circles.iter().for_each(|c| {
                        println!(
                            "[circle] {} (owners={}, reachable={}, reason={})",
                            c.circle, c.total_owners, c.reachable_owners, c.reason
                        );
                    });
                    report.documents.iter().for_each(|i| {
                        println!(
                            "[document]   {} space={} title={:?} (owners={}, reachable={}, reason={})",
                            i.document_id,
                            i.space,
                            i.title,
                            i.total_owners,
                            i.reachable_owners,
                            i.reason
                        );
                    });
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
                println!(
                    "Personal documents:     {}",
                    report.personal_documents.len()
                );
                println!(
                    "Owned circles:      {}",
                    if report.owned_circles.is_empty() {
                        "(none)".to_string()
                    } else {
                        report.owned_circles.join(", ")
                    }
                );
                println!(
                    "Owned shared documents: {}",
                    report.owned_shared_documents.len()
                );
            }
            Ok(())
        }
        OwnershipCommand::TransferCircle(tc_args) => {
            let outcome = ownership_transfer_circle(&pool, &tc_args).await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
        OwnershipCommand::TransferDocument(ti_args) => {
            let outcome = ownership_transfer_document(&pool, &ti_args).await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
    };
    pool.close().await;
    res
}
