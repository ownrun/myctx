//! Commands for the accounts of people.

mod merge;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_config::load_main_key;
use myctx_connector_host::Connectors;
use myctx_database::RowTimestamp;
use myctx_secret::SecretText;
use myctx_types::{DisplayName, OidcIssuer, OidcSubject, UserId, Username};
use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub use self::merge::{
    MergePersonalDocumentsPolicy, MergeReport, RoleUpgrade, UsersMergeArgs, merge_users,
};
use crate::auth::{
    UsersIdentitiesArgs, UsersInviteArgs, UsersLinkArgs, UsersRevokeSessionsArgs, UsersUnlinkArgs,
    create_user_invite, link_user_identity, list_user_identities, revoke_user_sessions,
    unlink_user_identity,
};
use crate::database::{connect_same_version, resolve_owner_database_url};
use crate::owner::{assert_owner, begin_owner_tx};

#[derive(Debug, Clone, Args)]
pub struct UsersArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, global = true, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<SecretText>,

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

#[derive(Debug, Clone)]
pub struct ResolvedUser {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub enabled: bool,
    pub merged_into_user_id: Option<UserId>,
}

impl ResolvedUser {
    /// `action` is what cannot be done, such as `update`.
    pub(crate) fn refuse_merged(&self, action: &str) -> Result<()> {
        if let Some(merged_into) = self.merged_into_user_id {
            anyhow::bail!(
                "cannot {action} retired user {:?} (merged into {merged_into})",
                self.username
            );
        }
        Ok(())
    }

    /// Refuse a person who is disabled or was merged.
    pub(crate) fn refuse_inactive(&self, action: &str) -> Result<()> {
        if !self.enabled {
            anyhow::bail!("cannot {action} disabled user {:?}", self.username);
        }
        self.refuse_merged(action)
    }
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
        let uname = Username::try_new(trimmed)?.into_inner();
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
    assert_owner(pool).await?;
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
    assert_owner(pool).await?;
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

    let mut tx = begin_owner_tx(pool, "CLI users add").await?;
    tx.lock_users().await?;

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
            "INSERT INTO mcp.user_identities (issuer, subject, user_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&issuer)
        .bind(&subject)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("failed linking OIDC identity for {username:?}"))?;

        sqlx::query(
            "INSERT INTO context.audit_log (
               table_name, action, record_id, revision, space,
               actor_app, change_reason, changed_fields, old_data, new_data
             )
             VALUES (
               'mcp.user_identities', 'INSERT', NULL, NULL, $1,
               'myctx-cli', 'CLI users add',
               ARRAY['issuer', 'subject'],
               NULL,
               jsonb_build_object('user_id', $4, 'issuer', $2, 'subject', $3)
             )",
        )
        .bind(&username)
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
    assert_owner(pool).await?;
    let new_username = args
        .rename
        .as_deref()
        .map(Username::try_new)
        .transpose()?
        .map(Username::into_inner);
    let display_name = args
        .display_name
        .as_deref()
        .map(DisplayName::try_new)
        .transpose()?
        .map(DisplayName::into_inner);

    if new_username.is_none() && display_name.is_none() {
        anyhow::bail!("specify at least one of --rename or --display-name");
    }

    let mut tx = begin_owner_tx(pool, "CLI users update").await?;
    tx.lock_users().await?;

    let target = resolve_user(&mut *tx, &args.user, true).await?;
    target.refuse_merged("update")?;

    let final_username = new_username.as_deref().unwrap_or(&target.username);
    let new_display = display_name.unwrap_or(target.display_name);

    // Updating `username` fires `trg_users_after_rename_space_sync` to sync personal `context.records.space`.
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
    assert_owner(pool).await?;

    let mut tx = begin_owner_tx(pool, "CLI users disable").await?;
    tx.lock_users().await?;

    let target = resolve_user(&mut *tx, raw_user, true).await?;
    target.refuse_merged("disable")?;

    sqlx::query(
        "UPDATE context.users
         SET enabled = FALSE,
             tokens_valid_after = mcp.next_cutoff(tokens_valid_after)
         WHERE id = $1",
    )
    .bind(target.id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let revoked_sessions: i64 = sqlx::query_scalar("SELECT mcp.revoke_web_sessions($1)")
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
               table_name, action, record_id, revision, space,
               actor_app, change_reason, changed_fields, old_data, new_data
             )
             VALUES (
               'mcp.user_invites', 'UPDATE', NULL, NULL, $1,
               'myctx-cli', 'Revoked when user disabled',
               ARRAY['status'],
               jsonb_build_object('user_id', $5, 'invite_id', $2, 'status', 'pending'),
               jsonb_build_object(
                 'user_id',         $5,
                 'invite_id',       $2,
                 'starter_circles', to_jsonb($3::text[]),
                 'expires_at',      $4,
                 'status',          'revoked'
               )
             )",
        )
        .bind(&target.username)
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
    assert_owner(pool).await?;

    let mut tx = begin_owner_tx(pool, "CLI users enable").await?;
    tx.lock_users().await?;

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

pub async fn run_users_cmd(args: UsersArgs, systems: &Connectors) -> Result<()> {
    let url = resolve_owner_database_url(args.database_url.as_ref())?;
    let pool = connect_same_version(&url).await?;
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
            println!("Expires at:           {:.0}", inv.expires_at);
            println!("One-time invite URL:  {}", inv.invite_url.as_ref().expose());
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
            let report =
                merge_users(&pool, &merge_args, load_main_key()?.as_ref(), systems).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    };
    pool.close().await;
    res
}
