//! Gives all that one person has to another one, and retires the first account.

use std::collections::HashMap;
use std::hash::Hash;

use anyhow::{Context, Result};
use clap::{Args, ValueEnum};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_age_keys::AgeIdentities;
use myctx_connector_host::{ConnectedAccountRecord, Connectors};
use myctx_database::connected_accounts::accounts::parse_connected_account_row;
use myctx_database::connected_accounts::logins::LoginBinding;
use myctx_database::{RowTimestamp, RowValidated};
use myctx_sealing::Keys;
use myctx_types::{AclRole, UserId};
use serde::Serialize;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::owner::{OwnerTx, assert_owner, begin_owner_tx};
use crate::users::{ResolvedUser, resolve_user};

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
    /// How to handle the documents and files in the source user's personal space (`move` or `archive`)
    #[arg(long, value_enum, default_value_t = MergePersonalDocumentsPolicy::Move)]
    pub personal_documents: MergePersonalDocumentsPolicy,
    /// Preflight and print planned changes without modifying the database
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleUpgrade {
    pub target: String,
    pub previous_role: Option<AclRole>,
    pub new_role: AclRole,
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
    pub connected_accounts_reassigned: usize,
    pub identities_reparented: usize,
    pub web_sessions_revoked: u64,
    pub invites_revoked: usize,
}

/// The role of a person in a circle, or for one record.
#[derive(Clone, Copy)]
struct Membership {
    role: AclRole,
    since: Timestamp,
}

impl Membership {
    fn read(row: &PgRow, since: &str) -> Result<Self> {
        Ok(Self {
            role: row.validated("role")?,
            since: row.timestamp(since),
        })
    }

    /// Nobody loses a role or a date by a merge.
    fn join(self, other: Self) -> Self {
        Self {
            role: self.role.max(other.role),
            since: self.since.min(other.since),
        }
    }
}

/// What the destination gets that it does not have now.
fn role_upgrades<K: Eq + Hash + ToString>(
    from: &[(K, Membership)],
    into: &HashMap<K, Membership>,
) -> Vec<RoleUpgrade> {
    from.iter()
        .filter_map(|(target, member)| {
            let previous_role = into.get(target).map(|has| has.role);
            (previous_role < Some(member.role)).then(|| RoleUpgrade {
                target: target.to_string(),
                previous_role,
                new_role: member.role,
            })
        })
        .collect()
}

struct MergeMembershipPlan {
    personal_documents_affected: i64,
    src_circles: Vec<(String, Membership)>,
    dst_circle_roles: HashMap<String, Membership>,
    circle_role_upgrades: Vec<RoleUpgrade>,
    src_documents: Vec<(Uuid, Membership)>,
    dst_document_roles: HashMap<Uuid, Membership>,
    document_role_upgrades: Vec<RoleUpgrade>,
    identities_count: i64,
    active_web_sessions_count: i64,
    pending_invites_count: i64,
}

async fn lock_merge_users_pair(
    tx: &mut OwnerTx,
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
    let (first_id, second_id) = if src_pre.id < dst_pre.id {
        (src_pre.id, dst_pre.id)
    } else {
        (dst_pre.id, src_pre.id)
    };
    tx.lock_assistant_settings(first_id).await?;
    tx.lock_assistant_settings(second_id).await?;
    let first = resolve_user(&mut **tx, &first_id.to_string(), true).await?;
    let second = resolve_user(&mut **tx, &second_id.to_string(), true).await?;
    let (src, dst) = if first.id == src_pre.id {
        (first, second)
    } else {
        (second, first)
    };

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
    tx: &mut OwnerTx,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
    keys: &Keys,
    systems: &Connectors,
) -> Result<Vec<ConnectedAccountRecord>> {
    // 1. Preflight import key collisions when moving personal documents.
    if personal_documents_policy == MergePersonalDocumentsPolicy::Move {
        let collisions: Vec<String> = sqlx::query_scalar(
            "SELECT s.external_key
             FROM context.records s
             JOIN context.records d
               ON d.space = $2
              AND d.external_key = s.external_key
              AND d.archived_at IS NULL
              AND d.deleted_at IS NULL
             WHERE s.space = $1
               AND s.external_key IS NOT NULL
               AND s.archived_at IS NULL
               AND s.deleted_at IS NULL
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

    // 2. Look for connected accounts of the same name.
    let src_connected_account_rows = sqlx::query(
        "SELECT * FROM ingest.connected_accounts
         WHERE owner_user_id = $1
         ORDER BY id ASC
         FOR UPDATE",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?;

    let dst_connected_account_names: Vec<String> = sqlx::query_scalar(
        "SELECT lower(name) FROM ingest.connected_accounts WHERE owner_user_id = $1",
    )
    .bind(dst.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?;
    // A login is encrypted for its owner, so it must open before it can move.
    let connected_accounts = src_connected_account_rows
        .iter()
        .map(|row| {
            let connected_account = systems.read_account(parse_connected_account_row(row)?)?;
            connected_account.open_login(keys).with_context(|| {
                format!(
                    "the login of connected account {:?} ({}) does not open",
                    connected_account.name, connected_account.id
                )
            })?;
            Ok(connected_account)
        })
        .collect::<Result<Vec<_>>>()?;
    let connected_account_name_collisions: Vec<&str> = connected_accounts
        .iter()
        .map(|connected_account| connected_account.name.as_str())
        .filter(|name| dst_connected_account_names.contains(&name.to_lowercase()))
        .collect();
    if !connected_account_name_collisions.is_empty() {
        anyhow::bail!(
            "merge aborted: connected account name collision(s) between {:?} and {:?}: [{}]",
            src.username,
            dst.username,
            connected_account_name_collisions.join(", ")
        );
    }

    Ok(connected_accounts)
}

async fn load_merge_membership_plan(
    tx: &mut OwnerTx,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
) -> Result<MergeMembershipPlan> {
    let personal_documents_affected: i64 =
        if personal_documents_policy == MergePersonalDocumentsPolicy::Move {
            sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.records WHERE space = $1")
                .bind(&src.username)
                .fetch_one(&mut **tx)
                .await?
        } else {
            sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM context.records WHERE space = $1 AND archived_at IS NULL",
        )
        .bind(&src.username)
        .fetch_one(&mut **tx)
        .await?
        };

    let src_circles: Vec<(String, Membership)> = sqlx::query(
        "SELECT circle, role, joined_at
         FROM context.circle_members
         WHERE user_id = $1
         ORDER BY circle ASC",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| Ok((r.get("circle"), Membership::read(&r, "joined_at")?)))
    .collect::<Result<_>>()?;

    let dst_circle_roles: HashMap<String, Membership> = sqlx::query(
        "SELECT circle, role, joined_at FROM context.circle_members WHERE user_id = $1",
    )
    .bind(dst.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| Ok((r.get("circle"), Membership::read(&r, "joined_at")?)))
    .collect::<Result<_>>()?;

    let circle_role_upgrades = role_upgrades(&src_circles, &dst_circle_roles);

    let src_documents: Vec<(Uuid, Membership)> = sqlx::query(
        "SELECT record_id, role, added_at
         FROM context.record_members
         WHERE user_id = $1
         ORDER BY record_id ASC",
    )
    .bind(src.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| Ok((r.get("record_id"), Membership::read(&r, "added_at")?)))
    .collect::<Result<_>>()?;

    let dst_document_roles: HashMap<Uuid, Membership> = sqlx::query(
        "SELECT record_id, role, added_at
         FROM context.record_members
         WHERE user_id = $1",
    )
    .bind(dst.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| Ok((r.get("record_id"), Membership::read(&r, "added_at")?)))
    .collect::<Result<_>>()?;

    let document_role_upgrades = role_upgrades(&src_documents, &dst_document_roles);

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
    tx: &mut OwnerTx,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    plan: &MergeMembershipPlan,
) -> Result<()> {
    // Temporarily disable only the runtime before-write ACL guards on record_members and
    // circle_members inside this atomic owner transaction (keeping audit triggers and
    // `trg_circle_members_after_delete_detach` active) so owner merge works for disabled
    // source accounts. `version_history_start` would replace the copied `added_at` / `joined_at`
    // with the current time and hide older versions. The personal space of the source is dealt with later.
    sqlx::query(
        "ALTER TABLE context.record_members DISABLE TRIGGER trg_record_members_before_write,
                                             DISABLE TRIGGER trg_record_members_after_delete_leave_space,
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

    // Reconcile `context.record_members` FIRST (ensuring dst already owns all src-owned documents
    // before we touch `circle_members`, preventing `trg_circle_members_after_delete_detach`!).
    for (document_id, member) in &plan.src_documents {
        if let Some(has) = plan.dst_document_roles.get(document_id) {
            let joined = member.join(*has);
            sqlx::query(
                "UPDATE context.record_members
                 SET role = $3, added_at = $4
                 WHERE record_id = $1 AND user_id = $2",
            )
            .bind(document_id)
            .bind(dst.id.as_uuid())
            .bind(joined.role.as_str())
            .bind(joined.since.to_sqlx())
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO context.record_members
                   (record_id, user_id, role, added_at)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(document_id)
            .bind(dst.id.as_uuid())
            .bind(member.role.as_str())
            .bind(member.since.to_sqlx())
            .execute(&mut **tx)
            .await?;
        }
    }

    // Reconcile `context.circle_members`, then remove `src` from circle_members & record_members.
    for (circle, member) in &plan.src_circles {
        if let Some(has) = plan.dst_circle_roles.get(circle) {
            let joined = member.join(*has);
            sqlx::query(
                "UPDATE context.circle_members
                 SET role = $3, joined_at = $4
                 WHERE circle = $1 AND user_id = $2",
            )
            .bind(circle)
            .bind(dst.id.as_uuid())
            .bind(joined.role.as_str())
            .bind(joined.since.to_sqlx())
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO context.circle_members (circle, user_id, role, joined_at)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(circle)
            .bind(dst.id.as_uuid())
            .bind(member.role.as_str())
            .bind(member.since.to_sqlx())
            .execute(&mut **tx)
            .await?;
        }
    }

    // Now, because a selected circle needs its member.
    copy_assistants(tx, src, dst).await?;

    sqlx::query("DELETE FROM context.circle_members WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM context.record_members WHERE user_id = $1")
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
        "ALTER TABLE context.record_members ENABLE TRIGGER trg_record_members_before_write,
                                             ENABLE TRIGGER trg_record_members_after_delete_leave_space,
                                             ENABLE TRIGGER version_history_start",
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The sign-ins of `src` belong to `dst` soon, and with them an assistant gets another ID. Give it there the limits and
/// the settings for connected accounts that it has now. If `dst` is stricter, that counts. Approvals and questions stay
/// behind.
async fn copy_assistants(tx: &mut OwnerTx, src: &ResolvedUser, dst: &ResolvedUser) -> Result<()> {
    // Only for the sign-ins that move. `dst` can have one that belonged to `src` before, with newer limits there.
    let assistants: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.agent_id::text, context.secret_agent_id($2, jsonb_build_object(
           'issuer', a.issuer, 'subject', a.subject, 'client_id', a.client_id))
         FROM context.agents a JOIN mcp.user_identities i USING (user_id, issuer, subject)
         WHERE a.user_id = $1 ORDER BY a.agent_id",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .fetch_all(&mut **tx)
    .await?;
    for (old, new) in &assistants {
        for copy in [
            // `dst` has it already if the sign-in belonged to `dst` before.
            "INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id, last_seen, selected_only, level,
               denials, fallback_name, default_name, custom_name)
             SELECT $3, $4, issuer, subject, client_id, last_seen,
               selected_only OR (SELECT limit_new_agents FROM context.users WHERE id = $3), level, denials, fallback_name,
               CASE WHEN default_name IS NOT NULL THEN context.agent_label($3, $4, client_id, default_name) END,
               CASE WHEN NOT EXISTS (SELECT FROM context.agents o
                 WHERE o.user_id = $3 AND lower(a.custom_name) IN (lower(o.custom_name), lower(o.default_name))) THEN custom_name END
             FROM context.agents a WHERE user_id = $1 AND agent_id = $2
             ON CONFLICT (user_id, agent_id) DO UPDATE SET
               last_seen = greatest(agents.last_seen, excluded.last_seen),
               selected_only = agents.selected_only OR excluded.selected_only,
               level = ('{find,read,edit}'::text[])[least(array_position('{find,read,edit}', agents.level::text),
                 array_position('{find,read,edit}', excluded.level::text))],
               denials = ARRAY(SELECT d FROM (
                 SELECT d FROM unnest(agents.denials || excluded.denials) d ORDER BY d DESC LIMIT 5) last ORDER BY d),
               access_revision = agents.access_revision + 1",
            "INSERT INTO context.agent_records SELECT $3, $4, record_id FROM context.agent_records
             WHERE user_id = $1 AND agent_id = $2 ON CONFLICT DO NOTHING",
            "INSERT INTO context.agent_circles SELECT $3, $4, circle FROM context.agent_circles
             WHERE user_id = $1 AND agent_id = $2 ON CONFLICT DO NOTHING",
            "INSERT INTO context.agent_accounts SELECT $3, $4, connected_account_id, access FROM context.agent_accounts
             WHERE user_id = $1 AND agent_id = $2",
            // The person of `dst` did not let it use these.
            "INSERT INTO context.agent_accounts SELECT $3, $4, c.id, 'ask'
             FROM ingest.connected_accounts c JOIN context.agents a ON a.user_id = c.owner_user_id AND a.agent_id = $4
             WHERE c.owner_user_id = $3 AND c.assistant_access = 'allow' AND a.client_id <> 'external-as'
             ON CONFLICT DO NOTHING",
            // As when the person limits it: an approval outside of the selection ends for good.
            "SELECT context.end_grants(ARRAY(SELECT id FROM context.record_grants
             WHERE user_id = $3 AND agent_id = $4 AND NOT context.agent_allows_record($3, $4, record_id)))",
        ] {
            sqlx::query(copy)
                .bind(src.id.as_uuid())
                .bind(old)
                .bind(dst.id.as_uuid())
                .bind(new)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
}

/// Give `dst` the keys of `src`. Where both use a key, `dst` keeps its own.
/// Runs before the documents move, because a document that changes its space ends its keys.
async fn hand_over_document_keys(
    tx: &mut OwnerTx,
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
        "DELETE FROM context.record_keys k USING context.record_keys s
         WHERE k.user_id = $2 AND s.user_id = $1 AND s.record_id = k.record_id AND s.current
           AND (NOT k.current OR (k.space = $3 AND k.space <> $4))",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .bind(&src.username)
    .bind(personal_space)
    .execute(&mut **tx)
    .await?;
    // A document of `dst` in the trash gives the key up, as it would on the next save.
    sqlx::query(
        "DELETE FROM context.record_keys k USING context.records d
         WHERE d.id = k.record_id AND d.deleted_at IS NOT NULL AND k.user_id = $2
           AND EXISTS (
             SELECT FROM context.record_keys s
             JOIN context.records sd ON sd.id = s.record_id AND sd.deleted_at IS NULL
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
        "INSERT INTO context.record_keys (record_id, user_id, space, key, current)
         SELECT k.record_id, $2, CASE WHEN k.space = $3 THEN $4 ELSE k.space END, k.key, k.current
         FROM context.record_keys k JOIN context.records d ON d.id = k.record_id
         WHERE k.user_id = $1
         -- The first row wins if `src` used a key in both personal spaces.
         ORDER BY d.archived_at IS NOT NULL OR d.deleted_at IS NOT NULL
         ON CONFLICT DO NOTHING",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .bind(&src.username)
    .bind(personal_space)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM context.record_keys WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn apply_merge_documents_connected_accounts_and_identities(
    tx: &mut OwnerTx,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
    connected_accounts: &[ConnectedAccountRecord],
    keys: &Keys,
) -> Result<()> {
    hand_over_document_keys(tx, src, dst, personal_documents_policy).await?;

    // Move or archive `src`'s personal-space documents.
    match personal_documents_policy {
        MergePersonalDocumentsPolicy::Move => {
            sqlx::query("UPDATE context.records SET space = $2 WHERE space = $1")
                .bind(&src.username)
                .bind(&dst.username)
                .execute(&mut **tx)
                .await?;
        }
        MergePersonalDocumentsPolicy::Archive => {
            sqlx::query(
                "UPDATE context.records
                 SET archived_at = COALESCE(archived_at, now())
                 WHERE space = $1 AND archived_at IS NULL",
            )
            .bind(&src.username)
            .execute(&mut **tx)
            .await?;
        }
    }

    // Reassign `ingest.connected_accounts`, with each login encrypted for its new owner, and `ingest.email_triage`.
    sqlx::query("DELETE FROM context.agent_accounts WHERE user_id = $1")
        .bind(src.id.as_uuid())
        .execute(&mut **tx)
        .await?;
    for connected_account in connected_accounts {
        let endpoint = &connected_account.settings.endpoint;
        let login = connected_account.open_login(keys)?;
        let moved = LoginBinding::new(connected_account.id, dst.id, endpoint);
        // Allow would now open it to the assistants of `dst` too. One with a setting of its own keeps that.
        sqlx::query(
            "UPDATE ingest.connected_accounts SET owner_user_id = $2, login = $3, updated_at = now(),
               assistant_access = CASE assistant_access WHEN 'allow' THEN 'ask' ELSE assistant_access END
             WHERE id = $1",
        )
        .bind(connected_account.id.as_uuid())
        .bind(dst.id.as_uuid())
        .bind(moved.seal(keys, &login)?.as_bytes())
        .execute(&mut **tx)
        .await?;
    }

    sqlx::query("UPDATE ingest.email_triage SET owner_user_id = $2 WHERE owner_user_id = $1")
        .bind(src.id.as_uuid())
        .bind(dst.id.as_uuid())
        .execute(&mut **tx)
        .await?;

    // Tokens are checked against the new account from now on. So the sign-ins keep the date of the old one, or a
    // token that was revoked before the merge would work again.
    sqlx::query(
        "UPDATE mcp.user_identities i
         SET user_id = $2,
             tokens_valid_after = GREATEST(i.tokens_valid_after, NULLIF(u.tokens_valid_after, '-infinity'))
         FROM context.users u
         WHERE u.id = $1 AND i.user_id = u.id",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn retire_merged_source_user_and_audit(
    tx: &mut OwnerTx,
    src: &ResolvedUser,
    dst: &ResolvedUser,
    personal_documents_policy: MergePersonalDocumentsPolicy,
    plan: &MergeMembershipPlan,
    connected_accounts_reassigned: usize,
) -> Result<(u64, usize)> {
    // Revoke all `src` sessions & pending invites, advance `tokens_valid_after`, and retire `src`.
    let web_sessions_revoked: i64 = sqlx::query_scalar("SELECT mcp.revoke_web_sessions($1)")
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
             tokens_valid_after = mcp.next_cutoff(tokens_valid_after)
         WHERE id = $1",
    )
    .bind(src.id.as_uuid())
    .bind(dst.id.as_uuid())
    .execute(&mut **tx)
    .await?;

    // Record explicit merge audit event (preserving all historical audit_log rows intact).
    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, record_id, revision, space,
           actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'context.users', 'UPDATE', NULL, NULL, $1,
           'myctx-cli', 'CLI users merge',
           ARRAY['enabled', 'merged_into_user_id'],
           jsonb_build_object('from_user_id', $2, 'from_username', $3),
           jsonb_build_object(
             'from_user_id', $2,
             'into_user_id', $4,
             'into_username', $1,
             'personal_documents_policy', $5,
             'personal_documents_affected', $6,
             'connected_accounts_reassigned', $7,
             'identities_reparented', $8
           )
         )",
    )
    .bind(&dst.username)
    .bind(src.id.as_uuid())
    .bind(&src.username)
    .bind(dst.id.as_uuid())
    .bind(match personal_documents_policy {
        MergePersonalDocumentsPolicy::Move => "move",
        MergePersonalDocumentsPolicy::Archive => "archive",
    })
    .bind(plan.personal_documents_affected)
    .bind(connected_accounts_reassigned as i64)
    .bind(plan.identities_count)
    .execute(&mut **tx)
    .await?;

    Ok((web_sessions_revoked, invites_revoked))
}

/// Atomically merge source user `--from` into destination user `--into`.
pub async fn merge_users(
    pool: &PgPool,
    args: &UsersMergeArgs,
    main_key: Option<&AgeIdentities>,
    systems: &Connectors,
) -> Result<MergeReport> {
    assert_owner(pool).await?;
    let from = resolve_user(pool, &args.from, false).await?;
    // Only logins are encrypted for their owner.
    let has_connected_accounts: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM ingest.connected_accounts WHERE owner_user_id = $1)",
    )
    .bind(from.id.as_uuid())
    .fetch_one(pool)
    .await?;
    let keys = if has_connected_accounts {
        myctx_schema::open_data_key(pool, main_key).await?
    } else {
        Keys::default()
    };

    let mut tx = begin_owner_tx(pool, "CLI users merge").await?;
    tx.lock_users().await?;

    let (src, dst) = lock_merge_users_pair(&mut tx, &args.from, &args.into).await?;
    let connected_accounts =
        preflight_merge_collisions(&mut tx, &src, &dst, args.personal_documents, &keys, systems)
            .await?;
    let plan = load_merge_membership_plan(&mut tx, &src, &dst, args.personal_documents).await?;

    let (web_sessions_revoked, invites_revoked) = if args.dry_run {
        tx.rollback().await?;
        (
            plan.active_web_sessions_count.max(0) as u64,
            plan.pending_invites_count.max(0) as usize,
        )
    } else {
        reconcile_merge_memberships(&mut tx, &src, &dst, &plan).await?;
        apply_merge_documents_connected_accounts_and_identities(
            &mut tx,
            &src,
            &dst,
            args.personal_documents,
            &connected_accounts,
            &keys,
        )
        .await?;
        let revoked = retire_merged_source_user_and_audit(
            &mut tx,
            &src,
            &dst,
            args.personal_documents,
            &plan,
            connected_accounts.len(),
        )
        .await?;
        tx.commit().await?;
        revoked
    };

    Ok(MergeReport {
        dry_run: args.dry_run,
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
        connected_accounts_reassigned: connected_accounts.len(),
        identities_reparented: plan.identities_count.max(0) as usize,
        web_sessions_revoked,
        invites_revoked,
    })
}
