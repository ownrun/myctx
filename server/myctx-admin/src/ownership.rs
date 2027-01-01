//! Who owns circles and records: find those without an owner, and give them one.

use anyhow::Result;
use clap::{Args, Subcommand};
use myctx_database::{RowValidated, ServiceError};
use myctx_secret::SecretText;
use myctx_types::{AclRole, CircleName, RecordKind, UserId};
use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::auth::{UserIdentityListItem, list_user_identities};
use crate::database::{connect_same_version, resolve_owner_database_url};
use crate::owner::{assert_owner, begin_owner_tx};
use crate::users::resolve_user;

#[derive(Debug, Clone, Args)]
pub struct OwnershipArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, global = true, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<SecretText>,

    #[command(subcommand)]
    pub command: OwnershipCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum OwnershipCommand {
    /// List active circles, documents and files with zero reachable enabled owners
    Orphans(OwnershipOrphansArgs),
    /// Inspect personal documents and files, owned circles, owned shared documents and files, and identities for a user
    Inspect(OwnershipInspectArgs),
    /// Atomically add or promote a target user to circle owner
    TransferCircle(OwnershipTransferCircleArgs),
    /// Atomically add or promote a target user to owner of a document or file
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
    /// UUID of an active document or file
    pub document_id: Uuid,
    /// Destination enabled username slug or UUID
    #[arg(long)]
    pub to: String,
    /// Print planned change without modifying the database
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, strum::Display)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum OrphanReason {
    NoOwners,
    OwnersDisabledOrUnlinked,
}

impl OrphanReason {
    /// For something without an owner who can sign in.
    fn of(total_owners: i64) -> Self {
        if total_owners == 0 {
            Self::NoOwners
        } else {
            Self::OwnersDisabledOrUnlinked
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanCircleEntry {
    pub circle: String,
    pub total_owners: i64,
    pub reachable_owners: i64,
    pub reason: OrphanReason,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanDocumentEntry {
    pub document_id: Uuid,
    pub kind: RecordKind,
    pub space: String,
    pub title: String,
    pub total_owners: i64,
    pub reachable_owners: i64,
    pub reason: OrphanReason,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphansReport {
    pub circles: Vec<OrphanCircleEntry>,
    pub documents: Vec<OrphanDocumentEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectDocumentSummary {
    pub id: Uuid,
    pub kind: RecordKind,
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
    pub previous_role: Option<AclRole>,
    pub new_role: AclRole,
}

pub async fn ownership_orphans(pool: &PgPool) -> Result<OrphansReport> {
    assert_owner(pool).await?;

    let circle_rows = sqlx::query(
        "SELECT * FROM (SELECT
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
         GROUP BY c.name) counted
         WHERE reachable_owners = 0
         ORDER BY circle ASC",
    )
    .fetch_all(pool)
    .await?;

    let circles = circle_rows
        .into_iter()
        .map(|r| {
            let total_owners: i64 = r.get("total_owners");
            let reachable_owners: i64 = r.get("reachable_owners");
            OrphanCircleEntry {
                circle: r.get("circle"),
                total_owners,
                reachable_owners,
                reason: OrphanReason::of(total_owners),
            }
        })
        .collect();

    let document_rows = sqlx::query(
        "SELECT * FROM (SELECT
           i.id AS document_id,
           i.kind,
           i.space,
           i.title,
           COUNT(im.user_id) FILTER (WHERE im.role = 'owner')::bigint AS total_owners,
           COUNT(im.user_id) FILTER (
             WHERE im.role = 'owner'
               AND u.enabled = TRUE
               AND EXISTS (SELECT 1 FROM mcp.user_identities ui WHERE ui.user_id = u.id)
           )::bigint AS reachable_owners
         FROM context.records i
         LEFT JOIN context.record_members im ON im.record_id = i.id
         LEFT JOIN context.users u ON u.id = im.user_id
         WHERE i.archived_at IS NULL AND i.deleted_at IS NULL
         GROUP BY i.id) counted
         WHERE reachable_owners = 0
         ORDER BY space ASC, document_id ASC",
    )
    .fetch_all(pool)
    .await?;

    let documents = document_rows
        .into_iter()
        .map(|r| {
            let total_owners: i64 = r.get("total_owners");
            let reachable_owners: i64 = r.get("reachable_owners");
            Ok(OrphanDocumentEntry {
                document_id: r.get("document_id"),
                kind: r.validated("kind")?,
                space: r.get("space"),
                title: r.get("title"),
                total_owners,
                reachable_owners,
                reason: OrphanReason::of(total_owners),
            })
        })
        .collect::<Result<_, ServiceError>>()?;

    Ok(OrphansReport { circles, documents })
}

fn inspected(row: sqlx::postgres::PgRow) -> Result<InspectDocumentSummary, ServiceError> {
    Ok(InspectDocumentSummary {
        id: row.get("id"),
        kind: row.validated("kind")?,
        space: row.get("space"),
        title: row.get("title"),
        archived: row.get("archived"),
    })
}

pub async fn ownership_inspect(pool: &PgPool, raw_user: &str) -> Result<OwnershipInspectReport> {
    assert_owner(pool).await?;
    let user = resolve_user(pool, raw_user, false).await?;
    let (_, _, identities) = list_user_identities(pool, &user.id.to_string()).await?;

    let personal_documents = sqlx::query(
        "SELECT id, kind, space, title, archived_at IS NOT NULL AS archived
         FROM context.records
         WHERE space = $1 AND deleted_at IS NULL
         ORDER BY updated_at DESC, id ASC",
    )
    .bind(&user.username)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(inspected)
    .collect::<Result<_, ServiceError>>()?;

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
        "SELECT i.id, i.kind, i.space, i.title, i.archived_at IS NOT NULL AS archived
         FROM context.record_members im
         JOIN context.records i ON i.id = im.record_id
         WHERE im.user_id = $1 AND im.role = 'owner' AND i.space <> $2 AND i.deleted_at IS NULL
         ORDER BY i.space ASC, i.id ASC",
    )
    .bind(user.id.as_uuid())
    .bind(&user.username)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(inspected)
    .collect::<Result<_, ServiceError>>()?;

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
    assert_owner(pool).await?;
    let circle = CircleName::try_new(&args.circle)?.into_inner();

    let mut tx = begin_owner_tx(pool, "CLI ownership transfer-circle").await?;
    tx.lock_users().await?;
    // Nobody merges or disables the person from here on, so the row needs no lock.
    let target = resolve_user(&mut *tx, &args.to, false).await?;
    target.refuse_inactive("transfer ownership to")?;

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

    let previous_role =
        sqlx::query("SELECT role FROM context.circle_members WHERE circle = $1 AND user_id = $2")
            .bind(&circle)
            .bind(target.id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .map(|row| row.validated("role"))
            .transpose()?;

    if args.dry_run {
        tx.rollback().await?;
    } else {
        if previous_role != Some(AclRole::Owner) {
            // `trg_audit_acl()` automatically records the exact INSERT or UPDATE in `context.audit_log`.
            sqlx::query(
                "INSERT INTO context.circle_members (circle, user_id, role)
             VALUES ($1, $2, 'owner')
             ON CONFLICT (circle, user_id) DO UPDATE SET role = 'owner'",
            )
            .bind(&circle)
            .bind(target.id.as_uuid())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    }
    Ok(TransferOutcome {
        dry_run: args.dry_run,
        resource_kind: "circle",
        resource_id: circle,
        target_user_id: target.id,
        target_username: target.username,
        previous_role,
        new_role: AclRole::Owner,
    })
}

pub async fn ownership_transfer_document(
    pool: &PgPool,
    args: &OwnershipTransferDocumentArgs,
) -> Result<TransferOutcome> {
    assert_owner(pool).await?;

    let mut tx = begin_owner_tx(pool, "CLI ownership transfer-document").await?;
    tx.lock_users().await?;
    let target = resolve_user(&mut *tx, &args.to, false).await?;
    target.refuse_inactive("transfer ownership to")?;

    let document_row = sqlx::query(
        "SELECT kind, archived_at IS NULL AND deleted_at IS NULL AS active
         FROM context.records
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(args.document_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(document_row) = document_row else {
        anyhow::bail!("document or file {} not found", args.document_id);
    };
    let kind: RecordKind = document_row.validated("kind")?;
    if !document_row.get::<bool, _>("active") {
        anyhow::bail!("{kind} {} is archived or in the trash", args.document_id);
    }

    let previous_role = sqlx::query(
        "SELECT role FROM context.record_members WHERE record_id = $1 AND user_id = $2",
    )
    .bind(args.document_id)
    .bind(target.id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .map(|row| row.validated("role"))
    .transpose()?;

    if args.dry_run {
        tx.rollback().await?;
    } else {
        if previous_role != Some(AclRole::Owner) {
            // `trg_audit_acl()` automatically records the exact INSERT or UPDATE in `context.audit_log`.
            sqlx::query(
                "INSERT INTO context.record_members
               (record_id, user_id, role)
             VALUES ($1, $2, 'owner')
             ON CONFLICT (record_id, user_id)
             DO UPDATE SET role = 'owner'",
            )
            .bind(args.document_id)
            .bind(target.id.as_uuid())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    }
    Ok(TransferOutcome {
        dry_run: args.dry_run,
        resource_kind: kind.as_str(),
        resource_id: args.document_id.to_string(),
        target_user_id: target.id,
        target_username: target.username,
        previous_role,
        new_role: AclRole::Owner,
    })
}

pub async fn run_ownership_cmd(args: OwnershipArgs) -> Result<()> {
    let url = resolve_owner_database_url(args.database_url.as_ref())?;
    let pool = connect_same_version(&url).await?;
    let res = match args.command {
        OwnershipCommand::Orphans(o_args) => {
            let report = ownership_orphans(&pool).await?;
            if o_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                if report.circles.is_empty() && report.documents.is_empty() {
                    println!("No orphaned circles, documents or files found.");
                } else {
                    report.circles.iter().for_each(|c| {
                        println!(
                            "[circle] {} (owners={}, reachable={}, reason={})",
                            c.circle, c.total_owners, c.reachable_owners, c.reason
                        );
                    });
                    report.documents.iter().for_each(|i| {
                        println!(
                            "[{}] {} space={} title={:?} (owners={}, reachable={}, reason={})",
                            i.kind,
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_test_database::isolated;
    use sqlx::Executor as _;

    use super::*;
    use crate::owner::OwnerTx;

    /// Run this in the transaction and commit it, as soon as another one waits for its locks.
    async fn go_on_when_somebody_waits(
        pool: &PgPool,
        mut tx: OwnerTx,
        then: &'static str,
    ) -> Result<()> {
        let session: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await?;
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(session)
        .fetch_one(pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tx.execute(then).await?;
        Ok(tx.commit().await?)
    }

    #[test]
    fn a_reason_is_the_same_text_in_json_and_on_the_screen() -> Result<()> {
        [(0, "no_owners"), (1, "owners_disabled_or_unlinked")]
            .into_iter()
            .try_for_each(|(total_owners, text)| {
                let reason = OrphanReason::of(total_owners);
                assert_eq!(serde_json::to_value(reason)?, text);
                assert_eq!(reason.to_string(), text);
                Ok(())
            })
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn a_transfer_waits_for_others_and_nobody_is_stopped() -> Result<()> {
        isolated(async |db| {
            let pool = PgPool::connect(&db.owner_url).await?;
            for name in ["alice", "bob", "carol"] {
                db.create_user(name).await?;
            }
            pool.execute("INSERT INTO context.circles (name) VALUES ('family')")
                .await?;
            let document_id: Uuid = sqlx::query_scalar(
                "INSERT INTO context.records (kind, space, title) VALUES ('document', 'alice', 'Lease') RETURNING id",
            )
            .fetch_one(&pool)
            .await?;
            let circle_to = async |to: &str| {
                let args = OwnershipTransferCircleArgs {
                    circle: "family".to_owned(),
                    to: to.to_owned(),
                    dry_run: false,
                };
                ownership_transfer_circle(&pool, &args).await
            };
            let document_to = async |to: &str| {
                let args = OwnershipTransferDocumentArgs {
                    document_id,
                    to: to.to_owned(),
                    dry_run: false,
                };
                ownership_transfer_document(&pool, &args).await
            };
            let add_alice = "SELECT FROM context.users WHERE username = 'alice' FOR UPDATE NOWAIT";

            tokio::time::timeout(Duration::from_secs(30), async {
                // The server adds a member: first the circle or record, then its foreign key locks the person. So a transfer
                // that waits for the circle or record may hold no lock on the person, not even a weak one.
                let mut adding = OwnerTx::begin(&pool).await?;
                adding.execute("SELECT FROM context.circles FOR UPDATE").await?;
                tokio::try_join!(
                    circle_to("alice"),
                    go_on_when_somebody_waits(&pool, adding, add_alice)
                )?;
                let mut adding = OwnerTx::begin(&pool).await?;
                adding.execute("SELECT FROM context.records FOR UPDATE").await?;
                tokio::try_join!(
                    document_to("alice"),
                    go_on_when_somebody_waits(&pool, adding, add_alice)
                )?;

                // A merge: first the people, then what they have.
                let mut merge = OwnerTx::begin(&pool).await?;
                merge.lock_users().await?;
                let (circle, merged) = tokio::join!(
                    circle_to("bob"),
                    go_on_when_somebody_waits(
                        &pool,
                        merge,
                        "SELECT FROM context.circles FOR UPDATE;
                         UPDATE context.users SET enabled = FALSE,
                           merged_into_user_id = (SELECT id FROM context.users WHERE username = 'alice')
                         WHERE username = 'bob'",
                    )
                );
                merged?;
                let mut merge = OwnerTx::begin(&pool).await?;
                merge.lock_users().await?;
                let (document, merged) = tokio::join!(
                    document_to("carol"),
                    go_on_when_somebody_waits(
                        &pool,
                        merge,
                        "SELECT FROM context.records FOR UPDATE;
                         UPDATE context.users SET enabled = FALSE,
                           merged_into_user_id = (SELECT id FROM context.users WHERE username = 'alice')
                         WHERE username = 'carol'",
                    )
                );
                merged?;
                let refused = [circle.err(), document.err()]
                    .map(|err| err.map(|err| err.to_string()).unwrap_or_default());
                assert!(
                    refused.iter().all(|message| message.contains("merged into")),
                    "{refused:?}"
                );
                anyhow::Ok(())
            })
            .await??;
            let owners: Vec<String> = sqlx::query_scalar(
                "SELECT u.username || ' ' || m.role
                 FROM (SELECT user_id, role FROM context.circle_members
                       UNION ALL SELECT user_id, role FROM context.record_members) m
                 JOIN context.users u ON u.id = m.user_id",
            )
            .fetch_all(&pool)
            .await?;
            assert_eq!(owners, ["alice owner", "alice owner"]);
            pool.close().await;
            Ok(())
        })
        .await
    }
}
