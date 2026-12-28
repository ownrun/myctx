//! Changes that an assistant may only ask for. The person allows one in the console, and then the server makes it as
//! the person, in the same transaction as the answer.
use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{Keys, RowEntityUuid, RowTimestamp, RowValidated, to_raw_uuids};
use myctx_types::{
    AUDIT_ACTOR_UI, AclRole, AgentId, AssistantAction, AuditReason, CircleAccess, CircleName,
    EffectiveScopes, NewLimits, QuestionUuid, RecordKind, RecordLevel, RecordUuid, RequestStatus,
    Sha256Hex, ShareWith, SpaceName, StoredOidcIssuer, UnshareWith, UserId, Username,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::types::Json;
use sqlx::{Postgres, Row, Transaction};

use crate::agents::{self, AgentDirectoryEntry, AgentLimits};
use crate::approvals::{self, Decided, approvals};
use crate::circles::{self, InviteCircleMemberParams, MoveDocumentSpaceParams};
use crate::documents::archive::archive_records;
use crate::files::restore_version;
use crate::sharing::{share, unshare};
use crate::{MemberOrder, set_sensitive};

/// The person has seen who gets access, so nothing asks again.
const CONFIRMED: bool = true;

/// What the assistant learns.
#[derive(Debug, Clone)]
pub struct AskedAction {
    pub status: RequestStatus,
    /// The end of the request or of the denial.
    pub ends_at: Option<Timestamp>,
    pub id: Option<QuestionUuid>,
}

/// Ask the person to let the server do something. It tries that first and undoes it, so that the person gets no
/// question about something that cannot work.
pub async fn ask_action(
    pools: &DbPools,
    ctx: &TxContext,
    action: &AssistantAction,
    expected_revision: Option<i32>,
    why: &AuditReason,
) -> Result<AskedAction, AppError> {
    let seen = call_ask(pools, ctx, action, why, false).await?;
    if seen.status != RequestStatus::New {
        return Ok(seen);
    }
    let person = as_person(pools, ctx);
    // Nothing commits this transaction, so it is undone.
    let mut tx = pools.begin_user_tx(&person).await?;
    let change = run(&mut tx, ctx.user_id, action).await?;
    if let (Some(expected), Some(record)) = (expected_revision, change.records.first())
        && expected != record.revision
    {
        return Err(AppError::tool(
            ErrorCode::VersionConflict,
            "The record changed. Load it again before you ask the person.",
        ));
    }
    tx.rollback().await.map_err(AppError::from_sqlx)?;
    call_ask(pools, ctx, action, why, true).await
}

/// The rights with which the server does what the person allowed.
pub fn as_person(pools: &DbPools, ctx: &TxContext) -> TxContext {
    TxContext::read_write(
        ctx.user_id,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI.to_string(),
        None,
        pools.default_statement_timeout(),
    )
}

/// Whether the person allowed exactly this a moment ago. The assistant learns that once, also if it cannot find the
/// record any more.
pub async fn take_request(
    pools: &DbPools,
    ctx: &TxContext,
    action: &AssistantAction,
) -> Result<bool, AppError> {
    let action = action.clone();
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT context.take_request($1)")
                    .bind(Json(&action))
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await
}

/// The ID of the assistant that calls, and whether the person limited it to a selection.
pub async fn calling_assistant(
    pools: &DbPools,
    ctx: &TxContext,
) -> Result<(AgentId, bool), AppError> {
    pools
        .with_user_tx(ctx, |tx| {
            Box::pin(async move {
                let row = sqlx::query("SELECT current_setting('myctx.agent_id') AS id")
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok((row.validated("id")?, crate::only_selected(tx).await?))
            })
        })
        .await
}

async fn call_ask(
    pools: &DbPools,
    ctx: &TxContext,
    action: &AssistantAction,
    why: &AuditReason,
    create: bool,
) -> Result<AskedAction, AppError> {
    let (action, why) = (action.clone(), why.clone());
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let row = sqlx::query("SELECT * FROM context.ask_action($1, $2, $3, $4, $5)")
                    .bind(Json(&action))
                    .bind(to_raw_uuids(action.records()))
                    .bind(action.circle().map(CircleName::as_str))
                    .bind(why.as_str())
                    .bind(create)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok(AskedAction {
                    status: row.validated("status")?,
                    ends_at: row.opt_timestamp("ends_at"),
                    id: row.opt_entity_uuid("request_id")?,
                })
            })
        })
        .await
}

/// A request that waits for the person.
#[derive(Debug, Clone)]
pub struct Request {
    pub id: QuestionUuid,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub reported_name: Option<String>,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    pub unidentified: bool,
    pub why: Option<String>,
    pub asked_at: Timestamp,
    pub answer_until: Timestamp,
    /// Missing if it cannot be done any more, for example because the person did it already.
    pub change: Option<Change>,
}

/// What the person reads before they allow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub title: String,
    pub records: Vec<ChangedRecord>,
    /// Who can do more or less afterwards.
    pub effects: Vec<String>,
    /// Which settings of the assistant this changes. Only for the digest, so that an old page changes nothing.
    pub settings: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedRecord {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub revision: i32,
}

impl Change {
    /// The answer brings this back, so the person allows only what they saw.
    pub fn digest(&self) -> Result<Sha256Hex, AppError> {
        let text = serde_json::to_vec(self).map_err(|err| AppError::Internal(err.into()))?;
        Ok(Sha256Hex::try_new(hex::encode(Sha256::digest(text)))?)
    }
}

/// A request with what it would change now. `None` once it is answered, its time is over, or it belongs to somebody
/// else. This makes the change and undoes it, so `ctx` must be able to write.
pub async fn open_request(
    pools: &DbPools,
    ctx: &TxContext,
    id: QuestionUuid,
) -> Result<Option<Request>, AppError> {
    let mut tx = pools.begin_user_tx(ctx).await?;
    let Some(row) = sqlx::query(
        "SELECT q.action, g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app') AS agent_name,
                q.reported_name, g.client_id, g.issuer, g.client_id = 'external-as' AS unidentified, q.why, q.asked_at, q.answer_until
         FROM context.action_requests q JOIN context.agents g USING (user_id, agent_id) WHERE q.id = $1",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?
    else {
        return Ok(None);
    };
    let Json(action): Json<AssistantAction> = row.get("action");
    let change = run_if_possible(&mut tx, ctx.user_id, id, &action).await?;
    tx.rollback().await.map_err(AppError::from_sqlx)?;
    Ok(Some(Request {
        id,
        agent_id: row.validated("agent_id")?,
        agent_name: row.get("agent_name"),
        reported_name: row.get("reported_name"),
        client: row.get("client_id"),
        issuer: row.validated("issuer")?,
        unidentified: row.get("unidentified"),
        why: row.get("why"),
        asked_at: row.timestamp("asked_at"),
        answer_until: row.timestamp("answer_until"),
        change,
    }))
}

/// Deny a request, or allow it with the digest of the change that the person saw, and make that change. `false` if there
/// is no such open request.
pub async fn answer_request(
    pools: &DbPools,
    ctx: &TxContext,
    id: QuestionUuid,
    seen: Option<Sha256Hex>,
) -> Result<bool, AppError> {
    let (user, keys, allow) = (ctx.user_id, pools.keys().clone(), seen.is_some());
    let answered = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let action: Option<Json<AssistantAction>> =
                    sqlx::query_scalar("SELECT context.answer_request($1, $2)")
                        .bind(id.as_uuid())
                        .bind(allow)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                let Some(Json(action)) = action else {
                    return Ok(false);
                };
                let Some(seen) = seen else {
                    return Ok(true);
                };
                let ordinary = matches!(action, AssistantAction::MarkOrdinary { .. });
                if ordinary {
                    // Editing and sharing them waits, so the look is still true when they change.
                    sqlx::query("SELECT FROM context.records WHERE id = ANY($1) ORDER BY id FOR UPDATE")
                        .bind(to_raw_uuids(action.records()))
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                }
                let now = run_if_possible(tx, user, id, &action).await?;
                let digest = now.as_ref().map(Change::digest).transpose()?;
                let Some(change) = now.filter(|_| digest == Some(seen)) else {
                    // This also undoes the change and the answer.
                    return Err(AppError::tool(
                        ErrorCode::VersionConflict,
                        "Something changed since you opened this. Load the page again and look once more.",
                    ));
                };
                if ordinary {
                    make_ordinary(tx, &change.records, &keys).await?;
                }
                Ok(true)
            })
        })
        .await?;
    if answered && allow {
        pools.wake_file_indexing();
        pools.wake_embeddings();
    }
    Ok(answered)
}

/// `None` if it cannot be done any more. The log says why.
async fn run_if_possible(
    tx: &mut Transaction<'_, Postgres>,
    user: UserId,
    id: QuestionUuid,
    action: &AssistantAction,
) -> Result<Option<Change>, AppError> {
    match run(tx, user, action).await {
        Ok(change) => Ok(Some(change)),
        Err(err) if may_pass(&err) => Err(err),
        Err(err) => {
            tracing::info!(request = %id, error = %err, "a request cannot be done any more");
            Ok(None)
        }
    }
}

/// Decrypt the records that the person saw, now that they allowed it.
async fn make_ordinary(
    tx: &mut Transaction<'_, Postgres>,
    records: &[ChangedRecord],
    keys: &Keys,
) -> Result<(), AppError> {
    let mut records = records.iter().map(|record| (record.id, record.revision));
    let (id, revision) = records.next().ok_or_else(no_record)?;
    let also: Vec<_> = records.collect();
    set_sensitive(tx, id, revision, false, &also, keys).await?;
    Ok(())
}

fn no_record() -> AppError {
    AppError::tool(ErrorCode::InvalidInput, "Name at least one record.")
}

/// Trying again can help, so this says nothing about the request.
fn may_pass(err: &AppError) -> bool {
    matches!(
        err.code(),
        ErrorCode::InternalError | ErrorCode::QueryTimeout | ErrorCode::LockTimeout
    )
}

const YOU: &str = "You";

/// A record and what people can do with it, by their name: 1 read, 2 write, 3 owner. The person that is asked is
/// [`YOU`], and a circle that they are not in stands for its members.
#[derive(Debug, Clone)]
struct State {
    record: ChangedRecord,
    space: SpaceName,
    people: BTreeMap<String, i16>,
}

/// The records that the person can see, in the order of `ids`.
async fn states(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[RecordUuid],
) -> Result<Vec<State>, AppError> {
    sqlx::query(
        "SELECT r.id, r.kind, r.title, r.revision, r.space, (
           SELECT coalesce(jsonb_object_agg(p.name, p.level), '{}') FROM (
             SELECT x.name, max(x.level) AS level FROM (
               SELECT CASE WHEN u.id = context.acting_user_id() THEN $2 ELSE context.person_label(u.username, u.display_name) END AS name, a.level
               FROM (
                 SELECT m.user_id, context.role_rank(m.role) AS level FROM context.record_members m WHERE m.record_id = r.id
                 UNION ALL
                 SELECT m.user_id, least(context.role_rank(m.role), context.role_rank(l.access))
                 FROM context.record_circles l JOIN context.circles c ON c.name = l.circle AND c.archived_at IS NULL
                 JOIN context.circle_members m ON m.circle = l.circle WHERE l.record_id = r.id
               ) a JOIN context.user_directory u ON u.id = a.user_id
               UNION ALL
               SELECT 'the members of the circle ' || l.circle, context.role_rank(l.access)
               FROM context.record_circles l WHERE l.record_id = r.id AND NOT EXISTS (
                 SELECT FROM context.circle_members m WHERE m.circle = l.circle AND m.user_id = context.acting_user_id())
             ) x GROUP BY x.name
           ) p) AS people
         FROM unnest($1::uuid[]) WITH ORDINALITY x (id, position) JOIN context.records r ON r.id = x.id
         ORDER BY x.position",
    )
    .bind(to_raw_uuids(ids))
    .bind(YOU)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|row| {
        let Json(people) = row.get("people");
        Ok(State {
            record: ChangedRecord {
                id: row.entity_uuid("id")?,
                kind: row.validated("kind")?,
                title: row.get("title"),
                revision: row.get("revision"),
            },
            space: row.validated("space")?,
            people,
        })
    })
    .collect()
}

/// `Dad (dad)`. Anyone can choose a display name, so the username is always there.
async fn person(tx: &mut Transaction<'_, Postgres>, member: &Username) -> Result<String, AppError> {
    sqlx::query_scalar(
        "SELECT context.person_label(username, display_name) FROM context.user_directory WHERE username = $1",
    )
    .bind(member.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Member does not exist."))
}

/// Whether there is still something to do. Somebody can have done it since the assistant asked.
async fn is_due(
    tx: &mut Transaction<'_, Postgres>,
    action: &AssistantAction,
) -> Result<bool, AppError> {
    let (sql, name) = match action {
        AssistantAction::MarkOrdinary { .. } => (
            "SELECT EXISTS (SELECT FROM context.records WHERE id = ANY($1) AND sensitive)",
            None,
        ),
        AssistantAction::Restore { .. } => (
            "SELECT EXISTS (SELECT FROM context.records WHERE id = ANY($1) AND archived_at IS NOT NULL)",
            None,
        ),
        AssistantAction::Move { space, .. } => (
            "SELECT EXISTS (SELECT FROM context.records WHERE id = ANY($1) AND space <> $2)",
            Some(space.as_str()),
        ),
        AssistantAction::RestoreCircle { circle } => (
            "SELECT EXISTS (SELECT FROM context.circles WHERE name = $2 AND archived_at IS NOT NULL)",
            Some(circle.as_str()),
        ),
        _ => return Ok(true),
    };
    sqlx::query_scalar(sql)
        .bind(to_raw_uuids(action.records()))
        .bind(name)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

/// Make the change and say what is different afterwards. The caller commits or undoes it. Making a record ordinary is
/// only checked here, because PostgreSQL may not get a readable text for a look, not even in what is undone. After the
/// person allowed what they saw, [`make_ordinary`] does it.
async fn run(
    tx: &mut Transaction<'_, Postgres>,
    user: UserId,
    action: &AssistantAction,
) -> Result<Change, AppError> {
    let before = states(tx, action.records()).await?;
    if before.len() != action.records().len() {
        return Err(AppError::tool(ErrorCode::NotFound, "Not found."));
    }
    if !is_due(tx, action).await? {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "It is like this already.",
        ));
    }
    let what = match before.as_slice() {
        [one] => format!("\"{}\"", one.record.title),
        many => format!("{} records", many.len()),
    };
    let mut effects = Vec::new();
    let mut settings = None;
    let mut to_circle = matches!(
        action,
        AssistantAction::Share {
            with: ShareWith::Circle(..),
            ..
        } | AssistantAction::SetCircleAccess { .. }
    );
    let title = match action {
        AssistantAction::Move { space, .. } => {
            to_circle =
                sqlx::query_scalar("SELECT EXISTS (SELECT FROM context.circles WHERE name = $1)")
                    .bind(space.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
            let from: BTreeSet<_> = before.iter().map(|state| state.space.to_string()).collect();
            let from: Vec<_> = from.into_iter().collect();
            format!("Move {what} from {} to {space}", all(&from))
        }
        AssistantAction::MarkOrdinary { .. } => {
            effects.push("The assistants of everyone who can open it can then use it like any other record, without asking. That includes its earlier versions.".into());
            effects.push("The search can use its text.".into());
            format!("Make {what} ordinary, so no longer sensitive")
        }
        AssistantAction::Restore { ids } => {
            let approved: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM context.record_grants WHERE record_id = ANY($1) AND level IS NOT NULL)",
            )
            .bind(to_raw_uuids(ids))
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
            if approved {
                effects.push("What you allowed an assistant for it counts again.".into());
            }
            format!("Restore {what} from the archive")
        }
        AssistantAction::RestoreVersion { ids: [id], version } => {
            let from: Option<String> = sqlx::query_scalar(
                "SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || ' by ' || context.person_name(created_by)
                 FROM context.record_versions WHERE record_id = $1 AND version = $2",
            )
            .bind(id.as_uuid())
            .bind(version)
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .flatten();
            effects.extend(from.map(|from| format!("That version is from {from}.")));
            effects.push("The version of today stays in the history.".into());
            effects.push("People who got access later can then read the older one too.".into());
            format!("Go back to version {version} of {what}")
        }
        AssistantAction::Share { with, .. } => match with {
            ShareWith::Member(member, AclRole::Owner) => {
                format!("Make {} an owner of {what}", person(tx, member).await?)
            }
            ShareWith::Member(member, role) => {
                format!(
                    "Share {what} with {}, to {}",
                    person(tx, member).await?,
                    to_do(role.can_write())
                )
            }
            ShareWith::Circle(circle, access) => format!(
                "Share {what} with the circle {circle}, to {}",
                to_do(*access == CircleAccess::Write)
            ),
        },
        AssistantAction::Unshare { with, .. } => match with {
            UnshareWith::Member(member) => {
                format!("Stop sharing {what} with {}", person(tx, member).await?)
            }
            UnshareWith::Circle(circle) => {
                format!("Stop sharing {what} with the circle {circle}")
            }
        },
        AssistantAction::SetMemberRole { member, role, .. } => {
            let name = person(tx, member).await?;
            match role {
                AclRole::Owner => format!("Make {name} an owner of {what}"),
                AclRole::Write => format!("Let {name} read and change {what}"),
                AclRole::Read => format!("Let {name} only read {what}"),
            }
        }
        AssistantAction::SetCircleAccess { circle, access, .. } => match access {
            CircleAccess::Write => format!("Let the circle {circle} read and change {what}"),
            CircleAccess::Read => format!("Let the circle {circle} only read {what}"),
        },
        AssistantAction::Leave { .. } => format!("Give up your own access to {what}"),
        AssistantAction::AddCircleMember {
            circle,
            member,
            role,
        }
        | AssistantAction::SetCircleMemberRole {
            circle,
            member,
            role,
        } => {
            let name = person(tx, member).await?;
            effects.push(format!(
                "{name} can read everything in this circle, now and later, also what is sensitive."
            ));
            if role.can_write() {
                effects.push(format!(
                    "{name} can also change what the circle may change."
                ));
            }
            if role.is_owner() {
                let co_own: bool =
                    sqlx::query_scalar("SELECT auto_co_own FROM context.circles WHERE name = $1")
                        .bind(circle.as_str())
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .unwrap_or_default();
                if co_own {
                    effects.push(format!(
                        "{name} also becomes an owner of what is shared with this circle for changes from now on."
                    ));
                }
                effects.push(format!(
                    "{name} becomes an owner of the circle and can add others. You cannot remove them again."
                ));
            }
            match action {
                AssistantAction::AddCircleMember { .. } => {
                    format!("Add {name} to the circle {circle}")
                }
                _ => format!("Change the role of {name} in the circle {circle}"),
            }
        }
        AssistantAction::RestoreCircle { circle } => {
            effects.push(
                "Its members can open everything in it again, also what is sensitive.".into(),
            );
            let members: Vec<String> = sqlx::query_scalar(
                "SELECT context.person_label(u.username, u.display_name)
                 FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
                 WHERE m.circle = $1 AND m.user_id <> context.acting_user_id() ORDER BY 1",
            )
            .bind(circle.as_str())
            .fetch_all(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
            effects
                .extend((!members.is_empty()).then(|| format!("They are you, {}.", all(&members))));
            format!("Restore the circle {circle}")
        }
        AssistantAction::ListAssistants => {
            effects.push("It gets the names and limits of your assistants, and the titles of what you allowed them. If you limited it to a selection, it gets only its own.".into());
            effects.push(READ_ONCE.into());
            "Show your assistants and what they may do".into()
        }
        AssistantAction::ListReads { .. } => {
            effects.push("It gets who opened this, when, and with which assistant.".into());
            effects.push(READ_ONCE.into());
            format!("Show who opened {what}")
        }
        AssistantAction::ListSignIns => {
            effects.push("It gets when you or somebody else signed in, signed out or linked a sign-in, and with which provider.".into());
            effects.push(READ_ONCE.into());
            "Show your latest sign-ins".into()
        }
        AssistantAction::SetAssistantAccess { assistant, limits } => {
            let now = assistant_now(tx, assistant).await?;
            let next = merged(&now, limits)?;
            effects.extend(limit_changes(tx, &now, &next).await?);
            settings = Some(now.revision);
            format!("Change what {} may do", now.name)
        }
        AssistantAction::EndApprovals { assistant, record } => {
            let now = assistant_now(tx, assistant).await?;
            effects.extend(
                approvals(tx, assistant, None)
                    .await?
                    .approvals
                    .into_iter()
                    .filter(|approval| record.is_none_or(|id| id == approval.record_id))
                    .map(|approval| format!("It has to ask again for \"{}\".", approval.title)),
            );
            if effects.is_empty() {
                return Err(AppError::tool(
                    ErrorCode::NotFound,
                    "It has no approval that could end.",
                ));
            }
            format!("End approvals of {}", now.name)
        }
    };

    perform(tx, user, action, &before).await?;
    let after = states(tx, action.records()).await?;
    match action {
        // Nobody new gets it, but it matters who has it.
        AssistantAction::MarkOrdinary { .. } | AssistantAction::Restore { .. } => {
            effects.extend(who_can_open(&after));
        }
        AssistantAction::RestoreVersion { .. }
        | AssistantAction::AddCircleMember { .. }
        | AssistantAction::SetCircleMemberRole { .. }
        | AssistantAction::RestoreCircle { .. }
        | AssistantAction::ListAssistants
        | AssistantAction::SetAssistantAccess { .. }
        | AssistantAction::EndApprovals { .. }
        | AssistantAction::ListReads { .. }
        | AssistantAction::ListSignIns => {}
        _ => {
            effects.extend(differences(&before, &after));
            if !matches!(action, AssistantAction::Move { .. }) {
                effects.extend(moved(&before, &after));
            }
            effects.extend(
                to_circle.then(|| "People who join the circle later get the same.".to_string()),
            );
        }
    }
    Ok(Change {
        title,
        records: before.into_iter().map(|state| state.record).collect(),
        effects,
        settings,
    })
}

/// `Dad (dad), Lee (lee) and Harvey (harvey)`.
fn all(names: &[String]) -> String {
    match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

fn to_do(change: bool) -> &'static str {
    if change { "read and change" } else { "read" }
}

/// Lines with the records that they are about. A line about all records does not name them.
fn about<K: Ord>(
    records: &[State],
    lines: impl Iterator<Item = (K, usize)>,
    say: impl Fn(&K, &str) -> String,
) -> Vec<String> {
    let mut grouped: BTreeMap<K, BTreeSet<usize>> = BTreeMap::new();
    lines.for_each(|(line, record)| {
        grouped.entry(line).or_default().insert(record);
    });
    grouped
        .into_iter()
        .map(|(line, of)| {
            let said = say(&line, if of.len() == 1 { "it" } else { "them" });
            if of.len() == records.len() {
                return said;
            }
            let titles: Vec<String> = of
                .into_iter()
                .filter_map(|index| records.get(index))
                .map(|state| format!("\"{}\"", state.record.title))
                .collect();
            format!("{}: {said}", all(&titles))
        })
        .collect()
}

/// Everybody with access, when nobody new gets it but it matters who has it.
fn who_can_open(records: &[State]) -> Vec<String> {
    let lines = records.iter().enumerate().map(|(index, state)| {
        let others: Vec<String> = state
            .people
            .keys()
            .filter(|name| *name != YOU)
            .cloned()
            .collect();
        (others, index)
    });
    about(records, lines, |others, it| match others.as_slice() {
        [] => format!("Only you can open {it}."),
        [one] => format!("You and {one} can open {it}."),
        more => format!("You, {} can open {it}.", all(more)),
    })
}

/// Who can do more or less with the records than before.
fn differences(before: &[State], after: &[State]) -> Vec<String> {
    if after.len() < before.len() {
        return vec!["You can no longer open it.".into()];
    }
    let changes = before
        .iter()
        .zip(after)
        .enumerate()
        .flat_map(|(index, (was, now))| {
            let lost = was
                .people
                .keys()
                .filter(|name| !now.people.contains_key(*name))
                .map(|name| (name.clone(), None));
            let changed = now
                .people
                .iter()
                .filter(|(name, level)| was.people.get(*name) != Some(level))
                .map(|(name, level)| (name.clone(), AclRole::from_level(*level)));
            changed
                .chain(lost)
                .map(|change| (change, index))
                .collect::<Vec<_>>()
        });
    let lines = about(before, changes, |(name, role), it| {
        // A sentence starts with it.
        let name = name
            .strip_prefix("the ")
            .map_or_else(|| name.clone(), |rest| format!("The {rest}"));
        match role {
            None => format!("{name} can no longer open {it}."),
            Some(AclRole::Owner) if name == YOU => format!("You become an owner of {it}."),
            Some(AclRole::Owner) => format!(
                "{name} becomes an owner: can change, share and delete {it}. You cannot remove them again."
            ),
            Some(AclRole::Write) if name == YOU => {
                format!("You can only read and change {it}, and no longer share or delete {it}.")
            }
            Some(AclRole::Write) => format!("{name} can read and change {it}."),
            Some(AclRole::Read) => format!("{name} can only read {it}."),
        }
    });
    if lines.is_empty() {
        return vec!["Nobody gets or loses access now.".into()];
    }
    lines
}

/// A record that is no longer shared with the circle that it is in goes to another space.
fn moved(before: &[State], after: &[State]) -> Vec<String> {
    let moves = before
        .iter()
        .zip(after)
        .enumerate()
        .filter(|(_, (was, now))| was.space != now.space)
        .map(|(index, (was, now))| ((was.space.to_string(), now.space.to_string()), index));
    about(before, moves, |(from, to), it| {
        format!("This moves {it} from {from} to {to}.")
    })
}

const READ_ONCE: &str = "It can read this once, in the next 10 minutes.";

async fn assistant_now(
    tx: &mut Transaction<'_, Postgres>,
    id: &AgentId,
) -> Result<AgentDirectoryEntry, AppError> {
    agents::all(tx)
        .await?
        .into_iter()
        .find(|agent| agent.id == *id)
        .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "No such assistant."))
}

/// The settings afterwards. Naming circles or records limits the assistant to them.
fn merged(now: &AgentDirectoryEntry, new: &NewLimits) -> Result<AgentLimits, AppError> {
    let named = new.circles.is_some() || new.records.is_some();
    let selected = new.selected.unwrap_or(now.selected || named);
    if named && !selected {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "Name circles and records only for an assistant that is limited to them.",
        ));
    }
    Ok(AgentLimits {
        revision: now.revision,
        selected,
        documents: new.documents.unwrap_or(now.documents),
        files: new.files.unwrap_or(now.files),
        // What is missing stays, also if the person cannot see it now, such as an archived circle.
        records: new.records.clone(),
        circles: new.circles.clone(),
    })
}

/// Old and new settings in words.
async fn limit_changes(
    tx: &mut Transaction<'_, Postgres>,
    now: &AgentDirectoryEntry,
    next: &AgentLimits,
) -> Result<Vec<String>, AppError> {
    let can = |level: RecordLevel| match level {
        RecordLevel::Find => "only find",
        RecordLevel::Read => "find and read",
        RecordLevel::Edit => "find, read and change",
    };
    let same_levels = (now.documents, now.files) == (next.documents, next.files);
    // What stays matters too: the same level opens much more without a selection.
    let mut lines: Vec<String> = [
        ("documents", now.documents, next.documents),
        ("files", now.files, next.files),
    ]
    .into_iter()
    .map(|(kind, before, after)| {
        if before == after {
            format!("It can still {} ordinary {kind}.", can(after))
        } else {
            format!(
                "It can {} ordinary {kind}. Until now: {}.",
                can(after),
                can(before)
            )
        }
    })
    .collect();
    let was = selection(tx, &now.circles, &now.records).await?;
    let will = selection(
        tx,
        next.circles.as_ref().unwrap_or(&now.circles),
        next.records.as_ref().unwrap_or(&now.records),
    )
    .await?;
    match (now.selected, next.selected) {
        (true, false) => {
            lines = vec![
                "It is no longer limited to a selection, and finds everything you can.".into(),
                format!("It can {} ordinary documents.", can(next.documents)),
                format!("It can {} ordinary files.", can(next.files)),
                "It can also create and share records and use your sources, as far as its sign-in allows.".into(),
            ];
        }
        // By ID, because two records can have the same title.
        (_, true) if !now.selected || was != will => {
            let names = |selection: &BTreeMap<String, String>| {
                selection.values().cloned().collect::<Vec<_>>()
            };
            lines.push(if will.is_empty() {
                "It finds nothing until you select something for it.".into()
            } else {
                format!("It finds only {}.", all(&names(&will)))
            });
            if now.selected && !was.is_empty() {
                lines.push(format!("Until now it finds only {}.", all(&names(&was))));
            }
        }
        _ if same_levels => {
            return Err(AppError::tool(
                ErrorCode::InvalidInput,
                "It has these settings already.",
            ));
        }
        (false, _) => lines.push("It still finds everything you can.".into()),
        (true, _) if will.is_empty() => {
            // What the person selected before can be archived now.
            lines.push("It still finds nothing at the moment.".into());
        }
        (true, _) => lines.push(format!(
            "It still finds only {}.",
            all(&will.values().cloned().collect::<Vec<_>>())
        )),
    }
    Ok(lines)
}

/// Circles and titles with their spaces, for the person, by their name or ID.
async fn selection(
    tx: &mut Transaction<'_, Postgres>,
    circles: &[CircleName],
    records: &[RecordUuid],
) -> Result<BTreeMap<String, String>, AppError> {
    let found: Vec<(String, String)> = sqlx::query_as(
        "SELECT name::text, 'the circle ' || name FROM context.circles WHERE name = ANY($1)
         UNION ALL
         SELECT id::text, '\"' || title || '\" in ' || space FROM context.records WHERE id = ANY($2)",
    )
    .bind(circles.iter().map(CircleName::as_str).collect::<Vec<_>>())
    .bind(to_raw_uuids(records))
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let found: BTreeMap<_, _> = found.into_iter().collect();
    let asked: BTreeSet<String> = circles
        .iter()
        .map(ToString::to_string)
        .chain(records.iter().map(ToString::to_string))
        .collect();
    if found.len() != asked.len() {
        return Err(AppError::tool(ErrorCode::NotFound, "Not found."));
    }
    Ok(found)
}

async fn perform(
    tx: &mut Transaction<'_, Postgres>,
    user: UserId,
    action: &AssistantAction,
    before: &[State],
) -> Result<(), AppError> {
    // The first record can bring attached files.
    let mut records = before
        .iter()
        .map(|state| (state.record.id, state.record.revision));
    let first = records.next();
    let also: Vec<_> = records.collect();
    let first = || first.ok_or_else(no_record);
    match action.clone() {
        AssistantAction::Move { space, .. } => {
            let (document_id, revision) = first()?;
            let params = MoveDocumentSpaceParams {
                document_id,
                also,
                target_space: space,
                expected_revision: Some(revision),
                confirm_share_sensitive: CONFIRMED,
                skip_confirm_space: None,
                include_acl: false,
                member_order: MemberOrder::UsernameAsc,
            };
            circles::move_records(tx, &params).await?;
        }
        AssistantAction::MarkOrdinary { .. } => {
            let (id, revision) = first()?;
            crate::records_to_mark(tx, id, revision, &also).await?;
        }
        AssistantAction::Restore { .. } => {
            let (id, revision) = first()?;
            archive_records(tx, id, revision, false, &also).await?;
        }
        AssistantAction::RestoreVersion { version, .. } => {
            let (id, revision) = first()?;
            restore_version(tx, id, revision, version).await?;
        }
        AssistantAction::Share { ids, with } => {
            let all = ids.len();
            if share(tx, ids, &with, CONFIRMED).await?.len() == all {
                return Err(AppError::tool(
                    ErrorCode::ExternalKeyConflict,
                    "They have it already. Change what they can do with `set_member_role` or `set_circle_access`.",
                ));
            }
        }
        AssistantAction::Unshare { ids, with } => {
            let all = ids.len();
            if unshare(tx, ids, &with).await?.len() == all {
                return Err(AppError::tool(
                    ErrorCode::NotFound,
                    "It is not shared with them directly.",
                ));
            }
        }
        AssistantAction::SetMemberRole {
            ids: [id],
            member,
            role,
        } => circles::change_member_role(tx, user, id, &member, role).await?,
        AssistantAction::SetCircleAccess {
            ids: [id],
            circle,
            access,
        } => circles::change_circle_access(tx, id, &circle, access).await?,
        AssistantAction::Leave { ids: [id] } => {
            circles::leave(tx, id).await?;
        }
        AssistantAction::AddCircleMember {
            circle,
            member,
            role,
        } => {
            let params = InviteCircleMemberParams {
                circle,
                member,
                role,
                confirm_share_sensitive: CONFIRMED,
                archived_circle_code: ErrorCode::InvalidInput,
            };
            circles::add_to_circle(tx, &params).await?;
        }
        AssistantAction::SetCircleMemberRole {
            circle,
            member,
            role,
        } => {
            circles::change_circle_role(tx, user, &circle, &member, role, ErrorCode::InvalidInput)
                .await?;
        }
        AssistantAction::RestoreCircle { circle } => {
            circles::archive_circle(tx, &circle, false, CONFIRMED).await?;
        }
        // The assistant reads it with its next call.
        AssistantAction::ListAssistants | AssistantAction::ListSignIns => {}
        AssistantAction::ListReads { ids: [id] } => {
            let logged: bool = sqlx::query_scalar(
                "SELECT sensitive AND context.my_record_access(id) = 3 FROM context.records WHERE id = $1",
            )
            .bind(id.as_uuid())
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
            if !logged {
                return Err(AppError::tool(
                    ErrorCode::InvalidInput,
                    "Nobody can see that. The log shows only who opened a sensitive record, and only to its owners.",
                ));
            }
        }
        AssistantAction::SetAssistantAccess { assistant, limits } => {
            let limits = merged(&assistant_now(tx, &assistant).await?, &limits)?;
            agents::set_access(tx, &assistant, limits).await?;
        }
        AssistantAction::EndApprovals { assistant, record } => {
            approvals::end(tx, &assistant, Decided::Approvals, record).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(people: &[(&str, i16)]) -> anyhow::Result<State> {
        Ok(State {
            record: ChangedRecord {
                id: RecordUuid::now_v7(),
                kind: RecordKind::Document,
                title: "Bank".into(),
                revision: 1,
            },
            space: SpaceName::try_new("mom")?,
            people: people
                .iter()
                .map(|(name, level)| ((*name).to_string(), *level))
                .collect(),
        })
    }

    #[test]
    fn it_says_who_gets_and_who_loses_access() -> anyhow::Result<()> {
        let before = [state(&[("Dad (dad)", 1), ("lee", 2), ("harvey", 1)])?];
        let after = [state(&[
            ("Dad (dad)", 3),
            ("lee", 1),
            ("harvey", 1),
            ("alice", 2),
        ])?];
        assert_eq!(
            differences(&before, &after),
            [
                "Dad (dad) becomes an owner: can change, share and delete it. You cannot remove them again.",
                "alice can read and change it.",
                "lee can only read it.",
            ]
        );
        assert_eq!(
            differences(&after, &before[..]).last().map(String::as_str),
            Some("lee can read and change it.")
        );
        assert_eq!(
            differences(&before, &before),
            ["Nobody gets or loses access now."]
        );
        assert_eq!(differences(&before, &[]), ["You can no longer open it."]);
        Ok(())
    }

    #[test]
    fn it_names_the_person_unseen_circles_and_single_records() -> anyhow::Result<()> {
        let mut bank = state(&[(YOU, 3), ("lee", 1)])?;
        bank.record.title = "Visa".into();
        let team = "the members of the circle team";
        let before = [state(&[(YOU, 3), (team, 1)])?, bank.clone()];
        let after = [state(&[(YOU, 2)])?, bank];
        assert_eq!(
            differences(&before, &after),
            [
                "\"Bank\": You can only read and change it, and no longer share or delete it.",
                "\"Bank\": The members of the circle team can no longer open it.",
            ]
        );
        assert_eq!(
            who_can_open(&before),
            [
                "\"Visa\": You and lee can open it.",
                "\"Bank\": You and the members of the circle team can open it.",
            ]
        );
        assert_eq!(who_can_open(&after[..1]), ["Only you can open it."]);
        Ok(())
    }

    #[test]
    fn the_digest_covers_what_the_person_saw() -> anyhow::Result<()> {
        let change = Change {
            title: "Share".into(),
            records: vec![state(&[])?.record],
            effects: vec!["lee can only read it.".into()],
            settings: Some(1),
        };
        let mut other = change.clone();
        other.effects.clear();
        let mut edited = change.clone();
        edited.records[0].revision = 2;
        let mut limited = change.clone();
        limited.settings = Some(2);
        assert_eq!(change.digest()?, change.digest()?);
        assert_ne!(change.digest()?, other.digest()?);
        assert_ne!(change.digest()?, edited.digest()?);
        assert_ne!(change.digest()?, limited.digest()?);
        Ok(())
    }
}
