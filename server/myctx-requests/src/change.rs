//! What the person reads before they allow a change: what it is, and who can do more or less afterwards.
use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use myctx_access::circles::{
    circle_has_sensitive, lock_own_circle, lock_target, records_that_leave,
};
use myctx_access::requests::{FoundRecord, RequestedRecord};
use myctx_access::rights::{RecordsToChange, lock_records};
use myctx_access::sharing::{FileLeftOut, lock_access};
use myctx_caller::{ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{
    RowEntityUuid, RowTimestamp, RowValidated, collect_entity_uuids, from_sqlx, to_raw_uuids,
};
use myctx_records::trash::{documents_with_in_tx, lock_to_delete};
use myctx_types::{
    AclRole, AssistantAction, CircleAccess, CircleName, RecordKind, RecordUuid, SERVER_ACTORS,
    Sha256Hex, ShareWith, SpaceName, UserId, Username,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::types::Json;

use crate::limits::{assistant_now, limit_changes, merged};
use crate::perform::{Outcome, perform};

/// What the person reads before they allow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub title: String,
    /// Why only the person can allow it.
    pub reason: &'static str,
    /// The sensitive ones first. For a circle those that make it sensitive.
    pub records: Vec<ChangedRecord>,
    /// Who can do more or less afterwards.
    pub effects: Vec<String>,
    /// What the person cannot take back.
    pub lasting: Vec<String>,
    /// More records than the page shows. Only for the digest, so that none of them changes unnoticed.
    pub others: Vec<RecordUuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedRecord {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub revision: i32,
    pub sensitive: bool,
    /// When an assistant last changed it.
    pub by_assistant: Option<Timestamp>,
    /// From the last version of a person, if an assistant made a newer one in the last days. Otherwise it could rename a
    /// record and then ask for it.
    pub title_before: Option<String>,
    /// The earlier version that this is about.
    pub version: Option<i32>,
}

impl Change {
    /// The answer brings this back, so the person allows only what they saw.
    pub fn digest(&self) -> Result<Sha256Hex, ServiceError> {
        let text = serde_json::to_vec(self).map_err(|err| ServiceError::Internal(err.into()))?;
        Ok(Sha256Hex::try_new(hex::encode(Sha256::digest(text)))?)
    }
}

const YOU: &str = "You";

/// A record and what people can do with it, by their name: 1 read, 2 write, 3 owner. The person that is asked is
/// [`YOU`], and a circle that they are not in stands for its members.
#[derive(Debug, Clone)]
pub(crate) struct State {
    pub(crate) record: ChangedRecord,
    space: SpaceName,
    people: BTreeMap<String, i16>,
    /// Since when they have access. They can open what was current then, and what came after it.
    since: BTreeMap<String, Timestamp>,
    /// How many versions the person can open.
    versions: i64,
}

impl State {
    /// After the record is deleted, or the person lost it. Nobody knows then what the others can do, so nothing says that
    /// it changed.
    fn gone(&self, deleted: bool) -> Self {
        let mut gone = self.clone();
        gone.people.retain(|name, _| !deleted && name != YOU);
        gone
    }
}

/// The records that the person can see, in the order of `ids`.
async fn states(tx: &mut UserTx, ids: &[RecordUuid]) -> Result<Vec<State>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.kind, r.title, r.revision, r.sensitive, r.space, a.at AS by_assistant,
           CASE WHEN p.version < a.latest THEN p.title END AS title_before, (
           SELECT coalesce(jsonb_object_agg(p.name, jsonb_build_array(p.level, p.since)), '{}') FROM (
             SELECT x.name, max(x.level) AS level, min(x.since) AS since FROM (
               SELECT CASE WHEN u.id = context.acting_user_id() THEN $2 ELSE context.person_label(u.username, u.display_name) END AS name, a.level, a.since
               FROM (
                 SELECT m.user_id, context.role_rank(m.role) AS level, m.added_at AS since FROM context.record_members m WHERE m.record_id = r.id
                 UNION ALL
                 SELECT m.user_id, least(context.role_rank(m.role), context.role_rank(l.access)), greatest(l.added_at, m.joined_at)
                 FROM context.record_circles l JOIN context.circles c ON c.name = l.circle AND c.archived_at IS NULL
                 JOIN context.circle_members m ON m.circle = l.circle WHERE l.record_id = r.id
               ) a JOIN context.user_directory u ON u.id = a.user_id
               UNION ALL
               SELECT $4 || l.circle, context.role_rank(l.access), l.added_at
               FROM context.record_circles l WHERE l.record_id = r.id AND context.circle_opens_record(l.circle, r.id) AND NOT EXISTS (
                 SELECT FROM context.circle_members m WHERE m.circle = l.circle AND m.user_id = context.acting_user_id())
             ) x GROUP BY x.name
           ) p) AS people,
           (SELECT count(*) FROM context.record_versions v WHERE v.record_id = r.id) AS versions
         FROM unnest($1::uuid[]) WITH ORDINALITY x (id, position) JOIN context.records r ON r.id = x.id
         LEFT JOIN LATERAL (
           SELECT max(v.created_at) AS at, max(v.version) FILTER (WHERE v.created_at > now() - interval '7 days') AS latest
           FROM context.record_versions v WHERE v.record_id = r.id AND v.actor_app <> ALL($3)
         ) a ON true
         LEFT JOIN LATERAL (
           SELECT v.version, v.title FROM context.record_versions v
           WHERE v.record_id = r.id AND v.actor_app = ANY($3) AND v.purge_at IS NULL ORDER BY v.version DESC LIMIT 1
         ) p ON true
         ORDER BY x.position",
    )
    .bind(to_raw_uuids(ids))
    .bind(YOU)
    .bind(SERVER_ACTORS)
    .bind(MEMBERS_OF)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        let Json(people): Json<BTreeMap<String, (i16, Timestamp)>> = row.get("people");
        let title: String = row.get("title");
        let before: Option<String> = row.get("title_before");
        Ok(State {
            record: ChangedRecord {
                id: row.entity_uuid("id")?,
                kind: row.validated("kind")?,
                revision: row.get("revision"),
                sensitive: row.get("sensitive"),
                by_assistant: row.opt_timestamp("by_assistant"),
                title_before: before.filter(|before| *before != title),
                title,
                version: None,
            },
            space: row.validated("space")?,
            versions: row.get("versions"),
            since: people
                .iter()
                .map(|(name, (_, since))| (name.clone(), *since))
                .collect(),
            people: people
                .into_iter()
                .map(|(name, (level, _))| (name, level))
                .collect(),
        })
    })
    .collect()
}

/// As many as the page shows. More only have a number.
const SHOWN_RECORDS: usize = 100;

/// The sensitive records of a circle, by title.
async fn sensitive_in(
    tx: &mut UserTx,
    circle: &CircleName,
) -> Result<Vec<RecordUuid>, ServiceError> {
    let ids = sqlx::query_scalar(
        "SELECT r.id FROM context.record_circles l JOIN context.records r ON r.id = l.record_id
         WHERE l.circle = $1 AND r.sensitive ORDER BY lower(r.title), r.id",
    )
    .bind(circle.as_str())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    collect_entity_uuids(ids)
}

/// The records of a circle for the page, and those that it does not show.
async fn listed(
    tx: &mut UserTx,
    ids: &[RecordUuid],
) -> Result<(Vec<ChangedRecord>, Vec<RecordUuid>), ServiceError> {
    let (shown, others) = ids.split_at(ids.len().min(SHOWN_RECORDS));
    let records = states(tx, shown).await?.into_iter();
    Ok((records.map(|state| state.record).collect(), others.to_vec()))
}

/// The other members of a circle, or only its other owners.
async fn members(
    tx: &mut UserTx,
    circle: &CircleName,
    owners: bool,
) -> Result<Vec<String>, ServiceError> {
    sqlx::query_scalar(
        "SELECT context.person_label(u.username, u.display_name)
         FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
         WHERE m.circle = $1 AND m.user_id <> context.acting_user_id() AND (m.role = 'owner' OR NOT $2) ORDER BY 1",
    )
    .bind(circle.as_str())
    .bind(owners)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// When and by whom an earlier version was saved.
async fn version_from(
    tx: &mut UserTx,
    id: RecordUuid,
    version: i32,
) -> Result<Option<String>, ServiceError> {
    let from: Option<Option<String>> = sqlx::query_scalar(
        "SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || ' by ' || context.person_name(created_by)
         FROM context.record_versions WHERE record_id = $1 AND version = $2",
    )
    .bind(id.as_uuid())
    .bind(version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(from
        .flatten()
        .map(|from| format!("That version is from {from}.")))
}

/// `Dad (dad)`. Anyone can choose a display name, so the username is always there.
async fn person(tx: &mut UserTx, member: &Username) -> Result<String, ServiceError> {
    sqlx::query_scalar(
        "SELECT context.person_label(username, display_name) FROM context.user_directory WHERE username = $1",
    )
    .bind(member.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Member does not exist."))
}

/// Whether a member of a circle stays an owner with this role, or stays none. PostgreSQL leaves only the rest to the person.
async fn ownership_stays(
    tx: &mut UserTx,
    circle: &CircleName,
    member: &Username,
    role: AclRole,
) -> Result<bool, ServiceError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
         WHERE m.circle = $1 AND u.username = $2 AND (m.role = 'owner') = $3)",
    )
    .bind(circle.as_str())
    .bind(member.as_str())
    .bind(role.is_owner())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Whether there is still something to do. Somebody can have done it since the assistant asked.
async fn is_due(tx: &mut UserTx, action: &AssistantAction) -> Result<bool, ServiceError> {
    let (sql, name) = match action {
        AssistantAction::MarkOrdinary { .. } => (
            "SELECT EXISTS (SELECT FROM context.records WHERE id = ANY($1) AND sensitive)",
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
        AssistantAction::JoinOwnership { circle, .. } => (
            "SELECT NOT EXISTS (SELECT FROM context.circles WHERE name = $2 AND auto_co_own)",
            Some(circle.as_str()),
        ),
        _ => return Ok(true),
    };
    sqlx::query_scalar(sql)
        .bind(to_raw_uuids(action.records()))
        .bind(name)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

fn like_this() -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, "It is like this already.")
}

/// What a change did, in the words of the page for a click.
#[derive(Debug)]
pub struct AccessChanged {
    pub records: Vec<RequestedRecord>,
    /// Who can do more or less now, and what followed. Empty if that stays as it was.
    pub effects: Vec<String>,
    /// Records where somebody keeps a higher role.
    pub kept: Vec<RecordUuid>,
    pub files_left_out: Vec<FileLeftOut>,
    /// After a deletion: the last day in the trash.
    pub purge_at: Option<Timestamp>,
}

/// Take the locks of a change of access before anything is read. Otherwise the person allows, and `effects` names, what
/// somebody else changes while this waits. The other actions compare revisions after their locks.
async fn lock(tx: &mut UserTx, action: &AssistantAction) -> Result<(), ServiceError> {
    let (into, out_of) = match action {
        // All in one pass, also those that they may change but do not own. The approvals of those that move come later.
        AssistantAction::Move { ids, space } => {
            lock_target(tx, space.as_str()).await?;
            lock_records(tx, ids).await?;
            return Ok(());
        }
        AssistantAction::Delete { ids, .. } => return lock_to_delete(tx, ids).await,
        // Whether the console asks depends on what the circle is now.
        AssistantAction::RestoreCircle { circle }
        | AssistantAction::JoinOwnership { circle, .. }
        | AssistantAction::SetCircleMemberRole { circle, .. } => {
            lock_own_circle(tx, circle).await?;
            return Ok(());
        }
        AssistantAction::Share {
            with: ShareWith::Circle(circle, _),
            ..
        } => (Some(circle.as_str()), None),
        AssistantAction::Unshare { circle, .. } => (None, Some(circle)),
        AssistantAction::Share { .. }
        | AssistantAction::UnshareMember { .. }
        | AssistantAction::SetMemberRole { .. }
        | AssistantAction::SetCircleAccess { .. }
        | AssistantAction::Leave { .. } => (None, None),
        _ => return Ok(()),
    };
    lock_access(tx, action.records(), into, out_of).await
}

/// The records after a change, in the order from before. One that is missing then is gone for the person.
fn after(before: &[State], found: Vec<State>, deleted: bool) -> Vec<State> {
    let mut found = found.into_iter().peekable();
    before
        .iter()
        .map(|was| {
            found
                .next_if(|now| now.record.id == was.record.id)
                .unwrap_or_else(|| was.gone(deleted))
        })
        .collect()
}

/// A change that was made, and what it did.
pub(crate) struct Ran {
    /// For the person who has to allow it. Missing if everything was like this already.
    pub(crate) change: Option<Change>,
    pub(crate) outcome: Outcome,
    /// For the one who made it.
    pub(crate) done: AccessChanged,
    /// The console asks first, because PostgreSQL would refuse it to an assistant.
    pub(crate) needs_person: bool,
}

/// [`run`] for a request, which ends if there is nothing left to do.
pub(crate) async fn run_request(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    trash_days: u16,
) -> Result<(Change, Outcome), ServiceError> {
    let ran = run(tx, user, action, &RecordsToChange::new(), trash_days).await?;
    Ok((ran.change.ok_or_else(like_this)?, ran.outcome))
}

/// Make the change and say what is different afterwards. The caller commits or undoes it. `shown` has the revisions that
/// the page showed, and an assistant names none. Making a record ordinary is only checked here, because PostgreSQL may
/// not get a readable text for a look, not even in what is undone. After the person allowed what they saw,
/// `make_ordinary` does it.
pub(crate) async fn run(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    shown: &RecordsToChange,
    trash_days: u16,
) -> Result<Ran, ServiceError> {
    lock(tx, action).await?;
    let before = states(tx, action.records()).await?;
    let is_due = is_due(tx, action).await?;
    let ownership_stays = match action {
        AssistantAction::SetCircleMemberRole {
            circle,
            member,
            role,
        } => ownership_stays(tx, circle, member, *role).await?,
        _ => false,
    };
    let mut effects = Vec::new();
    // Before the change, because then it is gone.
    let ids = match action {
        AssistantAction::LeaveCircle { circle } => {
            Some(records_that_leave(tx, circle, None).await?)
        }
        AssistantAction::RemoveCircleMember { circle, member } => {
            Some(records_that_leave(tx, circle, Some(member)).await?)
        }
        _ => None,
    };
    let leaving = match &ids {
        Some(ids) => Some(listed(tx, ids).await?),
        None => None,
    };
    let mut lose_a_file = Vec::new();
    match (action, action.records()) {
        (
            AssistantAction::Delete {
                version: Some(version),
                ..
            },
            [id],
        ) => effects.extend(version_from(tx, *id, *version).await?),
        (AssistantAction::Delete { version: None, .. }, ids) => {
            lose_a_file = documents_with_in_tx(tx, ids).await?;
        }
        (AssistantAction::SetAssistantAccess { assistant, limits }, _) => {
            let now = assistant_now(tx, assistant).await?;
            let next = merged(&now, limits)?;
            effects.extend(limit_changes(tx, &now, &next).await?);
        }
        _ => {}
    }

    // One that is not found has no revision, and is an error there, with all IDs.
    let mut records: RecordsToChange = action.records().iter().map(|id| (*id, None)).collect();
    records.extend(
        before
            .iter()
            .map(|state| (state.record.id, Some(state.record.revision))),
    );
    let outcome = perform(tx, user, action, records, trash_days).await?;
    // Nothing locks who owns the records of a circle, so others can leave it than the list says.
    if let Some(ids) = ids
        && left_circle(tx).await? != ids.into_iter().collect()
    {
        return Err(ServiceError::tool(
            ErrorCode::VersionConflict,
            "Somebody just changed who owns a record of this circle. Try again.",
        ));
    }
    let found = states(tx, action.records()).await?;
    let still_there: BTreeSet<_> = found.iter().map(|now| now.record.id).collect();
    let deleted = matches!(action, AssistantAction::Delete { .. });
    let after = after(&before, found, deleted);
    let records = after
        .iter()
        .map(|State { record, .. }| RequestedRecord {
            id: record.id,
            found: Some(FoundRecord {
                kind: record.kind,
                title: record.title.clone(),
                revision: still_there.contains(&record.id).then_some(record.revision),
                changed: !outcome.unchanged.contains(&record.id),
            }),
        })
        .collect();
    let (same, changed): (Vec<_>, Vec<_>) = before
        .into_iter()
        .zip(after)
        .partition(|(was, _)| outcome.unchanged.contains(&was.record.id));
    let same: Vec<State> = same.into_iter().map(|(was, _)| was).collect();
    let (before, after): (Vec<_>, Vec<_>) = changed.into_iter().unzip();
    // A repeated call changes nothing, so it needs no check. Otherwise all of them count.
    let is_old = |State { record, .. }: &State| {
        let seen = shown.get(&record.id).copied().flatten();
        seen.is_some_and(|revision| revision != record.revision)
    };
    if !before.is_empty() && before.iter().chain(&same).any(is_old) {
        return Err(ServiceError::tool(
            ErrorCode::VersionConflict,
            "Somebody changed it since you opened the page. Load the page again and look once more.",
        ));
    }
    let moves = match action {
        AssistantAction::Move { .. } => Vec::new(),
        _ => moved(&before, &after),
    };
    let mut done = AccessChanged {
        records,
        effects: differences(&before, &after),
        kept: outcome.kept.clone(),
        files_left_out: outcome.files_left_out.clone(),
        purge_at: outcome.purge_at,
    };
    done.effects.extend(moves.iter().cloned());
    if !is_due || before.is_empty() && !same.is_empty() {
        return Ok(Ran {
            change: None,
            outcome,
            done,
            needs_person: false,
        });
    }
    // From here on only the records that change count.
    effects.extend((!same.is_empty()).then(|| format!("Nothing changes for {}.", titles(&same))));
    let what = match before.as_slice() {
        [one] => titles([one]),
        many => format!("{} records", many.len()),
    };
    let mut lasting = Vec::new();
    let mut to_circle = matches!(
        action,
        AssistantAction::Share {
            with: ShareWith::Circle(..),
            ..
        }
    );
    let title = match action {
        AssistantAction::Move { space, .. } => {
            to_circle =
                sqlx::query_scalar("SELECT EXISTS (SELECT FROM context.circles WHERE name = $1)")
                    .bind(space.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
            let from: BTreeSet<_> = before.iter().map(|state| state.space.to_string()).collect();
            let from: Vec<_> = from.into_iter().collect();
            format!("Move {what} from {} to {space}", all(&from))
        }
        AssistantAction::MarkOrdinary { .. } => {
            effects.push("The assistants of everyone who can open it can then read it and share it with anybody on this server, without asking. That includes its earlier versions.".into());
            effects.push("The search can use its text.".into());
            lasting.push("What assistants have read or shared by then stays so, also if you make it sensitive again.".into());
            format!("Make {what} ordinary, so no longer sensitive")
        }
        AssistantAction::Delete { version, .. } => {
            let (what, them) = match version {
                Some(version) => {
                    effects.push("The version of today stays.".into());
                    (format!("version {version} of {what}"), "it")
                }
                None => (what, it(&before)),
            };
            let days = match trash_days {
                0 => None,
                1 => Some("1 day".to_string()),
                days => Some(format!("{days} days")),
            };
            if let Some(days) = days {
                effects.push(format!(
                    "An owner can restore {them} from the trash for {days}."
                ));
                lasting.push(format!("After {days} nobody can restore {them}."));
                format!("Delete {what}")
            } else {
                lasting.push(format!(
                    "This server has no trash, so nobody can restore {them}."
                ));
                format!("Delete {what} for good")
            }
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
        AssistantAction::Unshare { circle, .. } => {
            effects.push(format!(
                "The members of the circle {circle} can no longer open {} there.",
                it(&before)
            ));
            lasting.push(format!(
                "Only an owner of {} can share {0} with the circle again.",
                it(&before)
            ));
            format!("Take {what} out of the circle {circle}")
        }
        AssistantAction::SetMemberRole { member, role, .. } => match role {
            AclRole::Owner => format!("Make {} an owner of {what}", person(tx, member).await?),
            // A circle can let them do more, so this names only the role. `effects` has the rest.
            // For somebody else only a new owner needs a click, so this is their own role.
            role => format!("Change your own role for {what} from owner to {role}"),
        },
        AssistantAction::UnshareMember { member, .. } => {
            format!("Stop sharing {what} with {}", person(tx, member).await?)
        }
        AssistantAction::SetCircleAccess { circle, access, .. } => format!(
            "Let the circle {circle} {} {what}",
            to_do(*access == CircleAccess::Write)
        ),
        AssistantAction::Leave { .. } => format!("Give up your own access to {what}"),
        AssistantAction::AddCircleMember {
            circle,
            member,
            role,
        }
        | AssistantAction::SetCircleMemberRole {
            circle,
            member,
            role: role @ AclRole::Owner,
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
                        .map_err(from_sqlx)?
                        .unwrap_or_default();
                if co_own {
                    effects.push(format!(
                        "{name} also becomes an owner of what is shared with this circle for changes from now on."
                    ));
                }
                effects.push(format!(
                    "{name} becomes an owner of the circle and can add others."
                ));
                lasting.push(format!("You cannot remove {name} from the circle again."));
            }
            match action {
                AssistantAction::AddCircleMember { .. } => {
                    format!("Add {name} to the circle {circle}")
                }
                _ => format!("Make {name} an owner of the circle {circle}"),
            }
        }
        AssistantAction::SetCircleMemberRole { circle, role, .. } => {
            effects.push("You can no longer change the circle or who is in it.".into());
            effects.extend((!role.can_write()).then(|| {
                "What you do not own you can only read there, and you cannot add anything.".into()
            }));
            lasting.push(
                "You cannot make yourself an owner of the circle again. Only an owner can.".into(),
            );
            format!("Step down as an owner of the circle {circle}")
        }
        AssistantAction::JoinOwnership {
            circle,
            description,
        } => {
            effects.push("Everybody who owns the circle becomes an owner of what is shared with it for changes from now on.".into());
            let owners = members(tx, circle, true).await?;
            effects
                .extend((!owners.is_empty()).then(|| format!("They are you, {}.", all(&owners))));
            effects.push("What is shared with it already stays as it is.".into());
            effects.extend(
                description
                    .as_ref()
                    .map(|text| format!("The new description of the circle: \"{text}\"")),
            );
            lasting.push(
                "Who becomes an owner in this way stays one, also if you turn it off again.".into(),
            );
            format!("Turn on joint ownership of the circle {circle}")
        }
        AssistantAction::RestoreCircle { circle } => {
            effects.push(
                "Its members can open everything in it again, also what is sensitive.".into(),
            );
            let members = members(tx, circle, false).await?;
            effects
                .extend((!members.is_empty()).then(|| format!("They are you, {}.", all(&members))));
            format!("Restore the circle {circle}")
        }
        AssistantAction::RemoveCircleMember { circle, member } => {
            let name = person(tx, member).await?;
            effects.push(format!(
                "{name} can no longer open what is shared only through this circle."
            ));
            format!("Remove {name} from the circle {circle}")
        }
        AssistantAction::LeaveCircle { circle } => {
            effects.push("You can no longer open what is shared only through this circle.".into());
            lasting.push(
                "You cannot join again yourself. An owner of the circle has to add you.".into(),
            );
            format!("Leave the circle {circle}")
        }
        AssistantAction::SetAssistantAccess { assistant, .. } => {
            let name = assistant_now(tx, assistant).await?.name;
            format!("Change what {name} may do")
        }
        // The console adds which one, because this crate cannot read what the items are called.
        AssistantAction::ShowPassword(_) => {
            effects
                .push("The assistant gets this secret once, and its provider can see it.".into());
            effects.push("Your phone asks you too. Approve there only if it shows the words that you see here after you allow it.".into());
            lasting.push(
                "What the assistant got it can use again and show to others, until you change it."
                    .into(),
            );
            "Show an assistant a secret of your password manager".into()
        }
    };

    // What the person cannot take back.
    let for_good = not_yours_again(&before, &after);
    match action {
        // Nobody new gets it, but it matters who has it.
        AssistantAction::MarkOrdinary { .. } => {
            effects.extend(who_can_open(&after));
        }
        AssistantAction::Delete { version: None, .. } => {
            effects.extend(differences_or_none(&before, &after));
            let files = outcome.files_left_out.iter().map(|left| &left.file.title);
            effects.extend(
                (!outcome.files_left_out.is_empty())
                    .then(|| format!("Attached files stay: {}.", quoted(files))),
            );
            effects.extend((!lose_a_file.is_empty()).then(|| {
                let documents = quoted(lose_a_file.iter());
                format!("Also taken off: {documents}.")
            }));
        }
        AssistantAction::Delete { .. }
        | AssistantAction::AddCircleMember { .. }
        | AssistantAction::SetCircleMemberRole { .. }
        | AssistantAction::JoinOwnership { .. }
        | AssistantAction::RestoreCircle { .. }
        | AssistantAction::RemoveCircleMember { .. }
        | AssistantAction::LeaveCircle { .. }
        | AssistantAction::SetAssistantAccess { .. }
        | AssistantAction::ShowPassword(_) => {}
        _ => {
            effects.extend(differences_or_none(&before, &after));
            lasting.extend(for_good.iter().cloned());
            effects.extend(moves);
            effects.extend(
                to_circle.then(|| "People who join the circle later get the same.".to_string()),
            );
        }
    }
    let new_owner = match action {
        AssistantAction::AddCircleMember { role, .. }
        | AssistantAction::SetCircleMemberRole { role, .. } => role.is_owner(),
        AssistantAction::JoinOwnership { .. } => true,
        _ => before.iter().zip(&after).any(|(was, now)| {
            let owner = AclRole::Owner.level();
            now.people
                .iter()
                .any(|(name, level)| *level == owner && was.people.get(name) != Some(level))
        }),
    };
    let not_yours = before
        .iter()
        .any(|state| state.people.get(YOU) != Some(&AclRole::Owner.level()));
    let mut records: Vec<ChangedRecord> = before.into_iter().map(|state| state.record).collect();
    if let AssistantAction::Delete {
        version: Some(version),
        ..
    } = action
    {
        records
            .iter_mut()
            .for_each(|record| record.version = Some(*version));
    }
    let mut others = Vec::new();
    if let Some((found, more)) = leaving {
        effects.push(if found.is_empty() {
            "Everything stays in the circle, except what is in the trash.".into()
        } else {
            "The records above leave the circle too, because nobody who stays owns them. Its other members can no longer open them there.".into()
        });
        lasting.extend((!found.is_empty()).then(|| {
            "The records do not come back by adding the member again. An owner has to share each one again.".into()
        }));
        (records, others) = (found, more);
    } else if let AssistantAction::AddCircleMember { circle, .. }
    | AssistantAction::RestoreCircle { circle } = action
    {
        // After the change, because an archived circle shows nobody anything.
        let ids = sensitive_in(tx, circle).await?;
        (records, others) = listed(tx, &ids).await?;
    }
    if !others.is_empty() {
        effects.push(format!(
            "There are {} more, which are not listed.",
            others.len()
        ));
    }
    let sensitive = records.iter().any(|record| record.sensitive);
    let needs_person = match action {
        AssistantAction::Move { .. } | AssistantAction::Share { .. } => {
            sensitive || !for_good.is_empty()
        }
        AssistantAction::SetMemberRole { .. }
        | AssistantAction::SetCircleAccess { .. }
        | AssistantAction::UnshareMember { .. } => !for_good.is_empty(),
        AssistantAction::Unshare { .. } => not_yours,
        AssistantAction::AddCircleMember { circle, role, .. } => {
            role.is_owner() || circle_has_sensitive(tx, circle).await?
        }
        AssistantAction::RestoreCircle { circle } => circle_has_sensitive(tx, circle).await?,
        AssistantAction::SetCircleMemberRole { .. } => !ownership_stays,
        _ => true,
    };
    records.extend(same.into_iter().map(|state| state.record));
    records.sort_by_key(|record| !record.sensitive);
    let change = Change {
        title,
        reason: reason(action, sensitive, new_owner),
        records,
        effects,
        lasting,
        others,
    };
    Ok(Ran {
        change: Some(change),
        outcome,
        done,
        needs_person,
    })
}

/// Why this needs a click.
fn reason(action: &AssistantAction, sensitive: bool, new_owner: bool) -> &'static str {
    match action {
        AssistantAction::SetAssistantAccess { .. } => {
            "It needs you, because only you decide what your assistants may do."
        }
        AssistantAction::ShowPassword(_) => {
            "It needs you, because an assistant never gets a secret without you."
        }
        AssistantAction::Delete { .. } => "It needs you, because it deletes something.",
        AssistantAction::RemoveCircleMember { .. }
        | AssistantAction::LeaveCircle { .. }
        | AssistantAction::Leave { .. } => "It needs you, because somebody loses access.",
        AssistantAction::Unshare { .. } => {
            "It needs you, because you do not own this, so you cannot put it back."
        }
        AssistantAction::SetMemberRole { role, .. }
        | AssistantAction::SetCircleMemberRole { role, .. }
            if !role.is_owner() =>
        {
            "It needs you, because you give up a right that you cannot take back."
        }
        AssistantAction::SetMemberRole { .. }
        | AssistantAction::SetCircleMemberRole { .. }
        | AssistantAction::JoinOwnership { .. } => NEW_OWNER,
        _ if new_owner && !sensitive => NEW_OWNER,
        // The person may not find what is sensitive there.
        AssistantAction::RestoreCircle { .. } | AssistantAction::AddCircleMember { .. } => {
            IN_CIRCLE
        }
        // Somebody can have made it ordinary since the assistant asked.
        _ => SENSITIVE,
    }
}

const IN_CIRCLE: &str = "It needs you, because something in this circle is sensitive.";
const SENSITIVE: &str = "It needs you, because it is about something sensitive.";
const NEW_OWNER: &str = "It needs you, because nobody can take away what somebody owns.";

/// `Dad (dad), Lee (lee) and Harvey (harvey)`.
pub(crate) fn all(names: &[String]) -> String {
    match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// `"Visa", "Bank" and "Alarm"`.
fn titles<'a>(records: impl IntoIterator<Item = &'a State>) -> String {
    quoted(records.into_iter().map(|state| &state.record.title))
}

fn quoted<'a>(titles: impl Iterator<Item = &'a String>) -> String {
    let titles: Vec<_> = titles.map(|title| format!("\"{title}\"")).collect();
    all(&titles)
}

fn it<T>(records: &[T]) -> &'static str {
    if records.len() == 1 { "it" } else { "them" }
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
            let some = of.into_iter().filter_map(|index| records.get(index));
            format!("{}: {said}", titles(some))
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

/// Who can open a record or, with the time when it was replaced, one of its earlier versions.
pub(crate) async fn readers(
    tx: &mut UserTx,
    id: RecordUuid,
    replaced_at: Option<Timestamp>,
) -> Result<String, ServiceError> {
    let mut found = states(tx, &[id]).await?;
    if let (Some(replaced_at), [state]) = (replaced_at, found.as_mut_slice()) {
        let State { people, since, .. } = state;
        people.retain(|name, _| since.get(name).is_some_and(|since| *since < replaced_at));
        // Nothing tells when each member of such a circle joined.
        *people = std::mem::take(people)
            .into_iter()
            .map(|(name, level)| {
                if name.starts_with(MEMBERS_OF) {
                    (format!("{name} who were in it before"), level)
                } else {
                    (name, level)
                }
            })
            .collect();
    }
    who_can_open(&found)
        .pop()
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Not found."))
}

/// Who can open a record, and for each earlier version who cannot read it now.
#[derive(Debug)]
pub struct VersionReaders {
    pub who_can_open: String,
    pub new_readers: BTreeMap<i32, String>,
}

pub(crate) async fn version_readers(
    tx: &mut UserTx,
    id: RecordUuid,
) -> Result<Option<VersionReaders>, ServiceError> {
    let found = states(tx, &[id]).await?;
    let ([state], Some(who_can_open)) = (found.as_slice(), who_can_open(&found).pop()) else {
        return Ok(None);
    };
    let new_readers = sqlx::query(
        "SELECT version, replaced_at FROM context.record_history WHERE record_id = $1 AND replaced_at IS NOT NULL",
    )
    .bind(id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .filter_map(|row| {
        let line = new_readers(state, row.timestamp("replaced_at"))?;
        Some((row.get("version"), line))
    })
    .collect();
    Ok(Some(VersionReaders {
        who_can_open,
        new_readers,
    }))
}

/// Who got access only after a version was replaced, so they read it only if somebody restores it. A circle that the
/// person is not in can already let one of them read it. Nothing tells that here.
fn new_readers(state: &State, replaced_at: Timestamp) -> Option<String> {
    let names: Vec<String> = state
        .since
        .iter()
        .filter(|(name, _)| *name != YOU)
        .filter_map(|(name, since)| {
            if *since >= replaced_at {
                Some(name.clone())
            } else {
                name.starts_with(MEMBERS_OF)
                    .then(|| format!("{name} who joined later"))
            }
        })
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "{} cannot read this version now, but can after you restore it.",
            sentence_start(&all(&names))
        )
    })
}

/// A circle that the person is not in starts with a small letter.
fn sentence_start(name: &str) -> String {
    name.strip_prefix("the ")
        .map_or_else(|| name.to_string(), |rest| format!("The {rest}"))
}

/// The other circles that have the record and that the person is not in.
const UNSEEN: &str = "a circle that you are not in";
const MEMBERS_OF: &str = "the members of the circle ";

/// The most that such a circle lets its members do. The person cannot see if `name` is one of them.
fn elsewhere(state: &State, name: &str) -> i16 {
    let circles = state
        .people
        .iter()
        .filter(|(circle, _)| name != YOU && circle.starts_with(MEMBERS_OF));
    circles.map(|(_, level)| *level).max().unwrap_or_default()
}

/// The records that left the circle in this transaction, when somebody left it or was removed.
async fn left_circle(tx: &mut UserTx) -> Result<BTreeSet<RecordUuid>, ServiceError> {
    let left: Vec<sqlx::types::Uuid> =
        sqlx::query_scalar("SELECT current_setting('myctx.left_circle')::uuid[]")
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    Ok(collect_entity_uuids(left)?.into_iter().collect())
}

/// Who can do more or less with the records than before.
fn differences(before: &[State], after: &[State]) -> Vec<String> {
    let changes = before
        .iter()
        .zip(after)
        .enumerate()
        .flat_map(|(index, (was, now))| {
            let lost = was
                .people
                .keys()
                .filter(|name| !now.people.contains_key(*name))
                .map(|name| ((name.clone(), None, elsewhere(now, name) >= 1), index));
            let changed = now
                .people
                .iter()
                .filter(|(name, level)| was.people.get(*name) != Some(level))
                .map(|(name, level)| {
                    let more = elsewhere(now, name) > *level;
                    ((name.clone(), AclRole::from_level(*level), more), index)
                });
            changed.chain(lost).collect::<Vec<_>>()
        });
    let mut lines = about(before, changes, |(name, role, more), it| {
        let circle = name.starts_with(MEMBERS_OF);
        let name = sentence_start(name);
        match role {
            // Some of them can have it directly too.
            None if circle => {
                format!("{name} lose their access to {it} through that circle.")
            }
            Some(AclRole::Read) if circle => {
                format!("{name} can only read {it} through that circle.")
            }
            None if *more => {
                format!("{name} loses this access to {it}, but {UNSEEN} can still give some.")
            }
            None => format!("{name} can no longer open {it}."),
            Some(AclRole::Owner) if name == YOU => format!("You become an owner of {it}."),
            Some(AclRole::Owner) => {
                format!("{name} becomes an owner: can change, share and delete {it}.")
            }
            Some(AclRole::Write) if name == YOU => {
                format!("You can only read and change {it}, and no longer share or delete {it}.")
            }
            Some(AclRole::Write) => format!("{name} can read and change {it}."),
            Some(AclRole::Read) if *more => {
                format!("{name} can read {it}, and {UNSEEN} can allow more.")
            }
            Some(AclRole::Read) => format!("{name} can only read {it}."),
        }
    });
    // What is left can be newer than what is gone, such as a circle that got the record later.
    let fewer = before
        .iter()
        .zip(after)
        .enumerate()
        .filter(|(_, (was, now))| {
            now.people.contains_key(YOU)
                && now.since.get(YOU) > was.since.get(YOU)
                && now.versions < was.versions
        })
        .map(|(index, _)| ((), index));
    lines.extend(about(before, fewer, |(), it| {
        format!(
            "You can still open {it}, but no longer the versions from before your other access."
        )
    }));
    lines
}

/// The same for the page, which also says that there is nothing.
fn differences_or_none(before: &[State], after: &[State]) -> Vec<String> {
    let lines = differences(before, after);
    if lines.is_empty() {
        return vec!["Nobody gets or loses access now.".into()];
    }
    lines
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Lasting {
    Owner(String),
    Closed,
    NotOwned,
}

/// What the person cannot undo afterwards: a new owner, and the loss of their own rights.
fn not_yours_again(before: &[State], after: &[State]) -> Vec<String> {
    let owner = AclRole::Owner.level();
    let owns = |state: &State, name: &str| state.people.get(name) == Some(&owner);
    let changes = before
        .iter()
        .zip(after)
        .enumerate()
        .flat_map(|(index, (was, now))| {
            let new = now
                .people
                .keys()
                .filter(|name| *name != YOU && owns(now, name) && !owns(was, name));
            let closed = was.people.contains_key(YOU) && !now.people.contains_key(YOU);
            let lost = if closed {
                Some(Lasting::Closed)
            } else {
                (owns(was, YOU) && !owns(now, YOU)).then_some(Lasting::NotOwned)
            };
            new.map(|name| Lasting::Owner(name.clone()))
                .chain(lost)
                .map(|lasting| (lasting, index))
                .collect::<Vec<_>>()
        });
    about(before, changes, |lasting, it| match lasting {
        Lasting::Owner(name) => format!("You cannot take {it} away from {name} again."),
        Lasting::Closed => {
            format!("You cannot give yourself access to {it} again. Only an owner can.")
        }
        Lasting::NotOwned => {
            format!("You cannot make yourself an owner of {it} again. Only an owner can.")
        }
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_does_not_promise_what_an_unseen_circle_can_give() -> anyhow::Result<()> {
        let team = "the members of the circle team";
        let states = |bob: Option<i16>, of_team: i16| {
            let bob = bob.map(|level| ("bob", level));
            let people: Vec<_> = bob.into_iter().chain([(YOU, 3), (team, of_team)]).collect();
            anyhow::Ok([state(&people)?])
        };
        [
            (
                (Some(1), None, 1),
                "bob loses this access to it, but a circle that you are not in can still give some.",
            ),
            (
                (Some(2), Some(1), 2),
                "bob can read it, and a circle that you are not in can allow more.",
            ),
            ((Some(2), Some(1), 1), "bob can only read it."),
            ((Some(1), Some(2), 2), "bob can read and change it."),
        ]
        .into_iter()
        .try_for_each(|((before, after, of_team), said)| {
            let (before, after) = (states(before, of_team)?, states(after, of_team)?);
            assert_eq!(differences(&before, &after), [said]);
            anyhow::Ok(())
        })?;
        // Some of its members can own it.
        assert_eq!(
            differences(&[state(&[(YOU, 3), (team, 1)])?], &[state(&[(YOU, 3)])?]),
            ["The members of the circle team lose their access to it through that circle."]
        );
        Ok(())
    }

    fn state(people: &[(&str, i16)]) -> anyhow::Result<State> {
        Ok(State {
            record: ChangedRecord {
                id: RecordUuid::now_v7(),
                kind: RecordKind::Document,
                title: "Bank".into(),
                revision: 1,
                sensitive: true,
                by_assistant: None,
                title_before: None,
                version: None,
            },
            space: SpaceName::try_new("mom")?,
            people: people
                .iter()
                .map(|(name, level)| ((*name).to_string(), *level))
                .collect(),
            since: BTreeMap::new(),
            versions: 0,
        })
    }

    #[test]
    fn it_names_who_cannot_read_an_earlier_version_yet() -> anyhow::Result<()> {
        let at = Timestamp::from_second;
        let mut bank = state(&[(YOU, 3)])?;
        let team = "the members of the circle team".to_string();
        bank.since = [(YOU.to_string(), at(9)?), ("Dad (dad)".to_string(), at(5)?)].into();
        assert_eq!(new_readers(&bank, at(6)?), None);
        // Whoever comes at that moment sees only what replaced it.
        let dad = "Dad (dad) cannot read this version now, but can after you restore it.";
        assert_eq!(new_readers(&bank, at(5)?).as_deref(), Some(dad));
        bank.since.insert(team, at(4)?);
        let both = "Dad (dad) and the members of the circle team who joined later cannot read this version now, but can after you restore it.";
        assert_eq!(new_readers(&bank, at(5)?).as_deref(), Some(both));
        let circle = "Dad (dad) and the members of the circle team cannot read this version now, but can after you restore it.";
        assert_eq!(new_readers(&bank, at(3)?).as_deref(), Some(circle));
        Ok(())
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
                "Dad (dad) becomes an owner: can change, share and delete it.",
                "alice can read and change it.",
                "lee can only read it.",
            ]
        );
        assert_eq!(
            differences(&after, &before[..]).last().map(String::as_str),
            Some("lee can read and change it.")
        );
        assert_eq!(
            differences_or_none(&before, &before),
            ["Nobody gets or loses access now."]
        );
        assert_eq!(
            not_yours_again(&before, &after),
            ["You cannot take it away from Dad (dad) again."]
        );
        assert_eq!(not_yours_again(&after, &before), [""; 0]);
        let mine = [state(&[(YOU, 3), ("lee", 1)])?];
        let lost = [mine[0].gone(false)];
        assert_eq!(differences(&mine, &lost), ["You can no longer open it."]);
        assert_eq!(
            not_yours_again(&mine, &lost),
            ["You cannot give yourself access to it again. Only an owner can."]
        );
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
                "\"Bank\": The members of the circle team lose their access to it through that circle.",
            ]
        );
        assert_eq!(
            not_yours_again(&before, &after),
            ["\"Bank\": You cannot make yourself an owner of it again. Only an owner can."]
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
            reason: "It is sensitive.",
            records: vec![state(&[])?.record],
            effects: vec!["lee can only read it.".into()],
            lasting: Vec::new(),
            others: Vec::new(),
        };
        let mut other = change.clone();
        other.effects.clear();
        let mut edited = change.clone();
        edited.records[0].revision = 2;
        let mut lasting = change.clone();
        lasting.lasting.push("You cannot remove them again.".into());
        let mut renamed = change.clone();
        renamed.records[0].title_before = Some("Bank login".into());
        assert_ne!(change.digest()?, lasting.digest()?);
        assert_ne!(change.digest()?, renamed.digest()?);
        assert_eq!(change.digest()?, change.digest()?);
        assert_ne!(change.digest()?, other.digest()?);
        assert_ne!(change.digest()?, edited.digest()?);
        let mut longer = change.clone();
        longer.others.push(RecordUuid::now_v7());
        assert_ne!(change.digest()?, longer.digest()?);
        Ok(())
    }

    #[test]
    fn only_a_new_owner_is_the_reason_for_one() -> anyhow::Result<()> {
        let circle = CircleName::try_new("family")?;
        let member = Username::try_new("bob")?;
        let add = |role| AssistantAction::AddCircleMember {
            circle: circle.clone(),
            member: member.clone(),
            role,
        };
        let restore = AssistantAction::RestoreCircle {
            circle: circle.clone(),
        };
        // The person finds nothing sensitive there.
        assert_eq!(reason(&add(AclRole::Read), false, false), IN_CIRCLE);
        assert_eq!(reason(&restore, false, false), IN_CIRCLE);
        assert_eq!(reason(&add(AclRole::Owner), false, true), NEW_OWNER);
        assert_eq!(reason(&add(AclRole::Owner), true, true), IN_CIRCLE);
        // Somebody made it ordinary.
        let share = AssistantAction::Share {
            ids: vec![RecordUuid::now_v7()],
            with: ShareWith::Circle(circle, CircleAccess::Read),
        };
        assert_eq!(reason(&share, false, false), SENSITIVE);
        assert_eq!(reason(&share, false, true), NEW_OWNER);
        Ok(())
    }
}
