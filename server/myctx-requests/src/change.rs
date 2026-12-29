//! What the person reads before they allow a change: what it is, and who can do more or less afterwards.
use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use myctx_access::approvals::approvals_in_tx;
use myctx_access::circles::records_that_leave;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{
    RowEntityUuid, RowTimestamp, RowValidated, collect_entity_uuids, from_sqlx, to_raw_uuids,
};
use myctx_types::{
    AclRole, AssistantAction, CircleAccess, CircleName, RecordKind, RecordUuid, SERVER_ACTORS,
    Sha256Hex, ShareWith, SpaceName, UnshareWith, UserId, Username,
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
    /// Which settings of the assistant this changes. Only for the digest, so that an old page changes nothing.
    pub settings: Option<i64>,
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
    /// The earlier version that it goes back to.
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
}

/// The records that the person can see, in the order of `ids`.
async fn states(tx: &mut UserTx, ids: &[RecordUuid]) -> Result<Vec<State>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.kind, r.title, r.revision, r.sensitive, r.space, a.at AS by_assistant,
           CASE WHEN p.version < a.latest THEN p.title END AS title_before, (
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
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        let Json(people) = row.get("people");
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
            people,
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

/// Whether there is still something to do. Somebody can have done it since the assistant asked.
async fn is_due(tx: &mut UserTx, action: &AssistantAction) -> Result<bool, ServiceError> {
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
        .map_err(from_sqlx)
}

/// Make the change and say what is different afterwards. The caller commits or undoes it. Making a record ordinary is
/// only checked here, because PostgreSQL may not get a readable text for a look, not even in what is undone. After the
/// person allowed what they saw, `make_ordinary` does it.
pub(crate) async fn run(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
) -> Result<(Change, Outcome), ServiceError> {
    let before = states(tx, action.records()).await?;
    if before.len() != action.records().len() {
        return Err(ServiceError::tool(ErrorCode::NotFound, "Not found."));
    }
    if !is_due(tx, action).await? {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "It is like this already.",
        ));
    }
    let what = match before.as_slice() {
        [one] => format!("\"{}\"", one.record.title),
        many => format!("{} records", many.len()),
    };
    let mut effects = Vec::new();
    let mut lasting = Vec::new();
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
        AssistantAction::Restore { ids } => {
            let approved: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM context.record_grants WHERE record_id = ANY($1) AND level IS NOT NULL)",
            )
            .bind(to_raw_uuids(ids))
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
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
            .map_err(from_sqlx)?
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
            .map_err(from_sqlx)?;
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
        AssistantAction::ListAssistants => {
            effects.push("It gets the names and limits of your assistants, and the titles of what you allowed them.".into());
            effects.push(READ_SOON.into());
            "Show your assistants and what they may do".into()
        }
        AssistantAction::ListReads { .. } => {
            effects.push("It gets who opened this, when, and with which assistant.".into());
            effects.push(READ_SOON.into());
            format!("Show who opened {what}")
        }
        AssistantAction::ListSignIns => {
            effects.push("It gets when you or somebody else signed in, signed out or linked a sign-in, and with which provider.".into());
            effects.push(READ_SOON.into());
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
                approvals_in_tx(tx, assistant, None)
                    .await?
                    .approvals
                    .into_iter()
                    .filter(|approval| record.is_none_or(|id| id == approval.record_id))
                    .map(|approval| format!("It has to ask again for \"{}\".", approval.title)),
            );
            if effects.is_empty() {
                return Err(ServiceError::tool(
                    ErrorCode::NotFound,
                    "It has no approval that could end.",
                ));
            }
            format!("End approvals of {}", now.name)
        }
    };

    // Before the change, because then they are gone.
    let leaving = match action {
        AssistantAction::LeaveCircle { circle } => {
            Some(records_that_leave(tx, circle, None).await?)
        }
        AssistantAction::RemoveCircleMember { circle, member } => {
            Some(records_that_leave(tx, circle, Some(member)).await?)
        }
        _ => None,
    };
    let leaving = match leaving {
        Some(found) => {
            let ids: Vec<RecordUuid> = found.into_iter().map(|(id, _)| id).collect();
            Some(listed(tx, &ids).await?)
        }
        None => None,
    };

    let outcome = perform(tx, user, action, &before).await?;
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
        | AssistantAction::RemoveCircleMember { .. }
        | AssistantAction::LeaveCircle { .. }
        | AssistantAction::ListAssistants
        | AssistantAction::SetAssistantAccess { .. }
        | AssistantAction::EndApprovals { .. }
        | AssistantAction::ListReads { .. }
        | AssistantAction::ListSignIns => {}
        _ => {
            effects.extend(differences(&before, &after));
            lasting.extend(not_yours_again(&before, &after));
            if !matches!(action, AssistantAction::Move { .. }) {
                effects.extend(moved(&before, &after));
            }
            effects.extend(
                to_circle.then(|| "People who join the circle later get the same.".to_string()),
            );
        }
    }
    let mut records: Vec<ChangedRecord> = before.into_iter().map(|state| state.record).collect();
    if let AssistantAction::RestoreVersion { version, .. } = action {
        records
            .iter_mut()
            .for_each(|record| record.version = Some(*version));
    }
    let mut others = Vec::new();
    if let Some((found, more)) = leaving {
        effects.push(if found.is_empty() {
            "Everything stays in the circle.".into()
        } else {
            "The records above leave the circle too, because nobody who stays owns them. Its other members can no longer open them there.".into()
        });
        lasting.extend((!found.is_empty()).then(|| {
            "The records do not come back by adding the member again. An owner has to share each one again.".into()
        }));
        (records, others) = (found, more);
    } else if let Some(circle) = action.circle() {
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
    records.sort_by_key(|record| !record.sensitive);
    let change = Change {
        title,
        reason: reason(action),
        records,
        effects,
        lasting,
        settings,
        others,
    };
    Ok((change, outcome))
}

/// Why this needs a click.
fn reason(action: &AssistantAction) -> &'static str {
    match action {
        AssistantAction::ListAssistants
        | AssistantAction::SetAssistantAccess { .. }
        | AssistantAction::EndApprovals { .. }
        | AssistantAction::ListReads { .. }
        | AssistantAction::ListSignIns => {
            "It needs you, because only you decide what your assistants may do and which logs they read."
        }
        AssistantAction::RemoveCircleMember { .. } | AssistantAction::LeaveCircle { .. } => {
            "It needs you, because somebody loses access."
        }
        _ if action.circle().is_some() => {
            "It needs you, because something in this circle is sensitive."
        }
        _ => "It needs you, because it is about something sensitive.",
    }
}

/// `Dad (dad), Lee (lee) and Harvey (harvey)`.
pub(crate) fn all(names: &[String]) -> String {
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
            Some(AclRole::Owner) => {
                format!("{name} becomes an owner: can change, share and delete {it}.")
            }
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

/// What the person cannot undo afterwards: a new owner, and the loss of their own rights.
fn not_yours_again(before: &[State], after: &[State]) -> Vec<String> {
    if after.len() < before.len() {
        return vec!["You cannot give yourself access again. Only an owner can.".into()];
    }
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
            let lost = (owns(was, YOU) && !owns(now, YOU)).then_some((None, index));
            new.map(|name| (Some(name.clone()), index))
                .chain(lost)
                .collect::<Vec<_>>()
        });
    about(before, changes, |name, it| match name {
        Some(name) => format!("You cannot take {it} away from {name} again."),
        None => format!("You cannot make yourself an owner of {it} again. Only an owner can."),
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

const READ_SOON: &str = "It can read this in the next 10 minutes.";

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
            differences(&before, &before),
            ["Nobody gets or loses access now."]
        );
        assert_eq!(differences(&before, &[]), ["You can no longer open it."]);
        assert_eq!(
            not_yours_again(&before, &after),
            ["You cannot take it away from Dad (dad) again."]
        );
        assert_eq!(not_yours_again(&after, &before), [""; 0]);
        assert_eq!(not_yours_again(&before, &[]).len(), 1);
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
            settings: Some(1),
            others: Vec::new(),
        };
        let mut other = change.clone();
        other.effects.clear();
        let mut edited = change.clone();
        edited.records[0].revision = 2;
        let mut limited = change.clone();
        limited.settings = Some(2);
        let mut lasting = change.clone();
        lasting.lasting.push("You cannot remove them again.".into());
        let mut renamed = change.clone();
        renamed.records[0].title_before = Some("Bank login".into());
        assert_ne!(change.digest()?, lasting.digest()?);
        assert_ne!(change.digest()?, renamed.digest()?);
        assert_eq!(change.digest()?, change.digest()?);
        assert_ne!(change.digest()?, other.digest()?);
        assert_ne!(change.digest()?, edited.digest()?);
        assert_ne!(change.digest()?, limited.digest()?);
        let mut longer = change.clone();
        longer.others.push(RecordUuid::now_v7());
        assert_ne!(change.digest()?, longer.digest()?);
        Ok(())
    }
}
