//! Make a change, and say what it is and who can do more or less afterwards. Whoever calls this commits or undoes it.
use std::collections::BTreeSet;

use jiff::Timestamp;
use myctx_types::{AccountAccess, AclRole, CircleAccess, RecordUuid, Sha256Hex, UserId};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::access::agents::limits::{assistant_now, limit_changes, merged};
use crate::access::assistant_action::{AssistantAction, ShareWith};
use crate::access::circles::{
    CircleDetail, circle_has_sensitive, left_circle, lock_own_circle, lock_target, other_members,
    ownership_stays, person_label, records_that_leave, sensitive_in,
};
use crate::access::readers::{
    ChangedRecord, Readers, after, differences, differences_or_none, has_new_owner, in_words,
    listed, moved, not_yours_again, quoted, readers, titles, who_can_open,
};
use crate::access::requests::{FoundRecord, RequestedRecord};
use crate::access::rights::{RecordsToChange, ShownRevisions, lock_records};
use crate::access::sharing::{FileLeftOut, lock_access};
use crate::changes::perform::{Outcome, perform};
use crate::connected_accounts::assistants::account_name;
use crate::records::trash::{documents_with_in_tx, lock_to_delete};
use crate::tx::UserTx;
use crate::{ErrorCode, ServiceError, from_sqlx, to_raw_uuids};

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

impl Change {
    /// The answer brings this back, so the person allows only what they saw.
    pub fn digest(&self) -> Result<Sha256Hex, ServiceError> {
        let text = serde_json::to_vec(self).map_err(|err| ServiceError::Internal(err.into()))?;
        Ok(Sha256Hex::try_from_bytes(Sha256::digest(text).into())?)
    }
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
#[derive(Debug, Default)]
pub struct AccessChanged {
    /// Only when an assistant changed the circle itself without a click.
    pub circle: Option<Box<CircleDetail>>,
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
        AssistantAction::MarkOrdinary { .. }
        | AssistantAction::AddCircleMember { .. }
        | AssistantAction::RemoveCircleMember { .. }
        | AssistantAction::LeaveCircle { .. }
        | AssistantAction::SetAssistantAccess { .. }
        | AssistantAction::UseAccount { .. }
        | AssistantAction::SendMail { .. }
        | AssistantAction::DeleteMail { .. }
        | AssistantAction::DeleteConnectedFile { .. }
        | AssistantAction::ShowPassword(_) => return Ok(()),
    };
    lock_access(tx, action.records(), into, out_of).await
}

/// A change that was made, and what it did.
pub(super) struct Ran {
    /// For the person who has to allow it. Missing if everything was like this already.
    pub(super) change: Option<Change>,
    pub(super) outcome: Outcome,
    /// For the one who made it.
    pub(super) done: AccessChanged,
    /// The console asks first, because PostgreSQL would refuse it to an assistant.
    pub(super) needs_person: bool,
}

/// [`run`] for a request, which ends if there is nothing left to do.
pub(super) async fn run_request(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    trash_days: u16,
) -> Result<(Change, Outcome), ServiceError> {
    let ran = run(tx, user, action, None, trash_days).await?;
    Ok((ran.change.ok_or_else(like_this)?, ran.outcome))
}

/// Make the change and say what is different afterwards. The caller commits or undoes it. `shown` has the revisions that
/// the page showed, and an assistant names none. Making a record ordinary is only checked here, because PostgreSQL may
/// not get a readable text for a look, not even in what is undone. After the person allowed what they saw,
/// `make_ordinary` does it.
pub(super) async fn run(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    shown: Option<&RecordsToChange>,
    trash_days: u16,
) -> Result<Ran, ServiceError> {
    lock(tx, action).await?;
    let before = readers(tx, action.records()).await?;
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
    let mut records: ShownRevisions = action.records().iter().map(|id| (*id, None)).collect();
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
    let found = readers(tx, action.records()).await?;
    let still_there: BTreeSet<_> = found.iter().map(|now| now.record.id).collect();
    let deleted = matches!(action, AssistantAction::Delete { .. });
    let after = after(&before, found, deleted);
    let records = after
        .iter()
        .map(|Readers { record, .. }| RequestedRecord {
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
    let same: Vec<Readers> = same.into_iter().map(|(was, _)| was).collect();
    let (before, after): (Vec<_>, Vec<_>) = changed.into_iter().unzip();
    // A repeated call changes nothing, so it needs no check. Otherwise all of them count.
    let is_old = |Readers { record, .. }: &Readers| {
        let seen = shown.and_then(|shown| shown.shown().get(&record.id).copied().flatten());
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
        circle: None,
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
            format!("Move {what} from {} to {space}", in_words(&from))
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
                format!(
                    "Make {} an owner of {what}",
                    person_label(tx, member).await?
                )
            }
            ShareWith::Member(member, role) => {
                format!(
                    "Share {what} with {}, to {}",
                    person_label(tx, member).await?,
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
            AclRole::Owner => format!(
                "Make {} an owner of {what}",
                person_label(tx, member).await?
            ),
            // A circle can let them do more, so this names only the role. `effects` has the rest.
            // For somebody else only a new owner needs a click, so this is their own role.
            role => format!("Change your own role for {what} from owner to {role}"),
        },
        AssistantAction::UnshareMember { member, .. } => {
            format!(
                "Stop sharing {what} with {}",
                person_label(tx, member).await?
            )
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
            let name = person_label(tx, member).await?;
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
            let owners = other_members(tx, circle, true).await?;
            effects.extend(
                (!owners.is_empty()).then(|| format!("They are you, {}.", in_words(&owners))),
            );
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
            let members = other_members(tx, circle, false).await?;
            effects.extend(
                (!members.is_empty()).then(|| format!("They are you, {}.", in_words(&members))),
            );
            format!("Restore the circle {circle}")
        }
        AssistantAction::RemoveCircleMember { circle, member } => {
            let name = person_label(tx, member).await?;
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
        AssistantAction::UseAccount {
            assistant,
            connected_account_id,
        } => {
            let name = assistant_now(tx, assistant).await?.name;
            let (account, kind) = account_name(tx, *connected_account_id).await?;
            effects.push(AccountAccess::allows(kind).into());
            effects.push(
                "This stays until you change it on the page of the account, under Connected accounts."
                    .into(),
            );
            format!("Let {name} use {account}")
        }
        AssistantAction::DeleteMail { .. }
        | AssistantAction::SendMail { .. }
        | AssistantAction::DeleteConnectedFile { .. } => {
            return Err(ServiceError::person_required());
        }
        // The console adds which one, because this cannot read what the items are called.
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
        | AssistantAction::UseAccount { .. }
        | AssistantAction::SendMail { .. }
        | AssistantAction::DeleteMail { .. }
        | AssistantAction::DeleteConnectedFile { .. }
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
        _ => has_new_owner(&before, &after),
    };
    let not_yours = !before.iter().all(Readers::is_yours);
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
        AssistantAction::Move { .. } => sensitive || !for_good.is_empty(),
        AssistantAction::Share { .. } => {
            // A direct reader sees nothing new. Gaining an owner still needs a click.
            !for_good.is_empty()
                || records
                    .iter()
                    .any(|record| record.sensitive && !outcome.raised_to_write.contains(&record.id))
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
        AssistantAction::SetAssistantAccess { .. } | AssistantAction::UseAccount { .. } => {
            "It needs you, because only you decide what your assistants may do."
        }
        AssistantAction::ShowPassword(_) => {
            "It needs you, because an assistant never gets a secret without you."
        }
        AssistantAction::SendMail { .. } => "Only you can send this mail.",
        AssistantAction::Delete { .. }
        | AssistantAction::DeleteMail { .. }
        | AssistantAction::DeleteConnectedFile { .. } => {
            "It needs you, because it deletes something."
        }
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

fn it<T>(records: &[T]) -> &'static str {
    if records.len() == 1 { "it" } else { "them" }
}

fn to_do(change: bool) -> &'static str {
    if change { "read and change" } else { "read" }
}

#[cfg(test)]
mod tests {
    use myctx_types::{CircleName, RecordKind, Username};

    use super::*;

    #[test]
    fn the_digest_covers_what_the_person_saw() -> anyhow::Result<()> {
        let change = Change {
            title: "Share".into(),
            reason: "It is sensitive.",
            records: vec![ChangedRecord {
                id: RecordUuid::now_v7(),
                kind: RecordKind::Document,
                title: "Bank".into(),
                revision: 1,
                sensitive: true,
                by_assistant: None,
                title_before: None,
                version: None,
            }],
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
