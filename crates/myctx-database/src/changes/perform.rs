//! Make the change: every action asks the topic that has it.
use jiff::Timestamp;
use myctx_types::{AccountAccess, RecordUuid, ShortDescription, UserId};

use crate::access::agents;
use crate::access::agents::limits::{assistant_now, merged};
use crate::access::assistant_action::{AssistantAction, ShareWith, UnshareWith};
use crate::access::circles;
use crate::access::rights::{ShownRevisions, lock_owned};
use crate::access::sharing::{AccessChange, FileLeftOut, change_access_in_tx, move_records_in_tx};
use crate::connected_accounts::assistants::set_assistant_account_in_tx;
use crate::records::trash::{attached_in_tx, delete_in_tx, delete_version_in_tx};
use crate::tx::UserTx;
use crate::{ErrorCode, ServiceError};

/// What the assistant learns about the change, beside the records.
#[derive(Debug, Default)]
pub(super) struct Outcome {
    /// Direct shares raised from read to write.
    pub(super) raised_to_write: Vec<RecordUuid>,
    /// Records that were like this already.
    pub(super) unchanged: Vec<RecordUuid>,
    /// Those of them where somebody keeps a higher role.
    pub(super) kept: Vec<RecordUuid>,
    /// Attached files that the call did not name.
    pub(super) files_left_out: Vec<FileLeftOut>,
    /// After a deletion: the last day in the trash.
    pub(super) purge_at: Option<Timestamp>,
}

pub(super) async fn perform(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    records: ShownRevisions,
    trash_days: u16,
) -> Result<Outcome, ServiceError> {
    let mut outcome = Outcome::default();
    match action.clone() {
        AssistantAction::Move { space, .. } => {
            let moved = move_records_in_tx(tx, &records, &space).await?;
            let unchanged = moved.records.iter().filter(|record| !record.changed);
            outcome.unchanged = unchanged.map(|record| record.id).collect();
            outcome.files_left_out = moved.files_left_out;
        }
        AssistantAction::MarkOrdinary { .. } => {
            let owned = lock_owned(tx, &records).await?;
            outcome.unchanged = owned
                .iter()
                .filter(|record| !record.sensitive)
                .map(|record| record.id)
                .collect();
        }
        AssistantAction::Delete { ids, version: None } => {
            outcome.files_left_out = attached_in_tx(tx, &ids).await?;
            outcome.purge_at = Some(delete_in_tx(tx, &records, trash_days).await?);
        }
        AssistantAction::Delete {
            version: Some(version),
            ..
        } => {
            let (&id, &revision) = records.first_key_value().ok_or_else(no_record)?;
            let revision =
                revision.ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Not found."))?;
            outcome.purge_at =
                Some(delete_version_in_tx(tx, id, revision, trash_days, version).await?);
        }
        AssistantAction::Share { ids, with } => {
            outcome = change_access(tx, user, ids, AccessChange::Share(with)).await?;
        }
        AssistantAction::Unshare { ids, circle } => {
            let change = AccessChange::Unshare(UnshareWith::Circle(circle));
            outcome = change_access(tx, user, ids, change).await?;
        }
        AssistantAction::UnshareMember { ids, member } => {
            let change = AccessChange::Unshare(UnshareWith::Member(member));
            outcome = change_access(tx, user, ids, change).await?;
        }
        AssistantAction::SetMemberRole { ids, member, role } => {
            let change = AccessChange::SetRole(ShareWith::Member(member, role));
            outcome = change_access(tx, user, ids, change).await?;
        }
        AssistantAction::SetCircleAccess {
            ids,
            circle,
            access,
        } => {
            let change = AccessChange::SetRole(ShareWith::Circle(circle, access));
            outcome = change_access(tx, user, ids, change).await?;
        }
        AssistantAction::Leave { ids } => {
            outcome = change_access(tx, user, ids, AccessChange::Leave).await?;
        }
        AssistantAction::AddCircleMember {
            circle,
            member,
            role,
        } => {
            circles::invite_circle_member_in_tx(tx, &circle, &member, role).await?;
        }
        AssistantAction::SetCircleMemberRole {
            circle,
            member,
            role,
        } => {
            circles::set_circle_member_role_in_tx(tx, user, &circle, &member, role).await?;
        }
        AssistantAction::JoinOwnership {
            circle,
            description,
        } => {
            let description = description.map(ShortDescription::into_inner);
            circles::update_circle_in_tx(tx, &circle, description, Some(true)).await?;
        }
        AssistantAction::RemoveCircleMember { circle, member } => {
            circles::remove_circle_member_in_tx(tx, &circle, &member).await?;
        }
        AssistantAction::LeaveCircle { circle } => {
            circles::leave_circle_in_tx(tx, &circle).await?;
        }
        AssistantAction::RestoreCircle { circle } => {
            circles::set_circle_archived_in_tx(tx, &circle, false).await?;
        }
        // The person allows it here. The phone opens the vault later.
        AssistantAction::ShowPassword(_) => {}
        AssistantAction::DeleteMail { .. }
        | AssistantAction::SendMail { .. }
        | AssistantAction::DeleteConnectedFile { .. } => {
            return Err(ServiceError::person_required());
        }
        AssistantAction::SetAssistantAccess { assistant, limits } => {
            let limits = merged(&assistant_now(tx, &assistant).await?, &limits)?;
            agents::save_in_tx(tx, &assistant, limits).await?;
        }
        AssistantAction::UseAccount {
            assistant,
            connected_account_id,
        } => {
            let allow = Some(AccountAccess::Allow);
            set_assistant_account_in_tx(tx, &assistant, connected_account_id, allow).await?;
        }
    }
    Ok(outcome)
}

async fn change_access(
    tx: &mut UserTx,
    user: UserId,
    ids: Vec<RecordUuid>,
    change: AccessChange,
) -> Result<Outcome, ServiceError> {
    let changed = change_access_in_tx(tx, user, ids, &change).await?;
    Ok(Outcome {
        raised_to_write: changed.raised_to_write,
        unchanged: changed.unchanged,
        kept: changed.kept,
        files_left_out: changed.files_left_out,
        purge_at: None,
    })
}

fn no_record() -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, "Name at least one record.")
}
