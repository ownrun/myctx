//! Make the change: every action asks the service that has it.
use jiff::Timestamp;
use myctx_access::agents;
use myctx_access::circles::{self, InviteCircleMemberParams, MoveRecordsParams};
use myctx_access::rights::{RecordsToChange, lock_owned};
use myctx_access::sharing::{AccessChange, FileLeftOut, change_access_in_tx};
use myctx_caller::{ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_records::trash::{attached_in_tx, delete_in_tx, delete_version_in_tx};
use myctx_types::{AssistantAction, RecordUuid, ShareWith, ShortDescription, UnshareWith, UserId};

use crate::limits::{assistant_now, merged};

/// The person has seen who gets access, so nothing asks again.
const CONFIRMED: bool = true;

/// What the assistant learns about the change, beside the records.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// Records that were like this already.
    pub(crate) unchanged: Vec<RecordUuid>,
    /// Those of them where somebody keeps a higher role.
    pub(crate) kept: Vec<RecordUuid>,
    /// Attached files that the call did not name.
    pub(crate) files_left_out: Vec<FileLeftOut>,
    /// After a deletion: the last day in the trash.
    pub(crate) purge_at: Option<Timestamp>,
}

pub(crate) async fn perform(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    records: RecordsToChange,
    trash_days: u16,
) -> Result<Outcome, ServiceError> {
    let mut outcome = Outcome::default();
    match action.clone() {
        AssistantAction::Move { space, .. } => {
            let params = MoveRecordsParams {
                records,
                target_space: space,
                confirm_share_sensitive: CONFIRMED,
                skip_confirm_space: None,
            };
            let moved = circles::move_records_in_tx(tx, &params).await?;
            let unchanged = moved.records.iter().filter(|record| !record.changed);
            outcome.unchanged = unchanged.map(|record| record.id).collect();
            outcome.files_left_out = moved.files_left_out.into_iter().map(Into::into).collect();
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
            let files = attached_in_tx(tx, &ids).await?;
            outcome.files_left_out = files.into_iter().map(Into::into).collect();
            outcome.purge_at = Some(delete_in_tx(tx, &records, trash_days).await?);
        }
        AssistantAction::Delete {
            version: Some(version),
            ..
        } => {
            let (&id, &revision) = records.first_key_value().ok_or_else(no_record)?;
            let revision = revision.ok_or_else(no_record)?;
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
        AssistantAction::JoinOwnership {
            circle,
            description,
        } => {
            let description = description.map(ShortDescription::into_inner);
            circles::change_circle(
                tx,
                &circle,
                description,
                Some(true),
                ErrorCode::InvalidInput,
            )
            .await?;
        }
        AssistantAction::RemoveCircleMember { circle, member } => {
            circles::remove_from_circle(tx, &circle, &member, ErrorCode::InvalidInput).await?;
        }
        AssistantAction::LeaveCircle { circle } => {
            circles::leave_circle_in_tx(tx, circle).await?;
        }
        AssistantAction::RestoreCircle { circle } => {
            circles::archive_circle(tx, &circle, false, CONFIRMED).await?;
        }
        AssistantAction::SetAssistantAccess { assistant, limits } => {
            let limits = merged(&assistant_now(tx, &assistant).await?, &limits)?;
            agents::set_access(tx, &assistant, limits).await?;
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
    let changed = change_access_in_tx(tx, user, ids, &change, CONFIRMED).await?;
    Ok(Outcome {
        unchanged: changed.unchanged,
        kept: changed.kept,
        files_left_out: changed.files_left_out,
        purge_at: None,
    })
}

fn no_record() -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, "Name at least one record.")
}
