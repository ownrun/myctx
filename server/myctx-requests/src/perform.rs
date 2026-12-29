//! Make the change: every action asks the service that has it.
use myctx_access::agents;
use myctx_access::approvals::end_approvals_in_tx;
use myctx_access::circles::{self, InviteCircleMemberParams, MoveRecordsParams};
use myctx_access::rights::{ChangedRecords, RecordsToChange, lock_owned};
use myctx_access::sharing::{files_left_out, share, unshare};
use myctx_caller::{ErrorCode, ServiceError};
use myctx_db::from_sqlx;
use myctx_db::tx::UserTx;
use myctx_records::documents::archive::archive_records_in_tx;
use myctx_records::files::restore_version_in_tx;
use myctx_types::{AssistantAction, RecordUuid, ShareWith, UnshareWith, UserId};

use crate::change::State;
use crate::limits::{assistant_now, merged};

/// The person has seen who gets access, so nothing asks again.
const CONFIRMED: bool = true;

/// What the assistant learns about the change, beside the records.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// Records that were like this already.
    pub(crate) unchanged: Vec<RecordUuid>,
    /// Attached files that the call did not name.
    pub(crate) files_left_out: Vec<RecordUuid>,
}

impl Outcome {
    fn of<F>(changed: ChangedRecords<F>, id: impl Fn(&F) -> RecordUuid) -> Self {
        Self {
            unchanged: changed
                .records
                .iter()
                .filter(|record| !record.changed)
                .map(|record| record.id)
                .collect(),
            files_left_out: changed.files_left_out.iter().map(id).collect(),
        }
    }
}

pub(crate) async fn perform(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    before: &[State],
) -> Result<Outcome, ServiceError> {
    let mut outcome = Outcome::default();
    let records: RecordsToChange = before
        .iter()
        .map(|state| (state.record.id, Some(state.record.revision)))
        .collect();
    match action.clone() {
        AssistantAction::Move { space, .. } => {
            let params = MoveRecordsParams {
                records,
                target_space: space,
                confirm_share_sensitive: CONFIRMED,
                skip_confirm_space: None,
            };
            let moved = circles::move_records_in_tx(tx, &params).await?;
            outcome = Outcome::of(moved, |found| found.file.id);
        }
        AssistantAction::MarkOrdinary { .. } => {
            let owned = lock_owned(tx, &records).await?;
            outcome.unchanged = owned
                .iter()
                .filter(|record| !record.sensitive)
                .map(|record| record.id)
                .collect();
        }
        AssistantAction::Restore { .. } => {
            let restored = archive_records_in_tx(tx, &records, false).await?;
            outcome = Outcome::of(restored, |file| file.record.id);
        }
        AssistantAction::RestoreVersion { ids: [id], version } => {
            let revision = before.first().ok_or_else(no_record)?.record.revision;
            if restore_version_in_tx(tx, id, revision, version).await? == revision {
                outcome.unchanged.push(id);
            }
        }
        AssistantAction::Share { ids, with } => {
            outcome.unchanged = share(tx, ids.clone(), &with, CONFIRMED).await?;
            if outcome.unchanged.len() == ids.len() {
                return Err(ServiceError::tool(
                    ErrorCode::ExternalKeyConflict,
                    "They have it already. Change what they can do with `set_member_role` or `set_circle_access`.",
                ));
            }
            let (member, circle) = match &with {
                ShareWith::Member(member, _) => (Some(member), None),
                ShareWith::Circle(circle, _) => (None, Some(circle)),
            };
            outcome.files_left_out = files_left_out(tx, &ids, member, circle, false).await?;
        }
        AssistantAction::Unshare { ids, with } => {
            outcome.unchanged = unshare(tx, ids.clone(), &with).await?;
            if outcome.unchanged.len() == ids.len() {
                return Err(ServiceError::tool(
                    ErrorCode::NotFound,
                    "It is not shared with them directly.",
                ));
            }
            let (member, circle) = match &with {
                UnshareWith::Member(member) => (Some(member), None),
                UnshareWith::Circle(circle) => (None, Some(circle)),
            };
            outcome.files_left_out = files_left_out(tx, &ids, member, circle, true).await?;
        }
        AssistantAction::SetMemberRole {
            ids: [id],
            member,
            role,
        } => {
            if !circles::change_member_role(tx, user, id, &member, role).await? {
                outcome.unchanged.push(id);
            }
        }
        AssistantAction::SetCircleAccess {
            ids: [id],
            circle,
            access,
        } => {
            if !circles::change_circle_access(tx, id, &circle, access).await? {
                outcome.unchanged.push(id);
            }
        }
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
        AssistantAction::RemoveCircleMember { circle, member } => {
            circles::remove_from_circle(tx, &circle, &member, ErrorCode::InvalidInput).await?;
        }
        AssistantAction::LeaveCircle { circle } => {
            circles::leave_circle_in_tx(tx, circle).await?;
        }
        AssistantAction::RestoreCircle { circle } => {
            circles::archive_circle(tx, &circle, false, CONFIRMED).await?;
        }
        // The assistant reads it with the ID of the request.
        AssistantAction::ListAssistants | AssistantAction::ListSignIns => {}
        AssistantAction::ListReads { ids: [id] } => {
            let logged: bool = sqlx::query_scalar(
                "SELECT sensitive AND context.my_record_access(id) = 3 FROM context.records WHERE id = $1",
            )
            .bind(id.as_uuid())
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
            if !logged {
                return Err(ServiceError::tool(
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
            end_approvals_in_tx(tx, &assistant, record).await?;
        }
    }
    Ok(outcome)
}

fn no_record() -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, "Name at least one record.")
}
