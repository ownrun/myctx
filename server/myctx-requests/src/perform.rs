//! Make the change: every action asks the service that has it.
use myctx_access::agents;
use myctx_access::approvals::{self, Decided};
use myctx_access::circles::{self, InviteCircleMemberParams, MoveRecordsParams};
use myctx_access::rights::{RecordsToChange, lock_owned};
use myctx_access::sharing::{share, unshare};
use myctx_caller::{ErrorCode, ServiceError};
use myctx_core::from_sqlx;
use myctx_core::tx::UserTx;
use myctx_records::documents::archive::archive_records_in_tx;
use myctx_records::files::restore_version_in_tx;
use myctx_types::{AssistantAction, UserId};

use crate::change::State;
use crate::limits::{assistant_now, merged};

/// The person has seen who gets access, so nothing asks again.
const CONFIRMED: bool = true;

pub(crate) async fn perform(
    tx: &mut UserTx,
    user: UserId,
    action: &AssistantAction,
    before: &[State],
) -> Result<(), ServiceError> {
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
            circles::move_records_in_tx(tx, &params).await?;
        }
        AssistantAction::MarkOrdinary { .. } => {
            lock_owned(tx, &records).await?;
        }
        AssistantAction::Restore { .. } => {
            archive_records_in_tx(tx, &records, false).await?;
        }
        AssistantAction::RestoreVersion { ids: [id], version } => {
            let revision = before.first().ok_or_else(no_record)?.record.revision;
            restore_version_in_tx(tx, id, revision, version).await?;
        }
        AssistantAction::Share { ids, with } => {
            let all = ids.len();
            if share(tx, ids, &with, CONFIRMED).await?.len() == all {
                return Err(ServiceError::tool(
                    ErrorCode::ExternalKeyConflict,
                    "They have it already. Change what they can do with `set_member_role` or `set_circle_access`.",
                ));
            }
        }
        AssistantAction::Unshare { ids, with } => {
            let all = ids.len();
            if unshare(tx, ids, &with).await?.len() == all {
                return Err(ServiceError::tool(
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
            approvals::end(tx, &assistant, Decided::Approvals, record).await?;
        }
    }
    Ok(())
}

fn no_record() -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, "Name at least one record.")
}
