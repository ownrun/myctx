//! Who has records: sharing, roles, leaving and moving, for one or many records at once.
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use myctx_console_api::access::{ChangeAccessRequest, LeaveRecordsRequest, MoveRecordsRequest};
use myctx_console_api::endpoints;
use myctx_database::access::assistant_action::{AssistantAction, ShareWith};
use myctx_database::access::rights::RecordsToChange;
use myctx_database::changes::{AccessChanged, ConsoleAnswer, change_in_console};
use myctx_database::{Caller, ErrorCode, ServiceError};
use myctx_identity::WebSessionUser;
use myctx_types::{
    AclRole, AuditReason, CircleAccess, MAX_BULK_ARCHIVE_IDS, RecordUuid, Sha256Hex,
};

use crate::ConsoleState;
use crate::access::views::{access_changed_view, confirm_view};
use crate::http::{ApiErr, ApiResult, bad_request, no_cache_json, parse_json};
use crate::http::{ConsoleRouter, EndpointRouter as _};
use crate::records::mutations::{reason_or_default, records_to_change};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::SHARE_RECORDS, share)
        .on(endpoints::SET_RECORDS_ROLE, set_role)
        .on(endpoints::UNSHARE_RECORDS, stop_sharing)
        .on(endpoints::LEAVE_RECORDS, leave)
        .on(endpoints::MOVE_RECORDS, move_records)
}

async fn share(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ChangeAccessRequest>, JsonRejection>,
) -> ApiResult {
    let mut req = parse(payload)?;
    let with = with_role(&mut req)?;
    let call = Call::new(&req.ids, req.expected_revisions, req.seen, req.reason)?;
    let action = AssistantAction::Share {
        ids: call.ids(),
        with,
    };
    call.make(&state, &session, action, "Shared from web console")
        .await
}

async fn set_role(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ChangeAccessRequest>, JsonRejection>,
) -> ApiResult {
    let mut req = parse(payload)?;
    let with = with_role(&mut req)?;
    let call = Call::new(&req.ids, req.expected_revisions, req.seen, req.reason)?;
    let ids = call.ids();
    let action = match with {
        ShareWith::Member(member, role) => AssistantAction::SetMemberRole { ids, member, role },
        ShareWith::Circle(circle, access) => AssistantAction::SetCircleAccess {
            ids,
            circle,
            access,
        },
    };
    call.make(&state, &session, action, "Changed a role from web console")
        .await
}

async fn stop_sharing(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ChangeAccessRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse(payload)?;
    let call = Call::new(&req.ids, req.expected_revisions, req.seen, req.reason)?;
    let ids = call.ids();
    let action = match (req.member, req.circle, req.role) {
        (Some(member), None, None) => AssistantAction::UnshareMember { ids, member },
        (None, Some(circle), None) => AssistantAction::Unshare { ids, circle },
        _ => return Err(bad_request("Name either `member` or `circle`.")),
    };
    call.make(&state, &session, action, "Stopped sharing from web console")
        .await
}

async fn leave(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<LeaveRecordsRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse(payload)?;
    let call = Call::new(&req.ids, req.expected_revisions, req.seen, req.reason)?;
    let action = AssistantAction::Leave { ids: call.ids() };
    call.make(&state, &session, action, "Left from web console")
        .await
}

async fn move_records(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<MoveRecordsRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse(payload)?;
    let call = Call::new(&req.ids, req.expected_revisions, req.seen, req.reason)?;
    let action = AssistantAction::Move {
        ids: call.ids(),
        space: req.space,
    };
    call.make(&state, &session, action, "Moved from web console")
        .await
}

/// The body of a call. A name or an ID that is not valid has the code `invalid_input`.
fn parse<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiErr> {
    match payload {
        Err(err @ JsonRejection::JsonDataError(_)) => {
            Err(ServiceError::tool(ErrorCode::InvalidInput, err.body_text()).into())
        }
        payload => parse_json(payload),
    }
}

fn with_role(req: &mut ChangeAccessRequest) -> Result<ShareWith, ApiErr> {
    match (req.member.take(), req.circle.take(), req.role) {
        (Some(member), None, Some(role)) => Ok(ShareWith::Member(member, role)),
        (None, Some(circle), Some(AclRole::Read)) => {
            Ok(ShareWith::Circle(circle, CircleAccess::Read))
        }
        (None, Some(circle), Some(AclRole::Write)) => {
            Ok(ShareWith::Circle(circle, CircleAccess::Write))
        }
        _ => Err(bad_request(
            "Name `role`, and either `member` or `circle`. The `role` of a circle is `read` or `write`.",
        )),
    }
}

/// What every call has, whatever it changes.
struct Call {
    records: RecordsToChange,
    seen: Option<Sha256Hex>,
    reason: Option<AuditReason>,
}

impl Call {
    fn new(
        ids: &[RecordUuid],
        shown: BTreeMap<RecordUuid, i32>,
        seen: Option<Sha256Hex>,
        reason: Option<AuditReason>,
    ) -> Result<Self, ApiErr> {
        Ok(Self {
            records: records_to_change(ids, shown, false)?,
            seen,
            reason,
        })
    }

    fn ids(&self) -> Vec<RecordUuid> {
        self.records.keys().copied().collect()
    }

    async fn make(
        self,
        state: &ConsoleState,
        session: &WebSessionUser,
        action: AssistantAction,
        default_reason: &'static str,
    ) -> ApiResult {
        let reason = reason_or_default(self.reason.as_ref(), default_reason);
        let caller = session.caller().with_reason(reason);
        let done = change(state, &caller, &action, &self.records, self.seen).await?;
        Ok(no_cache_json(&access_changed_view(done)))
    }
}

/// Make a change, or answer with `person_required` and what the person has to look at first.
pub(crate) async fn change(
    state: &ConsoleState,
    caller: &Caller,
    action: &AssistantAction,
    shown: &RecordsToChange,
    seen: Option<Sha256Hex>,
) -> Result<AccessChanged, ApiErr> {
    match change_in_console(&state.database, caller, action, shown, seen.as_ref()).await? {
        ConsoleAnswer::Done(done) => Ok(done),
        ConsoleAnswer::Look {
            change,
            files_left_out,
        } => Err(ServiceError::tool_with_details(
            ErrorCode::PersonRequired,
            "Look at what this changes, and confirm it.",
            serde_json::json!(confirm_view(change, files_left_out)?),
        )
        .into()),
    }
}

pub(crate) fn check_count(ids: &[RecordUuid]) -> Result<(), ApiErr> {
    if ids.is_empty() || ids.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(bad_request(format!(
            "Name between 1 and {MAX_BULK_ARCHIVE_IDS} records."
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use myctx_types::{CircleName, Username};

    use super::*;

    #[test]
    fn a_role_goes_to_a_member_or_a_circle() -> anyhow::Result<()> {
        let dad = Username::try_new("dad")?;
        let family = CircleName::try_new("family")?;
        let with = |member: bool, circle: bool, role: Option<AclRole>| {
            with_role(&mut ChangeAccessRequest {
                member: member.then(|| dad.clone()),
                circle: circle.then(|| family.clone()),
                role,
                ..ChangeAccessRequest::default()
            })
            .ok()
        };
        let owner = ShareWith::Member(dad.clone(), AclRole::Owner);
        assert_eq!(with(true, false, Some(AclRole::Owner)), Some(owner));
        let write = ShareWith::Circle(family.clone(), CircleAccess::Write);
        assert_eq!(with(false, true, Some(AclRole::Write)), Some(write));
        [
            (false, true, Some(AclRole::Owner)),
            (true, true, Some(AclRole::Read)),
            (false, false, Some(AclRole::Read)),
            (true, false, None),
        ]
        .into_iter()
        .for_each(|(member, circle, role)| {
            assert_eq!(
                with(member, circle, role),
                None,
                "{member} {circle} {role:?}"
            );
        });
        Ok(())
    }
}
