use std::collections::BTreeMap;

use myctx_console_api::access::{
    AccessChangedResponse, ChangeAccessRequest, ConfirmView, LeaveRecordsRequest,
    MoveRecordsRequest,
};
use myctx_types::{AclRole, CircleName, RecordUuid, Sha256Hex, SpaceName, Username};

use crate::api::{ApiClientError, ConsoleApi};
use crate::ui::ConfirmDialogSpec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShareTarget {
    Member(Username),
    Circle(CircleName),
}

impl ShareTarget {
    pub(super) fn as_str(&self) -> &str {
        match self {
            Self::Member(member) => member.as_str(),
            Self::Circle(circle) => circle.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AccessChange {
    Share(ShareTarget, AclRole),
    SetRole(ShareTarget, AclRole),
    Stop(ShareTarget),
    Leave,
    Move(SpaceName),
}

/// One request: all of these records change, or none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Call {
    pub(super) change: AccessChange,
    pub(super) ids: Vec<RecordUuid>,
    /// Those that the page showed, if they matter.
    pub(super) expected_revisions: BTreeMap<RecordUuid, i32>,
}

impl Call {
    pub(super) const fn new(change: AccessChange, ids: Vec<RecordUuid>) -> Self {
        Self {
            change,
            ids,
            expected_revisions: BTreeMap::new(),
        }
    }

    /// The server makes it at once, or answers with what the person has to look at first. `seen` is from that answer.
    pub(super) async fn send(
        self,
        client: &ConsoleApi,
        seen: Option<Sha256Hex>,
    ) -> Result<AccessChangedResponse, ApiClientError> {
        let Self {
            change,
            ids,
            expected_revisions,
        } = self;
        let access = |with, role| {
            let (member, circle) = match with {
                ShareTarget::Member(member) => (Some(member), None),
                ShareTarget::Circle(circle) => (None, Some(circle)),
            };
            ChangeAccessRequest {
                ids: ids.clone(),
                expected_revisions: expected_revisions.clone(),
                member,
                circle,
                role,
                seen: seen.clone(),
                reason: None,
            }
        };
        match change {
            AccessChange::Share(with, role) => {
                client.share_records(&access(with, Some(role))).await
            }
            AccessChange::SetRole(with, role) => {
                client.set_records_role(&access(with, Some(role))).await
            }
            AccessChange::Stop(with) => client.unshare_records(&access(with, None)).await,
            AccessChange::Leave => {
                let req = LeaveRecordsRequest {
                    ids,
                    expected_revisions,
                    seen,
                    reason: None,
                };
                client.leave_records(&req).await
            }
            AccessChange::Move(space) => {
                let req = MoveRecordsRequest {
                    ids,
                    expected_revisions,
                    space,
                    seen,
                    reason: None,
                };
                client.move_records(&req).await
            }
        }
    }
}

/// The person confirmed, but the server asks once more with another text.
pub(crate) const LOOK_AGAIN: &str = "Something changed in the meantime. Look once more.";

/// What came of a change that the person did not confirm, because they left the page before the server asked.
pub(crate) fn not_confirmed(look: &ConfirmView) -> String {
    format!(
        "Nothing changed, because it needs your confirmation: {}.",
        look.change.title
    )
}

/// The question in the words of the server. [`ConfirmDetails`](super::super::change_details::ConfirmDetails) shows the
/// rest.
pub(crate) fn confirm_spec(look: &ConfirmView, confirm_label: &str) -> ConfirmDialogSpec {
    ConfirmDialogSpec {
        title: format!("{}?", look.change.title),
        body: look.change.reason.clone().unwrap_or_default(),
        confirm_label: confirm_label.to_string(),
        danger: true,
    }
}

#[cfg(test)]
mod tests {
    use myctx_console_api::access::ChangeView;

    use super::*;

    #[test]
    fn the_dialog_asks_in_the_words_of_the_server() {
        let look = ConfirmView {
            change: ChangeView {
                title: "Share \"Visa\" with bob, to read".to_string(),
                reason: Some("It needs you, because it is about something sensitive.".to_string()),
                records: Vec::new(),
                effects: vec!["bob can only read it.".to_string()],
                lasting: Vec::new(),
                seen: None,
            },
            files_left_out: Vec::new(),
        };
        assert_eq!(
            confirm_spec(&look, "Share"),
            ConfirmDialogSpec {
                title: "Share \"Visa\" with bob, to read?".to_string(),
                body: "It needs you, because it is about something sensitive.".to_string(),
                confirm_label: "Share".to_string(),
                danger: true,
            }
        );
        assert_eq!(
            not_confirmed(&look),
            "Nothing changed, because it needs your confirmation: Share \"Visa\" with bob, to read."
        );
    }
}
