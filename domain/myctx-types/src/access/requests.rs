use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use super::{AclRole, AgentId, CircleAccess, CircleName, SpaceName};
use crate::auth::Username;
use crate::content::RecordLevel;
use crate::ids::RecordUuid;

/// Who gets access to a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareWith {
    Member(Username, AclRole),
    Circle(CircleName, CircleAccess),
}

/// Who loses the access that they have directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnshareWith {
    Member(Username),
    Circle(CircleName),
}

/// A change that an assistant may only ask for, mostly of something sensitive. The server makes it after the person allows it.
/// PostgreSQL keeps it as JSON until then. Nothing here deletes, and nothing holds the text of a record. Changes to
/// assistants and reading the logs are asked for in the same way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssistantAction {
    Move {
        ids: Vec<RecordUuid>,
        space: SpaceName,
    },
    MarkOrdinary {
        ids: Vec<RecordUuid>,
    },
    Restore {
        ids: Vec<RecordUuid>,
    },
    RestoreVersion {
        ids: [RecordUuid; 1],
        version: i32,
    },
    Share {
        ids: Vec<RecordUuid>,
        with: ShareWith,
    },
    Unshare {
        ids: Vec<RecordUuid>,
        with: UnshareWith,
    },
    SetMemberRole {
        ids: [RecordUuid; 1],
        member: Username,
        role: AclRole,
    },
    SetCircleAccess {
        ids: [RecordUuid; 1],
        circle: CircleName,
        access: CircleAccess,
    },
    Leave {
        ids: [RecordUuid; 1],
    },
    AddCircleMember {
        circle: CircleName,
        member: Username,
        role: AclRole,
    },
    SetCircleMemberRole {
        circle: CircleName,
        member: Username,
        role: AclRole,
    },
    RestoreCircle {
        circle: CircleName,
    },
    RemoveCircleMember {
        circle: CircleName,
        member: Username,
    },
    LeaveCircle {
        circle: CircleName,
    },
    /// The assistant then reads this with the ID of the request.
    ListAssistants,
    SetAssistantAccess {
        assistant: AgentId,
        limits: NewLimits,
    },
    /// For one record or for all.
    EndApprovals {
        assistant: AgentId,
        record: Option<RecordUuid>,
    },
    /// The assistant then reads who opened this sensitive record.
    ListReads {
        ids: [RecordUuid; 1],
    },
    /// The assistant then reads this.
    ListSignIns,
}

/// What an assistant may do afterwards. What is missing stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewLimits {
    pub level: Option<RecordLevel>,
    /// Whether it can use only the circles and records that the person selected.
    pub selected: Option<bool>,
    pub circles: Option<Vec<CircleName>>,
    pub records: Option<Vec<RecordUuid>>,
}

impl AssistantAction {
    pub fn records(&self) -> &[RecordUuid] {
        match self {
            Self::Move { ids, .. }
            | Self::MarkOrdinary { ids }
            | Self::Restore { ids }
            | Self::Share { ids, .. }
            | Self::Unshare { ids, .. } => ids,
            Self::RestoreVersion { ids, .. }
            | Self::SetMemberRole { ids, .. }
            | Self::SetCircleAccess { ids, .. }
            | Self::Leave { ids }
            | Self::ListReads { ids } => ids,
            Self::AddCircleMember { .. }
            | Self::SetCircleMemberRole { .. }
            | Self::RestoreCircle { .. }
            | Self::RemoveCircleMember { .. }
            | Self::LeaveCircle { .. }
            | Self::ListAssistants
            | Self::SetAssistantAccess { .. }
            | Self::EndApprovals { .. }
            | Self::ListSignIns => &[],
        }
    }

    /// The circle that changes itself.
    pub fn circle(&self) -> Option<&CircleName> {
        match self {
            Self::AddCircleMember { circle, .. }
            | Self::SetCircleMemberRole { circle, .. }
            | Self::RestoreCircle { circle }
            | Self::RemoveCircleMember { circle, .. }
            | Self::LeaveCircle { circle } => Some(circle),
            _ => None,
        }
    }
}

/// What an assistant learns when it asks for a change.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RequestStatus {
    /// Nobody asked for it yet.
    New,
    /// The person can answer.
    Pending,
    /// The person allowed it, and the server did it.
    Done,
    /// The person said no. It cannot ask about the same record or circle for a day.
    Denied,
    /// Too many other requests wait for an answer.
    RateLimited,
    /// An app that cannot be identified never gets this. The person does it on the page.
    Link,
}

impl RequestStatus {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}
