use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};
use uuid::Uuid;

use super::{AclRole, AgentId, CircleAccess, CircleName, SpaceName};
use crate::auth::Username;
use crate::content::{RecordLevel, ShortDescription};
use crate::ids::{ConnectedAccountUuid, RecordUuid};

/// Who has access to a record, and which.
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

/// A change that an assistant asks for. If only the person can allow it, PostgreSQL keeps it as JSON until they do, and
/// the server makes it then. Nothing here holds the text of a record.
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
    /// Move records to the trash, or only this earlier version of one.
    Delete {
        ids: Vec<RecordUuid>,
        version: Option<i32>,
    },
    Share {
        ids: Vec<RecordUuid>,
        with: ShareWith,
    },
    /// Take records out of a circle that the person owns, but not all of the records.
    Unshare {
        ids: Vec<RecordUuid>,
        circle: CircleName,
    },
    /// An assistant may do this itself, like [`Self::SetCircleAccess`].
    UnshareMember {
        ids: Vec<RecordUuid>,
        member: Username,
    },
    /// The person is asked about a new owner, and before they step down.
    SetMemberRole {
        ids: Vec<RecordUuid>,
        member: Username,
        role: AclRole,
    },
    SetCircleAccess {
        ids: Vec<RecordUuid>,
        circle: CircleName,
        access: CircleAccess,
    },
    Leave {
        ids: Vec<RecordUuid>,
    },
    AddCircleMember {
        circle: CircleName,
        member: Username,
        role: AclRole,
    },
    /// A new owner, or the person steps down.
    SetCircleMemberRole {
        circle: CircleName,
        member: Username,
        role: AclRole,
    },
    /// Turn joint ownership on, with a new description if the call had one.
    JoinOwnership {
        circle: CircleName,
        description: Option<ShortDescription>,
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
    /// Only its own. For everything else about assistants and logs it gets a link to the page.
    SetAssistantAccess {
        assistant: AgentId,
        limits: NewLimits,
    },
    /// Give the assistant one secret of a password manager, once. PostgreSQL never learns what the item is called.
    ShowPassword(AskedSecret),
}

/// Which secret of a password manager an assistant asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskedSecret {
    pub connected_account_id: ConnectedAccountUuid,
    pub item_id: Uuid,
    pub key: String,
    /// Of the item in the saved list. The key of a custom field is its position, so after a change of the item it can
    /// mean another secret, and the request does not count any more.
    pub revision: String,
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
    /// Whether it can use the mailboxes and Paperless servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_connected_accounts: Option<bool>,
    /// Whether it can find logins in the password managers and ask for a secret of one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_passwords: Option<bool>,
}

/// What "Use connected accounts" allows, for the switch in the console and for the page of a request.
pub const USE_CONNECTED_ACCOUNTS_ALLOWS: &str = "It can search and read everything in your mailboxes and Paperless servers, also in those that you connect later. It can import from them only as far as its level and sign-in allow. Mail can hold login codes, and anybody can send you one.";

/// What "Use passwords" allows, for the same two places.
pub const USE_PASSWORDS_ALLOWS: &str = "It can find logins, cards, notes and personal details in the lists of your password managers, also of those that you connect later: names, web addresses, apps, usernames, folders, collections, the names of your own fields and which secrets there are. It can ask you for a secret, and you allow each one here and on your phone.";

impl AssistantAction {
    pub fn records(&self) -> &[RecordUuid] {
        match self {
            Self::Move { ids, .. }
            | Self::MarkOrdinary { ids }
            | Self::Delete { ids, .. }
            | Self::Share { ids, .. }
            | Self::Unshare { ids, .. }
            | Self::UnshareMember { ids, .. }
            | Self::SetMemberRole { ids, .. }
            | Self::SetCircleAccess { ids, .. }
            | Self::Leave { ids } => ids,
            Self::AddCircleMember { .. }
            | Self::SetCircleMemberRole { .. }
            | Self::JoinOwnership { .. }
            | Self::RestoreCircle { .. }
            | Self::RemoveCircleMember { .. }
            | Self::LeaveCircle { .. }
            | Self::SetAssistantAccess { .. }
            | Self::ShowPassword(_) => &[],
        }
    }

    /// The circle that changes itself.
    pub fn circle(&self) -> Option<&CircleName> {
        match self {
            Self::AddCircleMember { circle, .. }
            | Self::SetCircleMemberRole { circle, .. }
            | Self::JoinOwnership { circle, .. }
            | Self::RestoreCircle { circle }
            | Self::RemoveCircleMember { circle, .. }
            | Self::LeaveCircle { circle } => Some(circle),
            Self::Move { .. }
            | Self::MarkOrdinary { .. }
            | Self::Delete { .. }
            | Self::Share { .. }
            | Self::Unshare { .. }
            | Self::UnshareMember { .. }
            | Self::SetMemberRole { .. }
            | Self::SetCircleAccess { .. }
            | Self::Leave { .. }
            | Self::SetAssistantAccess { .. }
            | Self::ShowPassword(_) => None,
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
    /// There is no request for this. The person does it on the page.
    Link,
}

impl RequestStatus {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}
