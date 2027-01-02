use jiff::Timestamp;
use myctx_types::{
    AgentId, CallAction, CallUuid, CircleName, ConnectedAccountUuid, FileChangeState, LinkRelation,
    MailAddress, MailChangeState, RecordKind, RecordUuid, Username,
};
use serde::{Deserialize, Serialize};

use crate::deserialize_opt_query_bool;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ActionsQuery {
    pub assistant: Option<AgentId>,
    /// Only what changed who can open something.
    #[serde(deserialize_with = "deserialize_opt_query_bool")]
    pub access_only: Option<bool>,
    /// `next_cursor` of the page before.
    pub cursor: Option<CallUuid>,
}

/// What the assistants of the person changed, the latest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionsResponse {
    pub actions: Vec<ActionView>,
    /// Missing on the last page.
    pub next_cursor: Option<CallUuid>,
}

/// One call of an assistant, or one click that allowed what it asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionView {
    pub id: CallUuid,
    pub at: Timestamp,
    pub assistant: ActionAssistantView,
    pub action: CallAction,
    pub records: Vec<ActionRecordView>,
    pub circle: Option<CircleName>,
    pub member: Option<Username>,
    /// The second record of a link.
    pub other: Option<ActionRecordView>,
    pub relation: Option<LinkRelation>,
    /// The role or space before. Missing for several records.
    pub from: Option<String>,
    /// The role or space after.
    pub to: Option<String>,
    /// Names of fields of an update, never their values.
    pub changed: Vec<String>,
    pub effects: Vec<ActionEffectView>,
    /// How many items the assistant skipped or showed again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_count: Option<i64>,
    /// Only while this account can show the feed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feed_account: Option<ConnectedAccountUuid>,
    pub reason: Option<String>,
    /// The person allowed it with a click.
    pub allowed: bool,
    /// Of a call that changed mails in a mailbox. `to` is the name of its account.
    pub mails: Vec<ActionMailView>,
    /// One result per attempted upload or move. No filenames or document titles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_changes: Vec<FileChangeState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionMailView {
    /// Missing after 90 days, like all that follows.
    pub subject: Option<String>,
    /// Of a mail that moved.
    pub sender: Option<String>,
    /// Of a draft.
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub state: MailChangeState,
    pub can_move_back: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovedBackResponse {
    pub moved: usize,
    /// Why others did not move, each reason once.
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAssistantView {
    pub id: AgentId,
    /// Missing if the person has forgotten it.
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRecordView {
    pub id: RecordUuid,
    pub kind: RecordKind,
    /// Missing if the person can neither find it nor see it in the trash.
    pub title: Option<String>,
    /// If the change was about one earlier version. `in_trash` is about that one then.
    pub version: Option<i32>,
    pub in_trash: bool,
    /// For a record that this call archived: with this revision it can come back. Missing if that is not possible, or
    /// if somebody changed it since.
    pub restore_revision: Option<i32>,
}

/// What followed from a change, or came with it, such as new owners or a link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionEffectView {
    pub action: CallAction,
    pub records: Vec<ActionRecordView>,
    pub circle: Option<CircleName>,
    pub member: Option<Username>,
    /// The second record of a link.
    pub other: Option<ActionRecordView>,
    pub relation: Option<LinkRelation>,
    pub to: Option<String>,
}
