use jiff::Timestamp;
use myctx_types::{
    AclRole, AgentId, AgentName, CircleName, ConnectedAccountName, MailChangeState, MailPreview,
    QuestionUuid, RecordPrefix, RecordUuid, Sha256Hex, SpaceName, StoredOidcIssuer, SyncPart,
};
pub use myctx_types::{ApprovalTime, AuthScope, RecordKind, RecordLevel};
use serde::{Deserialize, Serialize};

use crate::access::DocumentAccessSummary;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTokenView {
    pub until: Timestamp,
    pub scopes: Vec<AuthScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentView {
    pub id: AgentId,
    pub name: String,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    pub seen: Timestamp,
    pub revision: i64,
    pub selected: bool,
    /// What it may do with ordinary documents and files without asking.
    pub level: RecordLevel,
    #[serde(default)]
    pub records: Vec<RecordUuid>,
    #[serde(default)]
    pub circles: Vec<CircleName>,
    #[serde(default)]
    pub tokens: Vec<AgentTokenView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecordView {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub role: AclRole,
    pub archived: bool,
    pub sensitive: bool,
    #[serde(default)]
    pub circles: Vec<CircleName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecordsView {
    pub revision: i64,
    #[serde(default)]
    pub circles: Vec<CircleName>,
    #[serde(default)]
    pub records: Vec<AgentRecordView>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentRecordsQuery {
    pub q: String,
    pub offset: u32,
    pub edit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNameRequest {
    pub name: AgentName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentLimitsRequest {
    pub revision: i64,
    pub selected: bool,
    pub level: RecordLevel,
    /// The new selection. Without them it stays, also what joined it since the page was loaded.
    pub records: Option<Vec<RecordUuid>>,
    pub circles: Option<Vec<CircleName>>,
}

/// Whether agents that connect for the first time start without access to any record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAgentDefaults {
    pub limited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InactiveAgentView {
    pub agent_id: AgentId,
    pub name: String,
}

/// A question that waits for the person, for lists and the badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenQuestionView {
    pub id: QuestionUuid,
    pub agent_id: AgentId,
    pub agent_name: String,
    /// How many records it is still about. Missing if it asks for a change that the person allows only once.
    pub records: Option<i64>,
    pub asked_at: Timestamp,
    pub answer_until: Timestamp,
}

/// A record in a question, for the person who decides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionRecordView {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub sensitive: bool,
    pub archived: bool,
    pub asked: RecordLevel,
    /// Read if nothing more would have an effect, because the person or the sign-in may not change it.
    pub most: RecordLevel,
    /// Who else can see it.
    pub access: DocumentAccessSummary,
}

/// What an assistant asked for, at `/a/{id}`. Only a question about access to records has `records`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionView {
    pub id: QuestionUuid,
    pub agent_id: AgentId,
    pub agent_name: String,
    /// The name that the app gave itself. Only a hint.
    pub reported_name: Option<String>,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    /// Nobody can tell this app apart from others, so it gets no more than ten minutes.
    pub unidentified: bool,
    /// The words of the assistant.
    pub why: Option<String>,
    pub asked_at: Timestamp,
    pub answer_until: Timestamp,
    pub records: Vec<QuestionRecordView>,
    /// Then it does not ask to read or edit, and `records` is empty.
    pub change: Option<ChangeView>,
    /// The person chooses which of these mails to move. The ordinary answer can only deny it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_delete: Option<MailDeleteView>,
    /// Only for the owner. The assistant cannot answer its own request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_send: Option<MailSendView>,
    /// Files in a connected account, including their versions there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_delete: Option<FileDeleteView>,
    /// Which secret of a password manager the `change` is about. Missing if the list does not have it like this any more.
    #[serde(default)]
    pub password: Option<AskedPasswordView>,
    /// The person allowed to show a secret before, and the assistant did not get it yet. They can still deny it.
    #[serde(default)]
    pub allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSendView {
    pub connected_account: ConnectedAccountName,
    pub seen: Sha256Hex,
    pub preview: MailPreview,
}

/// The form can confirm only the sealed message the owner reviewed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveMailSendRequest {
    pub seen: Sha256Hex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSendResponse {
    pub state: MailChangeState,
}

/// The exact list the assistant asked to move to the trash of this mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDeleteView {
    pub connected_account: ConnectedAccountName,
    pub seen: Sha256Hex,
    pub mails: Vec<MailToDeleteView>,
}

/// The person can identify the mail without its text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailToDeleteView {
    pub folder: SyncPart,
    pub sender: String,
    pub subject: String,
    pub date: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDeleteView {
    pub connected_account: ConnectedAccountName,
    pub seen: Sha256Hex,
    pub files: Vec<FileToDeleteView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileToDeleteView {
    pub title: String,
    pub filename: Option<String>,
    pub date: Option<Timestamp>,
    pub link: String,
}

/// Only the positions in the list that the person saw, starting at zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveTrashRequest {
    pub seen: Sha256Hex,
    pub selected: Vec<usize>,
}

/// The secret that an assistant asks for, as the saved list of the password manager names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedPasswordView {
    pub connected_account: String,
    pub item: String,
    pub username: Option<String>,
    /// Such as `password`, `totp` or `custom.1`.
    pub key: String,
    /// The name of a field that the person added.
    pub label: Option<String>,
}

/// A change that the server makes once if the person allows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeView {
    pub title: String,
    /// Why only the person can allow it. Missing if it cannot be done any more.
    pub reason: Option<String>,
    /// The sensitive ones first. For a circle those that make it sensitive.
    pub records: Vec<ChangedRecordView>,
    /// Who can do more or less afterwards, as sentences.
    pub effects: Vec<String>,
    /// What the person cannot take back, as sentences.
    pub lasting: Vec<String>,
    /// Stands for all of this in the answer. Missing if it cannot be done any more, so it can only be denied.
    pub seen: Option<Sha256Hex>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedRecordView {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub sensitive: bool,
    /// When an assistant last changed it.
    pub by_assistant: Option<Timestamp>,
    /// The title from before, if an assistant changed it a short time ago.
    pub title_before: Option<String>,
    /// The earlier version that it goes back to.
    pub version: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedRecord {
    pub id: RecordUuid,
    pub level: RecordLevel,
    pub time: ApprovalTime,
}

/// Every record of the question that is not listed is denied for a day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerQuestionRequest {
    #[serde(default)]
    pub allow: Vec<AllowedRecord>,
    /// Allows a change, if it still is what the person saw.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
}

/// The records that were allowed. One that the person or the assistant lost in the meantime is missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerQuestionResponse {
    pub allowed: Vec<RecordUuid>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentApprovalsQuery {
    pub limit: Option<u32>,
}

/// What a person allowed or denied an assistant for one record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentApprovalView {
    pub record_id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub sensitive: bool,
    /// What it asked for if this is a denial.
    pub level: RecordLevel,
    /// Missing if the approval lasts until the person ends it. After a denial, the assistant can ask again then.
    pub ends_at: Option<Timestamp>,
    pub decided_at: Timestamp,
    pub last_read_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentApprovalsResponse {
    pub approvals: Vec<AgentApprovalView>,
    pub total: i64,
    pub denied: Vec<AgentApprovalView>,
    pub denied_requests: Vec<DeniedRequestView>,
    /// It cannot ask for anything until then, because too much was denied in one day.
    pub paused_until: Option<Timestamp>,
}

/// A change that the person denied. The assistant can ask about the same again at `ends_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeniedRequestView {
    /// Which records or circle, or what else it was about, for the person.
    pub about: String,
    pub ends_at: Timestamp,
}

/// How many approvals ended, or denials if the assistant may ask again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndedApprovalsResponse {
    pub ended: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_send_click_cannot_supply_any_part_of_the_message() {
        let seen = "b".repeat(64);
        [
            serde_json::json!({}),
            serde_json::json!({"seen": "yes"}),
            serde_json::json!({"seen": seen, "text": "different"}),
            serde_json::json!({"seen": seen, "to": ["other@example.com"]}),
            serde_json::json!({"seen": seen, "selected": [0]}),
        ]
        .into_iter()
        .for_each(|body| {
            assert!(serde_json::from_value::<ApproveMailSendRequest>(body).is_err());
        });
    }

    #[test]
    fn moving_to_trash_needs_a_digest_and_positions_and_cannot_choose_a_folder() {
        let seen = "a".repeat(64);
        [
            serde_json::json!({"selected": [0]}),
            serde_json::json!({"seen": seen}),
            serde_json::json!({"seen": seen, "selected": [-1]}),
            serde_json::json!({"seen": seen, "selected": [0], "folder": "Other"}),
        ]
        .into_iter()
        .for_each(|body| {
            assert!(serde_json::from_value::<ApproveTrashRequest>(body).is_err());
        });
    }
}
