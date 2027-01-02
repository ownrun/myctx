//! All endpoints of the console, each in one place. The server registers them and the console calls
//! them with these constants, so a path is not written anywhere else.
//!
//! Each entry has its name, then `Endpoint<values in the path, query, body, answer>`, then its address.
//!
//! The list has every address below `/api/` whose types are in this crate, also the few that the console
//! does not call today. Not in the list:
//! - Sign-in pages, links to files, `/mcp` and OAuth, which are not part of the console.
//! - The old addresses `POST /api/logout` and `/api/auth/sessions/revoke-all`.

use myctx_types::{
    AgentId, CallUuid, CircleName, ConnectedAccountUuid, QuestionUuid, RecordOrVersionUuid,
    RecordUuid, SessionUuid, UploadUuid, Username,
};

use crate::access::*;
use crate::auth::*;
use crate::connected_accounts::*;
use crate::endpoint::{Address, EmptyJson, Endpoint, NoBody, RawBytes};
use crate::records::*;
use crate::search::*;
use crate::transfers::*;
use crate::{DeletedResponse, OkResponse};

/// Declares the constants as they are written and adds each of them to `ALL`.
macro_rules! endpoints {
    ($($(#[$doc:meta])* pub const $name:ident: $endpoint:ty = $value:expr;)*) => {
        $($(#[$doc])* pub const $name: $endpoint = $value;)*

        pub const ALL: &[Address] = &[$($name.address()),*];
    };
}

endpoints! {
    // The person and their sign-ins

    /// Answers without a session too.
    pub const GET_ME:
        Endpoint<(), (), NoBody, MeResponse> =
        Endpoint::get("/api/me");
    /// Answers without a session, for the sign-in page.
    pub const LIST_AUTH_PROVIDERS:
        Endpoint<(), (), NoBody, AuthProvidersResponse> =
        Endpoint::get("/api/auth/providers");
    /// Answers without a session too.
    pub const LOG_OUT:
        Endpoint<(), (), EmptyJson, LogoutResponse> =
        Endpoint::post("/api/auth/logout");
    pub const LOG_OUT_ALL:
        Endpoint<(), (), EmptyJson, OkResponse> =
        Endpoint::post("/api/auth/logout-all");
    /// The account with its sessions, linked sign-ins and latest activity.
    pub const GET_AUTH:
        Endpoint<(), (), NoBody, AuthInfoResponse> =
        Endpoint::get("/api/auth");
    pub const REVOKE_SESSION:
        Endpoint<SessionUuid, (), EmptyJson, OkResponse> =
        Endpoint::delete("/api/auth/sessions/{id}");
    pub const LINK_IDENTITY:
        Endpoint<(), (), LinkIdentityPayload, LinkIdentityResponse> =
        Endpoint::post("/api/auth/identities/link");
    pub const UNLINK_IDENTITY:
        Endpoint<String, (), EmptyJson, OkResponse> =
        Endpoint::delete("/api/auth/identities/{id}");

    // Assistants, their limits, questions and approvals

    pub const LIST_AGENTS:
        Endpoint<(), (), NoBody, Vec<AgentView>> =
        Endpoint::get("/api/agents");
    pub const LIST_INACTIVE_AGENTS:
        Endpoint<(), (), NoBody, Vec<InactiveAgentView>> =
        Endpoint::get("/api/agents/inactive");
    pub const LIST_AGENT_RECORDS:
        Endpoint<AgentId, AgentRecordsQuery, NoBody, AgentRecordsView> =
        Endpoint::get("/api/agents/{agent}");
    pub const LIMIT_AGENT:
        Endpoint<AgentId, (), AgentLimitsRequest, OkResponse> =
        Endpoint::put("/api/agents/{agent}");
    pub const RENAME_AGENT:
        Endpoint<AgentId, (), AgentNameRequest, OkResponse> =
        Endpoint::put("/api/agents/{agent}/name");
    pub const FORGET_AGENT:
        Endpoint<AgentId, (), EmptyJson, OkResponse> =
        Endpoint::post("/api/agents/{agent}/forget");
    pub const GET_AGENT_DEFAULTS:
        Endpoint<(), (), NoBody, NewAgentDefaults> =
        Endpoint::get("/api/agent-defaults");
    pub const SET_AGENT_DEFAULTS:
        Endpoint<(), (), NewAgentDefaults, NewAgentDefaults> =
        Endpoint::put("/api/agent-defaults");
    pub const LIST_AGENT_APPROVALS:
        Endpoint<AgentId, AgentApprovalsQuery, NoBody, AgentApprovalsResponse> =
        Endpoint::get("/api/agents/{agent}/approvals");
    pub const END_ALL_APPROVALS:
        Endpoint<AgentId, (), EmptyJson, EndedApprovalsResponse> =
        Endpoint::delete("/api/agents/{agent}/approvals");
    pub const END_APPROVAL:
        Endpoint<(AgentId, RecordUuid), (), EmptyJson, EndedApprovalsResponse> =
        Endpoint::delete("/api/agents/{agent}/approvals/{record}");
    pub const END_DENIALS:
        Endpoint<AgentId, (), EmptyJson, EndedApprovalsResponse> =
        Endpoint::delete("/api/agents/{agent}/denials");
    pub const LIST_QUESTIONS:
        Endpoint<(), (), NoBody, Vec<OpenQuestionView>> =
        Endpoint::get("/api/questions");
    pub const GET_QUESTION:
        Endpoint<QuestionUuid, (), NoBody, QuestionView> =
        Endpoint::get("/api/questions/{id}");
    pub const ANSWER_QUESTION:
        Endpoint<QuestionUuid, (), AnswerQuestionRequest, AnswerQuestionResponse> =
        Endpoint::post("/api/questions/{id}");
    pub const APPROVE_MAIL_SEND:
        Endpoint<QuestionUuid, (), ApproveMailSendRequest, MailSendResponse> =
        Endpoint::post("/api/questions/{id}/send");
    pub const APPROVE_MAIL_DELETE:
        Endpoint<QuestionUuid, (), ApproveTrashRequest, EmptyJson> =
        Endpoint::post("/api/questions/{id}/trash");
    pub const APPROVE_FILE_DELETE:
        Endpoint<QuestionUuid, (), ApproveTrashRequest, EmptyJson> =
        Endpoint::post("/api/questions/{id}/file-trash");
    /// After the person allowed a secret of a password manager. Works again until the assistant got it.
    pub const ASK_PHONE_FOR_PASSWORD:
        Endpoint<QuestionUuid, (), EmptyJson, PasswordRequestView> =
        Endpoint::post("/api/questions/{id}/phone");

    /// What the assistants of the person changed.
    pub const LIST_ACTIONS:
        Endpoint<(), ActionsQuery, NoBody, ActionsResponse> =
        Endpoint::get("/api/actions");
    /// The mails that one call moved to the archive.
    pub const MOVE_MAILS_BACK:
        Endpoint<CallUuid, (), EmptyJson, MovedBackResponse> =
        Endpoint::post("/api/actions/{id}/move-back");

    // Finding records

    pub const GET_OVERVIEW:
        Endpoint<(), OverviewQuery, NoBody, ContentOverviewResponse> =
        Endpoint::get("/api/content/overview");
    /// Documents and files, those that changed last first. With `query`, the best matches by words and meaning first.
    pub const LIST_RECORDS:
        Endpoint<(), RecordsQuery, NoBody, RecordsResponse> =
        Endpoint::get("/api/content/records");

    // One record, its history and links

    /// Creates a new document. A key can be set later by ID and revision.
    pub const CREATE_DOCUMENT:
        Endpoint<(), (), CreateDocumentRequest, ContentDocumentMutationResponse> =
        Endpoint::post("/api/content/records");
    /// Also an earlier version, and the text of a file.
    pub const GET_RECORD:
        Endpoint<RecordUuid, DocumentDetailQuery, NoBody, ContentDocumentDetailResponse> =
        Endpoint::get("/api/content/records/{id}");
    pub const UPDATE_RECORD:
        Endpoint<RecordUuid, (), UpdateContentDocumentRequest, ContentDocumentDetailResponse> =
        Endpoint::patch("/api/content/records/{id}");
    pub const LIST_VERSIONS:
        Endpoint<RecordUuid, (), NoBody, ContentDocumentVersionsResponse> =
        Endpoint::get("/api/content/records/{id}/versions");
    pub const RESTORE_VERSION:
        Endpoint<(RecordUuid, i32), (), VersionMutationRequest, ContentDocumentMutationResponse> =
        Endpoint::post("/api/content/records/{id}/versions/{version}/restore");
    pub const LIST_RELATIONS:
        Endpoint<RecordUuid, (), NoBody, ContentDocumentRelationsResponse> =
        Endpoint::get("/api/content/records/{id}/relations");
    pub const LINK_RECORD:
        Endpoint<RecordUuid, (), CreateDocumentLinkRequest, ContentDocumentLinkMutationResponse> =
        Endpoint::post("/api/content/records/{id}/links");
    pub const UNLINK_RECORD:
        Endpoint<RecordUuid, (), DeleteDocumentLinkRequest, DeletedResponse> =
        Endpoint::delete("/api/content/records/{id}/links");
    /// The files on a document that the person owns.
    pub const LIST_ATTACHED:
        Endpoint<RecordUuid, (), NoBody, Vec<AttachedRecordView>> =
        Endpoint::get("/api/content/records/{id}/attached");
    /// Who opened a sensitive record, for its owners.
    pub const LIST_RECORD_READS:
        Endpoint<RecordUuid, (), NoBody, Vec<RecordReadView>> =
        Endpoint::get("/api/content/records/{id}/reads");
    /// Which assistants of the person can open a record, and how.
    pub const LIST_RECORD_AGENTS:
        Endpoint<RecordUuid, (), NoBody, Vec<RecordAgentView>> =
        Endpoint::get("/api/content/records/{id}/agents");

    // Sensitive, archive and trash. A call that names several records changes all or none.

    pub const SET_SENSITIVE:
        Endpoint<(), (), SetSensitiveRequest, ChangedRecordsResponse> =
        Endpoint::put("/api/content/records/sensitive");
    pub const ARCHIVE_RECORDS:
        Endpoint<(), (), ChangeRecordsRequest, ChangedRecordsResponse> =
        Endpoint::post("/api/content/records/archive");
    pub const RESTORE_RECORDS:
        Endpoint<(), (), ChangeRecordsRequest, ChangedRecordsResponse> =
        Endpoint::post("/api/content/records/restore");
    /// Move records to the trash.
    pub const DELETE_RECORDS:
        Endpoint<(), (), DeleteRecordsRequest, DeleteRecordResponse> =
        Endpoint::post("/api/content/records/delete");
    /// Move an earlier version to the trash.
    pub const DELETE_VERSION:
        Endpoint<(RecordUuid, i32), (), DeleteVersionRequest, DeleteRecordResponse> =
        Endpoint::post("/api/content/records/{id}/versions/{version}/delete");
    pub const LIST_TRASH:
        Endpoint<(), (), NoBody, TrashResponse> =
        Endpoint::get("/api/trash");
    pub const RESTORE_FROM_TRASH:
        Endpoint<RecordUuid, (), RestoreFromTrashRequest, OkResponse> =
        Endpoint::post("/api/trash/{id}/restore");
    /// Who can open it after a restore.
    pub const WHO_CAN_OPEN_RESTORED:
        Endpoint<RecordUuid, RestoreFromTrashRequest, NoBody, WhoCanOpenResponse> =
        Endpoint::get("/api/trash/{id}/who-can-open");
    /// Delete for good what is in the trash.
    pub const DELETE_NOW:
        Endpoint<RecordUuid, (), DeleteNowRequest, OkResponse> =
        Endpoint::post("/api/trash/{id}/delete-now");

    // Who can see a record

    // Each for one or many records, all or none. The answer can be `PERSON_REQUIRED` with a `ConfirmView`.

    pub const SHARE_RECORDS:
        Endpoint<(), (), ChangeAccessRequest, AccessChangedResponse> =
        Endpoint::post("/api/content/records/access");
    /// Change the role of somebody who has them.
    pub const SET_RECORDS_ROLE:
        Endpoint<(), (), ChangeAccessRequest, AccessChangedResponse> =
        Endpoint::put("/api/content/records/access");
    pub const UNSHARE_RECORDS:
        Endpoint<(), (), ChangeAccessRequest, AccessChangedResponse> =
        Endpoint::delete("/api/content/records/access");
    pub const LEAVE_RECORDS:
        Endpoint<(), (), LeaveRecordsRequest, AccessChangedResponse> =
        Endpoint::post("/api/content/records/leave");
    pub const MOVE_RECORDS:
        Endpoint<(), (), MoveRecordsRequest, AccessChangedResponse> =
        Endpoint::put("/api/content/records/space");

    // Circles

    pub const LIST_CIRCLES:
        Endpoint<(), CirclesListQuery, NoBody, CirclesListResponse> =
        Endpoint::get("/api/circles");
    pub const CREATE_CIRCLE:
        Endpoint<(), (), CreateCircleRequest, CircleEnvelope> =
        Endpoint::post("/api/circles");
    pub const UPDATE_CIRCLE:
        Endpoint<CircleName, (), UpdateCircleRequest, CircleEnvelope> =
        Endpoint::put("/api/circles/{name}");
    pub const ARCHIVE_CIRCLE:
        Endpoint<CircleName, (), OptionalReasonRequest, CircleEnvelope> =
        Endpoint::post("/api/circles/{name}/archive");
    pub const RESTORE_CIRCLE:
        Endpoint<CircleName, (), ConfirmCircleRequest, CircleEnvelope> =
        Endpoint::post("/api/circles/{name}/restore");
    pub const INVITE_CIRCLE_MEMBER:
        Endpoint<CircleName, (), InviteCircleMemberRequest, CircleEnvelope> =
        Endpoint::post("/api/circles/{name}/members");
    pub const SET_CIRCLE_MEMBER_ROLE:
        Endpoint<(CircleName, Username), (), SetRoleRequest, CircleEnvelope> =
        Endpoint::put("/api/circles/{name}/members/{member}");
    pub const REMOVE_CIRCLE_MEMBER:
        Endpoint<(CircleName, Username), (), ConfirmCircleRequest, RemoveCircleMemberResponse> =
        Endpoint::delete("/api/circles/{name}/members/{member}");

    // The contents of files

    /// The console uses the address for links and previews.
    pub const DOWNLOAD_FILE:
        Endpoint<RecordOrVersionUuid, FileDownloadQuery, NoBody, RawBytes> =
        Endpoint::get("/api/content/files/{id}");
    /// A whole file as a form with `file` and `description`.
    pub const UPLOAD_FILE:
        Endpoint<(), UploadFileQuery, RawBytes, UploadedFileView> =
        Endpoint::post("/api/content/files");
    pub const START_UPLOAD:
        Endpoint<(), (), MultipartInitRequest, MultipartInitResponse> =
        Endpoint::post("/api/content/files/multipart/init");
    pub const GET_UPLOAD:
        Endpoint<UploadUuid, (), NoBody, MultipartStatusResponse> =
        Endpoint::get("/api/content/files/multipart/{upload_id}/status");
    pub const UPLOAD_PART:
        Endpoint<(UploadUuid, u32), (), RawBytes, MultipartPartResponse> =
        Endpoint::put("/api/content/files/multipart/{upload_id}/parts/{part_number}");
    pub const COMPLETE_UPLOAD:
        Endpoint<UploadUuid, (), EmptyJson, UploadedFileView> =
        Endpoint::post("/api/content/files/multipart/{upload_id}/complete");
    pub const ABORT_UPLOAD:
        Endpoint<UploadUuid, (), NoBody, ()> =
        Endpoint::delete("/api/content/files/multipart/{upload_id}");

    // Mailboxes and Paperless

    pub const LIST_CONNECTED_ACCOUNTS:
        Endpoint<(), (), NoBody, ConnectedAccountsListEnvelope> =
        Endpoint::get("/api/connected-accounts");
    pub const CREATE_CONNECTED_ACCOUNT:
        Endpoint<(), (), ConnectedAccountPayload, ConnectedAccountEnvelope> =
        Endpoint::post("/api/connected-accounts");
    pub const UPDATE_CONNECTED_ACCOUNT:
        Endpoint<ConnectedAccountUuid, (), ConnectedAccountPayload, ConnectedAccountEnvelope> =
        Endpoint::put("/api/connected-accounts/{id}");
    pub const DELETE_CONNECTED_ACCOUNT:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, DeletedResponse> =
        Endpoint::delete("/api/connected-accounts/{id}");
    pub const TOGGLE_CONNECTED_ACCOUNT:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, ConnectedAccountToggleResponse> =
        Endpoint::post("/api/connected-accounts/{id}/toggle");
    pub const SET_ACCOUNT_ACCESS:
        Endpoint<ConnectedAccountUuid, (), AccountAccessRequest, ConnectedAccountEnvelope> =
        Endpoint::put("/api/connected-accounts/{id}/access");
    /// Older pages explained only archiving and drafts.
    pub const EXPLAIN_MAIL_CHANGES:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, ConnectedAccountEnvelope> =
        Endpoint::post("/api/connected-accounts/{id}/explained");
    /// The page explained the new actions of assistants on this account.
    pub const EXPLAIN_ACCOUNT_CHANGES:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, ConnectedAccountEnvelope> =
        Endpoint::post("/api/connected-accounts/{id}/changes-explained");
    pub const SET_ASSISTANT_ACCOUNT:
        Endpoint<(ConnectedAccountUuid, AgentId), (), AssistantAccountRequest, ConnectedAccountEnvelope> =
        Endpoint::put("/api/connected-accounts/{id}/assistants/{agent}");
    pub const TEST_CONNECTED_ACCOUNT:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, ConnectedAccountTestResponse> =
        Endpoint::post("/api/connected-accounts/{id}/test");
    pub const SYNC_CONNECTED_ACCOUNT:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, SyncResponse> =
        Endpoint::post("/api/connected-accounts/{id}/sync");
    pub const GET_PASSWORD_LIST:
        Endpoint<ConnectedAccountUuid, (), NoBody, PasswordListResponse> =
        Endpoint::get("/api/connected-accounts/{id}/passwords");
    /// Asks the phone of the person.
    pub const REQUEST_PASSWORD_LIST:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, PasswordRequestView> =
        Endpoint::post("/api/connected-accounts/{id}/passwords/request");
    pub const CHECK_PASSWORD_REQUEST:
        Endpoint<ConnectedAccountUuid, (), EmptyJson, PasswordAnswerView> =
        Endpoint::post("/api/connected-accounts/{id}/passwords/check");
    /// Works only once for each draft.
    pub const TAKE_CONNECTED_ACCOUNT_DRAFT:
        Endpoint<String, (), NoBody, DraftEnvelope> =
        Endpoint::get("/api/connected-accounts/draft/{tok}");
    pub const SEARCH_CONNECTED_ACCOUNT_ITEMS:
        Endpoint<(), (), ItemSearchPayload, EmailFeedResponse> =
        Endpoint::post("/api/connected-accounts/items/search");
    pub const PREVIEW_CONNECTED_ACCOUNT_ITEM:
        Endpoint<(), (), ItemPreviewPayload, ItemPreviewView> =
        Endpoint::post("/api/connected-accounts/items/preview");
    pub const IMPORT_CONNECTED_ACCOUNT_ITEMS:
        Endpoint<(), (), ItemImportPayload, ImportEmailOutcomeView> =
        Endpoint::post("/api/connected-accounts/items/import");
    pub const DISMISS_CONNECTED_ACCOUNT_ITEMS:
        Endpoint<(), (), ItemsPayload, ItemsStatusResponse> =
        Endpoint::post("/api/connected-accounts/items/dismiss");
    pub const UNDISMISS_CONNECTED_ACCOUNT_ITEMS:
        Endpoint<(), (), ItemsPayload, ItemsStatusResponse> =
        Endpoint::post("/api/connected-accounts/items/undismiss");
}
