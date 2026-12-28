//! All endpoints of the console, each in one place. The server registers them and the console calls
//! them with these constants, so a path is not written anywhere else.
//!
//! Each entry has its name, then `Endpoint<values in the path, query, body, answer>`, then its address.
//!
//! The list has every address below `/api/` whose types are in this crate, also the few that the console
//! does not call today. Not in the list:
//! - Sign-in pages, links to files, `/mcp` and OAuth, which are not part of the console.
//! - `POST /api/sources/{id}/emails/search`, whose answer has no type in this crate.
//! - The old addresses `POST /api/logout` and `/api/auth/sessions/revoke-all`.

use myctx_types::{
    AgentId, CircleName, QuestionUuid, RecordOrVersionUuid, RecordUuid, SessionUuid, SourceUuid,
    UploadUuid, Username,
};

use crate::agents::*;
use crate::auth::*;
use crate::circles::*;
use crate::content::*;
use crate::endpoint::{Address, EmptyJson, Endpoint, NoBody, RawBytes};
use crate::sources::*;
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
        Endpoint<(), (), EmptyJson, LogoutAllResponse> =
        Endpoint::post("/api/auth/logout-all");
    /// The account with its sessions, linked sign-ins and latest activity.
    pub const GET_AUTH:
        Endpoint<(), (), NoBody, AuthInfoResponse> =
        Endpoint::get("/api/auth");
    pub const LIST_SESSIONS:
        Endpoint<(), (), NoBody, AuthSessionsResponse> =
        Endpoint::get("/api/auth/sessions");
    pub const REVOKE_SESSION:
        Endpoint<SessionUuid, (), EmptyJson, OkResponse> =
        Endpoint::delete("/api/auth/sessions/{id}");
    pub const LIST_IDENTITIES:
        Endpoint<(), (), NoBody, AuthIdentitiesResponse> =
        Endpoint::get("/api/auth/identities");
    pub const LINK_IDENTITY:
        Endpoint<(), (), LinkIdentityPayload, LinkIdentityResponse> =
        Endpoint::post("/api/auth/identities/link");
    pub const UNLINK_IDENTITY:
        Endpoint<String, (), EmptyJson, OkResponse> =
        Endpoint::delete("/api/auth/identities/{id}");
    pub const LIST_AUTH_ACTIVITY:
        Endpoint<(), (), NoBody, AuthActivityResponse> =
        Endpoint::get("/api/auth/activity");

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
    pub const END_DENIAL:
        Endpoint<(AgentId, RecordUuid), (), EmptyJson, EndedApprovalsResponse> =
        Endpoint::delete("/api/agents/{agent}/denials/{record}");
    pub const LIST_QUESTIONS:
        Endpoint<(), (), NoBody, Vec<OpenQuestionView>> =
        Endpoint::get("/api/questions");
    pub const GET_QUESTION:
        Endpoint<QuestionUuid, (), NoBody, QuestionView> =
        Endpoint::get("/api/questions/{id}");
    pub const ANSWER_QUESTION:
        Endpoint<QuestionUuid, (), AnswerQuestionRequest, AnswerQuestionResponse> =
        Endpoint::post("/api/questions/{id}");

    // Finding records

    pub const GET_OVERVIEW:
        Endpoint<(), OverviewQuery, NoBody, ContentOverviewResponse> =
        Endpoint::get("/api/content/overview");
    pub const LIST_PREFIXES:
        Endpoint<(), PrefixesQuery, NoBody, PrefixesResponse> =
        Endpoint::get("/api/content/prefixes");
    pub const LIST_DOCUMENTS:
        Endpoint<(), DocumentsQuery, NoBody, ContentDocumentsResponse> =
        Endpoint::get("/api/content/documents");
    /// Documents and files by words and meaning. Needs `q`. `kind` leaves out the other kind.
    pub const SEARCH_RECORDS:
        Endpoint<(), DocumentsQuery, NoBody, ContentDocumentsResponse> =
        Endpoint::get("/api/content/search");
    /// With `with`, what that person or circle can see of the records that the caller can see. Without it,
    /// what others share with the caller from spaces that are not the caller's.
    pub const LIST_SHARED_RECORDS:
        Endpoint<(), SharedRecordsQuery, NoBody, SharedRecordsResponse> =
        Endpoint::get("/api/content/records");
    pub const LIST_FILES:
        Endpoint<(), FilesQuery, NoBody, FilesResponse> =
        Endpoint::get("/api/content/files");

    // One record, its history and links

    pub const GET_RECORD:
        Endpoint<RecordUuid, DocumentDetailQuery, NoBody, ContentDocumentDetailResponse> =
        Endpoint::get("/api/content/records/{id}");
    pub const UPDATE_RECORD:
        Endpoint<RecordUuid, (), UpdateContentDocumentRequest, ContentDocumentDetailResponse> =
        Endpoint::patch("/api/content/records/{id}");
    pub const LIST_VERSIONS:
        Endpoint<RecordUuid, (), NoBody, ContentDocumentVersionsResponse> =
        Endpoint::get("/api/content/records/{id}/versions");
    pub const GET_VERSION:
        Endpoint<(RecordUuid, i32), VersionDetailQuery, NoBody, ContentVersionDetailResponse> =
        Endpoint::get("/api/content/records/{id}/versions/{version}");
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
        Endpoint<RecordUuid, (), DeleteDocumentLinkRequest, DeleteDocumentLinkResponse> =
        Endpoint::delete("/api/content/records/{id}/links");
    /// What the person owns of a document and can change together with it.
    pub const LIST_ATTACHED:
        Endpoint<RecordUuid, (), NoBody, Vec<AttachedRecordView>> =
        Endpoint::get("/api/content/records/{id}/attached");
    pub const SET_SENSITIVE:
        Endpoint<RecordUuid, (), SetSensitiveRequest, ContentDocumentMutationResponse> =
        Endpoint::put("/api/content/records/{id}/sensitive");
    /// Who opened a sensitive record, for its owners.
    pub const LIST_RECORD_READS:
        Endpoint<RecordUuid, (), NoBody, Vec<RecordReadView>> =
        Endpoint::get("/api/content/records/{id}/reads");
    /// Which assistants of the person can open a record, and how.
    pub const LIST_RECORD_AGENTS:
        Endpoint<RecordUuid, (), NoBody, Vec<RecordAgentView>> =
        Endpoint::get("/api/content/records/{id}/agents");

    // Archive and trash

    pub const ARCHIVE_RECORD:
        Endpoint<RecordUuid, (), ContentDocumentMutationRequest, ContentDocumentMutationResponse> =
        Endpoint::post("/api/content/records/{id}/archive");
    pub const RESTORE_RECORD:
        Endpoint<RecordUuid, (), ContentDocumentMutationRequest, ContentDocumentMutationResponse> =
        Endpoint::post("/api/content/records/{id}/restore");
    pub const ARCHIVE_RECORDS:
        Endpoint<(), (), ContentBulkArchiveRequest, ContentBulkArchiveResponse> =
        Endpoint::post("/api/content/records/bulk-archive");
    /// Move a record to the trash.
    pub const DELETE_RECORD:
        Endpoint<RecordUuid, (), DeleteRecordRequest, DeleteRecordResponse> =
        Endpoint::post("/api/content/records/{id}/delete");
    /// Move an earlier version to the trash.
    pub const DELETE_VERSION:
        Endpoint<(RecordUuid, i32), (), VersionMutationRequest, DeleteRecordResponse> =
        Endpoint::post("/api/content/records/{id}/versions/{version}/delete");
    pub const LIST_TRASH:
        Endpoint<(), (), NoBody, TrashResponse> =
        Endpoint::get("/api/trash");
    pub const RESTORE_FROM_TRASH:
        Endpoint<RecordUuid, (), RestoreFromTrashRequest, OkResponse> =
        Endpoint::post("/api/trash/{id}/restore");
    /// Delete for good what is in the trash.
    pub const DELETE_NOW:
        Endpoint<RecordUuid, (), DeleteNowRequest, OkResponse> =
        Endpoint::post("/api/trash/{id}/delete-now");

    // Who can see a record

    pub const MOVE_RECORD:
        Endpoint<RecordUuid, (), MoveDocumentSpaceRequest, MoveDocumentSpaceResponse> =
        Endpoint::put("/api/content/records/{id}/space");
    pub const ADD_RECORD_MEMBER:
        Endpoint<RecordUuid, (), AddDocumentMemberRequest, DocumentAclMutationResponse> =
        Endpoint::post("/api/content/records/{id}/members");
    pub const SET_RECORD_MEMBER_ROLE:
        Endpoint<(RecordUuid, Username), (), SetRoleRequest, DocumentAclMutationResponse> =
        Endpoint::put("/api/content/records/{id}/members/{member}");
    pub const REMOVE_RECORD_MEMBER:
        Endpoint<(RecordUuid, Username), (), OptionalReasonRequest, DocumentAclMutationResponse> =
        Endpoint::delete("/api/content/records/{id}/members/{member}");
    pub const LINK_RECORD_CIRCLE:
        Endpoint<RecordUuid, (), LinkDocumentCircleRequest, DocumentAclMutationResponse> =
        Endpoint::post("/api/content/records/{id}/circles");
    pub const SET_RECORD_CIRCLE_ACCESS:
        Endpoint<(RecordUuid, CircleName), (), SetCircleAccessRequest, DocumentAclMutationResponse> =
        Endpoint::put("/api/content/records/{id}/circles/{circle}");
    pub const UNLINK_RECORD_CIRCLE:
        Endpoint<(RecordUuid, CircleName), (), OptionalReasonRequest, DocumentAclMutationResponse> =
        Endpoint::delete("/api/content/records/{id}/circles/{circle}");
    /// Share several records with one person or circle, all or none.
    pub const SHARE_RECORDS:
        Endpoint<(), (), ShareRecordsRequest, OkResponse> =
        Endpoint::post("/api/content/records/access");
    pub const UNSHARE_RECORDS:
        Endpoint<(), (), UnshareRecordsRequest, OkResponse> =
        Endpoint::delete("/api/content/records/access");
    /// The attached files that the person may share, and whether the member or circle sees them already.
    pub const LIST_UNSHARED_FILES:
        Endpoint<RecordUuid, UnsharedFilesQuery, NoBody, UnsharedFilesResponse> =
        Endpoint::get("/api/content/records/{id}/unshared-files");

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
        Endpoint<CircleName, (), RestoreCircleRequest, CircleEnvelope> =
        Endpoint::post("/api/circles/{name}/restore");
    pub const INVITE_CIRCLE_MEMBER:
        Endpoint<CircleName, (), InviteCircleMemberRequest, CircleEnvelope> =
        Endpoint::post("/api/circles/{name}/members");
    pub const SET_CIRCLE_MEMBER_ROLE:
        Endpoint<(CircleName, Username), (), SetRoleRequest, CircleEnvelope> =
        Endpoint::put("/api/circles/{name}/members/{member}");
    pub const REMOVE_CIRCLE_MEMBER:
        Endpoint<(CircleName, Username), (), OptionalReasonRequest, RemoveCircleMemberResponse> =
        Endpoint::delete("/api/circles/{name}/members/{member}");

    // The contents of files

    /// The console uses the address for links and previews.
    pub const DOWNLOAD_FILE:
        Endpoint<RecordOrVersionUuid, FileDownloadQuery, NoBody, RawBytes> =
        Endpoint::get("/api/content/files/{id}");
    pub const GET_FILE_TEXT:
        Endpoint<RecordOrVersionUuid, FileDownloadQuery, NoBody, ContentFileTextResponse> =
        Endpoint::get("/api/content/files/{id}/text");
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

    pub const LIST_SOURCES:
        Endpoint<(), (), NoBody, SourcesListEnvelope> =
        Endpoint::get("/api/sources");
    pub const CREATE_SOURCE:
        Endpoint<(), (), SourcePayload, SourceEnvelope> =
        Endpoint::post("/api/sources");
    pub const UPDATE_SOURCE:
        Endpoint<SourceUuid, (), SourcePayload, SourceEnvelope> =
        Endpoint::put("/api/sources/{id}");
    pub const DELETE_SOURCE:
        Endpoint<SourceUuid, (), EmptyJson, DeletedResponse> =
        Endpoint::delete("/api/sources/{id}");
    pub const TOGGLE_SOURCE:
        Endpoint<SourceUuid, (), EmptyJson, SourceToggleResponse> =
        Endpoint::post("/api/sources/{id}/toggle");
    pub const TEST_SOURCE:
        Endpoint<SourceUuid, (), EmptyJson, SourceTestResponse> =
        Endpoint::post("/api/sources/{id}/test");
    pub const SYNC_SOURCE:
        Endpoint<SourceUuid, (), EmptyJson, SyncResponse> =
        Endpoint::post("/api/sources/{id}/sync");
    /// Works only once for each draft.
    pub const TAKE_SOURCE_DRAFT:
        Endpoint<String, (), NoBody, DraftEnvelope> =
        Endpoint::get("/api/draft/{tok}");
    pub const BROWSE_EMAILS:
        Endpoint<(), (), EmailFeedPayload, EmailFeedResponse> =
        Endpoint::post("/api/sources/feed");
    pub const PREVIEW_EMAIL:
        Endpoint<SourceUuid, (), EmailPreviewPayload, GetEmailOutcomeView> =
        Endpoint::post("/api/sources/{id}/emails/preview");
    pub const IMPORT_EMAIL:
        Endpoint<SourceUuid, (), EmailImportPayload, ImportEmailOutcomeView> =
        Endpoint::post("/api/sources/{id}/emails/import");
    pub const IMPORT_EMAIL_THREAD:
        Endpoint<SourceUuid, (), EmailThreadImportPayload, ImportEmailOutcomeView> =
        Endpoint::post("/api/sources/{id}/emails/import-thread");
    pub const DISMISS_EMAIL:
        Endpoint<SourceUuid, (), EmailTriagePayload, EmailTriageResponse> =
        Endpoint::post("/api/sources/{id}/emails/dismiss");
    pub const UNDISMISS_EMAIL:
        Endpoint<SourceUuid, (), EmailTriagePayload, EmailTriageResponse> =
        Endpoint::post("/api/sources/{id}/emails/undismiss");
    pub const PREVIEW_PAPERLESS:
        Endpoint<SourceUuid, (), PaperlessPreviewPayload, PaperlessPreviewOutcomeView> =
        Endpoint::post("/api/sources/{id}/paperless/preview");
    pub const IMPORT_PAPERLESS:
        Endpoint<SourceUuid, (), PaperlessImportPayload, ImportEmailOutcomeView> =
        Endpoint::post("/api/sources/{id}/paperless/import");
    pub const DISMISS_PAPERLESS:
        Endpoint<SourceUuid, (), PaperlessTriagePayload, PaperlessTriageResponse> =
        Endpoint::post("/api/sources/{id}/paperless/dismiss");
    pub const UNDISMISS_PAPERLESS:
        Endpoint<SourceUuid, (), PaperlessTriagePayload, PaperlessTriageResponse> =
        Endpoint::post("/api/sources/{id}/paperless/undismiss");
}
