//! Typed `myctx-console-api` fixture builders shared across Chrome browser E2E tests.
//!
//! Constructing mock API responses through `myctx-console-api` structs guarantees that every test
//! payload stays aligned with the real server JSON contract at compile time.

use std::time::Duration;

use anyhow::{Context, Result};
use jiff::{SignedDuration, Timestamp};
use myctx_console_api::access::{
    AccessChangedResponse, AgentApprovalView, AgentApprovalsResponse, AgentView, ChangedRecordView,
    CircleMemberView, CircleView, CirclesListResponse, DocumentAccessSummary, DocumentCircleView,
    DocumentMemberView, FileLeftOutView, OpenQuestionView, QuestionRecordView, QuestionView,
    RecordRef,
};
use myctx_console_api::auth::{
    AuthInfoResponse, AuthProviderView, AuthProvidersResponse, MeResponse, UploadCapabilitiesView,
};
use myctx_console_api::connected_accounts::{
    ConnectedAccountDefaultsView, ConnectedAccountView, ImapTlsModeWire, SyncModeWire,
};
use myctx_console_api::records::{
    AttachedToView, ChangedRecordsResponse, ContentDocumentDetailResponse, ContentFileView,
    OverdueTrashView, PreviewKind, RecordChangeView, TrashEntryView, TrashResponse,
    VersionChangeView,
};
use myctx_console_api::search::{
    CircleSummary, ContentDocumentRelationsResponse, ContentDocumentSummary,
    ContentOverviewResponse, RecordsResponse, SpaceSummary, TagSummary,
};
use myctx_console_api::transfers::{FileStorageKind, UploadedFileView};
use myctx_console_api::{ApiErrorBody, ApiErrorEnvelope};
use myctx_types::{
    AccountAccess, AclRole, AgentId, BitwardenSettings, CircleAccess, CircleName,
    ConnectedAccountUuid, ConnectorSettings, ImapFolder, MailSettings, OidcProviderId,
    PaperlessSettings, ProviderRegistrationMode, QuestionUuid, RecordKind, RecordLevel,
    RecordPrefix, RecordUuid, SessionUuid, Sha256Hex, SpaceName, StoredOidcIssuer, UserId,
    Username, VersionUuid,
};
use uuid::{Uuid, uuid};

use crate::RouteAction;

pub const ALICE_USER_UUID: Uuid = uuid!("22222222-2222-4222-8222-222222222222");
pub const AGENT_1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const AGENT_2: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const DEFAULT_TIMESTAMP: Timestamp = Timestamp::constant(1_797_768_000, 0);

/// Construct a UTC [`Timestamp`] for deterministic test fixtures.
pub fn utc_ts(year: i16, month: i8, day: i8, hour: i8, minute: i8, second: i8) -> Timestamp {
    jiff::tz::Offset::UTC
        .to_timestamp(jiff::civil::date(year, month, day).at(hour, minute, second, 0))
        .unwrap_or(DEFAULT_TIMESTAMP)
}

/// Return a [`Timestamp`] `secs_ahead` seconds from now (rounded to whole seconds).
pub fn future_expiry(secs_ahead: u64) -> Timestamp {
    let delta = SignedDuration::from_secs(i64::try_from(secs_ahead).unwrap_or(i64::MAX));
    Timestamp::from_second((Timestamp::now() + delta).as_second()).unwrap_or(DEFAULT_TIMESTAMP)
}

/// Format an RFC-3339 UTC timestamp `secs_ahead` seconds from now.
pub fn future_expiry_iso(secs_ahead: u64) -> String {
    future_expiry(secs_ahead)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// Builder for a signed-in [`MeResponse::SignedIn`] payload.
#[derive(Debug, Clone)]
pub struct SignedInMeBuilder {
    pub connectors_enabled: bool,
    pub user_id: Uuid,
    pub user: String,
    pub display_name: String,
    pub target_space: String,
    pub csrf_token: String,
    pub oidc_display_name: String,
    pub uploads: UploadCapabilitiesView,
    pub trash_days: u16,
    pub defaults: Option<ConnectedAccountDefaultsView>,
    pub connected_accounts: Vec<ConnectedAccountView>,
}

impl SignedInMeBuilder {
    #[must_use]
    pub fn with_connectors_enabled(mut self, enabled: bool) -> Self {
        self.connectors_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_connected_accounts(
        mut self,
        connected_accounts: Vec<ConnectedAccountView>,
    ) -> Self {
        self.connectors_enabled = true;
        self.connected_accounts = connected_accounts;
        self
    }

    #[must_use]
    pub fn with_defaults(mut self, defaults: ConnectedAccountDefaultsView) -> Self {
        self.defaults = Some(defaults);
        self
    }

    #[must_use]
    pub fn with_uploads(mut self, uploads: UploadCapabilitiesView) -> Self {
        self.uploads = uploads;
        self
    }

    #[must_use]
    pub fn with_trash_days(mut self, days: u16) -> Self {
        self.trash_days = days;
        self
    }

    #[must_use]
    pub fn with_user(
        mut self,
        user: impl Into<String>,
        display_name: impl Into<String>,
        target_space: impl Into<String>,
    ) -> Self {
        self.user = user.into();
        self.display_name = display_name.into();
        self.target_space = target_space.into();
        self
    }

    pub fn build(self) -> Result<MeResponse> {
        let user_id = UserId::from_non_nil(self.user_id).context("build fixture UserId")?;
        let user = Username::try_new(self.user).context("build fixture Username")?;
        let display_name = myctx_types::DisplayName::try_new(self.display_name)
            .context("build fixture DisplayName")?;
        let target_space =
            SpaceName::try_new(self.target_space).context("build fixture SpaceName")?;
        Ok(MeResponse::SignedIn {
            authenticated: true,
            connectors_enabled: self.connectors_enabled,
            user_id,
            user,
            display_name,
            target_space,
            csrf_token: self.csrf_token,
            oidc_display_name: self.oidc_display_name,
            uploads: self.uploads,
            trash_days: self.trash_days,
            defaults: self.defaults,
            connected_accounts: self.connected_accounts,
        })
    }
}

pub fn signed_in_me_builder() -> SignedInMeBuilder {
    SignedInMeBuilder {
        connectors_enabled: false,
        user_id: ALICE_USER_UUID,
        user: "alice".to_string(),
        display_name: "Alice".to_string(),
        target_space: "alice".to_string(),
        csrf_token: "fixture".to_string(),
        oidc_display_name: "Demo".to_string(),
        uploads: UploadCapabilitiesView {
            multipart_enabled: false,
            upload_cutoff_bytes: 0,
            max_blob_bytes: 0,
        },
        trash_days: 30,
        defaults: None,
        connected_accounts: Vec::new(),
    }
}

pub fn signed_in_me() -> Result<MeResponse> {
    signed_in_me_builder().build()
}

pub fn signed_out_me() -> MeResponse {
    MeResponse::SignedOut {
        authenticated: false,
        connectors_enabled: false,
        oidc_display_name: "Demo".to_string(),
    }
}

pub fn auth_info_response(current_session_id: SessionUuid) -> Result<AuthInfoResponse> {
    Ok(AuthInfoResponse {
        user: Username::try_new("alice").context("build fixture Username")?,
        user_id: UserId::from_non_nil(ALICE_USER_UUID).context("build fixture UserId")?,
        target_space: SpaceName::try_new("alice").context("build fixture SpaceName")?,
        mcp_url: "https://ctx.example.com/mcp".to_string(),
        external_as_issuer: myctx_types::OidcIssuer::try_new("https://auth.example.com")
            .context("build fixture OidcIssuer")?,
        current_session_id,
        authenticated_at: Timestamp::constant(1_797_760_800, 0),
        fresh_auth_until: Timestamp::constant(1_797_761_700, 0),
        sessions: Vec::new(),
        identities: Vec::new(),
        audit_log: Vec::new(),
    })
}

pub fn empty_overview() -> Result<ContentOverviewResponse> {
    Ok(ContentOverviewResponse {
        allowed_spaces: vec![
            SpaceName::try_new("alice").context("build fixture SpaceName")?,
            SpaceName::try_new("family").context("build fixture SpaceName")?,
        ],
        total_documents: 0,
        total_files: 0,
        email_count: 0,
        archived_count: 0,
        archived_file_count: 0,
        expiring_soon_count: 0,
        has_sensitive: false,
        circles: Vec::new(),
        spaces: Vec::new(),
        prefixes: Vec::new(),
        tags: Vec::new(),
    })
}

pub fn circle_summary(
    circle: impl Into<String>,
    role: AclRole,
    joint_ownership: bool,
    description: impl Into<String>,
    member_count: i64,
    document_count: i64,
) -> Result<CircleSummary> {
    Ok(CircleSummary {
        circle: CircleName::try_new(circle.into()).context("build fixture CircleName")?,
        role,
        joint_ownership,
        description: description.into(),
        member_count,
        document_count,
        file_count: 0,
    })
}

pub fn space_summary(space: impl Into<String>, document_count: i64) -> Result<SpaceSummary> {
    Ok(SpaceSummary {
        space: SpaceName::try_new(space.into()).context("build fixture SpaceName")?,
        document_count,
        file_count: 0,
        latest_updated_at: Some(DEFAULT_TIMESTAMP),
    })
}

pub fn tag_summary(tag: impl Into<String>, record_count: i64) -> TagSummary {
    TagSummary {
        tag: tag.into(),
        record_count,
    }
}

pub fn empty_records_response() -> RecordsResponse {
    RecordsResponse::default()
}

pub fn document_summary(
    id: RecordUuid,
    space: impl Into<String>,
    title: impl Into<String>,
) -> Result<ContentDocumentSummary> {
    Ok(ContentDocumentSummary {
        id,
        kind: RecordKind::Document,
        space: SpaceName::try_new(space.into()).context("build fixture SpaceName")?,
        prefix: RecordPrefix::default(),
        title: title.into(),
        snippet: String::new(),
        snippet_segments: None,
        tags: Vec::new(),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        revision: 1,
        updated_at: DEFAULT_TIMESTAMP,
        archived_at: None,
        file_count: 0,
        sensitive: false,
        my_access: AclRole::Owner,
        score: None,
        match_type: None,
        page: None,
        excerpt: None,
        file: None,
        attached_to: Vec::new(),
    })
}

pub fn document_detail(
    id: RecordUuid,
    space: impl Into<String>,
    title: impl Into<String>,
    text: impl Into<String>,
) -> Result<ContentDocumentDetailResponse> {
    Ok(ContentDocumentDetailResponse {
        id,
        kind: RecordKind::Document,
        space: SpaceName::try_new(space.into()).context("build fixture SpaceName")?,
        prefix: RecordPrefix::default(),
        title: title.into(),
        text: text.into(),
        text_of: None,
        text_truncated: false,
        next_text_offset: None,
        tags: Vec::new(),
        search_aliases: Some(Vec::new()),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        version: 1,
        change: None,
        revision: 1,
        created_at: DEFAULT_TIMESTAMP,
        updated_at: DEFAULT_TIMESTAMP,
        archived_at: None,
        sensitive: false,
        my_access: AclRole::Owner,
        members: Vec::new(),
        circles: Vec::new(),
        files: Vec::new(),
        contents: None,
        attached_to: Vec::new(),
        mail: None,
    })
}

/// The part of the text that the server sends at once, from `text_offset` on.
pub fn text_page(
    record: &ContentDocumentDetailResponse,
    text_offset: Option<&str>,
) -> Result<ContentDocumentDetailResponse> {
    const PAGE: usize = 50_000;
    let offset: usize = text_offset.unwrap_or("0").parse()?;
    let total = record.text.chars().count();
    let end = total.min(offset + PAGE);
    Ok(ContentDocumentDetailResponse {
        text: record.text.chars().skip(offset).take(PAGE).collect(),
        text_truncated: end < total,
        next_text_offset: (end < total).then(|| i32::try_from(end)).transpose()?,
        ..record.clone()
    })
}

/// One version of the record, with another text.
pub fn in_version(
    record: &ContentDocumentDetailResponse,
    version: i32,
    text: &str,
) -> ContentDocumentDetailResponse {
    ContentDocumentDetailResponse {
        version,
        text: text.to_string(),
        change: Some(VersionChangeView {
            changed_at: DEFAULT_TIMESTAMP,
            changed_by: "alice".to_string(),
            change_reason: None,
        }),
        ..record.clone()
    }
}

/// A document that assistants have to ask for before they read it.
pub fn sensitive_document(id: RecordUuid) -> Result<ContentDocumentDetailResponse> {
    let mut doc = document_detail(id, "alice", "Alarm code", "The code of the alarm is 4321.")?;
    doc.sensitive = true;
    Ok(doc)
}

/// The page of a file, with the documents that it is attached to.
pub fn file_detail(
    file: ContentFileView,
    space: impl Into<String>,
    attached_to: Vec<AttachedToView>,
) -> Result<ContentDocumentDetailResponse> {
    let mut record = document_detail(
        file.id,
        space,
        file.filename.clone(),
        file.description.clone(),
    )?;
    record.kind = RecordKind::File;
    record.version = file.version;
    record.revision = file.revision;
    record.sensitive = file.sensitive;
    record.contents = Some(file);
    record.attached_to = attached_to;
    Ok(record)
}

pub fn content_file_view(
    id: RecordUuid,
    filename: impl Into<String>,
    mime_type: impl Into<String>,
) -> ContentFileView {
    ContentFileView {
        id,
        version_id: VersionUuid::now_v7(),
        version: 1,
        revision: 1,
        sensitive: false,
        my_access: AclRole::Owner,
        filename: filename.into(),
        description: String::new(),
        mime_type: mime_type.into(),
        external_uri: None,
        size_bytes: Some(1024),
        downloadable: true,
        preview_kind: None,
        created_at: DEFAULT_TIMESTAMP,
        archived_at: None,
    }
}

/// The answer after one record was archived, restored, moved or marked.
pub fn changed(id: RecordUuid, revision: i32) -> ChangedRecordsResponse {
    ChangedRecordsResponse {
        records: vec![RecordChangeView {
            id,
            revision,
            changed: true,
        }],
    }
}

/// The answer after a change of who has records.
pub fn access_changed(files_left_out: Vec<FileLeftOutView>) -> AccessChangedResponse {
    AccessChangedResponse {
        files_left_out,
        ..AccessChangedResponse::default()
    }
}

/// The answer to a change that the person has to confirm. The same call with `seen` makes it.
pub fn asks_first(seen: &str, title: &str, effect: &str, lasting: &[&str]) -> RouteAction {
    asks_about(&[], &[], seen, title, effect, lasting)
}

/// The same with the records that change and the files that do not.
pub fn asks_about(
    records: &[ChangedRecordView],
    files_left_out: &[FileLeftOutView],
    seen: &str,
    title: &str,
    effect: &str,
    lasting: &[&str],
) -> RouteAction {
    let details = serde_json::json!({
        "seen": seen, "title": title, "reason": null, "records": records, "effects": [effect],
        "lasting": lasting, "files_left_out": files_left_out
    });
    let mut answer = api_error_with_code("Look at what this changes.", "person_required");
    answer.error.details = Some(details);
    RouteAction::json_status(409, answer)
}

pub fn record_ref(id: RecordUuid, title: impl Into<String>) -> RecordRef {
    RecordRef {
        id,
        title: title.into(),
        sensitive: false,
    }
}

/// A document that a file is on.
pub fn attached_to(id: RecordUuid, title: impl Into<String>) -> AttachedToView {
    AttachedToView {
        id,
        title: title.into(),
        archived_at: None,
        my_access: AclRole::Owner,
    }
}

pub fn file_list_entry(
    file: ContentFileView,
    space: impl Into<String>,
    attached_to: Vec<AttachedToView>,
) -> Result<ContentDocumentSummary> {
    let mut entry = document_summary(file.id, space, file.filename.clone())?;
    entry.kind = RecordKind::File;
    entry.sensitive = file.sensitive;
    entry.file = Some(file);
    entry.attached_to = attached_to;
    Ok(entry)
}

/// The answer to the upload of a new file.
pub fn uploaded_file(
    file_id: RecordUuid,
    document_id: Option<RecordUuid>,
    filename: impl Into<String>,
    mime_type: impl Into<String>,
    size_bytes: u64,
) -> Result<UploadedFileView> {
    Ok(UploadedFileView {
        file_id,
        version_id: VersionUuid::now_v7(),
        version: Some(1),
        revision: 1,
        document_id,
        space: SpaceName::try_new("alice").context("build fixture SpaceName")?,
        prefix: RecordPrefix::default(),
        filename: filename.into(),
        description: String::new(),
        mime_type: mime_type.into(),
        size_bytes,
        checksum: Sha256Hex::try_new("a".repeat(64)).context("build fixture Sha256Hex")?,
        storage: FileStorageKind::Blob,
        cannot_see: None,
        created_by: "alice".to_string(),
        created_at: DEFAULT_TIMESTAMP,
    })
}

pub fn empty_relations_response(record_id: RecordUuid) -> ContentDocumentRelationsResponse {
    ContentDocumentRelationsResponse {
        record_id,
        access: DocumentAccessSummary {
            members: Vec::new(),
            circles: Vec::new(),
        },
        links: Vec::new(),
        related: Vec::new(),
    }
}

pub fn api_error(message: impl Into<String>) -> ApiErrorEnvelope {
    ApiErrorEnvelope {
        error: ApiErrorBody {
            message: message.into(),
            code: None,
            reauth_url: None,
            details: None,
        },
        code: None,
    }
}

pub fn api_error_with_code(
    message: impl Into<String>,
    code: impl Into<String>,
) -> ApiErrorEnvelope {
    let code_str = code.into();
    ApiErrorEnvelope {
        error: ApiErrorBody {
            message: message.into(),
            code: Some(code_str.clone()),
            reauth_url: None,
            details: None,
        },
        code: Some(code_str),
    }
}

/// The answer (409) to a change that names an older revision.
pub fn version_conflict(expected: i32, current: i32, updated_by: &str) -> ApiErrorEnvelope {
    let mut answer = api_error_with_code(
        format!(
            "It was changed in the meantime (expected revision {expected}, current revision {current}). Reload and try again."
        ),
        "version_conflict",
    );
    answer.error.details = Some(serde_json::json!({
        "expected_revision": expected, "current_revision": current,
        "updated_by": updated_by, "updated_at": DEFAULT_TIMESTAMP,
    }));
    answer
}

pub fn fresh_auth_required_error(
    message: impl Into<String>,
    reauth_url: impl Into<String>,
) -> ApiErrorEnvelope {
    ApiErrorEnvelope {
        error: ApiErrorBody {
            message: message.into(),
            code: Some("fresh_auth_required".to_string()),
            reauth_url: Some(reauth_url.into()),
            details: None,
        },
        code: Some("fresh_auth_required".to_string()),
    }
}

pub fn agent_view(id: &str, name: impl Into<String>) -> Result<AgentView> {
    Ok(AgentView {
        id: AgentId::try_new(id).context("build fixture AgentId")?,
        name: name.into(),
        client: "dyn$bot".to_string(),
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")
            .context("build fixture StoredOidcIssuer")?,
        seen: DEFAULT_TIMESTAMP,
        revision: 1,
        selected: false,
        level: RecordLevel::Edit,
        records: Vec::new(),
        circles: Vec::new(),
        tokens: Vec::new(),
    })
}

/// A question of an assistant for a document, a file and a sensitive document.
pub fn question_view(id: QuestionUuid, record_ids: [RecordUuid; 3]) -> Result<QuestionView> {
    let [document, file, sensitive] = record_ids;
    let records = [
        (document, RecordKind::Document, "Home insurance", false),
        (file, RecordKind::File, "policy.pdf", false),
        (sensitive, RecordKind::Document, "Alarm code", true),
    ]
    .into_iter()
    .map(|(id, kind, title, sensitive)| {
        Ok(QuestionRecordView {
            id,
            kind,
            title: title.to_string(),
            space: SpaceName::try_new("alice").context("build fixture SpaceName")?,
            prefix: RecordPrefix::default(),
            sensitive,
            archived: false,
            asked: RecordLevel::Read,
            most: RecordLevel::Edit,
            access: DocumentAccessSummary {
                members: Vec::new(),
                circles: Vec::new(),
            },
        })
    })
    .collect::<Result<_>>()?;
    Ok(QuestionView {
        id,
        agent_id: AgentId::try_new(AGENT_1).context("build fixture AgentId")?,
        agent_name: "Research Bot".to_string(),
        reported_name: Some("Desktop Client".to_string()),
        client: "dyn$bot".to_string(),
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")
            .context("build fixture StoredOidcIssuer")?,
        unidentified: false,
        why: Some("To compare the insurance of the house.".to_string()),
        asked_at: DEFAULT_TIMESTAMP,
        answer_until: future_expiry(600),
        records,
        change: None,
        mail_delete: None,
        mail_send: None,
        file_delete: None,
        password: None,
        allowed: false,
    })
}

/// The row of a question in the list of open ones.
pub fn open_question(question: &QuestionView) -> OpenQuestionView {
    OpenQuestionView {
        id: question.id,
        agent_id: question.agent_id.clone(),
        agent_name: question.agent_name.clone(),
        records: i64::try_from(question.records.len()).ok(),
        asked_at: question.asked_at,
        answer_until: question.answer_until,
    }
}

/// An approval, or a denial, that ends in an hour.
pub fn approval_view(
    title: impl Into<String>,
    kind: RecordKind,
    level: RecordLevel,
) -> Result<AgentApprovalView> {
    Ok(AgentApprovalView {
        record_id: RecordUuid::now_v7(),
        kind,
        title: title.into(),
        space: SpaceName::try_new("alice").context("build fixture SpaceName")?,
        sensitive: true,
        level,
        ends_at: Some(future_expiry(3_600)),
        decided_at: DEFAULT_TIMESTAMP,
        last_read_at: None,
    })
}

pub fn approvals_response(approvals: Vec<AgentApprovalView>) -> AgentApprovalsResponse {
    AgentApprovalsResponse {
        total: i64::try_from(approvals.len()).unwrap_or(0),
        approvals,
        denied: Vec::new(),
        denied_requests: Vec::new(),
        paused_until: None,
    }
}

pub fn trash_entry(id: RecordUuid, title: impl Into<String>) -> Result<TrashEntryView> {
    Ok(TrashEntryView {
        id,
        version_id: None,
        version: None,
        kind: RecordKind::Document,
        title: title.into(),
        space: SpaceName::try_new("alice").context("build fixture SpaceName")?,
        prefix: RecordPrefix::default(),
        deleted_at: Some(DEFAULT_TIMESTAMP),
        deleted_by: "alice".to_string(),
        purge_at: future_expiry(20 * 24 * 60 * 60),
        other_owners: false,
    })
}

pub fn trash_response(entries: Vec<TrashEntryView>) -> TrashResponse {
    TrashResponse {
        entries,
        overdue: OverdueTrashView::default(),
    }
}

pub fn empty_circles_response() -> Result<CirclesListResponse> {
    Ok(CirclesListResponse {
        circles: Vec::new(),
        known_users: vec![Username::try_new("alice").context("build fixture Username")?],
    })
}

pub fn circle_member_view(member: impl Into<String>, role: AclRole) -> Result<CircleMemberView> {
    Ok(CircleMemberView {
        member: Username::try_new(member.into()).context("build fixture Username")?,
        role,
        joined_at: Timestamp::constant(1_797_724_800, 0),
    })
}

pub fn circle_view(
    name: impl Into<String>,
    description: impl Into<String>,
    members: Vec<CircleMemberView>,
) -> Result<CircleView> {
    Ok(CircleView {
        name: CircleName::try_new(name.into()).context("build fixture CircleName")?,
        description: description.into(),
        joint_ownership: false,
        my_role: AclRole::Owner,
        document_count: 1,
        file_count: 0,
        members,
        created_at: Timestamp::constant(1_797_724_800, 0),
        archived_at: None,
    })
}

pub fn owner_member(member: impl Into<String>) -> Result<DocumentMemberView> {
    Ok(DocumentMemberView {
        member: Username::try_new(member.into()).context("build fixture Username")?,
        role: AclRole::Owner,
        added_at: DEFAULT_TIMESTAMP,
    })
}

pub fn auth_provider_view(
    id: impl Into<String>,
    display_name: impl Into<String>,
) -> Result<AuthProviderView> {
    Ok(AuthProviderView {
        id: OidcProviderId::try_new(id.into()).context("build fixture OidcProviderId")?,
        display_name: display_name.into(),
        registration: ProviderRegistrationMode::Anyone,
    })
}

pub fn auth_providers_response(providers: Vec<AuthProviderView>) -> AuthProvidersResponse {
    AuthProvidersResponse { providers }
}

/// A sensitive document with two files, shared with a person and a circle.
pub fn shared_household_doc(
    doc_id: RecordUuid,
    file1: RecordUuid,
    file2: RecordUuid,
) -> Result<ContentDocumentDetailResponse> {
    let mut f1 = content_file_view(file1, "one.txt", "text/plain");
    f1.size_bytes = Some(23);
    f1.description = "First note".to_string();
    f1.preview_kind = Some(PreviewKind::Text);
    f1.created_at = Timestamp::constant(1_797_760_800, 0);

    let mut f2 = content_file_view(file2, "two.txt", "text/plain");
    f2.size_bytes = Some(24);
    f2.description = "Second note".to_string();
    f2.preview_kind = Some(PreviewKind::Text);
    f2.created_at = Timestamp::constant(1_797_760_860, 0);

    let mut doc = document_detail(doc_id, "family", "Shared household", "Household notes")?;
    doc.version = 2;
    doc.revision = 2;
    doc.created_at = Timestamp::constant(1_797_674_400, 0);
    doc.updated_at = Timestamp::constant(1_797_760_800, 0);
    doc.sensitive = true;
    doc.members = vec![
        owner_member("alice")?,
        DocumentMemberView {
            member: Username::try_new("bob").context("build fixture Username")?,
            role: AclRole::Read,
            added_at: DEFAULT_TIMESTAMP,
        },
    ];
    doc.circles = vec![DocumentCircleView {
        circle: CircleName::try_new("family").context("build fixture CircleName")?,
        access: CircleAccess::Write,
        added_at: DEFAULT_TIMESTAMP,
    }];
    doc.files = vec![f1, f2];
    Ok(doc)
}

fn connected_account_view(
    id: ConnectedAccountUuid,
    name: impl Into<String>,
    username: &str,
    settings: ConnectorSettings,
) -> ConnectedAccountView {
    ConnectedAccountView {
        id,
        name: name.into(),
        username: username.to_string(),
        settings,
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
        assistant_access: AccountAccess::Allow,
        changes_explained: true,
        assistants: Vec::new(),
    }
}

pub fn imap_connected_account_view(
    id: ConnectedAccountUuid,
    name: impl Into<String>,
    folders: Vec<&str>,
) -> ConnectedAccountView {
    mail_connected_account_view(id, name, folders, |_| ())
}

/// A mailbox with other settings than those of [`imap_connected_account_view`].
pub fn mail_connected_account_view(
    id: ConnectedAccountUuid,
    name: impl Into<String>,
    folders: Vec<&str>,
    change: impl FnOnce(&mut MailSettings),
) -> ConnectedAccountView {
    let mut mail = MailSettings {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsModeWire::Implicit,
        folders: folders.into_iter().flat_map(ImapFolder::try_new).collect(),
        default_tags: vec!["email".to_string()],
        sender_rules: Vec::new(),
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: Duration::from_secs(300),
        sync_mode: SyncModeWire::Manual,
    };
    change(&mut mail);
    connected_account_view(id, name, "alice@example.com", ConnectorSettings::Imap(mail))
}

pub fn bitwarden_connected_account_view(
    id: ConnectedAccountUuid,
    name: impl Into<String>,
) -> ConnectedAccountView {
    let base_url = "https://vault.example.com".to_string();
    let settings = ConnectorSettings::Bitwarden(BitwardenSettings { base_url });
    connected_account_view(id, name, "alice@example.com", settings)
}

pub fn paperless_connected_account_view(
    id: ConnectedAccountUuid,
    name: impl Into<String>,
    save_pdf: bool,
) -> ConnectedAccountView {
    let settings = ConnectorSettings::Paperless(PaperlessSettings {
        base_url: "https://paperless.example.com".to_string(),
        default_tags: vec!["paperless".to_string()],
        include_tags: Vec::new(),
        save_pdf,
        sync_mode: SyncModeWire::Manual,
    });
    connected_account_view(id, name, "", settings)
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_console_api::auth::{AuthInfoResponse, MeResponse};
    use myctx_console_api::records::ContentDocumentDetailResponse;
    use myctx_console_api::search::{
        ContentDocumentRelationsResponse, ContentOverviewResponse, RecordsResponse,
    };
    use uuid::Uuid;

    use super::*;

    #[test]
    fn typed_fixture_builders_round_trip_wire_contracts() -> Result<()> {
        let _ = myctx_types::AgentId::try_new(AGENT_1)?;
        let _ = myctx_types::AgentId::try_new(AGENT_2)?;

        let me_json = serde_json::to_string(&signed_in_me()?)?;
        let me: MeResponse = serde_json::from_str(&me_json)?;
        assert!(matches!(
            me,
            MeResponse::SignedIn {
                authenticated: true,
                ..
            }
        ));

        let out_json = serde_json::to_string(&signed_out_me())?;
        let out: MeResponse = serde_json::from_str(&out_json)?;
        assert!(matches!(
            out,
            MeResponse::SignedOut {
                authenticated: false,
                ..
            }
        ));

        let auth_json = serde_json::to_string(&auth_info_response(SessionUuid::from_non_nil(
            Uuid::from_u128(1),
        )?)?)?;
        let _: AuthInfoResponse = serde_json::from_str(&auth_json)?;

        let ov_json = serde_json::to_string(&empty_overview()?)?;
        let ov: ContentOverviewResponse = serde_json::from_str(&ov_json)?;
        assert_eq!(ov.allowed_spaces.len(), 2);

        let docs_json = serde_json::to_string(&empty_records_response())?;
        let _: RecordsResponse = serde_json::from_str(&docs_json)?;

        let doc_id = RecordUuid::from_non_nil(Uuid::from_u128(2))?;
        let detail_json = serde_json::to_string(&document_detail(doc_id, "alice", "T", "Body")?)?;
        let detail: ContentDocumentDetailResponse = serde_json::from_str(&detail_json)?;
        assert_eq!(detail.text, "Body");

        let rel_json = serde_json::to_string(&empty_relations_response(doc_id))?;
        let _: ContentDocumentRelationsResponse = serde_json::from_str(&rel_json)?;

        let file = content_file_view(RecordUuid::now_v7(), "scan.pdf", "application/pdf");
        let on_two = vec![
            attached_to(doc_id, "Home insurance"),
            attached_to(RecordUuid::now_v7(), "Claims"),
        ];
        let file_json = serde_json::to_string(&file_detail(file, "alice", on_two)?)?;
        let on_two: ContentDocumentDetailResponse = serde_json::from_str(&file_json)?;
        assert_eq!(on_two.attached_to.len(), 2);

        let question = question_view(
            QuestionUuid::now_v7(),
            [doc_id, RecordUuid::now_v7(), RecordUuid::now_v7()],
        )?;
        assert_eq!(open_question(&question).records, Some(3));
        let question_json = serde_json::to_string(&question)?;
        let _: QuestionView = serde_json::from_str(&question_json)?;
        let agent_json = serde_json::to_string(&agent_view(AGENT_1, "Research Bot")?)?;
        let _: AgentView = serde_json::from_str(&agent_json)?;
        let trash_json =
            serde_json::to_string(&trash_response(vec![trash_entry(doc_id, "Old list")?]))?;
        let _: TrashResponse = serde_json::from_str(&trash_json)?;

        let circles_json = serde_json::to_string(&empty_circles_response()?)?;
        let _: CirclesListResponse = serde_json::from_str(&circles_json)?;
        let circle_json = serde_json::to_string(&circle_view(
            "family",
            "Shared",
            vec![circle_member_view("alice", AclRole::Owner)?],
        )?)?;
        let _: CircleView = serde_json::from_str(&circle_json)?;

        let providers_json =
            serde_json::to_string(&auth_providers_response(vec![auth_provider_view(
                "dex", "Demo",
            )?]))?;
        let _: AuthProvidersResponse = serde_json::from_str(&providers_json)?;

        let household = shared_household_doc(
            RecordUuid::from_non_nil(Uuid::from_u128(10))?,
            RecordUuid::from_non_nil(Uuid::from_u128(11))?,
            RecordUuid::from_non_nil(Uuid::from_u128(12))?,
        )?;
        assert_eq!(household.files.len(), 2);
        assert_eq!(household.members.len(), 2);

        let imap_json = serde_json::to_string(&imap_connected_account_view(
            ConnectedAccountUuid::from_non_nil(Uuid::from_u128(20))?,
            "Personal Mail",
            vec!["INBOX"],
        ))?;
        let _: ConnectedAccountView = serde_json::from_str(&imap_json)?;
        let pl_json = serde_json::to_string(&paperless_connected_account_view(
            ConnectedAccountUuid::from_non_nil(Uuid::from_u128(21))?,
            "Home Paperless",
            true,
        ))?;
        let _: ConnectedAccountView = serde_json::from_str(&pl_json)?;
        let fresh_json = serde_json::to_string(&fresh_auth_required_error(
            "Reauth required",
            "/login?fresh=1",
        ))?;
        let _: ApiErrorEnvelope = serde_json::from_str(&fresh_json)?;
        Ok(())
    }
}
