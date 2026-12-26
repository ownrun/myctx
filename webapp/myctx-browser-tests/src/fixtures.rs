//! Typed `myctx-wire` fixture builders shared across Chrome browser E2E tests.
//!
//! Constructing mock API responses through `myctx-wire` structs guarantees that every test
//! payload stays aligned with the real server JSON contract at compile time.

use std::time::Duration;

use anyhow::{Context, Result};
use jiff::{SignedDuration, Timestamp};
use myctx_types::{
    AclRole, AgentId, ApprovalUuid, CircleAccess, CircleName, ConnectionId, DocumentUuid, FileUuid,
    OidcProviderId, ProviderRegistrationMode, SecretFieldId, SessionUuid, SourceUuid, SpaceName,
    StoredOidcIssuer, UserId, Username,
};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::auth::{
    AuthInfoResponse, AuthProviderView, AuthProvidersResponse, MeResponse, UploadCapabilitiesView,
};
use myctx_wire::circles::{CircleMemberView, CircleView, CirclesListResponse};
use myctx_wire::content::{
    CircleSummary, ContentDocumentDetailResponse, ContentDocumentRelationsResponse,
    ContentDocumentSummary, ContentDocumentsResponse, ContentFileView, ContentOverviewResponse,
    DocumentAccessSummary, DocumentSortOrder, FileListEntry, FilesResponse, ListingMode,
    PreviewKind, SecretRevealResponse, SpaceSummary, TagSummary,
};
use myctx_wire::sources::{
    ImapTlsModeWire, SourceDefaultsView, SourceKindWire, SourceView, SyncModeWire,
};
use myctx_wire::{ApiErrorBody, ApiErrorEnvelope, DocumentCircleView, DocumentMemberView};
use serde_json::Value;
use uuid::{Uuid, uuid};

pub const ALICE_USER_UUID: Uuid = uuid!("22222222-2222-4222-8222-222222222222");
pub const AGENT_1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const AGENT_2: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const FIELD_1: &str = "5555555555555555555555555555555555555555555555555555555555555555";
pub const CONN_1: &str = "6666666666666666666666666666666666666666666666666666666666666666";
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
    pub sources_enabled: bool,
    pub allow_secrets: bool,
    pub user_id: Uuid,
    pub user: String,
    pub display_name: String,
    pub target_space: String,
    pub csrf_token: String,
    pub oidc_display_name: String,
    pub uploads: UploadCapabilitiesView,
    pub defaults: Option<SourceDefaultsView>,
    pub sources: Vec<SourceView>,
}

impl SignedInMeBuilder {
    #[must_use]
    pub fn with_secrets(mut self) -> Self {
        self.allow_secrets = true;
        self
    }

    #[must_use]
    pub fn with_sources_enabled(mut self, enabled: bool) -> Self {
        self.sources_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_sources(mut self, sources: Vec<SourceView>) -> Self {
        self.sources_enabled = true;
        self.sources = sources;
        self
    }

    #[must_use]
    pub fn with_defaults(mut self, defaults: SourceDefaultsView) -> Self {
        self.defaults = Some(defaults);
        self
    }

    #[must_use]
    pub fn with_uploads(mut self, uploads: UploadCapabilitiesView) -> Self {
        self.uploads = uploads;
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
            sources_enabled: self.sources_enabled,
            allow_secrets: self.allow_secrets,
            user_id,
            user,
            display_name,
            target_space,
            csrf_token: self.csrf_token,
            oidc_display_name: self.oidc_display_name,
            uploads: self.uploads,
            defaults: self.defaults,
            sources: self.sources,
        })
    }
}

pub fn signed_in_me_builder() -> SignedInMeBuilder {
    SignedInMeBuilder {
        sources_enabled: false,
        allow_secrets: false,
        user_id: ALICE_USER_UUID,
        user: "alice".to_string(),
        display_name: "Alice".to_string(),
        target_space: "alice".to_string(),
        csrf_token: "fixture".to_string(),
        oidc_display_name: "Demo".to_string(),
        uploads: UploadCapabilitiesView {
            multipart_enabled: false,
            single_shot_enabled: false,
            upload_cutoff_bytes: 0,
            max_blob_bytes: 0,
        },
        defaults: None,
        sources: Vec::new(),
    }
}

pub fn signed_in_me() -> Result<MeResponse> {
    signed_in_me_builder().build()
}

pub fn signed_in_secrets_me() -> Result<MeResponse> {
    signed_in_me_builder().with_secrets().build()
}

pub fn signed_out_me() -> MeResponse {
    MeResponse::SignedOut {
        authenticated: false,
        sources_enabled: false,
        allow_secrets: false,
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
        can_access_vault: false,
        total_documents: 0,
        email_count: 0,
        archived_count: 0,
        expiring_soon_count: 0,
        circles: Vec::new(),
        spaces: Vec::new(),
        tags: Vec::new(),
    })
}

pub fn vault_overview() -> Result<ContentOverviewResponse> {
    let mut overview = empty_overview()?;
    overview.can_access_vault = true;
    Ok(overview)
}

pub fn circle_summary(
    circle: impl Into<String>,
    role: AclRole,
    auto_co_own: bool,
    description: impl Into<String>,
    member_count: i64,
    document_count: i64,
) -> Result<CircleSummary> {
    Ok(CircleSummary {
        circle: CircleName::try_new(circle.into()).context("build fixture CircleName")?,
        role,
        auto_co_own,
        description: description.into(),
        member_count,
        document_count,
    })
}

pub fn space_summary(space: impl Into<String>, document_count: i64) -> Result<SpaceSummary> {
    Ok(SpaceSummary {
        space: SpaceName::try_new(space.into()).context("build fixture SpaceName")?,
        document_count,
        latest_updated_at: Some(DEFAULT_TIMESTAMP),
    })
}

pub fn tag_summary(tag: impl Into<String>, document_count: i64) -> TagSummary {
    TagSummary {
        tag: tag.into(),
        document_count,
    }
}

pub fn empty_documents_response() -> ContentDocumentsResponse {
    ContentDocumentsResponse {
        mode: ListingMode::Browse,
        sort: DocumentSortOrder::Updated,
        documents: Vec::new(),
        related_tags: Vec::new(),
        has_more: false,
        next_offset: None,
    }
}

pub fn document_summary(
    id: DocumentUuid,
    space: impl Into<String>,
    title: impl Into<String>,
) -> Result<ContentDocumentSummary> {
    Ok(ContentDocumentSummary {
        id,
        space: SpaceName::try_new(space.into()).context("build fixture SpaceName")?,
        title: title.into(),
        snippet: String::new(),
        snippet_segments: None,
        tags: Vec::new(),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        version: 1,
        updated_at: DEFAULT_TIMESTAMP,
        archived_at: None,
        file_count: 0,
        has_secret: false,
        my_access: AclRole::Owner,
        score: None,
        matches: None,
        match_type: None,
    })
}

pub fn document_detail(
    id: DocumentUuid,
    space: impl Into<String>,
    title: impl Into<String>,
    body: impl Into<String>,
) -> Result<ContentDocumentDetailResponse> {
    let body_str = body.into();
    let body_total_chars = i64::try_from(body_str.chars().count()).unwrap_or(0);
    Ok(ContentDocumentDetailResponse {
        id,
        space: SpaceName::try_new(space.into()).context("build fixture SpaceName")?,
        title: title.into(),
        body: body_str,
        body_total_chars,
        body_offset: 0,
        body_truncated: false,
        next_body_offset: None,
        tags: Vec::new(),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        version: 1,
        created_at: DEFAULT_TIMESTAMP,
        updated_at: DEFAULT_TIMESTAMP,
        archived_at: None,
        has_secret: false,
        secret_version: None,
        can_reveal_secret: false,
        can_manage_secret: false,
        my_access: AclRole::Owner,
        members: Vec::new(),
        circles: Vec::new(),
        files: Vec::new(),
    })
}

pub fn content_file_view(
    id: FileUuid,
    filename: impl Into<String>,
    mime_type: impl Into<String>,
) -> ContentFileView {
    ContentFileView {
        revision: 1,
        is_secret: false,
        id,
        filename: filename.into(),
        description: String::new(),
        mime_type: mime_type.into(),
        external_uri: None,
        size_bytes: Some(1024),
        downloadable: true,
        preview_kind: None,
        created_at: DEFAULT_TIMESTAMP,
    }
}

pub fn file_list_entry(
    file: ContentFileView,
    document_id: DocumentUuid,
    title: impl Into<String>,
    space: impl Into<String>,
) -> Result<FileListEntry> {
    Ok(FileListEntry {
        page: None,
        excerpt: None,
        file,
        document_id,
        title: title.into(),
        space: SpaceName::try_new(space.into()).context("build fixture SpaceName")?,
    })
}

pub fn empty_files_response() -> FilesResponse {
    FilesResponse {
        files: Vec::new(),
        next_cursor: None,
    }
}

pub fn empty_relations_response(document_id: DocumentUuid) -> ContentDocumentRelationsResponse {
    ContentDocumentRelationsResponse {
        document_id,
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

pub fn empty_secret_approvals() -> Vec<SecretApprovalView> {
    Vec::new()
}

pub fn secret_approval_view(
    id: ApprovalUuid,
    document_id: DocumentUuid,
    title: impl Into<String>,
    key: impl Into<String>,
    decision: ApprovalDecision,
) -> Result<SecretApprovalView> {
    let agent_1 = AgentId::try_new(AGENT_1).context("build fixture AgentId")?;
    let conn_1 = ConnectionId::try_new(CONN_1).context("build fixture ConnectionId")?;
    let field_1 = SecretFieldId::try_new(FIELD_1).context("build fixture SecretFieldId")?;
    let granted_at = (!decision.is_pending()).then_some(Timestamp::constant(1_797_768_060, 0));
    Ok(SecretApprovalView {
        id,
        document_id,
        title: Some(title.into()),
        space: Some(SpaceName::try_new("alice").context("build fixture SpaceName")?),
        key: key.into(),
        file_id: None,
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")
            .context("build fixture StoredOidcIssuer")?,
        client_id: "dyn$bot".to_string(),
        connection_id: conn_1,
        agent_id: agent_1.clone(),
        access_agent_id: Some(agent_1),
        default_name: Some("Research Bot".to_string()),
        custom_name: None,
        reported_name: Some("Desktop Client".to_string()),
        field_id: field_1,
        can_remember: true,
        decision,
        requested_at: DEFAULT_TIMESTAMP,
        granted_at,
        expires_at: None,
        available: true,
        nested: None,
        earlier_title: None,
    })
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
        auto_co_own: false,
        my_role: AclRole::Owner,
        document_count: 1,
        members,
        created_at: Timestamp::constant(1_797_724_800, 0),
        archived_at: None,
    })
}

pub fn owner_member(member: impl Into<String>) -> Result<DocumentMemberView> {
    Ok(DocumentMemberView {
        member: Username::try_new(member.into()).context("build fixture Username")?,
        role: AclRole::Owner,
        from_version: 1,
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

pub fn secret_reveal_response(
    document_id: DocumentUuid,
    version: i32,
    data: Value,
) -> Result<SecretRevealResponse> {
    Ok(SecretRevealResponse {
        document_id,
        space: SpaceName::try_new("alice").context("build fixture SpaceName")?,
        version,
        latest_version: version,
        is_historical: false,
        updated_by: "alice".to_string(),
        updated_at: DEFAULT_TIMESTAMP,
        data,
    })
}

pub fn household_vault_doc(
    doc_id: DocumentUuid,
    file1: FileUuid,
    file2: FileUuid,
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

    let mut doc = document_detail(
        doc_id,
        "family",
        "Shared Household Vault",
        "Household notes",
    )?;
    doc.version = 2;
    doc.created_at = Timestamp::constant(1_797_674_400, 0);
    doc.updated_at = Timestamp::constant(1_797_760_800, 0);
    doc.has_secret = true;
    doc.secret_version = Some(2);
    doc.can_reveal_secret = true;
    doc.can_manage_secret = true;
    doc.members = vec![
        owner_member("alice")?,
        DocumentMemberView {
            member: Username::try_new("bob").context("build fixture Username")?,
            role: AclRole::Read,
            from_version: 1,
        },
    ];
    doc.circles = vec![DocumentCircleView {
        circle: CircleName::try_new("family").context("build fixture CircleName")?,
        access: CircleAccess::Write,
        from_version: 1,
    }];
    doc.files = vec![f1, f2];
    Ok(doc)
}

pub fn imap_source_view(id: SourceUuid, name: impl Into<String>, folders: Vec<&str>) -> SourceView {
    SourceView {
        id,
        kind: SourceKindWire::Imap,
        name: name.into(),
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsModeWire::Implicit,
        username: "alice@example.com".to_string(),
        folders: folders.into_iter().map(str::to_string).collect(),
        default_tags: vec!["email".to_string()],
        sender_rules_text: String::new(),
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: Duration::from_secs(300),
        sync_mode: SyncModeWire::Manual,
        base_url: None,
        include_tags: None,
        save_pdf: None,
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
    }
}

pub fn paperless_source_view(
    id: SourceUuid,
    name: impl Into<String>,
    save_pdf: bool,
) -> SourceView {
    SourceView {
        id,
        kind: SourceKindWire::Paperless,
        name: name.into(),
        host: String::new(),
        port: 0,
        tls_mode: ImapTlsModeWire::Implicit,
        username: String::new(),
        folders: Vec::new(),
        default_tags: vec!["paperless".to_string()],
        sender_rules_text: String::new(),
        only_matching_rules: false,
        save_attachments: save_pdf,
        max_initial_messages: 50,
        poll_interval: Duration::from_secs(300),
        sync_mode: SyncModeWire::Manual,
        base_url: Some("https://paperless.example.com".to_string()),
        include_tags: Some(Vec::new()),
        save_pdf: Some(save_pdf),
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_wire::auth::{AuthInfoResponse, MeResponse};
    use myctx_wire::content::{
        ContentDocumentDetailResponse, ContentDocumentRelationsResponse, ContentDocumentsResponse,
        ContentOverviewResponse, FilesResponse,
    };
    use uuid::Uuid;

    use super::*;

    #[test]
    fn typed_fixture_builders_round_trip_wire_contracts() -> Result<()> {
        let _ = myctx_types::AgentId::try_new(AGENT_1)?;
        let _ = myctx_types::SecretFieldId::try_new(FIELD_1)?;
        let _ = myctx_types::ConnectionId::try_new(CONN_1)?;

        let me_json = serde_json::to_string(&signed_in_me()?)?;
        let me: MeResponse = serde_json::from_str(&me_json)?;
        assert!(matches!(
            me,
            MeResponse::SignedIn {
                authenticated: true,
                allow_secrets: false,
                ..
            }
        ));

        let sec_json = serde_json::to_string(&signed_in_secrets_me()?)?;
        let sec: MeResponse = serde_json::from_str(&sec_json)?;
        assert!(matches!(
            sec,
            MeResponse::SignedIn {
                allow_secrets: true,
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

        let ov_json = serde_json::to_string(&vault_overview()?)?;
        let ov: ContentOverviewResponse = serde_json::from_str(&ov_json)?;
        assert!(ov.can_access_vault);

        let docs_json = serde_json::to_string(&empty_documents_response())?;
        let _: ContentDocumentsResponse = serde_json::from_str(&docs_json)?;

        let doc_id = DocumentUuid::from_non_nil(Uuid::from_u128(2))?;
        let detail_json = serde_json::to_string(&document_detail(doc_id, "alice", "T", "Body")?)?;
        let detail: ContentDocumentDetailResponse = serde_json::from_str(&detail_json)?;
        assert_eq!(detail.body_total_chars, 4);

        let files_json = serde_json::to_string(&empty_files_response())?;
        let _: FilesResponse = serde_json::from_str(&files_json)?;

        let rel_json = serde_json::to_string(&empty_relations_response(doc_id))?;
        let _: ContentDocumentRelationsResponse = serde_json::from_str(&rel_json)?;

        let approval_json = serde_json::to_string(&secret_approval_view(
            ApprovalUuid::from_non_nil(Uuid::from_u128(3))?,
            doc_id,
            "Router",
            "wifi",
            ApprovalDecision::Pending,
        )?)?;
        let _: SecretApprovalView = serde_json::from_str(&approval_json)?;
        assert!(empty_secret_approvals().is_empty());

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

        let reveal_json = serde_json::to_string(&secret_reveal_response(
            doc_id,
            1,
            serde_json::json!({ "pin": "1234" }),
        )?)?;
        let _: SecretRevealResponse = serde_json::from_str(&reveal_json)?;

        let vault_doc = household_vault_doc(
            DocumentUuid::from_non_nil(Uuid::from_u128(10))?,
            FileUuid::from_non_nil(Uuid::from_u128(11))?,
            FileUuid::from_non_nil(Uuid::from_u128(12))?,
        )?;
        assert_eq!(vault_doc.files.len(), 2);
        assert_eq!(vault_doc.members.len(), 2);

        let imap_json = serde_json::to_string(&imap_source_view(
            SourceUuid::from_non_nil(Uuid::from_u128(20))?,
            "Personal Mail",
            vec!["INBOX"],
        ))?;
        let _: SourceView = serde_json::from_str(&imap_json)?;
        let pl_json = serde_json::to_string(&paperless_source_view(
            SourceUuid::from_non_nil(Uuid::from_u128(21))?,
            "Home Paperless",
            true,
        ))?;
        let _: SourceView = serde_json::from_str(&pl_json)?;
        let fresh_json = serde_json::to_string(&fresh_auth_required_error(
            "Reauth required",
            "/login?fresh=1",
        ))?;
        let _: ApiErrorEnvelope = serde_json::from_str(&fresh_json)?;
        Ok(())
    }
}
