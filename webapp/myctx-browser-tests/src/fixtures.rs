//! Typed `myctx-wire` fixture builders shared across Chrome browser E2E tests.
//!
//! Constructing mock API responses through `myctx-wire` structs guarantees that every test
//! payload stays aligned with the real server JSON contract at compile time.

use anyhow::{Context, Result};
use chrono::{Duration, SecondsFormat, Utc};
use myctx_types::{UserId, Username};
use myctx_wire::auth::{AuthInfoResponse, MeResponse, UploadCapabilitiesView};
use myctx_wire::content::{
    CircleSummary, ContentDocumentDetailResponse, ContentDocumentRelationsResponse,
    ContentDocumentSummary, ContentDocumentsResponse, ContentFileView, ContentOverviewResponse,
    DocumentAccessSummary, FileListEntry, FilesResponse, ListingMode, SpaceSummary, TagSummary,
};
use myctx_wire::sources::{SourceDefaultsView, SourceView};
use myctx_wire::{ApiErrorBody, ApiErrorEnvelope};
use uuid::{Uuid, uuid};

pub const ALICE_USER_UUID: Uuid = uuid!("22222222-2222-4222-8222-222222222222");
pub const AGENT_1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const AGENT_2: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const FIELD_1: &str = "5555555555555555555555555555555555555555555555555555555555555555";
pub const CONN_1: &str = "6666666666666666666666666666666666666666666666666666666666666666";
pub const DEFAULT_TIMESTAMP: &str = "2026-12-20T12:00:00Z";

/// Format an RFC-3339 UTC timestamp `secs_ahead` seconds from now.
pub fn future_expiry_iso(secs_ahead: u64) -> String {
    let delta = Duration::seconds(i64::try_from(secs_ahead).unwrap_or(i64::MAX));
    (Utc::now() + delta).to_rfc3339_opts(SecondsFormat::Secs, true)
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
        Ok(MeResponse::SignedIn {
            authenticated: true,
            sources_enabled: self.sources_enabled,
            allow_secrets: self.allow_secrets,
            user_id,
            user,
            display_name: self.display_name,
            target_space: self.target_space,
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

pub fn auth_info_response(current_session_id: Uuid) -> Result<AuthInfoResponse> {
    Ok(AuthInfoResponse {
        user: Username::try_new("alice").context("build fixture Username")?,
        user_id: UserId::from_non_nil(ALICE_USER_UUID).context("build fixture UserId")?,
        target_space: "alice".to_string(),
        mcp_url: "https://ctx.example.com/mcp".to_string(),
        external_as_issuer: "https://auth.example.com".to_string(),
        current_session_id,
        authenticated_at: "2026-12-20T10:00:00Z".to_string(),
        fresh_auth_until: "2026-12-20T10:15:00Z".to_string(),
        sessions: Vec::new(),
        identities: Vec::new(),
        audit_log: Vec::new(),
    })
}

pub fn empty_overview() -> ContentOverviewResponse {
    ContentOverviewResponse {
        allowed_spaces: vec!["alice".to_string(), "family".to_string()],
        can_access_vault: false,
        total_documents: 0,
        email_count: 0,
        archived_count: 0,
        expiring_soon_count: 0,
        circles: Vec::new(),
        spaces: Vec::new(),
        tags: Vec::new(),
    }
}

pub fn vault_overview() -> ContentOverviewResponse {
    let mut overview = empty_overview();
    overview.can_access_vault = true;
    overview
}

pub fn circle_summary(
    circle: impl Into<String>,
    role: impl Into<String>,
    auto_co_own: bool,
    description: impl Into<String>,
    member_count: i64,
    document_count: i64,
) -> CircleSummary {
    CircleSummary {
        circle: circle.into(),
        role: role.into(),
        auto_co_own,
        description: description.into(),
        member_count,
        document_count,
    }
}

pub fn space_summary(space: impl Into<String>, document_count: i64) -> SpaceSummary {
    SpaceSummary {
        space: space.into(),
        document_count,
        latest_updated_at: Some(DEFAULT_TIMESTAMP.to_string()),
    }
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
        sort: "updated".to_string(),
        documents: Vec::new(),
        related_tags: Vec::new(),
        has_more: false,
        next_offset: None,
    }
}

pub fn document_summary(
    id: Uuid,
    space: impl Into<String>,
    title: impl Into<String>,
) -> ContentDocumentSummary {
    ContentDocumentSummary {
        id,
        space: space.into(),
        title: title.into(),
        snippet: String::new(),
        snippet_segments: None,
        tags: Vec::new(),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        version: 1,
        updated_at: DEFAULT_TIMESTAMP.to_string(),
        archived_at: None,
        file_count: 0,
        has_secret: false,
        my_access: "owner".to_string(),
        score: None,
        matches: None,
        match_type: None,
    }
}

pub fn document_detail(
    id: Uuid,
    space: impl Into<String>,
    title: impl Into<String>,
    body: impl Into<String>,
) -> ContentDocumentDetailResponse {
    let body_str = body.into();
    let body_total_chars = i64::try_from(body_str.chars().count()).unwrap_or(0);
    ContentDocumentDetailResponse {
        id,
        space: space.into(),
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
        created_at: DEFAULT_TIMESTAMP.to_string(),
        updated_at: DEFAULT_TIMESTAMP.to_string(),
        archived_at: None,
        has_secret: false,
        secret_version: None,
        can_reveal_secret: false,
        can_manage_secret: false,
        my_access: "owner".to_string(),
        members: Vec::new(),
        circles: Vec::new(),
        files: Vec::new(),
    }
}

pub fn content_file_view(
    id: Uuid,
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
        created_at: DEFAULT_TIMESTAMP.to_string(),
    }
}

pub fn file_list_entry(
    file: ContentFileView,
    document_id: Uuid,
    title: impl Into<String>,
    space: impl Into<String>,
) -> FileListEntry {
    FileListEntry {
        page: None,
        excerpt: None,
        file,
        document_id,
        title: title.into(),
        space: space.into(),
    }
}

pub fn empty_files_response() -> FilesResponse {
    FilesResponse {
        files: Vec::new(),
        next_cursor: None,
    }
}

pub fn empty_relations_response(document_id: Uuid) -> ContentDocumentRelationsResponse {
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

        let auth_json = serde_json::to_string(&auth_info_response(Uuid::from_u128(1))?)?;
        let _: AuthInfoResponse = serde_json::from_str(&auth_json)?;

        let ov_json = serde_json::to_string(&vault_overview())?;
        let ov: ContentOverviewResponse = serde_json::from_str(&ov_json)?;
        assert!(ov.can_access_vault);

        let docs_json = serde_json::to_string(&empty_documents_response())?;
        let _: ContentDocumentsResponse = serde_json::from_str(&docs_json)?;

        let detail_json =
            serde_json::to_string(&document_detail(Uuid::from_u128(2), "alice", "T", "Body"))?;
        let detail: ContentDocumentDetailResponse = serde_json::from_str(&detail_json)?;
        assert_eq!(detail.body_total_chars, 4);

        let files_json = serde_json::to_string(&empty_files_response())?;
        let _: FilesResponse = serde_json::from_str(&files_json)?;

        let rel_json = serde_json::to_string(&empty_relations_response(Uuid::from_u128(2)))?;
        let _: ContentDocumentRelationsResponse = serde_json::from_str(&rel_json)?;
        Ok(())
    }
}
