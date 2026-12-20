use std::fmt;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{NaiveDate, SecondsFormat};
use myctx_core::config::Config;
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_core::validated::{
    EffectiveScopes, ImapFolder, LinkRelation, McpAuditReason, ShortDescription, SpaceName, Tag,
    UserId,
};
use myctx_oauth::WebSessionUser;
use myctx_sources::crypto::{
    EndpointBinding, ImapCredentials, PaperlessCredentials, PaperlessEndpointBinding,
};
use myctx_sources::draft::SourceDraft;
use myctx_sources::imap::ImapSearchRequest;
use myctx_sources::store::{
    AUDIT_ACTOR_UI, AuditEvent, CredentialUpdate, ImapSourceConfig, ImapTlsMode,
    PaperlessSourceConfig, SourceAuditAction, SourceAuditActor, SourceAuditMeta, SourceConfig,
    SourceKind, SourceRecord, SyncMode, create_source_with_limit, delete_source_with_audit,
    dismiss_email_with_audit, get_user_source, insert_audit_event, list_user_sources,
    parse_sender_rules_lines, toggle_source_enabled_with_audit, undismiss_email_with_audit,
    update_source_tx_with_options, validate_email_external_key, validate_paperless_doc_id,
    validate_source_name,
};
use myctx_sources::sync::{
    EmailFeedRequest, EmailImportStatus, ImportEmailRequest, ImportEmailThreadRequest,
    ImportPaperlessRequest, ImportThreadMessageRef, MAX_THREAD_IMPORT_MESSAGES, SourceSyncEngine,
    SyncAuditContext, SyncOutcome,
};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{SourcesState, api_error, api_json, app_error_response};
use crate::circles::{
    ApiErr, ApiResult, bad_request, parse_json, require_session, require_write_session,
};

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SourcePayload {
    #[serde(default)]
    pub kind: Option<String>,
    pub name: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    #[serde(default)]
    pub tls_mode: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub folders: Vec<String>,
    #[serde(default)]
    pub default_tags: Vec<String>,
    #[serde(default)]
    pub sender_rules_text: String,
    #[serde(default)]
    pub only_matching_rules: bool,
    #[serde(default = "default_true")]
    pub save_attachments: bool,
    #[serde(default)]
    pub max_initial_messages: Option<u32>,
    #[serde(default)]
    pub poll_interval_secs: Option<u64>,
    #[serde(default)]
    pub sync_mode: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub include_tags: Vec<String>,
    #[serde(default)]
    pub save_pdf: bool,
}

impl fmt::Debug for SourcePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourcePayload")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("api_token", &"[REDACTED]")
            .field("include_tags", &self.include_tags)
            .field("save_pdf", &self.save_pdf)
            .field("folders", &self.folders)
            .field("default_tags", &self.default_tags)
            .field("sender_rules_text", &self.sender_rules_text)
            .field("only_matching_rules", &self.only_matching_rules)
            .field("save_attachments", &self.save_attachments)
            .field("max_initial_messages", &self.max_initial_messages)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("sync_mode", &self.sync_mode)
            .field("enabled", &self.enabled)
            .finish()
    }
}

pub fn default_imap_port() -> u16 {
    993
}

pub fn default_true() -> bool {
    true
}

pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

pub const MAX_EMAIL_SEARCH_TERM_CHARS: usize = 200;
pub const DEFAULT_EMAIL_SEARCH_LIMIT: usize = 20;
pub const MAX_EMAIL_SEARCH_LIMIT: usize = 50;
pub const DEFAULT_EMAIL_FEED_LIMIT: usize = 30;
pub const MAX_EMAIL_FEED_LIMIT: usize = 100;
pub const DEFAULT_EMAIL_PREVIEW_BODY_CHARS: usize = 20_000;
pub const MIN_EMAIL_PREVIEW_BODY_CHARS: usize = 100;
pub const MAX_EMAIL_PREVIEW_BODY_CHARS: usize = 50_000;
pub const MAX_EMAIL_IMPORT_TITLE_CHARS: usize = 300;
pub const MAX_EMAIL_IMPORT_TAGS_COUNT: usize = 50;
pub const MAX_EMAIL_IMPORT_ATTACHMENT_INDICES: usize = 64;
pub const DEFAULT_EMAIL_IMPORT_REASON: &str = "Selective email import via web console";
pub const DEFAULT_EMAIL_THREAD_IMPORT_REASON: &str = "Email thread import via web console";

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EmailSearchPayload {
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub unseen_only: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

impl fmt::Debug for EmailSearchPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailSearchPayload")
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from.as_ref().map(|_| "[REDACTED]"))
            .field("subject", &self.subject.as_ref().map(|_| "[REDACTED]"))
            .field("since", &self.since)
            .field("before", &self.before)
            .field("unseen_only", &self.unseen_only)
            .field("limit", &self.limit)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailPreviewPayload {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    #[serde(default)]
    pub max_body_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailImportPayload {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub save_attachments: Option<bool>,
    #[serde(default)]
    pub attachment_indices: Option<Vec<usize>>,
    #[serde(default)]
    pub link_to_id: Option<Uuid>,
    #[serde(default)]
    pub link_relation: Option<String>,
    #[serde(default)]
    pub link_note: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailThreadMessageRefPayload {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailThreadImportPayload {
    pub messages: Vec<EmailThreadMessageRefPayload>,
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub save_attachments: Option<bool>,
    #[serde(default)]
    pub link_to_id: Option<Uuid>,
    #[serde(default)]
    pub link_relation: Option<String>,
    #[serde(default)]
    pub link_note: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EmailFeedPayload {
    #[serde(default)]
    pub source_id: Option<Uuid>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub refresh: bool,
}

impl fmt::Debug for EmailFeedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailFeedPayload")
            .field("source_id", &self.source_id)
            .field("kind", &self.kind)
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("before", &self.before)
            .field("limit", &self.limit)
            .field("refresh", &self.refresh)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessPreviewPayload {
    pub doc_id: u64,
    #[serde(default)]
    pub max_body_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessImportPayload {
    pub doc_id: u64,
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub save_pdf: Option<bool>,
    #[serde(default)]
    pub link_to_id: Option<Uuid>,
    #[serde(default)]
    pub link_relation: Option<String>,
    #[serde(default)]
    pub link_note: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessTriagePayload {
    pub doc_id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailTriagePayload {
    pub external_key: String,
}

#[derive(Debug, Serialize)]
pub struct EmailTriageResponse {
    pub source_id: Uuid,
    pub external_key: String,
    pub import_status: EmailImportStatus,
}

#[derive(Debug, Serialize)]
pub struct SourceDefaultsView {
    pub max_initial_messages: u32,
    pub poll_interval_secs: u64,
}

#[derive(Debug, Serialize)]
pub struct SourceView {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub tls_mode: ImapTlsMode,
    pub username: String,
    pub folders: Vec<String>,
    pub default_tags: Vec<String>,
    pub sender_rules_text: String,
    pub only_matching_rules: bool,
    pub save_attachments: bool,
    pub max_initial_messages: u32,
    pub poll_interval_secs: u64,
    pub sync_mode: SyncMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_pdf: Option<bool>,
    pub enabled: bool,
    pub last_sync_at: Option<String>,
    pub last_success_at: Option<String>,
    pub next_sync_at: Option<String>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
}

impl SourceView {
    pub fn from_record(src: &SourceRecord, username: String) -> Self {
        let last_sync_at = src
            .last_sync_at
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));
        let last_success_at = src
            .last_success_at
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));
        let next_sync_at = src
            .next_sync_at
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));

        match &src.config {
            SourceConfig::Imap(cfg) => Self {
                id: src.id,
                kind: src.kind.as_str().to_string(),
                name: src.name.clone(),
                host: cfg.host.clone(),
                port: cfg.port,
                tls_mode: cfg.tls_mode,
                username,
                folders: cfg.folders.clone(),
                default_tags: cfg.default_tags.clone(),
                sender_rules_text: cfg.format_rules_lines(),
                only_matching_rules: cfg.only_matching_rules,
                save_attachments: cfg.save_attachments,
                max_initial_messages: cfg.max_initial_messages,
                poll_interval_secs: cfg.poll_interval_secs,
                sync_mode: cfg.sync_mode,
                base_url: None,
                include_tags: None,
                save_pdf: None,
                enabled: src.enabled,
                last_sync_at,
                last_success_at,
                next_sync_at,
                last_sync_count: src.last_sync_count,
                consecutive_errors: src.consecutive_errors,
                last_error: src.last_error.clone(),
            },
            SourceConfig::Paperless(cfg) => Self {
                id: src.id,
                kind: src.kind.as_str().to_string(),
                name: src.name.clone(),
                host: String::new(),
                port: 0,
                tls_mode: ImapTlsMode::Implicit,
                username: String::new(),
                folders: Vec::new(),
                default_tags: cfg.default_tags.clone(),
                sender_rules_text: String::new(),
                only_matching_rules: false,
                save_attachments: cfg.save_pdf,
                max_initial_messages: 0,
                poll_interval_secs: 0,
                sync_mode: cfg.sync_mode,
                base_url: Some(cfg.base_url.clone()),
                include_tags: Some(cfg.include_tags.clone()),
                save_pdf: Some(cfg.save_pdf),
                enabled: src.enabled,
                last_sync_at,
                last_success_at,
                next_sync_at,
                last_sync_count: src.last_sync_count,
                consecutive_errors: src.consecutive_errors,
                last_error: src.last_error.clone(),
            },
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SourcesListEnvelope {
    pub sources: Vec<SourceView>,
}

#[derive(Debug, Serialize)]
pub struct DraftEnvelope {
    pub draft: SourceDraft,
}

#[derive(Debug, Serialize)]
pub struct SourceEnvelope {
    pub source: SourceView,
}

#[derive(Debug, Serialize)]
pub struct SyncOutcomeView {
    pub source_name: String,
    pub owner_role: String,
    pub fetched_messages: u32,
    pub imported_documents: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

impl From<&SyncOutcome> for SyncOutcomeView {
    fn from(o: &SyncOutcome) -> Self {
        Self {
            source_name: o.source_name.clone(),
            owner_role: o.owner_role.clone(),
            fetched_messages: o.fetched_messages,
            imported_documents: o.imported_documents,
            attached_files: o.attached_files,
            skipped_filtered: o.skipped_filtered,
            skipped_oversized: o.skipped_oversized,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SyncResponse {
    pub outcome: SyncOutcomeView,
    pub source: SourceView,
}

pub fn decrypt_source_username(sync: &SourceSyncEngine, src: &SourceRecord) -> String {
    let Some(binding) = src.endpoint_binding() else {
        return String::new();
    };
    sync.cipher()
        .decrypt_for_endpoint(
            &binding,
            src.key_version,
            &src.credentials_enc,
            &src.credentials_nonce,
        )
        .map(|c| c.username.clone())
        .unwrap_or_else(|_| "(unable to decrypt username)".to_string())
}

pub fn sources_disabled_response() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "Sources are not enabled on this server.",
    )
}

pub fn require_sync(state: &SourcesState) -> Result<&Arc<SourceSyncEngine>, ApiErr> {
    state
        .sync
        .as_ref()
        .ok_or_else(|| sources_disabled_response().into())
}

/// Parses a path UUID, rejecting malformed input with `400 Invalid <label> ID.`.
pub fn parse_uuid(raw: &str, label: &str) -> Result<Uuid, ApiErr> {
    Uuid::parse_str(raw).map_err(|_| bad_request(format!("Invalid {label} ID.")))
}

pub fn source_not_found() -> ApiErr {
    api_error(StatusCode::NOT_FOUND, "Source not found.").into()
}

pub fn credential_decryption_failed() -> Response {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Credential decryption failed.",
    )
}

pub fn invalidate_feed_cache(state: &SourcesState, user_id: UserId) {
    if let Some(sync) = state.sync.as_ref() {
        sync.invalidate_feed_cache(user_id);
    }
}

pub async fn get_api_draft(
    State(state): State<Arc<SourcesState>>,
    Path(tok): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let drafts = state
        .drafts
        .as_ref()
        .ok_or_else(sources_disabled_response)?;
    let session = require_session(&state, &headers).await?;

    match drafts.consume(session.user_id, &tok) {
        Some(draft) => Ok(api_json(StatusCode::OK, &DraftEnvelope { draft })),
        None => Err(api_error(
            StatusCode::NOT_FOUND,
            "Setup link expired, already used, or belongs to a different account.",
        )
        .into()),
    }
}

pub async fn get_api_sources(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_session(&state, &headers).await?;

    let records = list_user_sources(state.pools.main_pool(), session.user_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user sources");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your sources from the database.",
            )
        })?;

    let sources: Vec<SourceView> = records
        .iter()
        .map(|src| {
            let username = decrypt_source_username(sync, src);
            SourceView::from_record(src, username)
        })
        .collect();

    Ok(api_json(StatusCode::OK, &SourcesListEnvelope { sources }))
}

pub async fn post_api_create_source(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<SourcePayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let payload = parse_json(payload)?;

    let parsed = parse_source_payload(&payload, &state.config, true, SyncMode::Manual)?;

    let source_id = Uuid::now_v7();
    let aad_owner = session.user_id.to_string();
    let (enc, username_for_view) = match (&parsed.config, &parsed.credentials) {
        (SourceConfig::Imap(imap_cfg), Some(ParsedSourceCredentials::Imap(creds))) => {
            let binding = EndpointBinding {
                owner_role: &aad_owner,
                source_id,
                host: &imap_cfg.host,
                port: imap_cfg.port,
                tls_mode: imap_cfg.tls_mode,
            };
            match sync.cipher().encrypt_for_endpoint(&binding, creds) {
                Ok(e) => (e, creds.username.clone()),
                Err(err) => {
                    tracing::error!(error = %err, "failed encrypting new source credentials");
                    return Err(api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed encrypting source credentials.",
                    )
                    .into());
                }
            }
        }
        (SourceConfig::Paperless(pl_cfg), Some(ParsedSourceCredentials::Paperless(creds))) => {
            let binding = PaperlessEndpointBinding {
                owner_role: &aad_owner,
                source_id,
                base_url: &pl_cfg.base_url,
            };
            match sync
                .cipher()
                .encrypt_paperless_for_endpoint(&binding, creds)
            {
                Ok(e) => (e, String::new()),
                Err(err) => {
                    tracing::error!(error = %err, "failed encrypting new Paperless credentials");
                    return Err(api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed encrypting source credentials.",
                    )
                    .into());
                }
            }
        }
        (SourceConfig::Imap(_), None) => {
            return Err(bad_request(
                "Password is required when creating a new source.",
            ));
        }
        (SourceConfig::Paperless(_), None) => {
            return Err(bad_request(
                "API token is required when creating a new Paperless-ngx connector.",
            ));
        }
        _ => return Err(bad_request("Credentials do not match connector kind.")),
    };

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: Some(sync.cipher().key_id()),
    };

    let created = create_source_with_limit(
        state.pools.main_pool(),
        source_id,
        session.user_id,
        session.db_role.as_str(),
        state.config.sources.max_sources_per_user,
        &parsed.name,
        &parsed.config,
        &enc,
        parsed.enabled,
        audit_meta,
    )
    .await?;
    sync.invalidate_feed_cache(session.user_id);
    if created.kind == SourceKind::Imap && created.config.sync_mode() == SyncMode::Auto {
        sync.wake_scheduler();
    }
    let view = SourceView::from_record(&created, username_for_view);
    Ok(api_json(
        StatusCode::CREATED,
        &SourceEnvelope { source: view },
    ))
}

pub async fn put_api_update_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SourcePayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let payload = parse_json(payload)?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let preserve_existing_sync_mode = payload.sync_mode.is_none();
    let parsed = parse_source_payload(&payload, &state.config, false, SyncMode::Manual)?;

    let cred_update = match (&parsed.config, parsed.credentials) {
        (SourceConfig::Imap(_), Some(ParsedSourceCredentials::Imap(creds))) => {
            CredentialUpdate::Replace(creds)
        }
        (SourceConfig::Imap(_), None) => CredentialUpdate::KeepExisting {
            username: payload.username.clone(),
        },
        (SourceConfig::Paperless(_), Some(ParsedSourceCredentials::Paperless(creds))) => {
            CredentialUpdate::ReplacePaperless(creds)
        }
        (SourceConfig::Paperless(_), None) => CredentialUpdate::KeepExistingPaperless,
        _ => return Err(bad_request("Credentials do not match connector kind.")),
    };

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: Some(sync.cipher().key_id()),
    };

    let Some((updated, final_username)) = update_source_tx_with_options(
        state.pools.main_pool(),
        sync.cipher(),
        session.user_id,
        session.db_role.as_str(),
        source_id,
        &parsed.name,
        &parsed.config,
        cred_update,
        parsed.enabled,
        audit_meta,
        preserve_existing_sync_mode,
    )
    .await?
    else {
        return Err(source_not_found());
    };
    sync.invalidate_feed_cache(session.user_id);
    if updated.kind == SourceKind::Imap && updated.config.sync_mode() == SyncMode::Auto {
        sync.wake_scheduler();
    }
    let view = SourceView::from_record(&updated, final_username);
    Ok(api_json(StatusCode::OK, &SourceEnvelope { source: view }))
}

pub async fn post_api_toggle_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    let Some(enabled) = toggle_source_enabled_with_audit(
        state.pools.main_pool(),
        session.user_id,
        session.db_role.as_str(),
        source_id,
        audit_meta,
    )
    .await?
    else {
        return Err(source_not_found());
    };
    sync.invalidate_feed_cache(session.user_id);
    if enabled {
        sync.wake_scheduler();
    }
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({ "enabled": enabled }),
    ))
}

pub async fn post_api_test_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let src = get_user_source(state.pools.main_pool(), session.user_id, source_id)
        .await?
        .ok_or_else(source_not_found)?;

    match &src.config {
        SourceConfig::Imap(imap_cfg) => {
            let binding = src
                .endpoint_binding()
                .ok_or_else(credential_decryption_failed)?;
            let creds = sync
                .cipher()
                .decrypt_for_endpoint(
                    &binding,
                    src.key_version,
                    &src.credentials_enc,
                    &src.credentials_nonce,
                )
                .map_err(|err| {
                    tracing::error!(error = %err, source_id = %src.id, "failed decrypting source credentials for test");
                    credential_decryption_failed()
                })?;

            let session_id_str = session.session_id.to_string();
            match sync.test_connection(imap_cfg, &creds).await {
                Ok(folders) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({
                                "ok": true,
                                "kind": "imap",
                                "folder_count": folders.len(),
                            }),
                        },
                    )
                    .await;
                    Ok(api_json(
                        StatusCode::OK,
                        &serde_json::json!({ "folders": folders }),
                    ))
                }
                Err(err) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({ "ok": false, "kind": "imap" }),
                        },
                    )
                    .await;
                    Err(api_error(
                        StatusCode::BAD_GATEWAY,
                        format!("IMAP test failed for {:?}: {err}", src.name),
                    )
                    .into())
                }
            }
        }
        SourceConfig::Paperless(pl_cfg) => {
            let binding = src
                .paperless_endpoint_binding()
                .ok_or_else(credential_decryption_failed)?;
            let creds = sync
                .cipher()
                .decrypt_paperless_for_endpoint(
                    &binding,
                    src.key_version,
                    &src.credentials_enc,
                    &src.credentials_nonce,
                )
                .map_err(|err| {
                    tracing::error!(error = %err, source_id = %src.id, "failed decrypting Paperless credentials for test");
                    credential_decryption_failed()
                })?;

            let session_id_str = session.session_id.to_string();
            match sync.test_paperless_connection(pl_cfg, &creds).await {
                Ok(res) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({
                                "ok": true,
                                "kind": "paperless",
                                "document_count": res.document_count,
                                "tag_count": res.tags.len(),
                            }),
                        },
                    )
                    .await;
                    Ok(api_json(
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "document_count": res.document_count,
                            "tags": res.tags,
                        }),
                    ))
                }
                Err(err) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({ "ok": false, "kind": "paperless" }),
                        },
                    )
                    .await;
                    Err(email_api_error_response(err).into())
                }
            }
        }
    }
}

pub async fn post_api_sync_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let src = get_user_source(state.pools.main_pool(), session.user_id, source_id)
        .await?
        .ok_or_else(source_not_found)?;

    let session_id_str = session.session_id.to_string();
    let outcome = sync
        .sync_source_record_with_audit(
            &src,
            SyncAuditContext {
                actor: SourceAuditActor::Ui,
                auth_key_id: None,
                session_jti: Some(session_id_str.as_str()),
            },
        )
        .await
        .map_err(|err| {
            api_error(
                StatusCode::BAD_GATEWAY,
                format!("Sync failed for {:?}: {err}", src.name),
            )
        })?;
    sync.invalidate_feed_cache(session.user_id);
    let refreshed = get_user_source(state.pools.main_pool(), session.user_id, source_id)
        .await
        .ok()
        .flatten()
        .unwrap_or(src);
    let username = decrypt_source_username(sync, &refreshed);
    let view = SourceView::from_record(&refreshed, username);
    Ok(api_json(
        StatusCode::OK,
        &SyncResponse {
            outcome: SyncOutcomeView::from(&outcome),
            source: view,
        },
    ))
}

pub async fn post_api_search_source_emails(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailSearchPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let criteria = parse_email_search_payload(&payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .search_source_emails(&auth, source_id, &criteria)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_preview_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailPreviewPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let (folder, uid, uidvalidity, max_body_chars) = parse_email_preview_payload(&payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .get_source_email(&auth, source_id, &folder, uid, uidvalidity, max_body_chars)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_import_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailImportPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let req = parse_email_import_payload(source_id, &payload)?;

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
    };

    let outcome = sync
        .import_source_email_with_audit(&auth, req, audit_ctx)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_import_source_email_thread(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailThreadImportPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let req = parse_email_thread_import_payload(source_id, &payload)?;

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
    };

    let outcome = sync
        .import_source_email_thread_with_audit(&auth, req, audit_ctx)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_sources_feed(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<EmailFeedPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let payload = parse_json(payload)?;

    let req = parse_email_feed_payload(&payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .fetch_sources_feed(&auth, &req)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_preview_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessPreviewPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    validate_paperless_doc_id(payload.doc_id)?;
    let max_body_chars = payload
        .max_body_chars
        .unwrap_or(DEFAULT_EMAIL_PREVIEW_BODY_CHARS)
        .clamp(MIN_EMAIL_PREVIEW_BODY_CHARS, MAX_EMAIL_PREVIEW_BODY_CHARS);

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .preview_paperless_document(&auth, source_id, payload.doc_id, max_body_chars)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_import_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessImportPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let req = parse_paperless_import_payload(source_id, &payload)?;

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
    };

    let outcome = sync
        .import_paperless_document(&auth, req, audit_ctx)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_dismiss_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_paperless_triage_mutation(state, raw_id, headers, payload, true).await
}

pub async fn post_api_undismiss_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_paperless_triage_mutation(state, raw_id, headers, payload, false).await
}

pub async fn handle_paperless_triage_mutation(
    state: Arc<SourcesState>,
    raw_id: String,
    headers: HeaderMap,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
    dismiss: bool,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    let outcome = if dismiss {
        sync.dismiss_paperless_document(&auth, source_id, payload.doc_id, audit_meta)
            .await?
    } else {
        sync.undismiss_paperless_document(&auth, source_id, payload.doc_id, audit_meta)
            .await?
    };
    Ok(api_json(StatusCode::OK, &outcome))
}

pub async fn post_api_dismiss_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_email_triage_mutation(state, raw_id, headers, payload, true).await
}

pub async fn post_api_undismiss_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_email_triage_mutation(state, raw_id, headers, payload, false).await
}

pub async fn handle_email_triage_mutation(
    state: Arc<SourcesState>,
    raw_id: String,
    headers: HeaderMap,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
    dismiss: bool,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    // Verify source ownership BEFORE key validation so cross-user probes always return uniform 404.
    if get_user_source(state.pools.main_pool(), session.user_id, source_id)
        .await?
        .is_none()
    {
        return Err(api_error(StatusCode::NOT_FOUND, "Email source not found.").into());
    }

    validate_email_external_key(source_id, &payload.external_key)?;

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    if dismiss {
        dismiss_email_with_audit(
            state.pools.main_pool(),
            session.user_id,
            session.db_role.as_str(),
            source_id,
            &payload.external_key,
            audit_meta,
        )
        .await?;
    } else {
        undismiss_email_with_audit(
            state.pools.main_pool(),
            session.user_id,
            session.db_role.as_str(),
            source_id,
            &payload.external_key,
            audit_meta,
        )
        .await?;
    }

    let auth = web_session_auth_user(&session);
    let import_status = sync
        .resolve_single_email_status(&auth, &payload.external_key)
        .await?;

    Ok(api_json(
        StatusCode::OK,
        &EmailTriageResponse {
            source_id,
            external_key: payload.external_key,
            import_status,
        },
    ))
}

pub async fn delete_api_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    if !state.sources_enabled() {
        return Err(sources_disabled_response().into());
    }
    let session = require_write_session(&state, &headers).await?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    let deleted = delete_source_with_audit(
        state.pools.main_pool(),
        session.user_id,
        session.db_role.as_str(),
        source_id,
        audit_meta,
    )
    .await?;
    if !deleted {
        return Err(source_not_found());
    }
    invalidate_feed_cache(&state, session.user_id);
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({ "deleted": true }),
    ))
}

pub fn web_session_auth_user(session: &WebSessionUser) -> AuthUser {
    AuthUser {
        user_id: session.user_id,
        subject: session.subject.clone(),
        issuer: session.oidc_issuer.clone(),
        db_role: session.db_role.clone(),
        client_id: AUDIT_ACTOR_UI.to_string(),
        secret_client: None,
        actor: AUDIT_ACTOR_UI.to_string(),
        scopes: EffectiveScopes::console_full(),
        credential_id: Some(session.session_id.to_string()),
    }
}

pub fn validate_email_folder(raw: &str) -> Result<String, AppError> {
    ImapFolder::try_new(raw)
        .map(ImapFolder::into_inner)
        .map_err(AppError::from)
}

pub fn validate_email_search_term(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
        )));
    }
    if trimmed.chars().count() > MAX_EMAIL_SEARCH_TERM_CHARS {
        return Err(AppError::BadRequest(format!(
            "`{field_name}` exceeds maximum length of {MAX_EMAIL_SEARCH_TERM_CHARS} characters."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn parse_opt_iso_date(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<NaiveDate>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        .map(Some)
        .map_err(|_| {
            AppError::BadRequest(format!(
                "Invalid `{field_name}`: expected ISO date `YYYY-MM-DD`."
            ))
        })
}

pub fn parse_email_search_payload(
    payload: &EmailSearchPayload,
) -> Result<ImapSearchRequest, AppError> {
    let folder = match payload.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_email_folder(raw)?,
        _ => String::new(),
    };
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let from = validate_email_search_term(payload.from.as_deref(), "from")?;
    let subject = validate_email_search_term(payload.subject.as_deref(), "subject")?;
    let since = parse_opt_iso_date(payload.since.as_deref(), "since")?;
    let before = parse_opt_iso_date(payload.before.as_deref(), "before")?;
    if let (Some(s), Some(b)) = (since, before)
        && s >= b
    {
        return Err(AppError::BadRequest(
            "`since` must be earlier than `before`.".to_string(),
        ));
    }
    let limit = payload
        .limit
        .unwrap_or(DEFAULT_EMAIL_SEARCH_LIMIT)
        .clamp(1, MAX_EMAIL_SEARCH_LIMIT);

    Ok(ImapSearchRequest {
        folder,
        query,
        from,
        subject,
        since,
        before,
        unseen_only: payload.unseen_only,
        limit,
    })
}

pub fn parse_email_feed_payload(payload: &EmailFeedPayload) -> Result<EmailFeedRequest, AppError> {
    let kind = match payload
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(SourceKind::parse_user_input(raw)?),
        None => None,
    };
    let folder = match payload.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_folder(raw)?),
        _ => None,
    };
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let before = parse_opt_iso_date(payload.before.as_deref(), "before")?;
    let limit = payload
        .limit
        .unwrap_or(DEFAULT_EMAIL_FEED_LIMIT)
        .clamp(1, MAX_EMAIL_FEED_LIMIT);

    Ok(EmailFeedRequest {
        source_id: payload.source_id,
        kind,
        folder,
        query,
        from: None,
        subject: None,
        since: None,
        before,
        unseen_only: false,
        limit,
        refresh: payload.refresh,
    })
}

pub fn parse_email_preview_payload(
    payload: &EmailPreviewPayload,
) -> Result<(String, u32, u32, usize), AppError> {
    let folder = validate_email_folder(&payload.folder)?;
    if payload.uid == 0 {
        return Err(AppError::BadRequest("`uid` must be >= 1.".to_string()));
    }
    if payload.uidvalidity == 0 {
        return Err(AppError::BadRequest(
            "`uidvalidity` must be >= 1.".to_string(),
        ));
    }
    let max_body_chars = payload
        .max_body_chars
        .unwrap_or(DEFAULT_EMAIL_PREVIEW_BODY_CHARS)
        .clamp(MIN_EMAIL_PREVIEW_BODY_CHARS, MAX_EMAIL_PREVIEW_BODY_CHARS);
    Ok((folder, payload.uid, payload.uidvalidity, max_body_chars))
}

pub fn validate_email_import_space(raw: &str) -> Result<String, AppError> {
    SpaceName::try_new(raw)
        .map(SpaceName::into_inner)
        .map_err(AppError::from)
}

pub fn validate_email_import_link_relation(raw: &str) -> Result<String, AppError> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(AppError::from)
}

pub fn normalize_email_import_tags(tags: &[String]) -> Result<Vec<String>, AppError> {
    if tags.len() > MAX_EMAIL_IMPORT_TAGS_COUNT {
        return Err(AppError::BadRequest(format!(
            "Too many tags: maximum is {MAX_EMAIL_IMPORT_TAGS_COUNT}."
        )));
    }
    let mut out = Vec::with_capacity(tags.len());
    for raw in tags {
        if raw.trim().is_empty() {
            continue;
        }
        out.push(Tag::try_new(raw)?.into_inner());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub fn normalize_email_import_attachment_indices(
    indices: &[usize],
) -> Result<Vec<usize>, AppError> {
    if indices.len() > MAX_EMAIL_IMPORT_ATTACHMENT_INDICES {
        return Err(AppError::BadRequest(format!(
            "Too many `attachment_indices`: maximum is {MAX_EMAIL_IMPORT_ATTACHMENT_INDICES}."
        )));
    }
    let mut out = indices.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub fn parse_email_import_payload(
    source_id: Uuid,
    payload: &EmailImportPayload,
) -> Result<ImportEmailRequest, AppError> {
    let folder = validate_email_folder(&payload.folder)?;
    if payload.uid == 0 {
        return Err(AppError::BadRequest("`uid` must be >= 1.".to_string()));
    }
    if payload.uidvalidity == 0 {
        return Err(AppError::BadRequest(
            "`uidvalidity` must be >= 1.".to_string(),
        ));
    }
    let space = match payload.space.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_import_space(raw)?),
        _ => None,
    };
    let title = match payload.title.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(char::is_control) {
                return Err(AppError::BadRequest(
                    "Invalid `title`: control characters are not allowed.".to_string(),
                ));
            } else if trimmed.chars().count() > MAX_EMAIL_IMPORT_TITLE_CHARS {
                return Err(AppError::BadRequest(format!(
                    "`title` exceeds maximum length of {MAX_EMAIL_IMPORT_TITLE_CHARS} characters."
                )));
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let tags = normalize_email_import_tags(&payload.tags)?;
    let attachment_indices = payload
        .attachment_indices
        .as_deref()
        .map(normalize_email_import_attachment_indices)
        .transpose()?;

    let raw_rel = payload
        .link_relation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_note = payload
        .link_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (link_relation, link_note) = if payload.link_to_id.is_some() {
        let rel = match raw_rel {
            Some(r) => Some(validate_email_import_link_relation(r)?),
            None => None,
        };
        let note = match raw_note {
            Some(n) => Some(ShortDescription::try_new(n)?.into_inner()),
            None => None,
        };
        (rel, note)
    } else {
        if raw_rel.is_some() || raw_note.is_some() {
            return Err(AppError::BadRequest(
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                    .to_string(),
            ));
        }
        (None, None)
    };

    let reason = match payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DEFAULT_EMAIL_IMPORT_REASON.to_string(),
        Some(r) => McpAuditReason::try_new(r)?.into_inner(),
    };

    Ok(ImportEmailRequest {
        source_id,
        folder,
        uid: payload.uid,
        uidvalidity: payload.uidvalidity,
        space,
        title,
        tags,
        save_attachments: payload.save_attachments,
        attachment_indices,
        link_to_id: payload.link_to_id,
        link_relation,
        link_note,
        reason,
    })
}

pub fn parse_email_thread_import_payload(
    source_id: Uuid,
    payload: &EmailThreadImportPayload,
) -> Result<ImportEmailThreadRequest, AppError> {
    if payload.messages.is_empty() || payload.messages.len() > MAX_THREAD_IMPORT_MESSAGES {
        return Err(AppError::BadRequest(format!(
            "`messages` must contain between 1 and {MAX_THREAD_IMPORT_MESSAGES} email references."
        )));
    }

    let mut seen_pair: std::collections::HashMap<(String, u32), u32> =
        std::collections::HashMap::with_capacity(payload.messages.len());
    let mut messages = Vec::with_capacity(payload.messages.len());
    for message in &payload.messages {
        let folder = validate_email_folder(&message.folder)?;
        let folder = if folder.eq_ignore_ascii_case("INBOX") {
            "INBOX".to_string()
        } else {
            folder
        };
        if message.uid == 0 {
            return Err(AppError::BadRequest(
                "Each message `uid` must be >= 1.".to_string(),
            ));
        }
        if message.uidvalidity == 0 {
            return Err(AppError::BadRequest(
                "Each message `uidvalidity` must be >= 1.".to_string(),
            ));
        }
        let key = (folder.clone(), message.uid);
        if let Some(&prev_uv) = seen_pair.get(&key) {
            if prev_uv != message.uidvalidity {
                return Err(AppError::BadRequest(format!(
                    "Conflicting `uidvalidity` for folder {folder:?} UID {}.",
                    message.uid
                )));
            }
            continue;
        }
        seen_pair.insert(key, message.uidvalidity);
        messages.push(ImportThreadMessageRef {
            folder,
            uid: message.uid,
            uidvalidity: message.uidvalidity,
        });
    }

    let space = match payload.space.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_import_space(raw)?),
        _ => None,
    };
    let title = match payload.title.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(char::is_control) {
                return Err(AppError::BadRequest(
                    "Invalid `title`: control characters are not allowed.".to_string(),
                ));
            } else if trimmed.chars().count() > MAX_EMAIL_IMPORT_TITLE_CHARS {
                return Err(AppError::BadRequest(format!(
                    "`title` exceeds maximum length of {MAX_EMAIL_IMPORT_TITLE_CHARS} characters."
                )));
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let tags = normalize_email_import_tags(&payload.tags)?;

    let raw_rel = payload
        .link_relation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_note = payload
        .link_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (link_relation, link_note) = if payload.link_to_id.is_some() {
        let rel = match raw_rel {
            Some(r) => Some(validate_email_import_link_relation(r)?),
            None => None,
        };
        let note = match raw_note {
            Some(n) => Some(ShortDescription::try_new(n)?.into_inner()),
            None => None,
        };
        (rel, note)
    } else {
        if raw_rel.is_some() || raw_note.is_some() {
            return Err(AppError::BadRequest(
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                    .to_string(),
            ));
        }
        (None, None)
    };

    let reason = match payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DEFAULT_EMAIL_THREAD_IMPORT_REASON.to_string(),
        Some(r) => McpAuditReason::try_new(r)?.into_inner(),
    };

    Ok(ImportEmailThreadRequest {
        source_id,
        messages,
        space,
        title,
        tags,
        save_attachments: payload.save_attachments,
        link_to_id: payload.link_to_id,
        link_relation,
        link_note,
        reason,
    })
}

pub fn parse_paperless_import_payload(
    source_id: Uuid,
    payload: &PaperlessImportPayload,
) -> Result<ImportPaperlessRequest, AppError> {
    validate_paperless_doc_id(payload.doc_id)?;
    let space = match payload.space.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_import_space(raw)?),
        _ => None,
    };
    let title = match payload.title.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(char::is_control) {
                return Err(AppError::BadRequest(
                    "Invalid `title`: control characters are not allowed.".to_string(),
                ));
            } else if trimmed.chars().count() > MAX_EMAIL_IMPORT_TITLE_CHARS {
                return Err(AppError::BadRequest(format!(
                    "`title` exceeds maximum length of {MAX_EMAIL_IMPORT_TITLE_CHARS} characters."
                )));
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let tags = normalize_email_import_tags(&payload.tags)?;

    let raw_rel = payload
        .link_relation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_note = payload
        .link_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (link_relation, link_note) = if payload.link_to_id.is_some() {
        let rel = match raw_rel {
            Some(r) => Some(validate_email_import_link_relation(r)?),
            None => None,
        };
        let note = match raw_note {
            Some(n) => Some(ShortDescription::try_new(n)?.into_inner()),
            None => None,
        };
        (rel, note)
    } else {
        if raw_rel.is_some() || raw_note.is_some() {
            return Err(AppError::BadRequest(
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                    .to_string(),
            ));
        }
        (None, None)
    };

    let reason = match payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => "Selective Paperless import via web console".to_string(),
        Some(r) => McpAuditReason::try_new(r)?.into_inner(),
    };

    Ok(ImportPaperlessRequest {
        source_id,
        doc_id: payload.doc_id,
        space,
        title,
        tags,
        save_pdf: payload.save_pdf,
        link_to_id: payload.link_to_id,
        link_relation,
        link_note,
        reason,
    })
}

pub fn email_api_error_response(err: AppError) -> Response {
    match err {
        AppError::ServiceUnavailable(msg)
            if msg.starts_with("IMAP ") || msg.starts_with("Paperless") =>
        {
            tracing::warn!(error = %msg, "upstream connector request failed");
            api_error(StatusCode::BAD_GATEWAY, msg)
        }
        other => app_error_response(other),
    }
}

// ============================================================================
// Payload parsing & validation
// ============================================================================

pub enum ParsedSourceCredentials {
    Imap(ImapCredentials),
    Paperless(PaperlessCredentials),
}

pub struct ParsedSourcePayload {
    pub name: String,
    pub config: SourceConfig,
    pub credentials: Option<ParsedSourceCredentials>,
    pub enabled: bool,
}

pub fn parse_source_payload(
    payload: &SourcePayload,
    config: &Config,
    require_secret: bool,
    default_sync_mode: SyncMode,
) -> Result<ParsedSourcePayload, AppError> {
    let name = validate_source_name(&payload.name)?;
    let kind = match payload.kind.as_deref() {
        Some(raw) => SourceKind::parse_user_input(raw)?,
        None => SourceKind::Imap,
    };

    let sync_mode = match payload.sync_mode.as_deref() {
        Some(raw) => SyncMode::parse(raw)?,
        None => default_sync_mode,
    };

    match kind {
        SourceKind::Imap => {
            let tls_mode = ImapTlsMode::parse(&payload.tls_mode)?;
            let sender_rules = parse_sender_rules_lines(&payload.sender_rules_text)?;

            let max_initial_messages = payload
                .max_initial_messages
                .unwrap_or(config.sources.max_initial_messages);
            let poll_interval_secs = payload
                .poll_interval_secs
                .unwrap_or(config.sources.default_poll_interval_secs);

            let mut cfg = ImapSourceConfig {
                host: payload.host.clone(),
                port: payload.port,
                tls_mode,
                folders: payload.folders.clone(),
                default_tags: payload.default_tags.clone(),
                sender_rules,
                only_matching_rules: payload.only_matching_rules,
                save_attachments: payload.save_attachments,
                max_initial_messages,
                poll_interval_secs,
                sync_mode,
            };
            cfg.validate_and_normalize(config.sources.max_initial_messages)?;

            let creds = if !payload.password.is_empty() || require_secret {
                let c = ImapCredentials {
                    username: payload.username.trim().to_string(),
                    password: payload.password.clone(),
                };
                c.validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                Some(ParsedSourceCredentials::Imap(c))
            } else {
                None
            };

            Ok(ParsedSourcePayload {
                name,
                config: SourceConfig::Imap(cfg),
                credentials: creds,
                enabled: payload.enabled,
            })
        }
        SourceKind::Paperless => {
            let mut cfg = PaperlessSourceConfig {
                base_url: payload.base_url.clone(),
                default_tags: payload.default_tags.clone(),
                include_tags: payload.include_tags.clone(),
                save_pdf: payload.save_pdf,
                sync_mode,
            };
            cfg.validate_and_normalize()?;

            let creds = if !payload.api_token.trim().is_empty() || require_secret {
                let c = PaperlessCredentials {
                    api_token: payload.api_token.trim().to_string(),
                };
                c.validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                Some(ParsedSourceCredentials::Paperless(c))
            } else {
                None
            };

            Ok(ParsedSourcePayload {
                name,
                config: SourceConfig::Paperless(cfg),
                credentials: creds,
                enabled: payload.enabled,
            })
        }
    }
}
