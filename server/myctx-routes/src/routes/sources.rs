mod input;
mod settings;
mod views;

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use myctx_auth::WebSessionUser;
use myctx_caller::{AuthUser, ServiceError};
use myctx_console_api::DeletedResponse;
use myctx_console_api::endpoints;
use myctx_console_api::sources::{
    DraftEnvelope, EmailTriageResponse, ImapTestResponse, PaperlessTestResponse,
    PaperlessTriageResponse, SourceDraftView, SourceEnvelope, SourceToggleResponse,
    SourcesListEnvelope, SyncOutcomeView, SyncResponse,
};
pub use myctx_console_api::sources::{SourceDefaultsView, SourceView};
use myctx_sources::draft::SourceDraft;
use myctx_sources::store::{
    SourceAuditActor, SourceAuditMeta, SourceOwner, SourceRecord, delete_source_with_audit,
    get_user_source, list_user_sources, toggle_source_enabled_with_audit,
};
use myctx_sources::sync::old_items::scan_item;
use myctx_sources::sync::{SourceSyncEngine, SyncAuditContext, SyncOutcome};
use myctx_sources::{Named, Settings};
use myctx_types::{ImapTlsMode, SourceKind, SyncMode, UserId};
use serde::de::DeserializeOwned;

use self::input::{
    EmailFeedPayload, EmailImportPayload, EmailPreviewPayload, EmailSearchPayload,
    EmailThreadImportPayload, EmailTriagePayload, PaperlessImportPayload, PaperlessPreviewPayload,
    PaperlessTriagePayload, SourcePayload, parse_email_feed_payload, parse_email_import_payload,
    parse_email_preview_payload, parse_email_search_payload, parse_email_thread_import_payload,
    parse_paperless_import_payload, parse_paperless_preview_payload, parse_source_payload,
};
use self::settings::{MailSettings, PaperlessSettings, format_sender_rules};
use self::views::{email_view, feed_view, imported_view, paperless_view, search_view};
use crate::ConsoleState;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{ApiErr, ApiResult, api_error, api_json, parse_json, parse_uuid};
use crate::session::Session;

pub fn router(state: &Arc<ConsoleState>) -> ConsoleRouter {
    use std::time::Duration;

    use axum::middleware;

    use crate::http::limited;
    use crate::session::protected;

    let slow = ConsoleRouter::new()
        .on(endpoints::BROWSE_EMAILS, post_api_sources_feed)
        .on(endpoints::TEST_SOURCE, post_api_test_source)
        .on(endpoints::SYNC_SOURCE, post_api_sync_source)
        .route(
            "/api/sources/{id}/emails/search",
            post(post_api_search_source_emails),
        )
        .on(endpoints::PREVIEW_EMAIL, post_api_preview_source_email)
        .on(endpoints::IMPORT_EMAIL, post_api_import_source_email)
        .on(
            endpoints::IMPORT_EMAIL_THREAD,
            post_api_import_source_email_thread,
        )
        .on(endpoints::PREVIEW_PAPERLESS, post_api_preview_paperless)
        .on(endpoints::IMPORT_PAPERLESS, post_api_import_paperless);
    let management = ConsoleRouter::new()
        .on(endpoints::TAKE_SOURCE_DRAFT, get_api_draft)
        .on(endpoints::LIST_SOURCES, get_api_sources)
        .on(endpoints::CREATE_SOURCE, post_api_create_source)
        .on(endpoints::UPDATE_SOURCE, put_api_update_source)
        .on(endpoints::DELETE_SOURCE, delete_api_source)
        .on(endpoints::TOGGLE_SOURCE, post_api_toggle_source)
        .on(endpoints::DISMISS_EMAIL, post_api_dismiss_source_email)
        .on(endpoints::UNDISMISS_EMAIL, post_api_undismiss_source_email)
        .on(endpoints::DISMISS_PAPERLESS, post_api_dismiss_paperless)
        .on(endpoints::UNDISMISS_PAPERLESS, post_api_undismiss_paperless);
    let guard = |routes: ConsoleRouter| {
        if state.sources.is_some() {
            protected(routes, state).layer(DefaultBodyLimit::max(64 * 1024))
        } else {
            routes.route_layer(middleware::from_fn(
                |_: axum::extract::Request, _: middleware::Next| async {
                    sources_disabled_response()
                },
            ))
        }
    };

    limited(guard(slow), 4, Duration::from_secs(120)).merge(limited(
        guard(management),
        16,
        Duration::from_secs(30),
    ))
}

fn source_view(src: &SourceRecord, username: Option<String>) -> Result<SourceView, ServiceError> {
    let shared = SourceView {
        id: src.id,
        kind: src.kind,
        name: src.name.as_str().to_string(),
        host: String::new(),
        port: 0,
        tls_mode: ImapTlsMode::Implicit,
        username: username.unwrap_or_default(),
        folders: Vec::new(),
        default_tags: Vec::new(),
        sender_rules_text: String::new(),
        only_matching_rules: false,
        save_attachments: src.settings.saves_files,
        max_initial_messages: 0,
        poll_interval: Duration::ZERO,
        sync_mode: src.settings.sync_mode,
        base_url: None,
        include_tags: None,
        save_pdf: None,
        enabled: src.enabled,
        last_sync_at: src.last_sync_at,
        last_success_at: src.last_success_at,
        next_sync_at: src.next_sync_at,
        last_sync_count: src.last_sync_count,
        consecutive_errors: src.consecutive_errors,
        last_error: src.last_error.clone(),
    };
    Ok(match src.kind {
        SourceKind::Imap => {
            let mail: MailSettings = read_settings(&src.settings)?;
            SourceView {
                host: mail.host,
                port: mail.port,
                tls_mode: mail.tls_mode,
                folders: mail
                    .folders
                    .iter()
                    .map(|folder| folder.as_str().to_string())
                    .collect(),
                default_tags: mail.default_tags,
                sender_rules_text: format_sender_rules(&mail.sender_rules),
                only_matching_rules: mail.only_matching_rules,
                max_initial_messages: mail.max_initial_messages,
                poll_interval: Duration::from_secs(mail.poll_interval_secs),
                ..shared
            }
        }
        SourceKind::Paperless => {
            let paperless: PaperlessSettings = read_settings(&src.settings)?;
            SourceView {
                default_tags: paperless.default_tags,
                base_url: Some(paperless.base_url),
                include_tags: Some(paperless.include_tags),
                save_pdf: Some(paperless.save_pdf),
                ..shared
            }
        }
    })
}

fn read_settings<T: DeserializeOwned>(settings: &Settings) -> Result<T, ServiceError> {
    T::deserialize(&settings.saved).map_err(|err| ServiceError::Internal(err.into()))
}

fn source_draft_view(draft: SourceDraft) -> SourceDraftView {
    SourceDraftView {
        source_id: draft.source_id,
        kind: draft.kind,
        name: draft.name,
        base_url: draft.base_url,
        include_tags: draft.include_tags,
        save_pdf: draft.save_pdf,
        host: draft.host,
        port: draft.port,
        tls_mode: draft.tls_mode,
        username: draft.username,
        folders: draft.folders,
        default_tags: draft.default_tags,
        sender_rules_text: draft.sender_rules_text,
        only_matching_rules: draft.only_matching_rules,
        save_attachments: draft.save_attachments,
        max_initial_messages: draft.max_initial_messages,
        poll_interval: draft.poll_interval,
        sync_mode: draft.sync_mode,
        enabled: draft.enabled,
    }
}

fn sync_outcome_view(o: &SyncOutcome) -> SyncOutcomeView {
    SyncOutcomeView {
        source_name: o.source_name.as_str().to_string(),
        owner_role: o.owner_role.clone(),
        fetched_messages: o.fetched_messages,
        imported_documents: o.imported_documents,
        attached_files: o.attached_files,
        skipped_filtered: o.skipped_filtered,
        skipped_oversized: o.skipped_oversized,
    }
}

fn source_username(sync: &SourceSyncEngine, src: &SourceRecord) -> Option<String> {
    sync.source_username(src)
        .unwrap_or_else(|_| Some("(unable to decrypt username)".to_string()))
}

fn ui_sync_audit(auth: &AuthUser) -> SyncAuditContext<'_> {
    SyncAuditContext {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: auth.caller.credential_id(),
    }
}

fn ui_audit(auth: &AuthUser) -> SourceAuditMeta<'_> {
    SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: auth.caller.credential_id(),
        enc_key_id: None,
    }
}

fn sources_disabled_response() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "Sources are not enabled on this server.",
    )
}

fn require_sync(state: &ConsoleState) -> Result<&Arc<SourceSyncEngine>, ApiErr> {
    state
        .sources
        .as_ref()
        .map(|s| &s.sync)
        .ok_or_else(|| sources_disabled_response().into())
}

fn source_not_found() -> ApiErr {
    api_error(StatusCode::NOT_FOUND, "Source not found.").into()
}

pub fn invalidate_feed_cache(state: &ConsoleState, user_id: UserId) {
    if let Some(services) = &state.sources {
        services.sync.invalidate_feed_cache(user_id);
    }
}

async fn get_api_draft(
    State(state): State<Arc<ConsoleState>>,
    Path(tok): Path<String>,
    Session(session): Session,
) -> ApiResult {
    state
        .sources
        .as_ref()
        .ok_or_else(sources_disabled_response)?;
    match myctx_sources::SourceDraft::consume(&state.connections, session.user_id, &tok).await? {
        Some(draft) => Ok(api_json(
            StatusCode::OK,
            &DraftEnvelope {
                draft: source_draft_view(draft),
            },
        )),
        None => Err(api_error(
            StatusCode::NOT_FOUND,
            "Setup link expired, already used, or belongs to a different account.",
        )
        .into()),
    }
}

pub async fn load_source_views(
    state: &ConsoleState,
    sync: &SourceSyncEngine,
    session: &WebSessionUser,
) -> Result<Vec<SourceView>, Response> {
    let records = list_user_sources(&state.connections, &session.caller())
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user sources");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your sources from the database.",
            )
        })?;

    records
        .iter()
        .map(|src| source_view(src, source_username(sync, src)))
        .collect::<Result<_, _>>()
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed reading the settings of a source");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your sources from the database.",
            )
        })
}

async fn get_api_sources(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;

    let sources = load_source_views(&state, sync, &session).await?;
    Ok(api_json(StatusCode::OK, &SourcesListEnvelope { sources }))
}

async fn post_api_create_source(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<SourcePayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;

    let parsed = parse_source_payload(
        &state.connections,
        &payload,
        &state.options.source_defaults,
        true,
        SyncMode::Manual,
    )?;

    let auth = web_session_auth_user(&session);
    let (created, username_for_view) = sync.create_source(&auth, parsed, ui_audit(&auth)).await?;
    let view = source_view(&created, username_for_view)?;
    Ok(api_json(
        StatusCode::CREATED,
        &SourceEnvelope { source: view },
    ))
}

async fn put_api_update_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<SourcePayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let preserve_existing_sync_mode = payload.sync_mode.is_none();
    let parsed = parse_source_payload(
        &state.connections,
        &payload,
        &state.options.source_defaults,
        false,
        SyncMode::Manual,
    )?;

    let auth = web_session_auth_user(&session);
    let (updated, final_username) = sync
        .update_source(
            &auth,
            source_id,
            parsed,
            preserve_existing_sync_mode,
            ui_audit(&auth),
        )
        .await?;
    let view = source_view(&updated, final_username)?;
    Ok(api_json(StatusCode::OK, &SourceEnvelope { source: view }))
}

async fn post_api_toggle_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let auth = web_session_auth_user(&session);
    let audit_meta = ui_audit(&auth);

    let Some(enabled) = toggle_source_enabled_with_audit(
        &state.connections,
        &session.caller().with_reason("Toggle source"),
        SourceOwner::from(&auth),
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
    Ok(api_json(StatusCode::OK, &SourceToggleResponse { enabled }))
}

async fn post_api_test_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .test_source(&auth, source_id, ui_audit(&auth))
        .await
        .map_err(|failure| failure.error)?;
    Ok(match outcome.folders {
        Some(folders) => api_json(StatusCode::OK, &ImapTestResponse { folders }),
        None => api_json(
            StatusCode::OK,
            &PaperlessTestResponse {
                ok: true,
                document_count: outcome.document_count.unwrap_or_default(),
                tags: outcome.tags,
            },
        ),
    })
}

async fn post_api_sync_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;

    let src = get_user_source(&state.connections, &session.caller(), source_id)
        .await?
        .ok_or_else(source_not_found)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .sync_source_record_with_audit(&src, ui_sync_audit(&auth))
        .await
        .map_err(|err| {
            api_error(
                StatusCode::BAD_GATEWAY,
                format!("Sync failed for {:?}: {err}", src.name),
            )
        })?;
    sync.invalidate_feed_cache(session.user_id);
    let refreshed = get_user_source(&state.connections, &session.caller(), source_id)
        .await
        .ok()
        .flatten()
        .unwrap_or(src);
    let username = source_username(sync, &refreshed);
    let view = source_view(&refreshed, username)?;
    Ok(api_json(
        StatusCode::OK,
        &SyncResponse {
            outcome: sync_outcome_view(&outcome),
            source: view,
        },
    ))
}

async fn post_api_search_source_emails(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<EmailSearchPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let criteria = parse_email_search_payload(&payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .search_source(&auth, source_id, SourceKind::Imap, criteria)
        .await?;
    Ok(api_json(StatusCode::OK, &search_view(outcome)))
}

async fn post_api_preview_source_email(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<EmailPreviewPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let (message, max_body_chars) = parse_email_preview_payload(&payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .preview_item(&auth, source_id, SourceKind::Imap, &message, max_body_chars)
        .await?;
    Ok(api_json(StatusCode::OK, &email_view(outcome)?))
}

async fn post_api_import_source_email(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<EmailImportPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let req = parse_email_import_payload(source_id, &payload)?;

    let auth = web_session_auth_user(&session);
    let audit_ctx = ui_sync_audit(&auth);

    let outcome = sync.import_item(&auth, req, audit_ctx).await?;
    Ok(api_json(StatusCode::OK, &imported_view(outcome)))
}

async fn post_api_import_source_email_thread(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<EmailThreadImportPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let req = parse_email_thread_import_payload(source_id, &payload)?;

    let auth = web_session_auth_user(&session);
    let audit_ctx = ui_sync_audit(&auth);

    let outcome = sync.import_item(&auth, req, audit_ctx).await?;
    Ok(api_json(StatusCode::OK, &imported_view(outcome)))
}

async fn post_api_sources_feed(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<EmailFeedPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;

    let req = parse_email_feed_payload(&payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync.fetch_sources_feed(&auth, &req).await?;
    Ok(api_json(StatusCode::OK, &feed_view(outcome)))
}

async fn post_api_preview_paperless(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<PaperlessPreviewPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let (scan, max_body_chars) = parse_paperless_preview_payload(payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .preview_item(
            &auth,
            source_id,
            SourceKind::Paperless,
            &scan,
            max_body_chars,
        )
        .await?;
    Ok(api_json(StatusCode::OK, &paperless_view(outcome)?))
}

async fn post_api_import_paperless(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<PaperlessImportPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let req = parse_paperless_import_payload(source_id, &payload)?;

    let auth = web_session_auth_user(&session);
    let audit_ctx = ui_sync_audit(&auth);

    let outcome = sync.import_item(&auth, req, audit_ctx).await?;
    Ok(api_json(StatusCode::OK, &imported_view(outcome)))
}

async fn post_api_dismiss_paperless(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_paperless_triage_mutation(state, raw_id, session, payload, true).await
}

async fn post_api_undismiss_paperless(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_paperless_triage_mutation(state, raw_id, session, payload, false).await
}

async fn handle_paperless_triage_mutation(
    state: Arc<ConsoleState>,
    raw_id: String,
    session: WebSessionUser,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
    dismiss: bool,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let auth = web_session_auth_user(&session);
    let (external_key, import_status) = sync
        .set_dismissed(
            &auth,
            source_id,
            Some(SourceKind::Paperless),
            &Named::Item(scan_item(payload.doc_id)?),
            dismiss,
            ui_audit(&auth),
        )
        .await?;
    Ok(api_json(
        StatusCode::OK,
        &PaperlessTriageResponse {
            source_id,
            doc_id: payload.doc_id,
            external_key,
            import_status,
        },
    ))
}

async fn post_api_dismiss_source_email(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_email_triage_mutation(state, raw_id, session, payload, true).await
}

async fn post_api_undismiss_source_email(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
) -> ApiResult {
    handle_email_triage_mutation(state, raw_id, session, payload, false).await
}

async fn handle_email_triage_mutation(
    state: Arc<ConsoleState>,
    raw_id: String,
    session: WebSessionUser,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
    dismiss: bool,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let source_id = parse_uuid(&raw_id, "source")?;
    let payload = parse_json(payload)?;

    let auth = web_session_auth_user(&session);
    let (external_key, import_status) = sync
        .set_dismissed(
            &auth,
            source_id,
            Some(SourceKind::Imap),
            &Named::Key(payload.external_key.into_inner()),
            dismiss,
            ui_audit(&auth),
        )
        .await?;
    Ok(api_json(
        StatusCode::OK,
        &EmailTriageResponse {
            source_id,
            external_key,
            import_status,
        },
    ))
}

async fn delete_api_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let source_id = parse_uuid(&raw_id, "source")?;

    let auth = web_session_auth_user(&session);
    let audit_meta = ui_audit(&auth);

    let deleted = delete_source_with_audit(
        &state.connections,
        &session.caller().with_reason("Delete source"),
        SourceOwner::from(&auth),
        source_id,
        audit_meta,
    )
    .await?;
    if !deleted {
        return Err(source_not_found());
    }
    invalidate_feed_cache(&state, session.user_id);
    Ok(api_json(StatusCode::OK, &DeletedResponse { deleted: true }))
}

fn web_session_auth_user(session: &WebSessionUser) -> AuthUser {
    AuthUser {
        caller: session
            .caller()
            .with_credential_id(Some(session.session_id.to_string())),
        db_role: session.db_role.clone(),
    }
}

#[cfg(test)]
mod tests;
