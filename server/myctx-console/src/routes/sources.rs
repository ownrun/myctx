mod input;

use std::sync::Arc;

use axum::Json;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
use chrono::SecondsFormat;
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_core::validated::{EffectiveScopes, UserId};
use myctx_oauth::WebSessionUser;
use myctx_sources::crypto::{EndpointBinding, PaperlessEndpointBinding};
use myctx_sources::draft::SourceDraft;
use myctx_sources::store::{
    AUDIT_ACTOR_UI, AuditEvent, CredentialUpdate, ImapTlsMode, SourceAuditAction, SourceAuditActor,
    SourceAuditMeta, SourceConfig, SourceKind, SourceRecord, SyncMode, create_source_with_limit,
    delete_source_with_audit, dismiss_email_with_audit, get_user_source, insert_audit_event,
    list_user_sources, toggle_source_enabled_with_audit, undismiss_email_with_audit,
    update_source_tx_with_options, validate_email_external_key,
};
use myctx_sources::sync::{EmailImportStatus, SourceSyncEngine, SyncAuditContext, SyncOutcome};
use myctx_wire::DeletedResponse;
use myctx_wire::sources::{
    DraftEnvelope, EmailImportStatusWire, EmailTriageResponse, ImapTestResponse, ImapTlsModeWire,
    PaperlessTestResponse, SourceDraftView, SourceEnvelope, SourceKindWire, SourceToggleResponse,
    SourcesListEnvelope, SyncModeWire, SyncOutcomeView, SyncResponse,
};
pub use myctx_wire::sources::{SourceDefaultsView, SourceView};
use uuid::Uuid;

use self::input::{
    EmailFeedPayload, EmailImportPayload, EmailPreviewPayload, EmailSearchPayload,
    EmailThreadImportPayload, EmailTriagePayload, PaperlessImportPayload, PaperlessPreviewPayload,
    PaperlessTriagePayload, ParsedSourceCredentials, SourcePayload, parse_email_feed_payload,
    parse_email_import_payload, parse_email_preview_payload, parse_email_search_payload,
    parse_email_thread_import_payload, parse_paperless_import_payload,
    parse_paperless_preview_payload, parse_source_payload,
};
use crate::ConsoleState;
use crate::http::ConsoleRouter;
use crate::http::{
    ApiErr, ApiResult, api_error, api_json, app_error_response, bad_request, parse_json, parse_uuid,
};
use crate::session::Session;

pub fn router(state: &Arc<ConsoleState>) -> ConsoleRouter {
    use std::time::Duration;

    use axum::middleware;

    use crate::http::limited;
    use crate::session::protected;

    let slow = ConsoleRouter::new()
        .route("/api/sources/feed", post(post_api_sources_feed))
        .route("/api/sources/{id}/test", post(post_api_test_source))
        .route("/api/sources/{id}/sync", post(post_api_sync_source))
        .route(
            "/api/sources/{id}/emails/search",
            post(post_api_search_source_emails),
        )
        .route(
            "/api/sources/{id}/emails/preview",
            post(post_api_preview_source_email),
        )
        .route(
            "/api/sources/{id}/emails/import",
            post(post_api_import_source_email),
        )
        .route(
            "/api/sources/{id}/emails/import-thread",
            post(post_api_import_source_email_thread),
        )
        .route(
            "/api/sources/{id}/paperless/preview",
            post(post_api_preview_paperless),
        )
        .route(
            "/api/sources/{id}/paperless/import",
            post(post_api_import_paperless),
        );
    let management = ConsoleRouter::new()
        .route("/api/draft/{tok}", get(get_api_draft))
        .route(
            "/api/sources",
            get(get_api_sources).post(post_api_create_source),
        )
        .route(
            "/api/sources/{id}",
            put(put_api_update_source).delete(delete_api_source),
        )
        .route("/api/sources/{id}/toggle", post(post_api_toggle_source))
        .route(
            "/api/sources/{id}/emails/dismiss",
            post(post_api_dismiss_source_email),
        )
        .route(
            "/api/sources/{id}/emails/undismiss",
            post(post_api_undismiss_source_email),
        )
        .route(
            "/api/sources/{id}/paperless/dismiss",
            post(post_api_dismiss_paperless),
        )
        .route(
            "/api/sources/{id}/paperless/undismiss",
            post(post_api_undismiss_paperless),
        );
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

fn source_kind_wire(kind: SourceKind) -> SourceKindWire {
    match kind {
        SourceKind::Imap => SourceKindWire::Imap,
        SourceKind::Paperless => SourceKindWire::Paperless,
    }
}

fn imap_tls_mode_wire(mode: ImapTlsMode) -> ImapTlsModeWire {
    match mode {
        ImapTlsMode::Implicit => ImapTlsModeWire::Implicit,
        ImapTlsMode::StartTls => ImapTlsModeWire::StartTls,
    }
}

fn sync_mode_wire(mode: SyncMode) -> SyncModeWire {
    match mode {
        SyncMode::Manual => SyncModeWire::Manual,
        SyncMode::Auto => SyncModeWire::Auto,
    }
}

fn email_import_status_wire(status: EmailImportStatus) -> EmailImportStatusWire {
    match status {
        EmailImportStatus::New => EmailImportStatusWire::New,
        EmailImportStatus::Imported => EmailImportStatusWire::Imported,
        EmailImportStatus::Archived => EmailImportStatusWire::Archived,
        EmailImportStatus::Dismissed => EmailImportStatusWire::Dismissed,
    }
}

fn source_view(src: &SourceRecord, username: String) -> SourceView {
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
        SourceConfig::Imap(cfg) => SourceView {
            id: src.id,
            kind: src.kind.as_str().to_string(),
            name: src.name.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            tls_mode: imap_tls_mode_wire(cfg.tls_mode),
            username,
            folders: cfg.folders.clone(),
            default_tags: cfg.default_tags.clone(),
            sender_rules_text: cfg.format_rules_lines(),
            only_matching_rules: cfg.only_matching_rules,
            save_attachments: cfg.save_attachments,
            max_initial_messages: cfg.max_initial_messages,
            poll_interval_secs: cfg.poll_interval_secs,
            sync_mode: sync_mode_wire(cfg.sync_mode),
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
        SourceConfig::Paperless(cfg) => SourceView {
            id: src.id,
            kind: src.kind.as_str().to_string(),
            name: src.name.clone(),
            host: String::new(),
            port: 0,
            tls_mode: ImapTlsModeWire::Implicit,
            username: String::new(),
            folders: Vec::new(),
            default_tags: cfg.default_tags.clone(),
            sender_rules_text: String::new(),
            only_matching_rules: false,
            save_attachments: cfg.save_pdf,
            max_initial_messages: 0,
            poll_interval_secs: 0,
            sync_mode: sync_mode_wire(cfg.sync_mode),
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

fn source_draft_view(draft: SourceDraft) -> SourceDraftView {
    SourceDraftView {
        source_id: draft.source_id,
        kind: draft.kind.map(source_kind_wire),
        name: draft.name,
        base_url: draft.base_url,
        include_tags: draft.include_tags,
        save_pdf: draft.save_pdf,
        host: draft.host,
        port: draft.port,
        tls_mode: draft.tls_mode.map(imap_tls_mode_wire),
        username: draft.username,
        folders: draft.folders,
        default_tags: draft.default_tags,
        sender_rules_text: draft.sender_rules_text,
        only_matching_rules: draft.only_matching_rules,
        save_attachments: draft.save_attachments,
        max_initial_messages: draft.max_initial_messages,
        poll_interval_secs: draft.poll_interval_secs,
        sync_mode: draft.sync_mode.map(sync_mode_wire),
        enabled: draft.enabled,
    }
}

fn sync_outcome_view(o: &SyncOutcome) -> SyncOutcomeView {
    SyncOutcomeView {
        source_name: o.source_name.clone(),
        owner_role: o.owner_role.clone(),
        fetched_messages: o.fetched_messages,
        imported_documents: o.imported_documents,
        attached_files: o.attached_files,
        skipped_filtered: o.skipped_filtered,
        skipped_oversized: o.skipped_oversized,
    }
}

fn decrypt_source_username(sync: &SourceSyncEngine, src: &SourceRecord) -> String {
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

fn credential_decryption_failed() -> Response {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Credential decryption failed.",
    )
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
    let drafts = state
        .sources
        .as_ref()
        .map(|s| &s.drafts)
        .ok_or_else(sources_disabled_response)?;

    match drafts.consume(session.user_id, &tok) {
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
    let records = list_user_sources(state.pools.main_pool(), session.user_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user sources");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your sources from the database.",
            )
        })?;

    Ok(records
        .iter()
        .map(|src| {
            let username = decrypt_source_username(sync, src);
            source_view(src, username)
        })
        .collect())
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
    let view = source_view(&created, username_for_view);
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
    let view = source_view(&updated, final_username);
    Ok(api_json(StatusCode::OK, &SourceEnvelope { source: view }))
}

async fn post_api_toggle_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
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
    Ok(api_json(StatusCode::OK, &SourceToggleResponse { enabled }))
}

async fn post_api_test_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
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
                    Ok(api_json(StatusCode::OK, &ImapTestResponse { folders }))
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
                        &PaperlessTestResponse {
                            ok: true,
                            document_count: res.document_count,
                            tags: res.tags,
                        },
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

async fn post_api_sync_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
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
    let view = source_view(&refreshed, username);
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
        .search_source_emails(&auth, source_id, &criteria)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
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
        .get_source_email(&auth, source_id, &message, max_body_chars)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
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

async fn post_api_sources_feed(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<EmailFeedPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;

    let req = parse_email_feed_payload(&payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .fetch_sources_feed(&auth, &req)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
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

    let (doc_id, max_body_chars) = parse_paperless_preview_payload(payload)?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .preview_paperless_document(&auth, source_id, doc_id, max_body_chars)
        .await
        .map_err(email_api_error_response)?;
    Ok(api_json(StatusCode::OK, &outcome))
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
            import_status: email_import_status_wire(import_status),
        },
    ))
}

async fn delete_api_source(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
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
    Ok(api_json(StatusCode::OK, &DeletedResponse { deleted: true }))
}

fn web_session_auth_user(session: &WebSessionUser) -> AuthUser {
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

fn email_api_error_response(err: AppError) -> Response {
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

#[cfg(test)]
mod tests;
