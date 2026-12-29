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
use myctx_caller::{AuthUser, ServiceError};
use myctx_console_api::DeletedResponse;
use myctx_console_api::endpoints;
use myctx_console_api::plugins::{
    DraftEnvelope, ImapTestResponse, ItemImportPayload, ItemPreviewPayload, ItemSearchPayload,
    ItemsPayload, ItemsStatusResponse, PaperlessTestResponse, PasswordAnswerView,
    PasswordListResponse, PasswordListView, PasswordRequestView, PluginDraftView, PluginEnvelope,
    PluginToggleResponse, PluginsListEnvelope, SyncOutcomeView, SyncResponse,
};
pub use myctx_console_api::plugins::{PluginDefaultsView, PluginView};
use myctx_identity::WebSessionUser;
use myctx_plugin_host::Settings;
use myctx_plugin_host::draft::PluginDraft;
use myctx_plugin_host::store::{
    PluginAuditActor, PluginAuditMeta, PluginOwner, PluginRecord, delete_plugin_with_audit,
    get_user_plugin, list_user_plugins, toggle_plugin_enabled_with_audit,
};
use myctx_plugin_host::sync::{
    PasswordAnswer, PasswordRequest, PluginSyncEngine, SavedPasswordList, SyncAuditContext,
    SyncOutcome,
};
use myctx_records::changes::open_request;
use myctx_types::{AssistantAction, ImapTlsMode, PluginKind, SyncMode, UserId};
use serde::de::DeserializeOwned;

use self::input::{
    PluginPayload, parse_item_import, parse_item_search, parse_plugin_payload, preview_limit,
};
use self::settings::{BitwardenSettings, MailSettings, PaperlessSettings, format_sender_rules};
use self::views::{feed_view, imported_view, preview_view};
use crate::ConsoleState;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{ApiErr, ApiResult, api_error, api_json, bad_request, parse_json, parse_uuid};
use crate::session::Session;

pub fn router(state: &Arc<ConsoleState>) -> ConsoleRouter {
    use std::time::Duration;

    use axum::middleware;

    use crate::http::limited;
    use crate::session::protected;

    let slow = ConsoleRouter::new()
        .on(endpoints::SEARCH_PLUGIN_ITEMS, post_api_search_items)
        .on(endpoints::TEST_PLUGIN, post_api_test_plugin)
        .on(endpoints::SYNC_PLUGIN, post_api_sync_plugin)
        .on(endpoints::PREVIEW_PLUGIN_ITEM, post_api_preview_item)
        .on(endpoints::IMPORT_PLUGIN_ITEMS, post_api_import_items)
        .on(endpoints::REQUEST_PASSWORD_LIST, post_api_request_passwords)
        .on(endpoints::CHECK_PASSWORD_REQUEST, post_api_check_passwords)
        .on(endpoints::ASK_PHONE_FOR_PASSWORD, post_api_ask_phone)
        // An item whose list did not know its import key is fetched.
        .on(endpoints::DISMISS_PLUGIN_ITEMS, post_api_dismiss_items)
        .on(endpoints::UNDISMISS_PLUGIN_ITEMS, post_api_undismiss_items);
    let management = ConsoleRouter::new()
        .on(endpoints::TAKE_PLUGIN_DRAFT, get_api_draft)
        .on(endpoints::LIST_PLUGINS, get_api_plugins)
        .on(endpoints::CREATE_PLUGIN, post_api_create_plugin)
        .on(endpoints::UPDATE_PLUGIN, put_api_update_plugin)
        .on(endpoints::DELETE_PLUGIN, delete_api_plugin)
        .on(endpoints::TOGGLE_PLUGIN, post_api_toggle_plugin)
        .on(endpoints::GET_PASSWORD_LIST, get_api_passwords);
    let guard = |routes: ConsoleRouter| {
        if state.plugins.is_some() {
            protected(routes, state).layer(DefaultBodyLimit::max(64 * 1024))
        } else {
            routes.route_layer(middleware::from_fn(
                |_: axum::extract::Request, _: middleware::Next| async {
                    plugins_disabled_response()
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

fn plugin_view(src: &PluginRecord, username: Option<String>) -> Result<PluginView, ServiceError> {
    let shared = PluginView {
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
        PluginKind::Imap => {
            let mail: MailSettings = read_settings(&src.settings)?;
            PluginView {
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
        PluginKind::Paperless => {
            let paperless: PaperlessSettings = read_settings(&src.settings)?;
            PluginView {
                default_tags: paperless.default_tags,
                base_url: Some(paperless.base_url),
                include_tags: Some(paperless.include_tags),
                save_pdf: Some(paperless.save_pdf),
                ..shared
            }
        }
        PluginKind::Bitwarden => {
            let bitwarden: BitwardenSettings = read_settings(&src.settings)?;
            PluginView {
                base_url: Some(bitwarden.base_url),
                ..shared
            }
        }
    })
}

fn read_settings<T: DeserializeOwned>(settings: &Settings) -> Result<T, ServiceError> {
    T::deserialize(&settings.saved).map_err(|err| ServiceError::Internal(err.into()))
}

fn plugin_draft_view(draft: PluginDraft) -> PluginDraftView {
    PluginDraftView {
        plugin_id: draft.plugin_id,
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
        plugin_name: o.plugin_name.as_str().to_string(),
        owner_role: o.owner_role.clone(),
        fetched_messages: o.fetched_messages,
        imported_documents: o.imported_documents,
        attached_files: o.attached_files,
        skipped_filtered: o.skipped_filtered,
        skipped_oversized: o.skipped_oversized,
    }
}

fn plugin_username(sync: &PluginSyncEngine, src: &PluginRecord) -> Option<String> {
    sync.plugin_username(src)
        .unwrap_or_else(|_| Some("(unable to decrypt username)".to_string()))
}

fn ui_sync_audit(auth: &AuthUser) -> SyncAuditContext<'_> {
    SyncAuditContext {
        actor: PluginAuditActor::Ui,
        auth_key_id: None,
        session_jti: auth.caller.credential_id(),
    }
}

fn ui_audit(auth: &AuthUser) -> PluginAuditMeta<'_> {
    PluginAuditMeta {
        actor: PluginAuditActor::Ui,
        auth_key_id: None,
        session_jti: auth.caller.credential_id(),
        enc_key_id: None,
    }
}

fn plugins_disabled_response() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "Plugins are not enabled on this server.",
    )
}

fn require_sync(state: &ConsoleState) -> Result<&Arc<PluginSyncEngine>, ApiErr> {
    state
        .plugins
        .as_ref()
        .map(|s| &s.sync)
        .ok_or_else(|| plugins_disabled_response().into())
}

fn plugin_not_found() -> ApiErr {
    api_error(StatusCode::NOT_FOUND, "Plugin not found.").into()
}

pub fn invalidate_feed_cache(state: &ConsoleState, user_id: UserId) {
    if let Some(services) = &state.plugins {
        services.sync.invalidate_feed_cache(user_id);
    }
}

async fn get_api_draft(
    State(state): State<Arc<ConsoleState>>,
    Path(tok): Path<String>,
    Session(session): Session,
) -> ApiResult {
    state
        .plugins
        .as_ref()
        .ok_or_else(plugins_disabled_response)?;
    match myctx_plugin_host::PluginDraft::consume(&state.connections, session.user_id, &tok).await?
    {
        Some(draft) => Ok(api_json(
            StatusCode::OK,
            &DraftEnvelope {
                draft: plugin_draft_view(draft),
            },
        )),
        None => Err(api_error(
            StatusCode::NOT_FOUND,
            "Setup link expired, already used, or belongs to a different account.",
        )
        .into()),
    }
}

pub async fn load_plugin_views(
    state: &ConsoleState,
    sync: &PluginSyncEngine,
    session: &WebSessionUser,
) -> Result<Vec<PluginView>, Response> {
    let records = list_user_plugins(&state.connections, &session.caller())
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user plugins");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your plugins from the database.",
            )
        })?;

    records
        .iter()
        .map(|src| plugin_view(src, plugin_username(sync, src)))
        .collect::<Result<_, _>>()
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed reading the settings of a plugin");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your plugins from the database.",
            )
        })
}

async fn get_api_plugins(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;

    let plugins = load_plugin_views(&state, sync, &session).await?;
    Ok(api_json(StatusCode::OK, &PluginsListEnvelope { plugins }))
}

async fn post_api_create_plugin(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<PluginPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;

    let parsed = parse_plugin_payload(
        &state.connections,
        &payload,
        &state.options.plugin_defaults,
        true,
        SyncMode::Manual,
    )?;

    let auth = web_session_auth_user(&session);
    let (created, username_for_view) = sync.create_plugin(&auth, parsed, ui_audit(&auth)).await?;
    let view = plugin_view(&created, username_for_view)?;
    Ok(api_json(
        StatusCode::CREATED,
        &PluginEnvelope { plugin: view },
    ))
}

async fn put_api_update_plugin(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<PluginPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;
    let plugin_id = parse_uuid(&raw_id, "plugin")?;

    let preserve_existing_sync_mode = payload.sync_mode.is_none();
    let parsed = parse_plugin_payload(
        &state.connections,
        &payload,
        &state.options.plugin_defaults,
        false,
        SyncMode::Manual,
    )?;

    let auth = web_session_auth_user(&session);
    let (updated, final_username) = sync
        .update_plugin(
            &auth,
            plugin_id,
            parsed,
            preserve_existing_sync_mode,
            ui_audit(&auth),
        )
        .await?;
    let view = plugin_view(&updated, final_username)?;
    Ok(api_json(StatusCode::OK, &PluginEnvelope { plugin: view }))
}

async fn post_api_toggle_plugin(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let plugin_id = parse_uuid(&raw_id, "plugin")?;

    let auth = web_session_auth_user(&session);
    let audit_meta = ui_audit(&auth);

    let Some(enabled) = toggle_plugin_enabled_with_audit(
        &state.connections,
        &session.caller().with_reason("Toggle plugin"),
        PluginOwner::from(&auth),
        plugin_id,
        audit_meta,
    )
    .await?
    else {
        return Err(plugin_not_found());
    };
    sync.invalidate_feed_cache(session.user_id);
    if enabled {
        sync.wake_scheduler();
    }
    Ok(api_json(StatusCode::OK, &PluginToggleResponse { enabled }))
}

async fn post_api_test_plugin(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let plugin_id = parse_uuid(&raw_id, "plugin")?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .test_plugin(&auth, plugin_id, ui_audit(&auth))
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

async fn post_api_sync_plugin(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let plugin_id = parse_uuid(&raw_id, "plugin")?;

    let src = get_user_plugin(&state.connections, &session.caller(), plugin_id)
        .await?
        .ok_or_else(plugin_not_found)?;
    if src.settings.sync_mode == SyncMode::Manual {
        return Err(bad_request(format!(
            "{:?} does not sync by itself. Turn on automatic sync first, or import single items.",
            src.name
        )));
    }

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .sync_plugin_record_with_audit(&src, ui_sync_audit(&auth))
        .await
        .map_err(|err| {
            api_error(
                StatusCode::BAD_GATEWAY,
                format!("Sync failed for {:?}: {err}", src.name),
            )
        })?;
    sync.invalidate_feed_cache(session.user_id);
    let refreshed = get_user_plugin(&state.connections, &session.caller(), plugin_id)
        .await
        .ok()
        .flatten()
        .unwrap_or(src);
    let username = plugin_username(sync, &refreshed);
    let view = plugin_view(&refreshed, username)?;
    Ok(api_json(
        StatusCode::OK,
        &SyncResponse {
            outcome: sync_outcome_view(&outcome),
            plugin: view,
        },
    ))
}

fn password_list_view(saved: &SavedPasswordList) -> PasswordListView {
    PasswordListView {
        items: saved.list.items.len(),
        unreadable: saved.list.unreadable,
        read_at: saved.read_at,
    }
}

async fn get_api_passwords(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let auth = web_session_auth_user(&session);
    let saved = sync
        .password_list(&auth, parse_uuid(&raw_id, "plugin")?)
        .await?;
    Ok(api_json(
        StatusCode::OK,
        &PasswordListResponse {
            list: saved.as_ref().map(password_list_view),
        },
    ))
}

async fn post_api_request_passwords(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let auth = web_session_auth_user(&session);
    let request = sync
        .request_password_list(&auth, parse_uuid(&raw_id, "plugin")?)
        .await?;
    Ok(phone_asked(request))
}

fn phone_asked(request: PasswordRequest) -> Response {
    api_json(
        StatusCode::OK,
        &PasswordRequestView {
            words: request.words,
            ends_at: request.ends_at,
        },
    )
}

/// Only for a request that the person allowed and whose secret nobody got yet.
async fn post_api_ask_phone(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let id = parse_uuid(&raw_id, "request")?;
    let allowed = open_request(&state.changes, &session.caller(), id)
        .await?
        .filter(|request| request.allowed);
    let Some(AssistantAction::ShowPassword(asked)) = allowed.map(|request| request.action) else {
        return Err(api_error(StatusCode::NOT_FOUND, "Request not found.").into());
    };
    let auth = web_session_auth_user(&session);
    let request = sync.request_password(&auth, id, asked).await?;
    Ok(phone_asked(request))
}

async fn post_api_check_passwords(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let auth = web_session_auth_user(&session);
    let answer = sync
        .check_password_request(&auth, parse_uuid(&raw_id, "plugin")?, ui_audit(&auth))
        .await?;
    Ok(api_json(
        StatusCode::OK,
        &match answer {
            PasswordAnswer::Waiting => PasswordAnswerView::Waiting,
            PasswordAnswer::Updated(saved) => PasswordAnswerView::Updated {
                list: password_list_view(&saved),
            },
            PasswordAnswer::Denied => PasswordAnswerView::Denied,
            PasswordAnswer::Gone => PasswordAnswerView::Gone,
        },
    ))
}

async fn post_api_search_items(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ItemSearchPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let request = parse_item_search(parse_json(payload)?)?;
    let auth = web_session_auth_user(&session);
    let outcome = sync.fetch_plugins_feed(&auth, &request).await?;
    Ok(api_json(StatusCode::OK, &feed_view(outcome)))
}

async fn post_api_preview_item(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ItemPreviewPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;
    let auth = web_session_auth_user(&session);
    let outcome = sync
        .preview_item(&auth, &payload.item, preview_limit(payload.max_body_chars))
        .await?;
    Ok(api_json(StatusCode::OK, &preview_view(outcome)?))
}

async fn post_api_import_items(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ItemImportPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let request = parse_item_import(parse_json(payload)?)?;
    let auth = web_session_auth_user(&session);
    let outcome = sync
        .import_item(&auth, request, ui_sync_audit(&auth))
        .await?;
    Ok(api_json(StatusCode::OK, &imported_view(outcome)))
}

async fn post_api_dismiss_items(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ItemsPayload>, JsonRejection>,
) -> ApiResult {
    set_dismissed(&state, &session, payload, true).await
}

async fn post_api_undismiss_items(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ItemsPayload>, JsonRejection>,
) -> ApiResult {
    set_dismissed(&state, &session, payload, false).await
}

async fn set_dismissed(
    state: &ConsoleState,
    session: &WebSessionUser,
    payload: Result<Json<ItemsPayload>, JsonRejection>,
    dismiss: bool,
) -> ApiResult {
    let sync = require_sync(state)?;
    let items = parse_json(payload)?.items;
    let auth = web_session_auth_user(session);
    let import_statuses = sync
        .set_dismissed(&auth, &items, dismiss, ui_audit(&auth))
        .await?;
    Ok(api_json(
        StatusCode::OK,
        &ItemsStatusResponse { import_statuses },
    ))
}

async fn delete_api_plugin(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let plugin_id = parse_uuid(&raw_id, "plugin")?;

    let auth = web_session_auth_user(&session);
    let audit_meta = ui_audit(&auth);

    let deleted = delete_plugin_with_audit(
        &state.connections,
        &session.caller().with_reason("Delete plugin"),
        PluginOwner::from(&auth),
        plugin_id,
        audit_meta,
    )
    .await?;
    if !deleted {
        return Err(plugin_not_found());
    }
    invalidate_feed_cache(&state, session.user_id);
    Ok(api_json(StatusCode::OK, &DeletedResponse { deleted: true }))
}

pub(crate) fn web_session_auth_user(session: &WebSessionUser) -> AuthUser {
    AuthUser {
        caller: session
            .caller()
            .with_credential_id(Some(session.session_id.to_string())),
        db_role: session.db_role.clone(),
    }
}

#[cfg(test)]
mod tests;
