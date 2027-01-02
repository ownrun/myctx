mod input;
mod views;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use myctx_connector_host::accounts::{
    ConnectedAccountRecord, get_user_connected_account, list_user_connected_accounts,
};
use myctx_connector_host::sync::{
    ChangedMail, ConnectedAccountSyncEngine, PasswordAnswer, PasswordRequest, SavedPasswordList,
    SyncAuditContext, SyncOutcome,
};
use myctx_connector_host::{ConnectedAccountError, Settings};
use myctx_console_api::DeletedResponse;
use myctx_console_api::access::{
    ApproveMailSendRequest, ApproveTrashRequest, MailSendResponse, MovedBackResponse,
};
use myctx_console_api::connected_accounts::{
    AccountAccessRequest, AccountAssistantView, AssistantAccountRequest, ConnectedAccountDraftView,
    ConnectedAccountEnvelope, ConnectedAccountToggleResponse, ConnectedAccountsListEnvelope,
    DraftEnvelope, ImapTestResponse, ItemImportPayload, ItemPreviewPayload, ItemSearchPayload,
    ItemsPayload, ItemsStatusResponse, PaperlessTestResponse, PasswordAnswerView,
    PasswordListResponse, PasswordListView, PasswordRequestView, SyncOutcomeView, SyncResponse,
};
pub use myctx_console_api::connected_accounts::{
    ConnectedAccountDefaultsView, ConnectedAccountView,
};
use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::endpoints;
use myctx_database::connected_accounts::assistants::{
    AssistantSettings, assistant_settings, set_account_access, set_assistant_account,
};
use myctx_database::connected_accounts::audit::{
    ConnectedAccountAuditActor, ConnectedAccountAuditMeta,
};
use myctx_database::connected_accounts::drafts::{ConnectedAccountDraft, DraftToken};
use myctx_database::connected_accounts::mail_changes::{
    explain_account_changes, explain_mail_changes,
};
use myctx_database::{AuthUser, ServiceError};
use myctx_identity::WebSessionUser;
use myctx_types::{
    ConnectedAccountUuid, ConnectorKind, ConnectorSettings, MailChangeState, UserId,
};
use serde::de::DeserializeOwned;

use crate::ConsoleState;
use crate::access::agents::parse_agent_id;
use crate::connected_accounts::input::{
    ConnectedAccountPayload, parse_connected_account_payload, parse_item_import, parse_item_search,
    preview_limit,
};
use crate::connected_accounts::views::{feed_view, imported_view, preview_view};
use crate::error::of_connected_account;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{ApiErr, ApiResult, api_error, api_json, no_cache_json, parse_json, parse_uuid};
use crate::session::Session;
use crate::session::web_session_auth_user;

/// Leave time for the route to return after the connected account answers.
const SEND_TIME: Duration = Duration::from_secs(90);
const MOVE_TIME: Duration = Duration::from_secs(90);

pub fn router(state: &Arc<ConsoleState>) -> ConsoleRouter {
    use axum::middleware;

    use crate::http::limited;
    use crate::session::protected;

    let slow = ConsoleRouter::new()
        .on(
            endpoints::SEARCH_CONNECTED_ACCOUNT_ITEMS,
            post_api_search_items,
        )
        .on(
            endpoints::TEST_CONNECTED_ACCOUNT,
            post_api_test_connected_account,
        )
        .on(
            endpoints::SYNC_CONNECTED_ACCOUNT,
            post_api_sync_connected_account,
        )
        .on(
            endpoints::PREVIEW_CONNECTED_ACCOUNT_ITEM,
            post_api_preview_item,
        )
        .on(
            endpoints::IMPORT_CONNECTED_ACCOUNT_ITEMS,
            post_api_import_items,
        )
        .on(endpoints::REQUEST_PASSWORD_LIST, post_api_request_passwords)
        .on(endpoints::CHECK_PASSWORD_REQUEST, post_api_check_passwords)
        .on(endpoints::ASK_PHONE_FOR_PASSWORD, post_api_ask_phone)
        // An item whose list did not know its import key is fetched.
        .on(
            endpoints::DISMISS_CONNECTED_ACCOUNT_ITEMS,
            post_api_dismiss_items,
        )
        .on(
            endpoints::UNDISMISS_CONNECTED_ACCOUNT_ITEMS,
            post_api_undismiss_items,
        )
        .on(endpoints::APPROVE_MAIL_SEND, post_api_approve_mail_send)
        .on(endpoints::APPROVE_MAIL_DELETE, post_api_approve_mail_delete)
        .on(endpoints::APPROVE_FILE_DELETE, post_api_approve_file_delete)
        .on(endpoints::MOVE_MAILS_BACK, post_api_move_back);
    let management = ConsoleRouter::new()
        .on(endpoints::TAKE_CONNECTED_ACCOUNT_DRAFT, get_api_draft)
        .on(
            endpoints::LIST_CONNECTED_ACCOUNTS,
            get_api_connected_accounts,
        )
        .on(
            endpoints::CREATE_CONNECTED_ACCOUNT,
            post_api_create_connected_account,
        )
        .on(
            endpoints::UPDATE_CONNECTED_ACCOUNT,
            put_api_update_connected_account,
        )
        .on(
            endpoints::DELETE_CONNECTED_ACCOUNT,
            delete_api_connected_account,
        )
        .on(
            endpoints::TOGGLE_CONNECTED_ACCOUNT,
            post_api_toggle_connected_account,
        )
        .on(endpoints::SET_ACCOUNT_ACCESS, put_api_account_access)
        .on(endpoints::EXPLAIN_MAIL_CHANGES, post_api_explain)
        .on(endpoints::EXPLAIN_ACCOUNT_CHANGES, post_api_explain_account)
        .on(endpoints::SET_ASSISTANT_ACCOUNT, put_api_assistant_account)
        .on(endpoints::GET_PASSWORD_LIST, get_api_passwords);
    let guard = |routes: ConsoleRouter| {
        if state.connected_accounts.is_some() {
            protected(routes, state).layer(DefaultBodyLimit::max(64 * 1024))
        } else {
            routes.route_layer(middleware::from_fn(
                |_: axum::extract::Request, _: middleware::Next| async {
                    connected_accounts_disabled()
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

fn connected_account_view(
    src: &ConnectedAccountRecord,
    username: Option<String>,
    assistants: &[AssistantSettings],
) -> Result<ConnectedAccountView, ServiceError> {
    Ok(ConnectedAccountView {
        id: src.id,
        name: src.name.as_str().to_string(),
        username: username.unwrap_or_default(),
        settings: match src.kind {
            ConnectorKind::Imap => ConnectorSettings::Imap(read_settings(&src.settings)?),
            ConnectorKind::Paperless => ConnectorSettings::Paperless(read_settings(&src.settings)?),
            ConnectorKind::Bitwarden => ConnectorSettings::Bitwarden(read_settings(&src.settings)?),
        },
        enabled: src.enabled,
        last_sync_at: src.last_sync_at,
        last_success_at: src.last_success_at,
        next_sync_at: src.next_sync_at,
        last_sync_count: src.last_sync_count,
        consecutive_errors: src.consecutive_errors,
        last_error: src.last_error.clone(),
        assistant_access: src.assistant_access,
        changes_explained: src.changes_explained,
        assistants: assistants
            .iter()
            .map(|assistant| AccountAssistantView {
                id: assistant.id.clone(),
                name: assistant.name.clone(),
                access: assistant.own.get(&src.id).copied(),
                selected: assistant.selected,
            })
            .collect(),
    })
}

fn read_settings<T: DeserializeOwned>(settings: &Settings) -> Result<T, ServiceError> {
    T::deserialize(&settings.saved).map_err(|err| ServiceError::Internal(err.into()))
}

fn connected_account_draft_view(draft: ConnectedAccountDraft) -> ConnectedAccountDraftView {
    ConnectedAccountDraftView {
        connected_account_id: draft.connected_account_id,
        kind: draft.kind,
        name: draft.name,
        base_url: draft.base_url,
        host: draft.host,
        username: draft.username,
        sync_mode: draft.sync_mode,
        enabled: draft.enabled,
    }
}

fn sync_outcome_view(o: &SyncOutcome) -> SyncOutcomeView {
    SyncOutcomeView {
        connected_account_name: o.connected_account_name.as_str().to_string(),
        owner_role: o.owner_role.clone(),
        fetched_messages: o.fetched_messages,
        imported_documents: o.imported_documents,
        attached_files: o.attached_files,
        skipped_filtered: o.skipped_filtered,
        skipped_oversized: o.skipped_oversized,
    }
}

fn connected_account_username(
    sync: &ConnectedAccountSyncEngine,
    src: &ConnectedAccountRecord,
) -> Option<String> {
    sync.connected_account_username(src)
        .unwrap_or_else(|error| {
            tracing::error!(connected_account_id = %src.id, error = %format!("{:#}", anyhow::Error::from(error)), "cannot read the username of a connected account");
            Some("(unable to decrypt username)".to_string())
        })
}

fn ui_sync_audit(auth: &AuthUser) -> SyncAuditContext<'_> {
    SyncAuditContext {
        actor: ConnectedAccountAuditActor::Ui,
        auth_key_id: None,
        session_jti: auth.caller.credential_id(),
    }
}

fn ui_audit(auth: &AuthUser) -> ConnectedAccountAuditMeta<'_> {
    ConnectedAccountAuditMeta {
        actor: ConnectedAccountAuditActor::Ui,
        auth_key_id: None,
        session_jti: auth.caller.credential_id(),
        enc_key_id: None,
    }
}

fn connected_accounts_disabled() -> ApiErr {
    ServiceError::NotFound("Connected accounts are not enabled on this server.".into()).into()
}

fn require_sync(state: &ConsoleState) -> Result<&Arc<ConnectedAccountSyncEngine>, ApiErr> {
    state
        .connected_accounts
        .as_ref()
        .map(|s| &s.sync)
        .ok_or_else(connected_accounts_disabled)
}

fn connected_account_not_found() -> ApiErr {
    ServiceError::NotFound("Connected account not found.".into()).into()
}

pub fn invalidate_feed_cache(state: &ConsoleState, user_id: UserId) {
    if let Some(services) = &state.connected_accounts {
        services.sync.invalidate_feed_cache(user_id);
    }
}

async fn get_api_draft(
    State(state): State<Arc<ConsoleState>>,
    Path(tok): Path<DraftToken>,
    Session(session): Session,
) -> ApiResult {
    state
        .connected_accounts
        .as_ref()
        .ok_or_else(connected_accounts_disabled)?;
    match ConnectedAccountDraft::consume(&state.database, &session.caller(), &tok).await? {
        Some(draft) => Ok(api_json(
            StatusCode::OK,
            &DraftEnvelope {
                draft: connected_account_draft_view(draft),
            },
        )),
        None => Err(ServiceError::NotFound(
            "Setup link expired, already used, or belongs to a different account.".into(),
        )
        .into()),
    }
}

pub async fn load_connected_account_views(
    state: &ConsoleState,
    sync: &ConnectedAccountSyncEngine,
    session: &WebSessionUser,
) -> Result<Vec<ConnectedAccountView>, Response> {
    let failed = |err: ConnectedAccountError| {
        tracing::error!(error = %err, db_role = %session.db_role, "failed listing user connected accounts");
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed loading your connected accounts from the database.",
        )
    };
    let caller = session.caller();
    let records = list_user_connected_accounts(&state.connections, &caller)
        .await
        .map_err(failed)?;
    let assistants = assistant_settings(&state.database, &caller)
        .await
        .map_err(|err| failed(err.into()))?;

    records
        .iter()
        .map(|src| connected_account_view(src, connected_account_username(sync, src), &assistants))
        .collect::<Result<_, _>>()
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed reading the settings of a connected account");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your connected accounts from the database.",
            )
        })
}

async fn get_api_connected_accounts(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;

    let connected_accounts = load_connected_account_views(&state, sync, &session).await?;
    Ok(api_json(
        StatusCode::OK,
        &ConnectedAccountsListEnvelope { connected_accounts },
    ))
}

async fn post_api_create_connected_account(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ConnectedAccountPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;

    let parsed = parse_connected_account_payload(
        &state.connections,
        payload,
        &state.options.connected_account_defaults,
        true,
    )?;

    let auth = web_session_auth_user(&session);
    let (created, username_for_view) = sync
        .create_connected_account(&auth, parsed, ui_audit(&auth))
        .await?;
    let assistants = assistant_settings(&state.database, &auth.caller).await?;
    let view = connected_account_view(&created, username_for_view, &assistants)?;
    Ok(api_json(
        StatusCode::CREATED,
        &ConnectedAccountEnvelope {
            connected_account: view,
        },
    ))
}

async fn put_api_update_connected_account(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<ConnectedAccountPayload>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let payload = parse_json(payload)?;
    let connected_account_id = parse_uuid(&raw_id, "connected account")?;

    let parsed = parse_connected_account_payload(
        &state.connections,
        payload,
        &state.options.connected_account_defaults,
        false,
    )?;

    let auth = web_session_auth_user(&session);
    let (updated, final_username) = sync
        .update_connected_account(&auth, connected_account_id, parsed, ui_audit(&auth))
        .await?;
    let assistants = assistant_settings(&state.database, &auth.caller).await?;
    let view = connected_account_view(&updated, final_username, &assistants)?;
    Ok(api_json(
        StatusCode::OK,
        &ConnectedAccountEnvelope {
            connected_account: view,
        },
    ))
}

async fn put_api_account_access(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<AccountAccessRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_uuid(&raw_id, "connected account")?;
    let access = parse_json(payload)?.access;
    let caller = session
        .caller()
        .with_reason("Change what assistants may do with a connected account");
    set_account_access(&state.database, &caller, id, access).await?;
    saved_account(&state, &session, id).await
}

async fn post_api_explain(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_uuid(&raw_id, "connected account")?;
    explain_mail_changes(&state.database, &session.caller(), id).await?;
    saved_account(&state, &session, id).await
}

async fn post_api_explain_account(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_uuid(&raw_id, "connected account")?;
    explain_account_changes(&state.database, &session.caller(), id).await?;
    saved_account(&state, &session, id).await
}

fn selected_items(
    payload: Result<Json<ApproveTrashRequest>, JsonRejection>,
) -> Result<ApproveTrashRequest, ApiErr> {
    let request = parse_json(payload)?;
    if request.selected.is_empty() {
        return Err(ServiceError::Invalid("Choose at least one item to move.".into()).into());
    }
    Ok(request)
}

async fn post_api_approve_mail_send(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<ApproveMailSendRequest>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let id = parse_uuid(&raw_id, "request")?;
    let ApproveMailSendRequest { seen } = parse_json(payload)?;
    let auth = web_session_auth_user(&session);
    let state = sync.approve_mail_send(&auth, id, seen, SEND_TIME).await?;
    Ok(no_cache_json(&MailSendResponse { state }))
}

async fn post_api_approve_mail_delete(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<ApproveTrashRequest>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let id = parse_uuid(&raw_id, "request")?;
    let ApproveTrashRequest { seen, selected } = selected_items(payload)?;
    let auth = web_session_auth_user(&session);
    sync.approve_mail_delete(&auth, id, seen, &selected, MOVE_TIME)
        .await?;
    Ok(no_cache_json(&EmptyJson {}))
}

async fn post_api_approve_file_delete(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<ApproveTrashRequest>, JsonRejection>,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let id = parse_uuid(&raw_id, "request")?;
    let ApproveTrashRequest { seen, selected } = selected_items(payload)?;
    let auth = web_session_auth_user(&session);
    sync.approve_file_delete(&auth, id, seen, &selected, MOVE_TIME)
        .await?;
    Ok(no_cache_json(&EmptyJson {}))
}

async fn post_api_move_back(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let call = parse_uuid(&raw_id, "action")?;
    let auth = web_session_auth_user(&session);
    let results = sync.move_back(&auth, call, MOVE_TIME).await?;
    let done = |one: &&ChangedMail| one.state == MailChangeState::Done;
    let moved = results.iter().filter(done).count();
    let errors: BTreeSet<_> = results
        .into_iter()
        .filter_map(|one| one.error.map(of_connected_account))
        .inspect(ServiceError::log_hidden_cause)
        .map(|error| error.public_message().into_owned())
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &MovedBackResponse {
            moved,
            errors: errors.into_iter().collect(),
        },
    ))
}

async fn put_api_assistant_account(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, assistant)): Path<(String, String)>,
    Session(session): Session,
    payload: Result<Json<AssistantAccountRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_uuid(&raw_id, "connected account")?;
    let assistant = parse_agent_id(assistant)?;
    let access = parse_json(payload)?.access;
    let caller = session
        .caller()
        .with_reason("Change what an assistant may do with a connected account");
    set_assistant_account(&state.database, &caller, assistant, id, access).await?;
    saved_account(&state, &session, id).await
}

/// What the page of the connected account shows after a change.
async fn saved_account(
    state: &ConsoleState,
    session: &WebSessionUser,
    id: ConnectedAccountUuid,
) -> ApiResult {
    let sync = require_sync(state)?;
    let caller = session.caller();
    let saved = get_user_connected_account(&state.connections, &caller, id)
        .await?
        .ok_or_else(connected_account_not_found)?;
    let assistants = assistant_settings(&state.database, &caller).await?;
    let username = connected_account_username(sync, &saved);
    Ok(api_json(
        StatusCode::OK,
        &ConnectedAccountEnvelope {
            connected_account: connected_account_view(&saved, username, &assistants)?,
        },
    ))
}

async fn post_api_toggle_connected_account(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let connected_account_id = parse_uuid(&raw_id, "connected account")?;

    let auth = web_session_auth_user(&session);
    let Some(enabled) = sync
        .toggle_connected_account(&auth, connected_account_id, ui_audit(&auth))
        .await?
    else {
        return Err(connected_account_not_found());
    };
    Ok(api_json(
        StatusCode::OK,
        &ConnectedAccountToggleResponse { enabled },
    ))
}

async fn post_api_test_connected_account(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let connected_account_id = parse_uuid(&raw_id, "connected account")?;

    let auth = web_session_auth_user(&session);
    let outcome = sync
        .test_connected_account(&auth, connected_account_id, ui_audit(&auth))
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

async fn post_api_sync_connected_account(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let connected_account_id = parse_uuid(&raw_id, "connected account")?;

    let src =
        get_user_connected_account(&state.connections, &session.caller(), connected_account_id)
            .await?
            .ok_or_else(connected_account_not_found)?;
    let auth = web_session_auth_user(&session);
    let assistants = assistant_settings(&state.database, &auth.caller).await?;
    let outcome = sync
        .sync_connected_account_record_with_audit(&auth, &src, ui_sync_audit(&auth))
        .await?;
    // The sync is done, so an error here must not look as if it failed.
    let refreshed =
        get_user_connected_account(&state.connections, &session.caller(), connected_account_id)
            .await
            .inspect_err(|error| {
                tracing::warn!(?error, "cannot show a connected account after its sync")
            })
            .ok()
            .flatten()
            .unwrap_or(src);
    let username = connected_account_username(sync, &refreshed);
    let view = connected_account_view(&refreshed, username, &assistants)?;
    Ok(api_json(
        StatusCode::OK,
        &SyncResponse {
            outcome: sync_outcome_view(&outcome),
            connected_account: view,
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
        .password_list(&auth, parse_uuid(&raw_id, "connected account")?)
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
        .request_password_list(&auth, parse_uuid(&raw_id, "connected account")?)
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

async fn post_api_ask_phone(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let sync = require_sync(&state)?;
    let id = parse_uuid(&raw_id, "request")?;
    let auth = web_session_auth_user(&session);
    let request = sync.request_password(&auth, id).await?;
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
        .check_password_request(
            &auth,
            parse_uuid(&raw_id, "connected account")?,
            ui_audit(&auth),
        )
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
    let outcome = sync.fetch_connected_accounts_feed(&auth, &request).await?;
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

async fn delete_api_connected_account(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let connected_account_id = parse_uuid(&raw_id, "connected account")?;

    let auth = web_session_auth_user(&session);
    let deleted = state
        .connections
        .delete_connected_account(
            state.connected_accounts.as_ref(),
            &auth,
            connected_account_id,
            ui_audit(&auth),
        )
        .await?;
    if !deleted {
        return Err(connected_account_not_found());
    }
    Ok(api_json(StatusCode::OK, &DeletedResponse { deleted: true }))
}

#[cfg(test)]
mod tests;
