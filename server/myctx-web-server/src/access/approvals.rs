//! What assistants asked for and what a person allowed them.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use myctx_connector_host::sync::ITEM_CHANGED;
use myctx_console_api::access::{
    AgentApprovalsQuery, AnswerQuestionRequest, AnswerQuestionResponse, AskedPasswordView,
    EndedApprovalsResponse, RecordReadView,
};
use myctx_console_api::endpoints;
use myctx_database::ServiceError;
use myctx_database::access::approvals;
use myctx_database::access::assistant_action::{AskedSecret, AssistantAction};
use myctx_database::access::requests::asked_secret;
use myctx_database::changes;
use myctx_identity::WebSessionUser;
use myctx_types::{QuestionUuid, RecordUuid};

use crate::ConsoleState;
use crate::access::agents::parse_agent_id;
use crate::access::views::{
    approvals_view, open_question_view, question_view, read_view, record_agent_view, request_view,
};
use crate::connected_accounts::web_session_auth_user;
use crate::http::{
    ApiErr, ApiResult, ConsoleRouter, EndpointRouter as _, no_cache_json, parse_document_id,
    parse_json, parse_query, parse_uuid,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::LIST_QUESTIONS, get_open_questions)
        .on(endpoints::GET_QUESTION, get_question)
        .on(endpoints::ANSWER_QUESTION, post_answer)
        .on(endpoints::LIST_AGENT_APPROVALS, get_approvals)
        .on(endpoints::END_ALL_APPROVALS, end_all_approvals)
        .on(endpoints::END_APPROVAL, end_one_approval)
        .on(endpoints::END_DENIALS, let_ask_again)
        .on(endpoints::LIST_RECORD_AGENTS, get_record_agents)
        .on(endpoints::LIST_RECORD_READS, get_record_reads)
}

fn no_question() -> ApiErr {
    ApiErr::from(ServiceError::NotFound("Request not found.".into()))
}

async fn get_open_questions(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let questions: Vec<_> = approvals::open_questions(&state.database, &session.caller())
        .await?
        .into_iter()
        .map(open_question_view)
        .collect();
    Ok(no_cache_json(&questions))
}

async fn get_question(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id: QuestionUuid = parse_uuid(&raw_id, "request")?;
    let question = approvals::question(&state.database, &session.caller(), id).await?;
    if let Some(question) = question {
        return Ok(no_cache_json(&question_view(question)));
    }
    let caller = session.caller().with_reason("Looked at a request");
    let mut request = changes::open_request(&state.database, &caller, id)
        .await?
        .ok_or_else(no_question)?;
    let password = match &request.action {
        AssistantAction::ShowPassword(asked) => {
            let password = asked_password(&state, &session, asked).await?;
            if password.is_none() {
                request.change = None;
                request.problem = Some("The item changed since the assistant asked, the list of your password manager does not have it any more, or Bitwarden asks for your master password before it shows it. The assistant has to ask again. If you deny this, it cannot ask about this item for a day.".into());
            }
            password
        }
        _ => None,
    };
    Ok(no_cache_json(&request_view(request, password)?))
}

/// What the saved list says about the secret, if an assistant can still get it.
async fn asked_password(
    state: &ConsoleState,
    session: &WebSessionUser,
    asked: &AskedSecret,
) -> Result<Option<AskedPasswordView>, ApiErr> {
    let Some(connected_accounts) = &state.connected_accounts else {
        return Ok(None);
    };
    let auth = web_session_auth_user(session);
    let listed = connected_accounts.sync.asked_secret(&auth, asked).await?;
    Ok(listed.map(|found| AskedPasswordView {
        connected_account: found.connected_account_name.into_inner(),
        item: found.item.name,
        username: found.item.username,
        key: asked.key.clone(),
        label: found.label,
    }))
}

async fn post_answer(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<AnswerQuestionRequest>, JsonRejection>,
) -> ApiResult {
    let id: QuestionUuid = parse_uuid(&raw_id, "request")?;
    let AnswerQuestionRequest { allow, seen } = parse_json(payload)?;
    let allow = allow
        .into_iter()
        .map(|record| (record.id, record.level, record.time))
        .collect();
    let caller = session.caller().with_reason("Answered an assistant");
    if let Some(allowed) = approvals::answer_question(&state.database, &caller, id, allow).await? {
        return Ok(no_cache_json(&AnswerQuestionResponse { allowed }));
    }
    // PostgreSQL cannot read the list, so it cannot check this.
    if seen.is_some()
        && let Some(asked) = asked_secret(&state.database, &caller, id).await?
        && asked_password(&state, &session, &asked).await?.is_none()
    {
        return Err(ServiceError::Conflict(ITEM_CHANGED.into()).into());
    }
    if !changes::answer_request(&state.database, &caller, id, seen).await? {
        return Err(no_question());
    }
    let allowed = Vec::new();
    Ok(no_cache_json(&AnswerQuestionResponse { allowed }))
}

async fn get_approvals(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    query: Result<Query<AgentApprovalsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let limit = parse_query(query)?.limit;
    let found = approvals::approvals(&state.database, &session.caller(), &agent, limit).await?;
    Ok(no_cache_json(&approvals_view(found)))
}

async fn end_all_approvals(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
) -> ApiResult {
    end_approvals(&state, &session, agent, None).await
}

async fn end_one_approval(
    State(state): State<Arc<ConsoleState>>,
    Path((agent, record)): Path<(String, String)>,
    Session(session): Session,
) -> ApiResult {
    let record = parse_document_id(&record)?;
    end_approvals(&state, &session, agent, Some(record)).await
}

async fn end_approvals(
    state: &ConsoleState,
    session: &WebSessionUser,
    agent: String,
    record: Option<RecordUuid>,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let caller = session.caller().with_reason("Changed approvals");
    let ended = approvals::end_approvals(&state.database, &caller, agent, record).await?;
    Ok(no_cache_json(&EndedApprovalsResponse {
        ended: i64::from(ended),
    }))
}

async fn let_ask_again(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let caller = session.caller().with_reason("Let an assistant ask again");
    let ended = approvals::end_denials(&state.database, &caller, agent).await?;
    Ok(no_cache_json(&EndedApprovalsResponse {
        ended: i64::from(ended),
    }))
}

async fn get_record_agents(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let agents: Vec<_> = approvals::record_agents(&state.database, &session.caller(), id)
        .await?
        .ok_or_else(|| ServiceError::NotFound("Document not found.".into()))?
        .into_iter()
        .map(record_agent_view)
        .collect();
    Ok(no_cache_json(&agents))
}

/// Who opened a sensitive record. Only its owners get entries.
async fn get_record_reads(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let reads: Vec<RecordReadView> =
        approvals::record_reads(&state.database, &session.caller(), id)
            .await?
            .into_iter()
            .map(read_view)
            .collect();
    Ok(no_cache_json(&reads))
}
