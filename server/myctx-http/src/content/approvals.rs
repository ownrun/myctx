//! What assistants asked for and what a person allowed them.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use myctx_oauth::WebSessionUser;
use myctx_store::approvals::{self, Decided};
use myctx_store::requests;
use myctx_types::{QuestionUuid, RecordUuid};
use myctx_wire::agents::{
    AgentApprovalsQuery, AnswerQuestionRequest, AnswerQuestionResponse, EndedApprovalsResponse,
};
use myctx_wire::endpoints;

use super::agents::parse_agent_id;
use super::dto::{
    approvals_view, open_question_view, question_view, record_agent_view, request_view,
};
use crate::ConsoleState;
use crate::http::EndpointRouter as _;
use crate::http::{
    ApiErr, ApiResult, ConsoleRouter, api_error, no_cache_json, parse_document_id, parse_json,
    parse_query, parse_uuid,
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
        .on(endpoints::END_DENIAL, let_ask_again)
        .on(endpoints::LIST_RECORD_AGENTS, get_record_agents)
}

fn no_question() -> ApiErr {
    ApiErr::from(api_error(StatusCode::NOT_FOUND, "Request not found."))
}

async fn get_open_questions(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let questions: Vec<_> = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(approvals::open_questions(tx))
        })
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
    let question = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(approvals::question(tx, id))
        })
        .await?;
    if let Some(question) = question {
        return Ok(no_cache_json(&question_view(question)));
    }
    let ctx = state.write_tx(session.user_id, "Looked at a request".into());
    let request = requests::open_request(&state.pools, &ctx, id)
        .await?
        .ok_or_else(no_question)?;
    Ok(no_cache_json(&request_view(request)?))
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
    let ctx = state.write_tx(session.user_id, "Answered an assistant".into());
    if let Some(allowed) = approvals::answer_question(&state.pools, &ctx, id, allow).await? {
        return Ok(no_cache_json(&AnswerQuestionResponse { allowed }));
    }
    if !requests::answer_request(&state.pools, &ctx, id, seen).await? {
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
    let found = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(async move { approvals::approvals(tx, &agent, limit).await })
        })
        .await?;
    Ok(no_cache_json(&approvals_view(found)))
}

async fn end_all_approvals(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
) -> ApiResult {
    end_decisions(&state, &session, agent, Decided::Approvals, None).await
}

async fn end_one_approval(
    State(state): State<Arc<ConsoleState>>,
    Path((agent, record)): Path<(String, String)>,
    Session(session): Session,
) -> ApiResult {
    let record = parse_document_id(&record)?;
    end_decisions(&state, &session, agent, Decided::Approvals, Some(record)).await
}

async fn let_ask_again(
    State(state): State<Arc<ConsoleState>>,
    Path((agent, record)): Path<(String, String)>,
    Session(session): Session,
) -> ApiResult {
    let record = parse_document_id(&record)?;
    end_decisions(&state, &session, agent, Decided::Denials, Some(record)).await
}

async fn end_decisions(
    state: &ConsoleState,
    session: &WebSessionUser,
    agent: String,
    decided: Decided,
    record: Option<RecordUuid>,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let ctx = state.write_tx(session.user_id, "Changed approvals".into());
    let ended = approvals::end_decisions(&state.pools, &ctx, agent, decided, record).await?;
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
    let agents: Vec<_> = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(approvals::record_agents(tx, id))
        })
        .await?
        .ok_or_else(|| ApiErr::from(api_error(StatusCode::NOT_FOUND, "Document not found.")))?
        .into_iter()
        .map(record_agent_view)
        .collect();
    Ok(no_cache_json(&agents))
}
