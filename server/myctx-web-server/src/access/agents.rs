use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use myctx_access::agents;
use myctx_access::agents::{AgentLimits, AgentRecordsFilter};
use myctx_access::approvals;
use myctx_console_api::access::{
    AgentLimitsRequest, AgentNameRequest, AgentRecordsQuery, NewAgentDefaults,
};
use myctx_console_api::{OkResponse, endpoints};
use myctx_types::AgentId;

use super::views::{agent_records_view, agent_view, inactive_agent_view};
use crate::ConsoleState;
use crate::http::EndpointRouter as _;
use crate::http::{ApiErr, ApiResult, ConsoleRouter, bad_request, no_cache_json, parse_json};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::LIST_INACTIVE_AGENTS, get_inactive_agents)
        .on(endpoints::FORGET_AGENT, forget_agent)
        .on(endpoints::RENAME_AGENT, put_agent_name)
        .on(endpoints::LIST_AGENTS, get_agents)
        .on(endpoints::GET_AGENT_DEFAULTS, get_agent_defaults)
        .on(endpoints::SET_AGENT_DEFAULTS, put_agent_defaults)
        .on(endpoints::LIST_AGENT_RECORDS, get_agent_records)
        .on(endpoints::LIMIT_AGENT, put_agent_access)
}

async fn get_agents(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let caller = session.caller();
    let agents: Vec<_> = agents::directory(&state.access, &caller)
        .await?
        .into_iter()
        .map(agent_view)
        .collect();
    Ok(no_cache_json(&agents))
}

async fn get_agent_defaults(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let caller = session.caller();
    let limited = agents::new_agents_limited(&state.access, &caller).await?;
    Ok(no_cache_json(&NewAgentDefaults { limited }))
}

async fn put_agent_defaults(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<NewAgentDefaults>, JsonRejection>,
) -> ApiResult {
    let limited = parse_json(payload)?.limited;
    let caller = session.caller().with_reason("Update access for new agents");
    agents::limit_new_agents(&state.access, &caller, limited).await?;
    Ok(no_cache_json(&NewAgentDefaults { limited }))
}

pub(super) fn parse_agent_id(raw: String) -> Result<AgentId, ApiErr> {
    let Ok(id) = AgentId::try_new(raw) else {
        return Err(bad_request("Unknown agent."));
    };
    Ok(id)
}

async fn get_agent_records(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Query(page): Query<AgentRecordsQuery>,
    Session(session): Session,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let caller = session.caller();
    let filter = AgentRecordsFilter {
        q: page.q,
        offset: page.offset,
        edit: page.edit,
    };
    let page = agents::records(&state.access, &caller, agent, filter).await?;
    Ok(no_cache_json(&agent_records_view(page)))
}

async fn put_agent_access(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
    payload: Result<Json<AgentLimitsRequest>, JsonRejection>,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let req = parse_json(payload)?;
    let caller = session.caller().with_reason("Update agent access");
    let limits = AgentLimits {
        revision: req.revision,
        selected: req.selected,
        level: req.level,
        records: req.records,
        circles: req.circles,
        use_connected_accounts: req.use_connected_accounts,
        use_passwords: req.use_passwords,
    };
    agents::save(&state.access, &caller, agent, limits).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn get_inactive_agents(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let caller = session.caller();
    let agents: Vec<_> = approvals::inactive_agents(&state.access, &caller)
        .await?
        .into_iter()
        .map(inactive_agent_view)
        .collect();
    Ok(no_cache_json(&agents))
}

async fn forget_agent(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let caller = session.caller().with_reason("Forget inactive agent");
    approvals::forget_agent(&state.access, &caller, agent).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn put_agent_name(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
    payload: Result<Json<AgentNameRequest>, JsonRejection>,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let payload = parse_json(payload)?;
    let caller = session.caller().with_reason("Rename agent");
    approvals::name_agent(&state.access, &caller, agent, payload.name).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

#[cfg(test)]
mod tests;
