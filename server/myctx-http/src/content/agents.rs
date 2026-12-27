use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use myctx_store::agents::{self, AgentDocumentsFilter, AgentLimits};
use myctx_store::approvals;
use myctx_types::AgentId;
use myctx_wire::OkResponse;
use myctx_wire::agents::{AgentDocumentsQuery, AgentLimitsRequest, NewAgentDefaults};

use super::dto::{AgentNameRequest, agent_documents_view, agent_view, inactive_agent_view};
use crate::ConsoleState;
use crate::http::{ApiErr, ApiResult, ConsoleRouter, bad_request, no_cache_json, parse_json};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/secret-agents/{agent}/name", put(put_agent_name))
        .route("/api/secret-agents/inactive", get(get_inactive_agents))
        .route("/api/secret-agents/{agent}/forget", post(forget_agent))
        .route("/api/agents/{agent}/name", put(put_agent_name))
        .route("/api/agents", get(get_agents))
        .route(
            "/api/agent-defaults",
            get(get_agent_defaults).put(put_agent_defaults),
        )
        .route(
            "/api/agents/{agent}",
            get(get_agent_documents).put(put_agent_access),
        )
}

async fn get_agents(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let ctx = state.read_tx(session.user_id);
    let agents: Vec<_> = agents::directory(&state.pools, &ctx)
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
    let ctx = state.read_tx(session.user_id);
    let limited = agents::new_agents_limited(&state.pools, &ctx).await?;
    Ok(no_cache_json(&NewAgentDefaults { limited }))
}

async fn put_agent_defaults(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<NewAgentDefaults>, JsonRejection>,
) -> ApiResult {
    let limited = parse_json(payload)?.limited;
    let ctx = state.write_tx(session.user_id, "Update access for new agents".into());
    agents::limit_new_agents(&state.pools, &ctx, limited).await?;
    Ok(no_cache_json(&NewAgentDefaults { limited }))
}

fn parse_agent_id(raw: String) -> Result<AgentId, ApiErr> {
    let Ok(id) = AgentId::try_new(raw) else {
        return Err(bad_request("Unknown agent."));
    };
    Ok(id)
}

async fn get_agent_documents(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Query(page): Query<AgentDocumentsQuery>,
    Session(session): Session,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let ctx = state.read_tx(session.user_id);
    let filter = AgentDocumentsFilter {
        q: page.q,
        offset: page.offset,
        edit: page.edit,
    };
    let page = agents::documents(&state.pools, &ctx, agent, filter).await?;
    Ok(no_cache_json(&agent_documents_view(page)))
}

async fn put_agent_access(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
    payload: Result<Json<AgentLimitsRequest>, JsonRejection>,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let req = parse_json(payload)?;
    let ctx = state.write_tx(session.user_id, "Update agent access".into());
    let limits = AgentLimits {
        revision: req.revision,
        selected: req.selected,
        files: req.files,
        documents: req.documents,
        circles: req.circles,
    };
    agents::save(&state.pools, &ctx, agent, limits).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn get_inactive_agents(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let tx = state.read_tx(session.user_id);
    let agents: Vec<_> = approvals::inactive_agents(&state.pools, &tx)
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
    let tx = state.write_tx(session.user_id, "Forget inactive agent".into());
    approvals::forget_agent(&state.pools, &tx, agent).await?;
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
    let tx = state.write_tx(session.user_id, "Rename agent".into());
    approvals::name_agent(&state.pools, &tx, agent, payload.name).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

#[cfg(test)]
mod tests;
