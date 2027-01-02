//! What the assistants of a person changed.
use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use myctx_console_api::access::{ActionsQuery, ActionsResponse};
use myctx_console_api::endpoints;
use myctx_database::access::actions::{self, ActionsFilter};
use myctx_database::connected_accounts::file_changes::files_of_calls;
use myctx_database::connected_accounts::mail_changes::mails_of_calls;
use myctx_types::CallAction;

use crate::ConsoleState;
use crate::access::views::action_view;
use crate::http::{ApiResult, ConsoleRouter, EndpointRouter as _, no_cache_json, parse_query};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new().on(endpoints::LIST_ACTIONS, get_actions)
}

async fn get_actions(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<ActionsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let filter = ActionsFilter {
        assistant: query.assistant,
        access_only: query.access_only.unwrap_or(false),
        before: query.cursor,
    };
    let (found, more) = actions::list(&state.database, &session.caller(), filter).await?;
    let changed_mails: Vec<_> = found
        .iter()
        .filter(|one| {
            matches!(
                one.action,
                CallAction::ArchiveMail
                    | CallAction::UnarchiveMail
                    | CallAction::DraftMail
                    | CallAction::DeleteMail
                    | CallAction::SendMail
            )
        })
        .map(|one| one.id)
        .collect();
    let mut mails = mails_of_calls(&state.database, &session.caller(), &changed_mails).await?;
    let changed_files: Vec<_> = found
        .iter()
        .filter(|one| {
            matches!(
                one.action,
                CallAction::SaveConnectedFile | CallAction::DeleteConnectedFile
            )
        })
        .map(|one| one.id)
        .collect();
    let mut files = files_of_calls(&state.database, &session.caller(), &changed_files).await?;
    let actions: Vec<_> = found
        .into_iter()
        .map(|one| {
            let of_call = mails
                .extract_if(.., |mail| mail.call_id == one.id)
                .collect();
            let file_changes = files
                .extract_if(.., |file| file.call_id == one.id)
                .map(|file| file.state)
                .collect();
            action_view(one, of_call, file_changes)
        })
        .collect();
    let next_cursor = actions.last().filter(|_| more).map(|last| last.id);
    Ok(no_cache_json(&ActionsResponse {
        actions,
        next_cursor,
    }))
}
