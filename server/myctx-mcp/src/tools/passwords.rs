//! `search_passwords`: what the person has in their password managers, without any secret.
use myctx_access::Switch;
use myctx_caller::{AuthUser, ServiceError};
use myctx_types::{AuthScope, MAX_QUERY_CHARS};
use rmcp::model::CallToolResult;

use super::plugins::may_use;
use super::{ToolDeps, json_success, reject_if};
use crate::schema::passwords::{
    PasswordHit, PasswordListStatus, SearchPasswordsInput, SearchPasswordsOutput, SecretHit,
};

const MAX_HITS: usize = 30;

pub async fn search_passwords(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchPasswordsInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = may_use(Switch::Passwords, deps, auth, &[AuthScope::ContextRead]).await?;
    reject_if(
        input.query.trim().is_empty() || input.query.chars().count() > MAX_QUERY_CHARS,
        format!("`query` must have between 1 and {MAX_QUERY_CHARS} characters."),
    )?;
    let found = enabled.sync.search_passwords(auth, &input.query).await?;
    json_success(&SearchPasswordsOutput {
        found: found.items.len(),
        items: found
            .items
            .into_iter()
            .take(MAX_HITS)
            .map(|(plugin_id, item)| PasswordHit {
                plugin_id,
                item_id: item.id,
                kind: item.kind,
                name: item.name,
                username: item.username,
                websites: item.websites,
                folder: item.folder,
                collections: item.collections,
                secrets: item
                    .secrets
                    .into_iter()
                    .map(|secret| SecretHit {
                        key: secret.key,
                        label: secret.label,
                    })
                    .collect(),
            })
            .collect(),
        lists: found
            .lists
            .into_iter()
            .map(|list| PasswordListStatus {
                plugin_id: list.plugin_id,
                plugin_name: list.plugin_name,
                read_at: list.read_at,
            })
            .collect(),
        update_page: format!("{}/?tab=plugins", deps.options.public_base_url),
    })
}
