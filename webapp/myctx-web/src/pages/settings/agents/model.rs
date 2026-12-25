use std::collections::HashSet;

use myctx_types::{AgentId, CircleName};
use myctx_ui::ConfirmDialogSpec;
use myctx_wire::agents::{AgentDocumentView, AgentDocumentsPage, AgentView, SecretApprovalView};
use uuid::Uuid;

use super::super::approvals::{format_client_id_display, group_approvals_by_agent};

pub(super) const AGENTS_PER_PAGE: u32 = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingForget {
    pub(super) spec: ConfirmDialogSpec,
    pub(super) agent_id: AgentId,
    pub(super) label: String,
}

/// Immutable snapshot captured when entering edit mode so directory refreshes cannot silently
/// bind an older draft to a newer server revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AgentEditSnapshot {
    pub(super) agent_id: AgentId,
    pub(super) revision: i64,
    pub(super) initial_selected_only: bool,
    pub(super) initial_files: bool,
    pub(super) initial_documents: Vec<Uuid>,
    pub(super) initial_circles: Vec<CircleName>,
}

pub(super) fn is_edit_draft_dirty(
    snapshot: &AgentEditSnapshot,
    selected_only: bool,
    files: bool,
    documents: &[Uuid],
    circles: &[CircleName],
) -> bool {
    if selected_only != snapshot.initial_selected_only || files != snapshot.initial_files {
        return true;
    }
    let docs_changed = documents.len() != snapshot.initial_documents.len()
        || documents
            .iter()
            .any(|d| !snapshot.initial_documents.contains(d));
    if docs_changed {
        return true;
    }
    circles.len() != snapshot.initial_circles.len()
        || circles
            .iter()
            .any(|c| !snapshot.initial_circles.contains(c))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DirectoryEntry {
    pub(super) id: AgentId,
    pub(super) name: String,
    pub(super) agent: Option<AgentView>,
}

pub(super) fn toggle_item<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if let Some(pos) = list.iter().position(|x| x == &item) {
        list.remove(pos);
    } else {
        list.push(item);
    }
}

pub(super) fn is_agent_connected_from_exp_ms(
    token_expiries_ms: impl IntoIterator<Item = f64>,
    now_ms: f64,
) -> bool {
    now_ms.is_finite()
        && token_expiries_ms
            .into_iter()
            .any(|until_ms| until_ms.is_finite() && until_ms > now_ms)
}

pub(super) fn is_agent_connected(agent: &AgentView, now_ms: f64) -> bool {
    is_agent_connected_from_exp_ms(
        agent.tokens.iter().map(|t| js_sys::Date::parse(&t.until)),
        now_ms,
    )
}

pub(super) fn active_agent_scopes_from_exp_ms<'a>(
    tokens: impl IntoIterator<Item = (f64, &'a [String])>,
    now_ms: f64,
) -> HashSet<String> {
    if !now_ms.is_finite() {
        return HashSet::new();
    }
    tokens
        .into_iter()
        .filter(|(until_ms, _)| until_ms.is_finite() && *until_ms > now_ms)
        .flat_map(|(_, scopes)| scopes.iter().cloned())
        .collect()
}

pub(super) fn active_agent_scopes(agent: &AgentView, now_ms: f64) -> HashSet<String> {
    active_agent_scopes_from_exp_ms(
        agent
            .tokens
            .iter()
            .map(|t| (js_sys::Date::parse(&t.until), t.scopes.as_slice())),
        now_ms,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum EditSaveError {
    #[error("Not currently editing agent access.")]
    NotEditing,
    #[error("Agent is no longer available. Refresh and try again.")]
    Unavailable,
    #[error("Access changed in another session. Refresh and review before saving.")]
    Stale,
    #[error("Document list failed to load. Retry before saving.")]
    BrowseFailed,
    #[error("Wait for the document list to finish loading before saving.")]
    Loading,
}

/// Validate that an edit snapshot may be saved against the current agent and loaded browse page.
/// Fails closed if the agent changed revision, disappeared, or the browse page is missing/stale.
pub(super) fn validate_edit_save(
    snapshot: Option<&AgentEditSnapshot>,
    current_agent: Option<&AgentView>,
    page: Option<&AgentDocumentsPage>,
    has_browse_error: bool,
) -> Result<(AgentId, i64), EditSaveError> {
    let Some(snap) = snapshot else {
        return Err(EditSaveError::NotEditing);
    };
    let Some(agent) = current_agent else {
        return Err(EditSaveError::Unavailable);
    };
    if agent.id != snap.agent_id || agent.revision != snap.revision {
        return Err(EditSaveError::Stale);
    }
    if has_browse_error {
        return Err(EditSaveError::BrowseFailed);
    }
    let Some(loaded_page) = page else {
        return Err(EditSaveError::Loading);
    };
    if loaded_page.revision != snap.revision {
        return Err(EditSaveError::Stale);
    }
    Ok((snap.agent_id.clone(), snap.revision))
}

/// Compute draft-aware inclusion labels during edit mode (circle memberships + independent direct
/// selection), keeping direct selection distinct from circle membership.
pub(super) fn format_edit_inclusion(
    doc_id: Uuid,
    doc_circles: &[CircleName],
    selected_docs: &[Uuid],
    selected_circles: &[CircleName],
) -> String {
    let mut parts: Vec<String> = doc_circles
        .iter()
        .filter(|c| selected_circles.contains(c))
        .map(|c| c.as_str().to_string())
        .collect();
    if selected_docs.contains(&doc_id) {
        parts.push("Direct".to_string());
    }
    if parts.is_empty() {
        "Excluded".to_string()
    } else {
        parts.join(", ")
    }
}

pub(super) fn display_agent_name(agent: &AgentView) -> String {
    let trimmed = agent.name.trim();
    if trimmed == agent.client.trim() {
        format_client_id_display(trimmed)
    } else {
        agent.name.clone()
    }
}

pub(super) fn merge_directory_entries(
    agents: &[AgentView],
    live_approvals: &[SecretApprovalView],
) -> Vec<DirectoryEntry> {
    let existing: HashSet<&AgentId> = agents.iter().map(|a| &a.id).collect();
    let mut list: Vec<DirectoryEntry> = agents
        .iter()
        .map(|a| DirectoryEntry {
            id: a.id.clone(),
            name: display_agent_name(a),
            agent: Some(a.clone()),
        })
        .collect();
    group_approvals_by_agent(live_approvals)
        .into_iter()
        .for_each(|group| {
            if !existing.contains(&group.id) {
                list.push(DirectoryEntry {
                    id: group.id,
                    name: group.label,
                    agent: None,
                });
            }
        });
    list
}

pub(super) fn format_document_access(
    agent: &AgentView,
    active_scopes: &HashSet<String>,
    row: &AgentDocumentView,
    secrets_enabled: bool,
    has_approved_secret: bool,
    connected: bool,
) -> String {
    if !connected {
        return "Disconnected".to_string();
    }
    let empty_selection = agent.selected && agent.documents.is_empty() && agent.circles.is_empty();
    if empty_selection {
        return "No access".to_string();
    }
    let notes = active_scopes.contains("context:read");
    let downloads = active_scopes.contains("vault:read");
    let secrets = secrets_enabled && (notes || downloads);

    let mut labels: Vec<&'static str> = Vec::new();
    let can_write = row.role != "read";
    if notes {
        labels.push(if can_write && active_scopes.contains("context:write") {
            "Edit"
        } else {
            "Read"
        });
    }
    if downloads && !row.archived && can_write && active_scopes.contains("vault:write") {
        labels.push("Upload");
    }
    if active_scopes.contains("sharing:write") && row.role == "owner" {
        labels.push("Share");
    }
    if secrets && !row.archived && row.has_secret {
        labels.push(if has_approved_secret {
            "Approved secrets"
        } else {
            "Ask first"
        });
    }
    if !labels.is_empty() {
        labels.join(" / ")
    } else if downloads && !row.archived && !row.files.is_empty() {
        "Files only".to_string()
    } else {
        "No access".to_string()
    }
}

pub(super) fn format_agent_locale_date(raw: &str) -> String {
    let ms = js_sys::Date::parse(raw);
    if !ms.is_finite() {
        return "-".to_string();
    }
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms));
    date.to_locale_string("default", &js_sys::Object::new())
        .as_string()
        .unwrap_or_else(|| raw.to_string())
}
