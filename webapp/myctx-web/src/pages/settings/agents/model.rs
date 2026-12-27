use std::collections::HashSet;
use std::time::Duration;

use myctx_types::{AgentId, AuthScope, CircleName, RecordUuid};
use myctx_wire::agents::{AgentRecordView, AgentRecordsView, AgentView, RecordKind, RecordLevel};

use crate::ui::{ConfirmDialogSpec, record_level_label};

pub(super) const AGENTS_PER_PAGE: u32 = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingForget {
    pub(super) spec: ConfirmDialogSpec,
    pub(super) agent_id: AgentId,
    pub(super) label: String,
}

/// What the person can change in the limits of an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AgentLimits {
    pub(super) selected: bool,
    pub(super) documents: RecordLevel,
    pub(super) files: RecordLevel,
    pub(super) records: Vec<RecordUuid>,
    pub(super) circles: Vec<CircleName>,
}

impl AgentLimits {
    pub(super) fn of(agent: &AgentView) -> Self {
        Self {
            selected: agent.selected,
            documents: agent.documents,
            files: agent.files,
            records: agent.records.clone(),
            circles: agent.circles.clone(),
        }
    }

    /// Whether the other limits differ. The order of records and circles does not matter.
    pub(super) fn differs(&self, other: &Self) -> bool {
        (self.selected, self.documents, self.files)
            != (other.selected, other.documents, other.files)
            || !same_items(&self.records, &other.records)
            || !same_items(&self.circles, &other.circles)
    }
}

fn same_items<T: PartialEq>(a: &[T], b: &[T]) -> bool {
    a.len() == b.len() && a.iter().all(|item| b.contains(item))
}

/// Immutable snapshot captured when entering edit mode so directory refreshes cannot silently
/// bind an older draft to a newer server revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AgentEditSnapshot {
    pub(super) agent_id: AgentId,
    pub(super) revision: i64,
    pub(super) initial: AgentLimits,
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
        agent.tokens.iter().map(|t| t.until.as_millisecond() as f64),
        now_ms,
    )
}

pub(super) fn active_agent_scopes_from_exp_ms<'a>(
    tokens: impl IntoIterator<Item = (f64, &'a [AuthScope])>,
    now_ms: f64,
) -> HashSet<AuthScope> {
    if !now_ms.is_finite() {
        return HashSet::new();
    }
    tokens
        .into_iter()
        .filter(|(until_ms, _)| until_ms.is_finite() && *until_ms > now_ms)
        .flat_map(|(_, scopes)| scopes.iter().copied())
        .collect()
}

pub(super) fn active_agent_scopes(agent: &AgentView, now_ms: f64) -> HashSet<AuthScope> {
    active_agent_scopes_from_exp_ms(
        agent
            .tokens
            .iter()
            .map(|t| (t.until.as_millisecond() as f64, t.scopes.as_slice())),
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
    page: Option<&AgentRecordsView>,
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
    doc_id: RecordUuid,
    doc_circles: &[CircleName],
    selected_docs: &[RecordUuid],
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

fn is_http_url(value: &str) -> bool {
    ["http://", "https://"].iter().any(|scheme| {
        value
            .get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    })
}

pub(super) fn format_client_id_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_http_url(trimmed)
        && let Ok(parsed) = url::Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
        && !host.is_empty()
    {
        let display_host = if host
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("www."))
            && host.len() > 4
        {
            &host[4..]
        } else {
            host
        };
        return display_host.to_string();
    }
    raw.to_string()
}

pub(super) fn next_deadline_delay(
    deadlines_ms: impl IntoIterator<Item = f64>,
    now_ms: f64,
    max_interval: Duration,
) -> Option<Duration> {
    let mut soonest: Option<f64> = None;
    deadlines_ms.into_iter().for_each(|target| {
        if target.is_finite() && target > now_ms {
            let delta = target - now_ms;
            soonest = Some(match soonest {
                Some(prev) => prev.min(delta),
                None => delta,
            });
        }
    });
    let delta = soonest?;
    let max_ms = max_interval.as_millis().min(u128::from(u32::MAX)) as f64;
    // Add 50ms cushion so `Date::now()` is strictly past the deadline when the timer fires.
    let target_delay = (delta.ceil() + 50.0).clamp(50.0, max_ms.max(50.0));
    Some(Duration::from_millis(target_delay as u64))
}

/// What the scopes of an agent leave of a level, or nothing without a scope to read documents or
/// files. Without the one for files it can still find them.
pub(super) fn allowed_level(
    kind: RecordKind,
    level: RecordLevel,
    scopes: &HashSet<AuthScope>,
) -> Option<RecordLevel> {
    let (read, write) = match kind {
        RecordKind::Document => (AuthScope::ContextRead, AuthScope::ContextWrite),
        RecordKind::File => (AuthScope::VaultRead, AuthScope::VaultWrite),
    };
    let most = if !scopes.contains(&read) {
        return (kind == RecordKind::File && scopes.contains(&AuthScope::ContextRead))
            .then_some(RecordLevel::Find);
    } else if scopes.contains(&write) {
        RecordLevel::Edit
    } else {
        RecordLevel::Read
    };
    Some(level.min(most))
}

/// What an agent can do with a record without asking.
pub(super) fn format_record_access(
    agent: &AgentView,
    scopes: &HashSet<AuthScope>,
    row: &AgentRecordView,
    connected: bool,
) -> &'static str {
    if !connected {
        return "Disconnected";
    }
    if agent.selected && agent.records.is_empty() && agent.circles.is_empty() {
        return "No access";
    }
    let level = match row.kind {
        RecordKind::Document => agent.documents,
        RecordKind::File => agent.files,
    };
    let most = if row.sensitive {
        RecordLevel::Find
    } else if row.role.can_write() {
        RecordLevel::Edit
    } else {
        RecordLevel::Read
    };
    allowed_level(row.kind, level.min(most), scopes).map_or("No access", record_level_label)
}
