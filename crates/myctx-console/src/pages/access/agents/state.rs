use leptos::prelude::*;
use myctx_console_api::access::{AgentRecordsView, AgentView, InactiveAgentView, OpenQuestionView};
use myctx_types::{AgentId, CircleName, RecordUuid};

use crate::api::{ApiClientError, ConsoleApi};
use crate::app::AppOverlayState;
use crate::pages::access::agents::model::{
    AgentEditSnapshot, AgentSelection, PendingForget, is_agent_connected,
};
use crate::routes::{ConsoleRoute, FlashMessage, SettingsRoute};
use crate::ui::{AliveGuard, GenCounter};

/// What the page of the assistants knows. Its parts share it, and `actions` changes it.
#[derive(Clone, Copy)]
pub(super) struct AgentsState {
    pub alive: AliveGuard,
    pub list_gen: GenCounter,
    pub browse_gen: GenCounter,
    pub api_store: StoredValue<ConsoleApi>,
    pub overlay_state: Option<AppOverlayState>,
    pub on_pending_count: Callback<usize>,
    pub on_select_route: Callback<SettingsRoute>,
    pub on_navigate: Callback<ConsoleRoute>,
    pub on_unsaved: Callback<bool>,
    pub on_flash: Callback<FlashMessage>,
    /// Lives longer than the page, because an answer can arrive after the person left.
    pub on_auth_err: Callback<ApiClientError>,
    pub agents: ReadSignal<Vec<AgentView>>,
    pub set_agents: WriteSignal<Vec<AgentView>>,
    pub questions: ReadSignal<Vec<OpenQuestionView>>,
    pub set_questions: WriteSignal<Vec<OpenQuestionView>>,
    pub questions_error: ReadSignal<Option<String>>,
    pub set_questions_error: WriteSignal<Option<String>>,
    pub inactive: ReadSignal<Vec<InactiveAgentView>>,
    pub set_inactive: WriteSignal<Vec<InactiveAgentView>>,
    pub inactive_error: ReadSignal<Option<String>>,
    pub set_inactive_error: WriteSignal<Option<String>>,
    pub loaded: ReadSignal<bool>,
    pub set_loaded: WriteSignal<bool>,
    pub loading: ReadSignal<bool>,
    pub set_loading: WriteSignal<bool>,
    pub load_error: ReadSignal<Option<ApiClientError>>,
    pub set_load_error: WriteSignal<Option<ApiClientError>>,
    pub now_ms: ReadSignal<f64>,
    pub set_now_ms: WriteSignal<f64>,
    // The filter of the list.
    pub dir_query: ReadSignal<String>,
    pub set_dir_query: WriteSignal<String>,
    // The records of the chosen assistant.
    pub page: ReadSignal<Option<AgentRecordsView>>,
    pub set_page: WriteSignal<Option<AgentRecordsView>>,
    pub browse_loading: ReadSignal<bool>,
    pub set_browse_loading: WriteSignal<bool>,
    pub browse_error: ReadSignal<Option<String>>,
    pub set_browse_error: WriteSignal<Option<String>>,
    pub doc_query: ReadSignal<String>,
    pub set_doc_query: WriteSignal<String>,
    pub doc_offset: ReadSignal<u32>,
    pub set_doc_offset: WriteSignal<u32>,
    /// `Some` while the person edits the selection. It holds the assistant and the revision it started from.
    pub edit_snapshot: ReadSignal<Option<AgentEditSnapshot>>,
    pub set_edit_snapshot: WriteSignal<Option<AgentEditSnapshot>>,
    pub edit_selected_only: ReadSignal<bool>,
    pub set_edit_selected_only: WriteSignal<bool>,
    pub edit_records: ReadSignal<Vec<RecordUuid>>,
    pub set_edit_records: WriteSignal<Vec<RecordUuid>>,
    pub edit_circles: ReadSignal<Vec<CircleName>>,
    pub set_edit_circles: WriteSignal<Vec<CircleName>>,
    pub renaming: ReadSignal<bool>,
    pub set_renaming: WriteSignal<bool>,
    pub rename_initial: ReadSignal<String>,
    pub set_rename_initial: WriteSignal<String>,
    pub rename_value: ReadSignal<String>,
    pub set_rename_value: WriteSignal<String>,
    pub saving: ReadSignal<bool>,
    pub set_saving: WriteSignal<bool>,
    pub refreshes: ReadSignal<u32>,
    pub set_refreshes: WriteSignal<u32>,
    pub action_error: ReadSignal<Option<String>>,
    pub set_action_error: WriteSignal<Option<String>>,
    pub confirm_forget: ReadSignal<Option<PendingForget>>,
    pub set_confirm_forget: WriteSignal<Option<PendingForget>>,
    pub selected_agent_id: Signal<Option<AgentId>>,
    pub editing: Signal<bool>,
    pub connected_agent_ids: Memo<Vec<AgentId>>,
}

pub(super) struct AgentsInputs {
    pub api: ConsoleApi,
    pub route: Signal<SettingsRoute>,
    pub on_pending_count: Callback<usize>,
    pub on_select_route: Callback<SettingsRoute>,
    pub on_navigate: Callback<ConsoleRoute>,
    pub on_unsaved: Callback<bool>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl AgentsState {
    pub(super) fn new(inputs: AgentsInputs) -> Self {
        let AgentsInputs {
            api,
            route,
            on_pending_count,
            on_select_route,
            on_navigate,
            on_unsaved,
            on_flash,
            on_auth_err,
        } = inputs;
        let (agents, set_agents) = signal(Vec::<AgentView>::new());
        let (questions, set_questions) = signal(Vec::<OpenQuestionView>::new());
        let (questions_error, set_questions_error) = signal(Option::<String>::None);
        let (inactive, set_inactive) = signal(Vec::<InactiveAgentView>::new());
        let (inactive_error, set_inactive_error) = signal(Option::<String>::None);
        let (loaded, set_loaded) = signal(false);
        let (loading, set_loading) = signal(true);
        let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
        let (now_ms, set_now_ms) = signal(js_sys::Date::now());

        // Directory search
        let (dir_query, set_dir_query) = signal(String::new());

        // Agent detail browse/edit state
        let (page, set_page) = signal(Option::<AgentRecordsView>::None);
        let (browse_loading, set_browse_loading) = signal(false);
        let (browse_error, set_browse_error) = signal(Option::<String>::None);
        let (doc_query, set_doc_query) = signal(String::new());
        let (doc_offset, set_doc_offset) = signal(0u32);

        // Immutable edit snapshot (holds agent_id + revision; `Some` == editing mode).
        let (edit_snapshot, set_edit_snapshot) = signal(Option::<AgentEditSnapshot>::None);
        let (edit_selected_only, set_edit_selected_only) = signal(false);
        let (edit_records, set_edit_records) = signal(Vec::<RecordUuid>::new());
        let (edit_circles, set_edit_circles) = signal(Vec::<CircleName>::new());

        let (renaming, set_renaming) = signal(false);
        let (rename_initial, set_rename_initial) = signal(String::new());
        let (rename_value, set_rename_value) = signal(String::new());
        let (saving, set_saving) = signal(false);
        let (refreshes, set_refreshes) = signal(0u32);
        let (action_error, set_action_error) = signal(Option::<String>::None);
        let (confirm_forget, set_confirm_forget) = signal(Option::<PendingForget>::None);

        let selected_agent_id = Signal::derive(move || route.get().agent);
        let editing = Signal::derive(move || edit_snapshot.get().is_some());
        let connected_agent_ids = Memo::new(move |_| {
            let cur_now = now_ms.get();
            agents.with(|list| {
                list.iter()
                    .filter(|a| is_agent_connected(a, cur_now))
                    .map(|a| a.id.clone())
                    .collect::<Vec<_>>()
            })
        });

        Self {
            alive: AliveGuard::new(),
            list_gen: GenCounter::new(),
            browse_gen: GenCounter::new(),
            api_store: StoredValue::new(api),
            overlay_state: use_context::<AppOverlayState>(),
            on_pending_count,
            on_select_route,
            on_navigate,
            on_unsaved,
            on_flash,
            on_auth_err,
            agents,
            set_agents,
            questions,
            set_questions,
            questions_error,
            set_questions_error,
            inactive,
            set_inactive,
            inactive_error,
            set_inactive_error,
            loaded,
            set_loaded,
            loading,
            set_loading,
            load_error,
            set_load_error,
            now_ms,
            set_now_ms,
            dir_query,
            set_dir_query,
            page,
            set_page,
            browse_loading,
            set_browse_loading,
            browse_error,
            set_browse_error,
            doc_query,
            set_doc_query,
            doc_offset,
            set_doc_offset,
            edit_snapshot,
            set_edit_snapshot,
            edit_selected_only,
            set_edit_selected_only,
            edit_records,
            set_edit_records,
            edit_circles,
            set_edit_circles,
            renaming,
            set_renaming,
            rename_initial,
            set_rename_initial,
            rename_value,
            set_rename_value,
            saving,
            set_saving,
            refreshes,
            set_refreshes,
            action_error,
            set_action_error,
            confirm_forget,
            set_confirm_forget,
            selected_agent_id,
            editing,
            connected_agent_ids,
        }
    }

    pub(super) fn edited_selection(self) -> AgentSelection {
        AgentSelection {
            selected: self.edit_selected_only.get(),
            records: self.edit_records.get(),
            circles: self.edit_circles.get(),
        }
    }
}
