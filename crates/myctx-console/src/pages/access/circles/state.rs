use std::collections::HashMap;

use leptos::prelude::*;
use myctx_console_api::access::{AclRole, CircleView};
use myctx_types::{CircleName, Username};

use crate::api::{ApiClientError, ConsoleApi};
use crate::app::AppOverlayState;
use crate::pages::access::circles::model::{
    CircleChange, CircleSelection, CirclesCoordinator, PendingConfirm,
};
use crate::routes::{CircleRouteTarget, ConsoleRoute, FlashMessage};
use crate::ui::{AliveGuard, GenCounter};

/// What the page of the circles knows. Its parts share it. What has to outlive the page is in the coordinator.
#[derive(Clone, Copy)]
pub(super) struct CirclesState {
    pub alive: AliveGuard,
    pub load_gen: GenCounter,
    pub selection_gen: GenCounter,
    pub api_store: StoredValue<ConsoleApi>,
    pub current_user_store: StoredValue<Username>,
    pub overlay_state: Option<AppOverlayState>,
    pub coordinator: CirclesCoordinator,
    pub on_select_target: Callback<Option<CircleRouteTarget>>,
    pub on_navigate: Callback<ConsoleRoute>,
    pub on_mutated: Callback<()>,
    pub on_unsaved: Callback<bool>,
    pub on_flash: Callback<FlashMessage>,
    /// Lives longer than the page, because an answer can arrive after the person left.
    pub on_auth_err: Callback<ApiClientError>,
    pub load_error: ReadSignal<Option<ApiClientError>>,
    pub set_load_error: WriteSignal<Option<ApiClientError>>,
    pub loading: ReadSignal<bool>,
    pub set_loading: WriteSignal<bool>,
    pub create_name: ReadSignal<String>,
    pub set_create_name: WriteSignal<String>,
    pub create_desc: ReadSignal<String>,
    pub set_create_desc: WriteSignal<String>,
    pub create_joint_ownership: ReadSignal<bool>,
    pub set_create_joint_ownership: WriteSignal<bool>,
    pub creating: ReadSignal<bool>,
    pub set_creating: WriteSignal<bool>,
    pub create_error: ReadSignal<Option<String>>,
    pub set_create_error: WriteSignal<Option<String>>,
    pub edit_desc: ReadSignal<String>,
    pub set_edit_desc: WriteSignal<String>,
    pub edit_joint_ownership: ReadSignal<bool>,
    pub set_edit_joint_ownership: WriteSignal<bool>,
    pub settings_error: ReadSignal<Option<String>>,
    pub set_settings_error: WriteSignal<Option<String>>,
    pub invite_member: ReadSignal<String>,
    pub set_invite_member: WriteSignal<String>,
    pub invite_role: ReadSignal<AclRole>,
    pub set_invite_role: WriteSignal<AclRole>,
    pub member_error: ReadSignal<Option<String>>,
    pub set_member_error: WriteSignal<Option<String>>,
    pub confirm_modal: ReadSignal<Option<PendingConfirm>>,
    pub set_confirm_modal: WriteSignal<Option<PendingConfirm>>,
    /// Its button shows it, because the dialog opens only after the server answered. Another circle can wait too.
    pub running: RwSignal<HashMap<CircleName, CircleChange>>,
    pub selection: Signal<CircleSelection>,
    pub selected_circle: Signal<Option<CircleView>>,
}

pub(super) struct CirclesInputs {
    pub api: ConsoleApi,
    pub current_user: Username,
    pub coordinator: CirclesCoordinator,
    pub target: Signal<Option<CircleRouteTarget>>,
    pub on_select_target: Callback<Option<CircleRouteTarget>>,
    pub on_navigate: Callback<ConsoleRoute>,
    pub on_mutated: Callback<()>,
    pub on_unsaved: Callback<bool>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl CirclesState {
    pub(super) fn new(inputs: CirclesInputs) -> Self {
        let CirclesInputs {
            api,
            current_user,
            coordinator,
            target,
            on_select_target,
            on_navigate,
            on_mutated,
            on_unsaved,
            on_flash,
            on_auth_err,
        } = inputs;
        let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
        let (loading, set_loading) = signal(true);

        let selection = Signal::derive(move || CircleSelection::from_target(target.get()));

        // Create circle form state
        let (create_name, set_create_name) = signal(String::new());
        let (create_desc, set_create_desc) = signal(String::new());
        let (create_joint_ownership, set_create_joint_ownership) = signal(false);
        let (creating, set_creating) = signal(false);
        let (create_error, set_create_error) = signal(Option::<String>::None);

        // Selected circle settings form state
        let (edit_desc, set_edit_desc) = signal(String::new());
        let (edit_joint_ownership, set_edit_joint_ownership) = signal(false);
        let (settings_error, set_settings_error) = signal(Option::<String>::None);

        // Member management & archive state
        let (invite_member, set_invite_member) = signal(String::new());
        let (invite_role, set_invite_role) = signal(AclRole::Write);
        let (member_error, set_member_error) = signal(Option::<String>::None);
        let (confirm_modal, set_confirm_modal) = signal(Option::<PendingConfirm>::None);

        let selected_circle = Signal::derive(move || {
            let CircleSelection::Detail(name) = selection.get() else {
                return None;
            };
            coordinator
                .list_data
                .get()
                .and_then(|resp| resp.circles.into_iter().find(|c| c.name == name))
        });

        Self {
            alive: AliveGuard::new(),
            load_gen: GenCounter::new(),
            selection_gen: GenCounter::new(),
            api_store: StoredValue::new(api),
            current_user_store: StoredValue::new(current_user),
            overlay_state: use_context::<AppOverlayState>(),
            coordinator,
            on_select_target,
            on_navigate,
            on_mutated,
            on_unsaved,
            on_flash,
            on_auth_err,
            load_error,
            set_load_error,
            loading,
            set_loading,
            create_name,
            set_create_name,
            create_desc,
            set_create_desc,
            create_joint_ownership,
            set_create_joint_ownership,
            creating,
            set_creating,
            create_error,
            set_create_error,
            edit_desc,
            set_edit_desc,
            edit_joint_ownership,
            set_edit_joint_ownership,
            settings_error,
            set_settings_error,
            invite_member,
            set_invite_member,
            invite_role,
            set_invite_role,
            member_error,
            set_member_error,
            confirm_modal,
            set_confirm_modal,
            running: RwSignal::new(HashMap::new()),
            selection,
            selected_circle,
        }
    }
}

/// The circle that the person opened, for the parts that show it.
#[derive(Clone, Copy)]
pub(super) struct ShownCircle {
    pub target_store: StoredValue<CircleName>,
    pub is_owner: Memo<bool>,
    pub is_archived: Memo<bool>,
    pub can_edit_settings: Memo<bool>,
    pub owner_count: Memo<usize>,
    pub is_circle_busy: Signal<bool>,
    pub running_here: Memo<Option<CircleChange>>,
}

impl ShownCircle {
    pub(super) fn new(state: CirclesState, target_name: CircleName) -> Self {
        let target_store = StoredValue::new(target_name);
        let is_owner = Memo::new(move |_| {
            state
                .selected_circle
                .with(|c| c.as_ref().is_some_and(|c| c.my_role.is_owner()))
        });
        let is_archived = Memo::new(move |_| {
            state
                .selected_circle
                .with(|c| c.as_ref().is_some_and(|c| c.archived_at.is_some()))
        });
        let can_edit_settings = Memo::new(move |_| is_owner.get() && !is_archived.get());
        let owner_count = Memo::new(move |_| {
            state.selected_circle.with(|c| {
                c.as_ref().map_or(0, |c| {
                    c.members.iter().filter(|m| m.role.is_owner()).count()
                })
            })
        });
        let is_circle_busy = Signal::derive(move || {
            target_store.with_value(|cname| state.coordinator.state.with(|m| m.is_locked(cname)))
        });
        let running_here = Memo::new(move |_| {
            target_store.with_value(|cname| state.running.with(|all| all.get(cname).cloned()))
        });

        Self {
            target_store,
            is_owner,
            is_archived,
            can_edit_settings,
            owner_count,
            is_circle_busy,
            running_here,
        }
    }
}
