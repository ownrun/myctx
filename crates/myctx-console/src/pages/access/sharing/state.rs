use leptos::prelude::*;
use myctx_console_api::access::{AclRole, CircleAccess, CircleView};
use myctx_console_api::records::{AttachedRecordView, ContentDocumentDetailResponse};
use myctx_types::{SpaceName, Username};

use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::access::sharing::change::AccessChange;
use crate::pages::access::sharing::model::{EffectivePerson, Pending, merge_effective_people};
use crate::pages::access::sharing::offer::SharingOffer;
use crate::pages::records::change::Questions;
use crate::routes::FlashMessage;
use crate::ui::AliveGuard;

/// What the access panel of a document or file knows. Its parts share it.
#[derive(Clone, Copy)]
pub(super) struct AccessState {
    pub alive: AliveGuard,
    pub api_store: StoredValue<ConsoleApi>,
    pub current_user_store: StoredValue<Username>,
    pub doc: Signal<ContentDocumentDetailResponse>,
    pub on_reload_doc: Callback<()>,
    /// The person lost the record, so the page has to forget it.
    pub on_lost: Callback<()>,
    /// Lists show something else now.
    pub on_changed: Callback<()>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
    pub known_users: ReadSignal<Vec<Username>>,
    pub set_known_users: WriteSignal<Vec<Username>>,
    pub all_circles: ReadSignal<Vec<CircleView>>,
    pub set_all_circles: WriteSignal<Vec<CircleView>>,
    pub target_space: ReadSignal<Option<SpaceName>>,
    pub set_target_space: WriteSignal<Option<SpaceName>>,
    pub panel_error: ReadSignal<Option<String>>,
    pub set_panel_error: WriteSignal<Option<String>>,
    pub member_name: ReadSignal<String>,
    pub set_member_name: WriteSignal<String>,
    pub member_role: ReadSignal<AclRole>,
    pub set_member_role: WriteSignal<AclRole>,
    pub circle_name: ReadSignal<String>,
    pub set_circle_name: WriteSignal<String>,
    pub circle_access: ReadSignal<CircleAccess>,
    pub set_circle_access: WriteSignal<CircleAccess>,
    /// One at a time, because each changes who else can do what.
    pub running: RwSignal<Option<AccessChange>>,
    pub busy: Signal<bool>,
    pub pending: RwSignal<Option<Pending>>,
    pub offer: RwSignal<Option<SharingOffer>>,
    /// The files that move with the document.
    pub also: RwSignal<Vec<AttachedRecordView>>,
    /// A change can take away the control that has the focus, but only when the page shows its result.
    pub changed: StoredValue<bool>,
    pub is_archived: Memo<bool>,
    pub is_owner: Memo<bool>,
    /// Sharing it with somebody new and moving it need a restore first. Shares that are there can change.
    pub can_share: Memo<bool>,
    pub owner_count: Memo<usize>,
    pub merged_people: Memo<Vec<EffectivePerson>>,
}

pub(super) struct AccessInputs {
    pub api: ConsoleApi,
    pub doc: Signal<ContentDocumentDetailResponse>,
    pub current_username: Username,
    pub on_reload_doc: Callback<()>,
    /// The person lost the record, so the page has to forget it.
    pub on_lost: Callback<()>,
    /// Lists show something else now.
    pub on_changed: Callback<()>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl AccessState {
    pub(super) fn new(inputs: AccessInputs) -> Self {
        let AccessInputs {
            api,
            doc,
            current_username,
            on_reload_doc,
            on_lost,
            on_changed,
            on_flash,
            on_auth_err,
        } = inputs;
        let current_user_store = StoredValue::new(current_username);

        let (known_users, set_known_users) = signal(Vec::<Username>::new());
        let (all_circles, set_all_circles) = signal(Vec::<CircleView>::new());
        let (target_space, set_target_space) = signal(Option::<SpaceName>::None);
        let (panel_error, set_panel_error) = signal(Option::<String>::None);
        let (member_name, set_member_name) = signal(String::new());
        let (member_role, set_member_role) = signal(AclRole::Read);
        let (circle_name, set_circle_name) = signal(String::new());
        let (circle_access, set_circle_access) = signal(CircleAccess::Write);
        let running = RwSignal::new(Option::<AccessChange>::None);
        let questions = Questions::of_page();
        questions.add(move || running.with(Option::is_some));
        let busy = Signal::derive(move || questions.any());

        let is_archived = Memo::new(move |_| doc.get().archived_at.is_some());
        let is_owner = Memo::new(move |_| doc.get().my_access.is_owner());
        let can_share = Memo::new(move |_| is_owner.get() && !is_archived.get());
        let owner_count = Memo::new(move |_| {
            doc.get()
                .members
                .iter()
                .filter(|m| m.role.is_owner())
                .count()
        });

        let merged_people = Memo::new(move |_| {
            current_user_store
                .with_value(|me| merge_effective_people(&doc.get(), &all_circles.get(), me))
        });

        Self {
            alive: AliveGuard::new(),
            api_store: StoredValue::new(api),
            current_user_store,
            doc,
            on_reload_doc,
            on_lost,
            on_changed,
            on_flash,
            on_auth_err,
            known_users,
            set_known_users,
            all_circles,
            set_all_circles,
            target_space,
            set_target_space,
            panel_error,
            set_panel_error,
            member_name,
            set_member_name,
            member_role,
            set_member_role,
            circle_name,
            set_circle_name,
            circle_access,
            set_circle_access,
            running,
            busy,
            pending: RwSignal::new(None),
            offer: RwSignal::new(None),
            also: RwSignal::new(Vec::new()),
            changed: StoredValue::new(false),
            is_archived,
            is_owner,
            can_share,
            owner_count,
            merged_people,
        }
    }

    pub(super) fn noun(self) -> &'static str {
        self.doc.with(|d| d.kind.as_str())
    }
}
