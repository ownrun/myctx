mod actions;
mod danger_zone;
mod detail;
mod effects;
mod list;
mod members;
mod model;
mod new_circle;
mod overview;
mod refresh_error;
mod state;
#[cfg(test)]
mod tests;

use leptos::prelude::*;
use myctx_types::Username;

use self::detail::CircleDetail;
use self::effects::install_circles_effects;
use self::list::CirclesList;
use self::model::CircleSelection;
pub use self::model::CirclesCoordinator;
use self::new_circle::NewCircleForm;
use self::state::{CirclesInputs, CirclesState};
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::ShellContext;
use crate::pages::access::change_details::ConfirmDetails;
use crate::routes::{CircleRouteTarget, ConsoleRoute, FlashMessage};
use crate::ui::ConfirmModal;

#[component]
pub fn CirclesView(
    api: ConsoleApi,
    current_user: Username,
    coordinator: CirclesCoordinator,
    target: Signal<Option<CircleRouteTarget>>,
    on_select_target: Callback<Option<CircleRouteTarget>>,
    on_navigate: Callback<ConsoleRoute>,
    on_mutated: Callback<()>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let state = CirclesState::new(CirclesInputs {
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
    });
    install_circles_effects(state, target);

    let shell = use_context::<ShellContext>();
    let confirm_busy = Signal::derive(move || {
        state.confirm_modal.get().is_some_and(|pending| {
            state
                .coordinator
                .state
                .with(|m| m.is_locked(&pending.circle))
        })
    });
    let is_desktop_rail = Signal::derive(move || shell.is_none_or(|s| s.is_desktop_rail.get()));

    view! {
        <div class="circles-view">
        {move || match state.selection.get() {
            CircleSelection::Creating => view! { <NewCircleForm state is_desktop_rail /> }.into_any(),
            CircleSelection::Detail(name) => view! { <CircleDetail state name is_desktop_rail /> }.into_any(),
            CircleSelection::List => view! { <CirclesList state /> }.into_any(),
        }}

        {move || state.confirm_modal.get().map(|pending| view! {
            <ConfirmModal
                spec=pending.spec
                busy=confirm_busy
                on_confirm=Callback::new(move |()| state.run_confirmed_action())
                on_cancel=Callback::new(move |()| state.set_confirm_modal.set(None))
            >
                {pending.look.map(|look| view! { <ConfirmDetails look /> })}
            </ConfirmModal>
        })}
        </div>
    }
}
