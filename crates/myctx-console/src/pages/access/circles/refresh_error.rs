use leptos::prelude::*;

use crate::pages::access::circles::state::CirclesState;
use crate::ui::FlashError;

#[component]
pub(super) fn RefreshError(state: CirclesState) -> impl IntoView {
    move || {
        state.load_error.get().map(|err| {
            view! {
                <FlashError
                    message=format!("Refresh failed: {}", err.message)
                    on_retry=Callback::new(move |()| {
                        if !state.loading.get_untracked() {
                            state.load_circles(state.coordinator.include_archived.get_untracked());
                        }
                    })
                />
            }
        })
    }
}
