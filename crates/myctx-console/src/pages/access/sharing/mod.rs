mod actions;
mod assistants;
mod change;
mod circles;
mod confirm;
mod model;
mod offer;
mod people;
mod space;
mod state;
#[cfg(test)]
mod tests;

use leptos::prelude::*;
use myctx_console_api::records::ContentDocumentDetailResponse;
use myctx_types::{RecordUuid, SpaceName, Username};

use self::assistants::AssistantAccess;
pub(crate) use self::change::{LOOK_AGAIN, confirm_spec, not_confirmed};
use self::circles::AccessCircles;
use self::confirm::ConfirmAccessChange;
pub(crate) use self::offer::{SharingOffer, SharingOfferDialog};
use self::people::AccessPeople;
use self::space::AccessSpace;
use self::state::{AccessInputs, AccessState};
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::FlashError;

/// Who can see a document or file, and which assistants can open it.
#[component]
pub fn AccessPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    current_username: Username,
    allowed_spaces: Signal<Vec<SpaceName>>,
    on_navigate: Callback<ConsoleRoute>,
    on_reload_doc: Callback<()>,
    /// The person lost the record, so the page has to forget it.
    on_lost: Callback<()>,
    /// Lists show something else now.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let state = AccessState::new(AccessInputs {
        api,
        doc,
        current_username,
        on_reload_doc,
        on_lost,
        on_changed,
        on_flash,
        on_auth_err,
    });

    Effect::new(move || state.load_circles());

    let last_space_doc_key = StoredValue::new_local(Option::<(RecordUuid, SpaceName)>::None);
    // Initialize target_space and clear inline error only when (doc.id, doc.space) changes.
    Effect::new(move || {
        let d = state.doc.get();
        let next_key = (d.id, d.space.clone());
        let changed = last_space_doc_key
            .try_with_value(|prev| prev.as_ref() != Some(&next_key))
            .unwrap_or(true);
        if changed {
            last_space_doc_key.set_value(Some(next_key));
            state.set_target_space.set(Some(d.space));
            state.set_panel_error.set(None);
        }
    });

    view! {
        <div class="access-panel">
            {move || state.panel_error.get().map(|err| view! {
                <FlashError message=err />
            })}

            <Show when=move || state.is_archived.get()>
                <p class="flush-note">
                    {move || format!("Restore this {} to move it or share it with somebody new.", state.noun())}
                </p>
            </Show>

            <AccessSpace state allowed_spaces />
            <AccessPeople state />
            <AccessCircles state />

            <AssistantAccess
                api_store=state.api_store
                doc=state.doc
                busy=state.busy
                on_navigate=on_navigate
                on_reload_doc=state.on_reload_doc
                on_flash=state.on_flash
                on_auth_err=state.on_auth_err
            />

            <ConfirmAccessChange state />
            <SharingOfferDialog
                api_store=state.api_store
                offer=state.offer
                on_done=state.on_reload_doc
                on_flash=state.on_flash
                on_auth_err=state.on_auth_err
            />
        </div>
    }
}
