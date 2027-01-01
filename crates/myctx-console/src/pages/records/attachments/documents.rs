use leptos::prelude::*;
use myctx_console_api::access::RecordRef;
use myctx_console_api::records::ContentDocumentDetailResponse;
use myctx_types::AclRole;

use super::attach::{AttachExisting, AttachPage, Detach, DetachDialog};
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::RouteLink;
use crate::pages::access::sharing::{SharingOffer, SharingOfferDialog};
use crate::pages::records::change::Questions;
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::SectionHead;

/// The documents that a file is on and that the person can see.
#[component]
pub fn DocumentsPanel(
    api_store: StoredValue<ConsoleApi>,
    file: Signal<ContentDocumentDetailResponse>,
    on_navigate: Callback<ConsoleRoute>,
    on_reload: Callback<()>,
    /// Lists show something else now.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let offer = RwSignal::new(Option::<SharingOffer>::None);
    let detach = RwSignal::new(Option::<Detach>::None);
    let questions = Questions::of_page();
    let documents = Memo::new(move |_| file.with(|file| file.attached_to.clone()));
    let in_use = Memo::new(move |_| file.with(|file| file.archived_at.is_none()));
    let this = Signal::derive(move || {
        file.with(|file| RecordRef {
            id: file.id,
            title: file.title.clone(),
            sensitive: file.sensitive,
        })
    });

    view! {
        <section class="section-block" aria-label="On these documents">
            <SectionHead title="On these documents" />
            <Show when=move || in_use.get()>
                <AttachExisting
                    api_store=api_store
                    page=AttachPage::File(this)
                    attached=Signal::derive(move || {
                        documents.with(|all| all.iter().map(|document| document.id).collect())
                    })
                    offer=offer
                    on_reload_doc=on_reload
                    on_changed=on_changed
                    on_flash=on_flash
                    on_auth_err=on_auth_err
                />
            </Show>
            <div class="flush-list">
                {move || {
                    let all = documents.get();
                    if all.is_empty() {
                        return view! { <div class="flush-empty">"On no document."</div> }.into_any();
                    }
                    all.into_iter()
                        .map(|document| {
                            let what = StoredValue::new(format!("from {}", document.title));
                            let archived = document.archived_at.is_some();
                            // The link belongs to the document.
                            let can_detach = !archived && document.my_access >= AclRole::Write;
                            view! {
                                <div class="flush-row record-row">
                                    <div class="row-main">
                                        <RouteLink
                                            route=ConsoleRoute::document(document.id)
                                            on_navigate=on_navigate
                                            class="row-title"
                                        >
                                            {document.title}
                                        </RouteLink>
                                        {archived.then(|| view! { <span class="archived-badge">"Archived"</span> })}
                                    </div>
                                    {can_detach.then(|| view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            aria-label=format!("Detach {}", what.get_value())
                                            disabled=move || questions.any()
                                            on:click=move |_| detach.set(Some(Detach {
                                                document: document.id,
                                                file: this.with_untracked(|file| file.id),
                                                what: what.get_value(),
                                            }))
                                        >
                                            "Detach"
                                        </button>
                                    })}
                                </div>
                            }
                        })
                        .collect_view()
                        .into_any()
                }}
            </div>
        </section>
        <DetachDialog
            api_store=api_store
            detach=detach
            on_done=on_reload
            on_changed=on_changed
            on_flash=on_flash
            on_auth_err=on_auth_err
        />
        <SharingOfferDialog
            api_store=api_store
            offer=offer
            on_done=on_reload
            on_flash=on_flash
            on_auth_err=on_auth_err
        />
    }
}
