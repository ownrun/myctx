use leptos::prelude::*;
use myctx_console_api::access::RecordRef;
use myctx_console_api::records::CreateDocumentLinkRequest;
use myctx_types::{AclRole, LinkRelation, RecordKind, RecordUuid};

use super::FilePage;
use crate::components::{RecordPicker, RouteLink};
use crate::pages::access::sharing::{SharingOffer, SharingOfferDialog};
use crate::pages::records::attachments::{Detach, DetachDialog};
use crate::routes::ConsoleRoute;
use crate::ui::SectionHead;

/// The documents that the file is on and that the person can see.
#[component]
pub(super) fn DocumentsSection(file: FilePage) -> impl IntoView {
    let picking = RwSignal::new(false);
    let offer = RwSignal::new(Option::<SharingOffer>::None);
    let detach = RwSignal::new(Option::<Detach>::None);
    let documents = Memo::new(move |_| file.record.with(|record| record.attached_to.clone()));
    let in_use = Memo::new(move |_| file.record.with(|record| record.archived_at.is_none()));

    let attach = move |document: RecordUuid| {
        let Ok(relation) = LinkRelation::try_new("attachment") else {
            return;
        };
        let this = file.record.with_untracked(|record| RecordRef {
            id: record.id,
            title: record.title.clone(),
            sensitive: record.sensitive,
        });
        let req = CreateDocumentLinkRequest {
            to_id: this.id,
            relation,
            note: None,
            reason: None,
        };
        file.run(
            move |api| api.create_document_link(document, &req),
            "Attached.",
            move |link| {
                picking.set(false);
                offer.set(
                    link.cannot_see
                        .and_then(|others| SharingOffer::share_file(&this, others)),
                );
                file.reload.run(());
            },
        );
    };
    view! {
        <section class="section-block" aria-label="On these documents">
            <SectionHead title="On these documents">
                <Show when=move || in_use.get()>
                    <button
                        type="button"
                        class="btn btn-sm"
                        aria-expanded=move || picking.get().to_string()
                        on:click=move |_| picking.update(|open| *open = !*open)
                    >
                        "Attach to a document"
                    </button>
                </Show>
            </SectionHead>
            <Show when=move || picking.get()>
                <div class="file-attach">
                    <RecordPicker
                        api=file.api.get_value()
                        kind=RecordKind::Document
                        placeholder="Find a document"
                        aria_label="Find a document to attach the file to"
                        newest_first=true
                        exclude=Signal::derive(move || {
                            documents.with(|all| all.iter().map(|document| document.id).collect())
                        })
                        disabled=file.busy
                        on_pick=Callback::new(move |document: crate::components::PickedRecord| {
                            attach(document.id);
                        })
                        on_auth_err=file.on_auth_err
                    />
                    <p class="hint">"This shares the file with nobody."</p>
                </div>
            </Show>
            <div class="flush-list">
                {move || {
                    let all = documents.get();
                    if all.is_empty() {
                        return view! { <div class="flush-empty">"On no document."</div> }.into_any();
                    }
                    all.into_iter()
                        .map(|document| {
                            let what = format!("from {}", document.title);
                            let label = format!("Detach {what}");
                            let archived = document.archived_at.is_some();
                            // The link belongs to the document.
                            let can_detach = !archived && document.my_access >= AclRole::Write;
                            view! {
                            <div class="flush-row record-row">
                                <div class="row-main">
                                    <RouteLink
                                        route=ConsoleRoute::document(document.id)
                                        on_navigate=file.on_navigate
                                        class="row-title"
                                    >
                                        {document.title}
                                    </RouteLink>
                                    {archived.then(|| view! { <span class="archived-badge">"Archived"</span> })}
                                </div>
                                <Show when=move || can_detach>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        aria-label=label.clone()
                                        disabled=move || file.busy.get()
                                        on:click={
                                            let what = what.clone();
                                            move |_| detach.set(Some(Detach {
                                                document: document.id,
                                                file: file.record.with_untracked(|record| record.id),
                                                what: what.clone(),
                                            }))
                                        }
                                    >
                                        "Detach"
                                    </button>
                                </Show>
                            </div>
                            }
                        })
                        .collect_view()
                        .into_any()
                }}
            </div>
        </section>
        <DetachDialog
            api_store=file.api
            detach=detach
            on_done=file.reload
            on_changed=file.on_changed
            on_flash=file.on_flash
            on_auth_err=file.on_auth_err
        />
        <SharingOfferDialog
            api_store=file.api
            offer=offer
            on_done=file.reload
            on_flash=file.on_flash
            on_auth_err=file.on_auth_err
        />
    }
}
