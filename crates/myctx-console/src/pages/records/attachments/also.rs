use std::collections::{BTreeMap, BTreeSet};

use leptos::prelude::*;
use myctx_console_api::access::ConfirmView;
use myctx_console_api::records::AttachedRecordView;
use myctx_types::{MAX_BULK_ARCHIVE_IDS, RecordUuid, Sha256Hex};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::Loaded;
use crate::ui::{TickList, TickRow};

/// The open record and the ticked files for one request, with the revisions that the page showed.
pub(crate) fn shown(
    open: (RecordUuid, i32),
    ticked: &[AttachedRecordView],
) -> (Vec<RecordUuid>, BTreeMap<RecordUuid, i32>) {
    let revisions: BTreeMap<_, _> = ticked
        .iter()
        .map(|file| (file.record.id, file.revision))
        .chain([open])
        .collect();
    (revisions.keys().copied().collect(), revisions)
}

/// What the server says about a change before it makes it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Look {
    pub(crate) view: ConfirmView,
    /// The ticked files that it names, too.
    pub(crate) files: Vec<AttachedRecordView>,
}

impl Look {
    /// What to send after the person confirmed. If they ticked files since, the server has to say first what that
    /// changes.
    pub(crate) fn confirmed(
        self,
        ticked: Vec<AttachedRecordView>,
    ) -> (Vec<AttachedRecordView>, Option<Sha256Hex>) {
        if self.files.is_empty() && !ticked.is_empty() {
            (ticked, None)
        } else {
            (self.files, self.view.change.seen)
        }
    }
}

/// The files on a document that the person can change too, none ticked at first. It names only what the person owns,
/// and where else a file is used, because the others lose it too.
#[component]
pub(crate) fn AlsoFiles(
    api_store: StoredValue<ConsoleApi>,
    document_id: RecordUuid,
    #[prop(into)] legend: String,
    keep: fn(&AttachedRecordView) -> bool,
    also: RwSignal<Vec<AttachedRecordView>>,
    #[prop(into)] busy: Signal<bool>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    also.set(Vec::new());
    view! {
        <Loaded
            load=move || api_store.get_value().attached(document_id)
            on_auth_err=on_auth_err
            show=move |found| {
                let found: Vec<_> = found.into_iter().filter(keep).collect();
                if found.is_empty() {
                    return ().into_any();
                }
                let ticked = RwSignal::new(BTreeSet::<usize>::new());
                let rows = found.iter().map(also_row).collect::<Vec<_>>();
                Effect::new(move || {
                    let chosen = ticked.get();
                    also.set(
                        found
                            .iter()
                            .enumerate()
                            .filter(|(number, _)| chosen.contains(number))
                            .map(|(_, found)| found.clone())
                            .collect(),
                    );
                });
                // The record itself is in the same request.
                let limit = MAX_BULK_ARCHIVE_IDS - 1;
                view! { <TickList legend=legend.clone() rows=rows ticked=ticked limit=limit busy=busy /> }.into_any()
            }
        />
    }
}

fn also_row(found: &AttachedRecordView) -> TickRow {
    let mut notes = Vec::new();
    if found.archived {
        notes.push("Archived".to_string());
    }
    if !found.also_on.is_empty() {
        notes.push(format!("Also on: {}", found.also_on.join(", ")));
    }
    if !found.shared_with.is_empty() {
        notes.push(format!("Shared with: {}", found.shared_with.join(", ")));
    }
    TickRow {
        label: found.record.title.clone(),
        note: notes.join(". "),
        sensitive: found.record.sensitive,
        disabled: false,
    }
}
