use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::content::{DocumentsQuery, FilesQuery};
use myctx_types::{DocumentSortOrder, RecordKind, RecordUuid};

use crate::api::{ApiClientError, ConsoleApi};
use crate::ui::{
    AliveGuard, DocPickerOption, DocumentSearchPicker, GenCounter, TimerSlot, format_place,
};

const RESULTS: i64 = 8;

/// A document or file that the person chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickedRecord {
    pub id: RecordUuid,
    pub title: String,
    /// Such as `alice / Travel/2026`.
    pub place: String,
    pub sensitive: bool,
}

/// Finds a document or a file by its words. It lists only records of `kind`.
#[component]
pub fn RecordPicker(
    api: ConsoleApi,
    kind: RecordKind,
    #[prop(into)] placeholder: String,
    #[prop(into)] aria_label: String,
    /// List the newest records before anything is typed.
    #[prop(optional)]
    newest_first: bool,
    /// Records to leave out, such as those that are attached already.
    #[prop(optional, into)]
    exclude: Signal<Vec<RecordUuid>>,
    #[prop(optional, into)] disabled: Signal<bool>,
    on_pick: Callback<PickedRecord>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let api = StoredValue::new(api);
    let (alive, search_gen, timer) = (AliveGuard::new(), GenCounter::new(), TimerSlot::new());
    let query = RwSignal::new(String::new());
    let found = RwSignal::new(Vec::<PickedRecord>::new());
    let loading = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);

    let fetch = move |words: String| {
        let (Some(api), Some(alive), Some((seq, latest))) =
            (api.try_get_value(), alive.token(), search_gen.next_token())
        else {
            return;
        };
        loading.set(true);
        error.set(None);
        spawn_local(async move {
            let res = candidates(&api, kind, words).await;
            if !alive.load(Ordering::Acquire) || latest.load(Ordering::Acquire) != seq {
                return;
            }
            loading.set(false);
            match res {
                Ok(records) => found.set(records),
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    found.set(Vec::new());
                    error.set(Some(err.message));
                }
            }
        });
    };
    let search = move |raw: String| {
        query.set(raw.clone());
        timer.clear();
        let words = raw.trim().to_string();
        if words.is_empty() && !newest_first {
            search_gen.bump();
            found.set(Vec::new());
            loading.set(false);
            error.set(None);
            return;
        }
        loading.set(true);
        timer.schedule(Duration::from_millis(200), move || fetch(words));
    };
    if newest_first {
        fetch(String::new());
    }

    let options = Signal::derive(move || {
        let hidden = exclude.get();
        found
            .get()
            .into_iter()
            .filter(|r| !hidden.contains(&r.id))
            .map(|r| DocPickerOption {
                id: r.id,
                title: r.title,
                meta: r.place,
                badge: r.sensitive.then(|| "Sensitive".to_string()),
                disabled: false,
            })
            .collect::<Vec<_>>()
    });
    let (listbox_label, loading_label, empty_label) = match kind {
        RecordKind::Document => (
            "Matching documents",
            "Searching documents...",
            "No matching documents.",
        ),
        RecordKind::File => ("Matching files", "Searching files...", "No matching files."),
    };
    view! {
        <DocumentSearchPicker
            query=query
            options=options
            loading=loading
            error=error
            disabled=disabled
            show_dropdown=Signal::derive(move || newest_first || query.with(|q| !q.trim().is_empty()))
            placeholder=placeholder
            aria_label=aria_label
            listbox_label=listbox_label
            loading_label=loading_label
            empty_label=empty_label
            on_input=Callback::new(search)
            on_select=Callback::new(move |id: RecordUuid| {
                let picked = found.with_untracked(|all| all.iter().find(|r| r.id == id).cloned());
                if let Some(record) = picked {
                    search(String::new());
                    let _ = on_pick.try_run(record);
                }
            })
        />
    }
}

async fn candidates(
    api: &ConsoleApi,
    kind: RecordKind,
    words: String,
) -> Result<Vec<PickedRecord>, ApiClientError> {
    let query = DocumentsQuery {
        kind: Some(kind),
        limit: Some(RESULTS),
        ..DocumentsQuery::default()
    };
    let page = match (words.is_empty(), kind) {
        (false, _) => {
            api.search(&DocumentsQuery {
                q: Some(words),
                ..query
            })
            .await?
        }
        (true, RecordKind::Document) => {
            let sort = Some(DocumentSortOrder::Updated);
            api.documents(&DocumentsQuery {
                kind: None,
                sort,
                ..query
            })
            .await?
        }
        (true, RecordKind::File) => {
            let newest = FilesQuery {
                limit: Some(RESULTS),
                ..FilesQuery::default()
            };
            let files = api.files(&newest).await?.files.into_iter();
            return Ok(files
                .map(|entry| PickedRecord {
                    id: entry.file.id,
                    place: format_place(&entry.space, &entry.prefix),
                    title: entry.file.filename,
                    sensitive: entry.file.sensitive,
                })
                .collect());
        }
    };
    Ok(page
        .documents
        .into_iter()
        .map(|record| PickedRecord {
            id: record.id,
            place: format_place(&record.space, &record.prefix),
            title: record.title,
            sensitive: record.sensitive,
        })
        .collect())
}
