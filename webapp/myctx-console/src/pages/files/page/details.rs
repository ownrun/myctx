use leptos::prelude::*;
use myctx_console_api::records::{ContentDocumentDetailResponse, UpdateContentDocumentRequest};
use myctx_types::{DocumentBody, RecordPrefix, RecordTitle, Tag, UploadFilename, ValidationError};

use super::FilePage;
use crate::components::{KnownPrefixes, PrefixField};
use crate::editor::{EditorInputError, date_change};
use crate::ui::{DateField, FlashError, date_text, try_focus};

/// What a person can change about a file, as it is typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Details {
    name: String,
    description: String,
    tags: String,
    prefix: String,
    starts_on: String,
    ends_on: String,
}

impl Details {
    fn of(record: &ContentDocumentDetailResponse) -> Self {
        Self {
            name: record.title.clone(),
            description: record.text.clone(),
            tags: record.tags.join(", "),
            prefix: record.prefix.to_string(),
            starts_on: date_text(record.starts_on),
            ends_on: date_text(record.ends_on),
        }
    }

    /// Only what the person changed since `before`, so that it overwrites nothing else.
    fn changes(
        &self,
        before: &Self,
        expected_revision: i32,
    ) -> Result<UpdateContentDocumentRequest, EditorInputError> {
        let name = (self.name != before.name)
            .then(|| UploadFilename::try_new(self.name.as_str()))
            .transpose()
            .map_err(ValidationError::from)?;
        let tags: Vec<String> = self.tags.split(',').map(str::to_string).collect();
        Ok(UpdateContentDocumentRequest {
            expected_revision,
            title: name
                .map(|name| RecordTitle::try_new(name.into_inner()))
                .transpose()
                .map_err(ValidationError::from)?,
            body: (self.description != before.description)
                .then(|| DocumentBody::try_new(self.description.trim()))
                .transpose()
                .map_err(ValidationError::from)?,
            tags: (self.tags != before.tags)
                .then(|| Tag::normalize_document_tags(&tags))
                .transpose()?,
            prefix: (self.prefix != before.prefix)
                .then(|| RecordPrefix::try_new(self.prefix.as_str()))
                .transpose()
                .map_err(ValidationError::from)?,
            starts_on: date_change(&self.starts_on, &before.starts_on)?,
            ends_on: date_change(&self.ends_on, &before.ends_on)?,
            reason: None,
        })
    }
}

#[component]
pub(super) fn DetailsForm(
    file: FilePage,
    on_unsaved: Callback<bool>,
    on_close: Callback<()>,
) -> impl IntoView {
    let now = file.record.with_untracked(Details::of);
    let before = RwSignal::new(now.clone());
    let (name, description, tags) = (
        RwSignal::new(now.name),
        RwSignal::new(now.description),
        RwSignal::new(now.tags),
    );
    let (prefix, starts_on, ends_on) = (
        RwSignal::new(now.prefix),
        RwSignal::new(now.starts_on),
        RwSignal::new(now.ends_on),
    );
    let problem = RwSignal::new(Option::<String>::None);
    let known_prefixes = use_context::<KnownPrefixes>();
    let typed = Memo::new(move |_| Details {
        name: name.get(),
        description: description.get(),
        tags: tags.get(),
        prefix: prefix.get(),
        starts_on: starts_on.get(),
        ends_on: ends_on.get(),
    });
    let changed = Memo::new(move |_| typed.with(|typed| before.with(|old| typed != old)));
    // A save would overwrite what somebody else wrote and the person has not seen.
    let outdated = Memo::new(move |_| {
        file.record
            .with(|record| before.with(|old| Details::of(record) != *old))
    });
    let name_field = NodeRef::<leptos::html::Input>::new();
    let show_current = move |_| {
        let now = file.record.with_untracked(Details::of);
        before.set(now.clone());
        name.set(now.name);
        description.set(now.description);
        tags.set(now.tags);
        prefix.set(now.prefix);
        starts_on.set(now.starts_on);
        ends_on.set(now.ends_on);
        if let Some(field) = name_field.get_untracked() {
            try_focus(&field);
        }
    };
    Effect::new(move || {
        let _ = on_unsaved.try_run(changed.get());
    });
    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    let save = move || {
        if outdated.get_untracked() {
            return;
        }
        if !changed.get_untracked() {
            let _ = on_close.try_run(());
            return;
        }
        let (id, revision) = file
            .record
            .with_untracked(|record| (record.id, record.revision));
        match typed
            .with_untracked(|typed| before.with_untracked(|old| typed.changes(old, revision)))
        {
            Err(err) => problem.set(Some(err.to_string())),
            Ok(req) => {
                problem.set(None);
                file.run(
                    move |api| api.patch_document(id, &req),
                    "Saved.",
                    move |updated| {
                        let moved =
                            updated.prefix != file.record.with_untracked(|r| r.prefix.clone());
                        file.record.set(updated);
                        if let Some(known) = known_prefixes.filter(|_| moved) {
                            known.reload.run(());
                        }
                        let _ = on_close.try_run(());
                    },
                );
            }
        }
    };

    view! {
        <form
            class="file-details-form"
            aria-label="Details of the file"
            on:submit=move |ev| {
                ev.prevent_default();
                save();
            }
        >
            <Show when=move || outdated.get()>
                <div class="banner banner-warn u-mb-12" role="status">
                    <div class="u-mb-8">
                        "Somebody changed these details in the meantime. What you typed is not saved, so copy what you still need."
                    </div>
                    <button type="button" class="btn btn-sm" on:click=show_current>
                        "Show the details as they are now"
                    </button>
                </div>
            </Show>
            {move || problem.get().map(|message| view! { <FlashError message=message /> })}
            <div class="field">
                <label for="file-name">"Name"</label>
                <input
                    id="file-name"
                    node_ref=name_field
                    type="text"
                    autocomplete="off"
                    prop:value=move || name.get()
                    on:input=move |ev| name.set(event_target_value(&ev))
                />
            </div>
            <div class="field">
                <label for="file-description">"Description"</label>
                <textarea
                    id="file-description"
                    rows="3"
                    prop:value=move || description.get()
                    on:input=move |ev| description.set(event_target_value(&ev))
                ></textarea>
            </div>
            <div class="file-details-fields">
                <div class="field">
                    <label for="file-tags">"Tags"</label>
                    <input
                        id="file-tags"
                        type="text"
                        autocomplete="off"
                        placeholder="Such as home, contract"
                        aria-describedby="file-tags-note"
                        prop:value=move || tags.get()
                        on:input=move |ev| tags.set(event_target_value(&ev))
                    />
                    <span id="file-tags-note" class="hint">"With a comma between them."</span>
                </div>
                <PrefixField
                    space=Signal::derive(move || Some(file.record.with(|record| record.space.clone())))
                    value=prefix
                />
                <DateField label="Starts on" value=starts_on />
                <DateField label="Ends on" value=ends_on />
            </div>
            <div class="upload-actions">
                <button
                    type="submit"
                    class="btn btn-primary btn-sm"
                    disabled=move || file.busy.get() || outdated.get()
                >
                    "Save"
                </button>
                <button
                    type="button"
                    class="btn btn-sm"
                    disabled=move || file.busy.get()
                    on:click=move |_| {
                        let _ = on_close.try_run(());
                    }
                >
                    "Cancel"
                </button>
            </div>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_only_what_the_person_changed() -> anyhow::Result<()> {
        let before = Details {
            name: "lease.pdf".into(),
            tags: "home, rent".into(),
            prefix: "House".into(),
            ends_on: "2027-01-31".into(),
            ..Details::default()
        };
        let same = before.changes(&before, 3)?;
        assert_eq!(
            serde_json::to_value(&same)?,
            serde_json::json!({
                "expected_revision": 3, "title": null, "body": null, "tags": null,
                "prefix": null, "reason": null
            })
        );
        let typed = Details {
            tags: "Home, , signed".into(),
            prefix: String::new(),
            starts_on: "2026-02-01".into(),
            ends_on: String::new(),
            ..before.clone()
        };
        let changes = typed.changes(&before, 3)?;
        assert_eq!(changes.title, None);
        assert_eq!(
            changes.tags,
            Some(vec!["home".to_string(), "signed".to_string()])
        );
        assert_eq!(changes.prefix, Some(RecordPrefix::default()));
        assert_eq!(date_text(changes.starts_on.flatten()), "2026-02-01");
        assert_eq!(changes.ends_on, Some(None));

        let unnamed = Details {
            name: " ".into(),
            ..before.clone()
        };
        assert!(unnamed.changes(&before, 3).is_err());
        Ok(())
    }
}
