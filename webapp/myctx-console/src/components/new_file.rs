use leptos::prelude::*;
use myctx_console_api::transfers::NewFileDetails;
use myctx_types::{DocumentBody, Tag, UploadFilename, ValidationError};

use crate::editor::{EditorInputError, alias_lines, date_change};
use crate::ui::DateField;

/// What a new file gets besides its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFile {
    pub name: UploadFilename,
    pub description: DocumentBody,
    pub details: NewFileDetails,
}

/// What a person types about a new file.
#[derive(Clone, Copy)]
pub struct NewFileChoice {
    name: RwSignal<String>,
    description: RwSignal<String>,
    tags: RwSignal<String>,
    search_aliases: RwSignal<String>,
    starts_on: RwSignal<String>,
    ends_on: RwSignal<String>,
}

/// What a person typed with commas between.
fn listed(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

impl NewFileChoice {
    pub fn new() -> Self {
        let empty = || RwSignal::new(String::new());
        Self {
            name: empty(),
            description: empty(),
            tags: empty(),
            search_aliases: empty(),
            starts_on: empty(),
            ends_on: empty(),
        }
    }

    pub fn reset(self, name: String) {
        self.name.set(name);
        [
            self.description,
            self.tags,
            self.search_aliases,
            self.starts_on,
            self.ends_on,
        ]
        .into_iter()
        .for_each(|field| field.set(String::new()));
    }

    /// A sensitive file has no search aliases, because everybody who finds it can read them.
    pub fn chosen(self, sensitive: bool) -> Result<NewFile, EditorInputError> {
        let date = |field: RwSignal<String>| {
            field.with(|text| date_change(text, "").map(|change| change.flatten()))
        };
        Ok(NewFile {
            name: self
                .name
                .with(|name| UploadFilename::try_new(name.as_str()))
                .map_err(ValidationError::from)?,
            description: self
                .description
                .with(|text| DocumentBody::try_new(text.trim().into()))
                .map_err(ValidationError::from)?,
            details: NewFileDetails {
                title: None,
                tags: self
                    .tags
                    .with(|text| Tag::normalize_document_tags(&listed(text)))?,
                starts_on: date(self.starts_on)?,
                ends_on: date(self.ends_on)?,
                search_aliases: if sensitive {
                    Vec::new()
                } else {
                    self.search_aliases.with(|text| alias_lines(text))
                },
            },
        })
    }
}

#[component]
pub fn NewFileFields(choice: NewFileChoice, sensitive: Signal<bool>) -> impl IntoView {
    let text = |label: &'static str, hint: &'static str, value: RwSignal<String>| {
        view! {
            <label class="field">
                <span>{label}</span>
                <input
                    type="text"
                    autocomplete="off"
                    placeholder=hint
                    prop:value=move || value.get()
                    on:input=move |ev| value.set(event_target_value(&ev))
                />
            </label>
        }
    };
    let problem = move || choice.chosen(sensitive.get()).err();
    view! {
        <div class="file-details-form">
            {text("Filename", "", choice.name)}
            <label class="field">
                <span>"File description (optional)"</span>
                <textarea
                    rows="2"
                    prop:value=move || choice.description.get()
                    on:input=move |ev| choice.description.set(event_target_value(&ev))
                ></textarea>
            </label>
            <div class="file-details-fields">
                {text("Tags", "Such as home, contract", choice.tags)}
                <Show when=move || !sensitive.get()>
                    <label class="field">
                        <span>"Other words to find it by"</span>
                        <textarea
                            rows="2"
                            placeholder="One on each line"
                            prop:value=move || choice.search_aliases.get()
                            on:input=move |ev| choice.search_aliases.set(event_target_value(&ev))
                        ></textarea>
                    </label>
                </Show>
                <DateField label="Starts on" value=choice.starts_on />
                <DateField label="Ends on" value=choice.ends_on />
            </div>
            {move || problem().map(|err| view! {
                <p class="dest-err" role="alert">{err.to_string()}</p>
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_file_gets_what_the_person_typed() -> anyhow::Result<()> {
        let owner = Owner::new();
        owner.set();
        let choice = NewFileChoice::new();
        choice.reset("lease.pdf".into());
        let plain = choice.chosen(false)?;
        assert_eq!(plain.name.as_str(), "lease.pdf");
        assert!(plain.details.is_empty() && plain.description.as_ref().expose().is_empty());

        choice.description.set(" Two years\nwith Lee ".into());
        choice.tags.set("Home, , rent".into());
        choice
            .search_aliases
            .set("rent paper\n\nWashington, DC".into());
        choice.ends_on.set("2027-01-31".into());
        let file = choice.chosen(false)?;
        assert_eq!(file.description.as_ref().expose(), "Two years\nwith Lee");
        assert_eq!(file.details.tags, ["home", "rent"]);
        assert_eq!(
            file.details.search_aliases,
            ["rent paper", "washington, dc"]
        );
        assert_eq!(crate::ui::date_text(file.details.ends_on), "2027-01-31");
        assert!(choice.chosen(true)?.details.search_aliases.is_empty());

        choice.name.set(" ".into());
        assert!(choice.chosen(false).is_err());
        Ok(())
    }
}
