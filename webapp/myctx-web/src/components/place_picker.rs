use leptos::prelude::*;
use myctx_types::{RecordPrefix, RecordPrefixError, SpaceName};

use super::prefix_field::PrefixField;
use crate::ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, IconName, format_place,
};

/// Where a record is: its space and prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub space: SpaceName,
    pub prefix: RecordPrefix,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format_place(&self.space, &self.prefix))
    }
}

/// The place that a person picks for a new file.
#[derive(Clone, Copy)]
pub struct PlaceChoice {
    home: StoredValue<SpaceName>,
    space: RwSignal<SpaceName>,
    prefix: RwSignal<String>,
}

impl PlaceChoice {
    pub fn new(home: SpaceName) -> Self {
        Self {
            space: RwSignal::new(home.clone()),
            home: StoredValue::new(home),
            prefix: RwSignal::new(String::new()),
        }
    }

    /// Back to the personal space, because attaching a file shares it with nobody. It gets the prefix of its
    /// document if that is in the personal space too.
    pub fn reset(self, document: Option<&Place>) {
        let home = self.home.get_value();
        self.set(Place {
            prefix: document
                .filter(|place| place.space == home)
                .map(|place| place.prefix.clone())
                .unwrap_or_default(),
            space: home,
        });
    }

    fn set(self, place: Place) {
        self.space.set(place.space);
        self.prefix.set(place.prefix.into_inner());
    }

    pub fn chosen(self) -> Result<Place, RecordPrefixError> {
        Ok(Place {
            space: self.space.get(),
            prefix: self
                .prefix
                .with(|prefix| RecordPrefix::try_new(prefix.as_str()))?,
        })
    }
}

/// Shows where a new file goes, and offers the place of its document if that is another one.
#[component]
pub fn PlacePicker(
    choice: PlaceChoice,
    /// Where the person can add records.
    spaces: Signal<Vec<SpaceName>>,
    #[prop(into)] document: Signal<Option<Place>>,
    #[prop(optional, into)] disabled: Signal<bool>,
) -> impl IntoView {
    let home = choice.home.get_value();
    let is_home = {
        let home = home.clone();
        Memo::new(move |_| choice.space.with(|space| *space == home))
    };
    let options = Signal::derive(move || {
        let current = choice.space.get();
        spaces
            .get()
            .into_iter()
            .map(|space| {
                let mine = space == home;
                DropdownOption::new(space.as_str(), space.as_str())
                    .detail(if mine { "Personal" } else { "Circle" })
                    .icon(if mine {
                        IconName::User
                    } else {
                        IconName::Users
                    })
                    .checked(space == current)
            })
            .collect::<Vec<_>>()
    });
    let other = Memo::new(move |_| {
        document
            .get()
            .filter(|place| spaces.with(|spaces| spaces.contains(&place.space)))
            .filter(|place| choice.chosen().as_ref() != Ok(place))
    });
    view! {
        <div class="place-picker" role="group" aria-label="Where the file goes">
            <div class="place-fields">
                <div class="field">
                    <span class="place-label" aria-hidden="true">"Space"</span>
                    <DropdownMenu
                        label=Signal::derive(move || choice.space.get().into_inner())
                        aria_label=Signal::derive(move || format!("Space: {}", choice.space.get().as_str()))
                        options=options
                        variant=DropdownVariant::Secondary
                        align=DropdownAlign::Left
                        full_width=true
                        disabled=disabled
                        on_select=Callback::new(move |value: String| {
                            if let Ok(space) = SpaceName::try_new(value) {
                                choice.space.set(space);
                            }
                        })
                    />
                    <span class="hint">
                        {move || if is_home.get() {
                            "Only you see it until you share it.".to_string()
                        } else {
                            format!("Everybody in {} sees it.", choice.space.get().as_str())
                        }}
                    </span>
                </div>
                <PrefixField
                    space=Signal::derive(move || Some(choice.space.get()))
                    value=choice.prefix
                    disabled=disabled
                />
            </div>
            {move || other.get().map(|place| {
                let label = format!("Use the place of the document: {place}");
                view! {
                    <button
                        type="button"
                        class="btn btn-sm place-suggestion"
                        disabled=move || disabled.get()
                        on:click=move |_| choice.set(place.clone())
                    >
                        {label}
                    </button>
                }
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_file_stays_private_and_beside_its_document_only_at_home() -> anyhow::Result<()> {
        Owner::new().with(|| {
            let choice = PlaceChoice::new(SpaceName::try_new("alice")?);
            let place = |space: &str| -> anyhow::Result<_> {
                Ok(Place {
                    space: SpaceName::try_new(space)?,
                    prefix: RecordPrefix::try_new("Trips")?,
                })
            };
            choice.reset(Some(&place("household")?));
            assert_eq!(choice.chosen()?.to_string(), "alice");
            choice.reset(Some(&place("alice")?));
            assert_eq!(choice.chosen()?.to_string(), "alice / Trips");
            choice.set(place("household")?);
            assert_eq!(choice.chosen()?, place("household")?);
            Ok(())
        })
    }
}
