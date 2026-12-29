use std::collections::BTreeSet;

use myctx_console_api::content::ContentOverviewResponse;
use myctx_types::CircleName;

use crate::ui::{DropdownOption, IconName};

/// Every space with a record the person can see, also those of others who shared a single one.
pub fn space_menu_options(
    overview: Option<ContentOverviewResponse>,
    selected: &str,
) -> Vec<DropdownOption> {
    let mut opts = vec![
        DropdownOption::new("", "All spaces")
            .icon(IconName::Layers)
            .checked(selected.is_empty()),
    ];
    if let Some(ov) = overview {
        let mine = ov.allowed_spaces;
        let circles: BTreeSet<CircleName> = ov.circles.into_iter().map(|c| c.circle).collect();
        opts.extend(ov.spaces.into_iter().map(|sp| {
            let is_circle = circles.iter().any(|c| c.as_str() == sp.space.as_str());
            let checked = selected == sp.space;
            let label = sp.space.as_str().to_string();
            DropdownOption::new(label.clone(), label)
                .detail(if is_circle {
                    "Circle"
                } else if mine.contains(&sp.space) {
                    "Personal"
                } else {
                    "Shared with me"
                })
                .icon(if is_circle {
                    IconName::Users
                } else {
                    IconName::User
                })
                .checked(checked)
        }));
    }
    opts
}
