use std::collections::BTreeSet;

use myctx_wire::content::ContentOverviewResponse;

use crate::ui::{DropdownOption, IconName};

/// Every space with a document the person can see. `allowed_spaces` leaves out the spaces of
/// documents shared directly with them.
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
        let circles: BTreeSet<String> = ov
            .circles
            .into_iter()
            .map(|c| c.circle.into_inner())
            .collect();
        opts.extend(ov.spaces.into_iter().map(|sp| {
            let is_circle = circles.contains(sp.space.as_str());
            let checked = selected == sp.space;
            let label = sp.space.as_str().to_string();
            DropdownOption::new(label.clone(), label)
                .detail(if is_circle { "Circle" } else { "Personal" })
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
