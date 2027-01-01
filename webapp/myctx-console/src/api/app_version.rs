//! Was the server updated since this tab was opened?

use leptos::prelude::{ArcRwSignal, Get as _, GetUntracked as _, Set as _};

/// What a person reads when the tab and the server no longer fit together.
pub(crate) const UPDATED: &str = "myctx was updated. Reload the page.";

thread_local! {
    static WAS_UPDATED: ArcRwSignal<bool> = ArcRwSignal::new(false);
}

/// Once true, it stays so until the page is loaded again.
pub(crate) fn was_updated() -> bool {
    WAS_UPDATED.with(ArcRwSignal::get)
}

/// Compares the version that came with an answer with this tab, and says whether it is another one.
pub(super) fn note_version(answered: Option<&str>) -> bool {
    let updated = is_other_version(own_script().as_deref(), answered);
    WAS_UPDATED.with(|signal| {
        if updated && !signal.get_untracked() {
            signal.set(true);
        }
    });
    updated
}

fn own_script() -> Option<String> {
    web_sys::window()?
        .document()?
        .query_selector("script[type=module][src^='/assets/app.']")
        .ok()??
        .get_attribute("src")
}

/// Without both there is nothing to compare, for example if a proxy answered.
fn is_other_version(own_script: Option<&str>, answered: Option<&str>) -> bool {
    own_script
        .zip(answered)
        .is_some_and(|(script, version)| !script.contains(version))
}

#[cfg(test)]
mod tests {
    use super::is_other_version;

    #[test]
    fn only_another_version_is_an_update() {
        let script = Some("/assets/app.0123.js");
        [
            (script, Some("0123"), false),
            (script, Some("4567"), true),
            (script, None, false),
            (None, Some("4567"), false),
        ]
        .into_iter()
        .for_each(|(own_script, answered, updated)| {
            assert_eq!(is_other_version(own_script, answered), updated);
        });
    }
}
