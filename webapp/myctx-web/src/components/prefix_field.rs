use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use leptos::prelude::*;
use myctx_types::{RecordPrefix, SpaceName};
use myctx_wire::content::PrefixSummary;

use crate::ui::DropdownOption;

static NEXT_FIELD_ID: AtomicU64 = AtomicU64::new(1);

/// The prefixes of all records that the person can see, for the rail, the filters and the field.
#[derive(Clone, Copy)]
pub struct KnownPrefixes {
    pub list: Signal<Vec<PrefixSummary>>,
    /// Load them again. Run it after a record got another prefix.
    #[allow(dead_code, reason = "for the pages that change the prefix of a record")]
    pub reload: Callback<()>,
}

impl KnownPrefixes {
    /// The tree of one space. Without a space, of all of them.
    pub fn tree(self, space: Option<&SpaceName>) -> Vec<PrefixNode> {
        self.list.with(|list| {
            prefix_tree(list.iter().filter(|p| space.is_none_or(|s| *s == p.space)))
        })
    }
}

/// A prefix that records have, or that is above one. The counts cover everything below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixNode {
    pub prefix: RecordPrefix,
    pub has_children: bool,
    pub documents: i64,
    pub files: i64,
}

impl PrefixNode {
    /// The prefix right above it.
    pub fn parent(&self) -> Option<RecordPrefix> {
        RecordPrefix::try_new(self.prefix.rsplit_once('/')?.0).ok()
    }
}

/// The prefixes with those above them, in the order of a tree. `travel` and `Travel` are one.
fn prefix_tree<'a>(prefixes: impl Iterator<Item = &'a PrefixSummary>) -> Vec<PrefixNode> {
    let mut nodes = BTreeMap::<Vec<String>, PrefixNode>::new();
    prefixes.for_each(|summary| {
        let parts: Vec<&str> = summary.prefix.as_str().split('/').collect();
        (1..=parts.len()).for_each(|depth| {
            let Ok(prefix) = RecordPrefix::try_new(parts[..depth].join("/")) else {
                return;
            };
            let key = parts[..depth].iter().map(|p| p.to_lowercase()).collect();
            let node = nodes.entry(key).or_insert(PrefixNode {
                prefix,
                has_children: false,
                documents: 0,
                files: 0,
            });
            node.has_children |= depth < parts.len();
            node.documents += summary.document_count;
            node.files += summary.file_count;
        });
    });
    nodes.into_values().collect()
}

/// The group "Prefix" of a filter menu. Its values start with `prefix:`.
pub fn prefix_menu_options(
    known: Option<KnownPrefixes>,
    space: Option<&SpaceName>,
    selected: Option<&RecordPrefix>,
) -> Vec<DropdownOption> {
    let nodes = known.map(|k| k.tree(space)).unwrap_or_default();
    if nodes.is_empty() {
        return Vec::new();
    }
    std::iter::once(
        DropdownOption::new("prefix:", "All prefixes")
            .group("Prefix")
            .checked(selected.is_none()),
    )
    .chain(nodes.into_iter().map(|node| {
        DropdownOption::new(format!("prefix:{}", node.prefix), node.prefix.to_string())
            .group("Prefix")
            .checked(selected.is_some_and(|s| same_prefix(s, &node.prefix)))
    }))
    .collect()
}

pub fn parse_prefix(raw: &str) -> Option<RecordPrefix> {
    RecordPrefix::try_new(raw).ok().filter(|p| !p.is_empty())
}

pub fn same_prefix(a: &RecordPrefix, b: &RecordPrefix) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// If `prefix` is `other` or above it.
pub fn holds_prefix(prefix: &RecordPrefix, other: &RecordPrefix) -> bool {
    let rest = other.to_lowercase();
    rest.strip_prefix(&prefix.to_lowercase())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The place of a record in its space. Suggests the prefixes that the person can see there. Read
/// `value` with `RecordPrefix::try_new`: an empty one removes the prefix.
#[component]
pub fn PrefixField(
    /// Whose prefixes to suggest. Without a space, those of all.
    #[prop(into)]
    space: Signal<Option<SpaceName>>,
    value: RwSignal<String>,
    #[prop(optional, into)] disabled: Signal<bool>,
) -> impl IntoView {
    let id = format!("prefix-{}", NEXT_FIELD_ID.fetch_add(1, Ordering::Relaxed));
    let (list_id, note_id) = (format!("{id}-list"), format!("{id}-note"));
    let known = use_context::<KnownPrefixes>();
    let problem =
        Memo::new(move |_| value.with(|v| RecordPrefix::try_new(v.as_str()).err()));
    view! {
        <div class="field">
            <label for=id.clone()>"Prefix"</label>
            <input
                id=id
                type="text"
                list=list_id.clone()
                autocomplete="off"
                placeholder="Such as Travel/2026"
                aria-describedby=note_id.clone()
                aria-invalid=move || problem.with(Option::is_some).then_some("true")
                disabled=move || disabled.get()
                prop:value=move || value.get()
                on:input=move |ev| value.set(event_target_value(&ev))
            />
            <datalist id=list_id>
                {move || {
                    known
                        .map(|k| k.tree(space.get().as_ref()))
                        .unwrap_or_default()
                        .into_iter()
                        .map(|node| view! { <option value=node.prefix.into_inner()></option> })
                        .collect_view()
                }}
            </datalist>
            <span id=note_id class="hint">
                {move || match problem.get() {
                    Some(err) => view! { <span class="field-error" role="alert">{err.to_string()}</span> }.into_any(),
                    None => "Sorts the records of a space. Everybody who can see the record sees it.".into_any(),
                }}
            </span>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tree_has_the_prefixes_above_and_one_spelling() -> anyhow::Result<()> {
        let summary = |prefix: &str, document_count, file_count| -> anyhow::Result<_> {
            Ok(PrefixSummary {
                space: SpaceName::try_new("alice")?,
                prefix: RecordPrefix::try_new(prefix)?,
                document_count,
                file_count,
            })
        };
        let tree = prefix_tree([
            summary("House", 0, 1)?,
            summary("House plans", 1, 0)?,
            summary("Travel/2026/Rome", 1, 2)?,
            summary("travel", 1, 0)?,
            summary("House/Boiler", 2, 0)?,
        ].iter());
        let shown: Vec<_> = tree
            .iter()
            .map(|n| (n.prefix.as_str(), n.has_children, n.documents, n.files))
            .collect();
        assert_eq!(
            shown,
            [
                ("House", true, 2, 1),
                ("House/Boiler", false, 2, 0),
                ("House plans", false, 1, 0),
                ("Travel", true, 2, 2),
                ("Travel/2026", true, 1, 2),
                ("Travel/2026/Rome", false, 1, 2),
            ]
        );
        Ok(())
    }
}
