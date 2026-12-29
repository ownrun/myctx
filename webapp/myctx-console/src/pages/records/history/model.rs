use myctx_console_api::records::{ContentDocumentDetailResponse, ContentVersionSummary};
use myctx_types::RecordKind;

use crate::diff::MetadataChange;
pub use crate::routes::HistoryMode;
use crate::ui::format_bytes;

#[derive(Debug, Clone)]
pub(super) enum BaseVersionState {
    Initial,
    HiddenEarlier,
    Loaded(Box<ContentDocumentDetailResponse>),
    Failed { version: i32, message: String },
}

pub type HistoryStateUpdate = (HistoryMode, Option<i32>, Option<i32>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InitialVersionSelection {
    pub(super) force_snapshot: bool,
    pub(super) selected_version: Option<i32>,
    pub(super) compare_from: Option<i32>,
}

/// What a version changed, such as "Changed name, tags". The first one changed nothing.
pub(super) fn changed_text(kind: RecordKind, version: &ContentVersionSummary) -> Option<String> {
    if version.version == 1 {
        return None;
    }
    let (title, body) = match kind {
        RecordKind::Document => ("title", "text"),
        RecordKind::File => ("name", "description"),
    };
    let changed: Vec<&str> = [
        ("contents", "contents"),
        ("title", title),
        ("body", body),
        ("prefix", "prefix"),
        ("tags", "tags"),
        ("starts_on", "start date"),
        ("ends_on", "end date"),
    ]
    .into_iter()
    .filter(|(field, _)| version.changed_fields.iter().any(|name| name == field))
    .map(|(_, label)| label)
    .collect();
    (!changed.is_empty()).then(|| format!("Changed {}", changed.join(", ")))
}

/// Whether the server knows the tags and dates of these versions. For an old version of a file it answers with those of today.
pub(super) fn knows_details(versions: &[ContentVersionSummary], numbers: &[i32]) -> bool {
    numbers.iter().all(|number| {
        versions
            .iter()
            .any(|row| row.version == *number && row.tags.is_some())
    })
}

/// The contents of two versions of a file, if they differ. The text of both is compared on its own.
/// Each comes with its number and its size, because the list has only the newest versions.
pub(super) fn contents_change(
    versions: &[ContentVersionSummary],
    (before, size_before): (i32, Option<u64>),
    (after, size_after): (i32, Option<u64>),
) -> Option<MetadataChange> {
    let row = |number: i32| versions.iter().find(|row| row.version == number);
    let named = |number: i32, size: Option<u64>| match size.map(format_bytes) {
        Some(size) => format!("v{number} \u{00B7} {size}"),
        None => format!("v{number}"),
    };
    // A version that is deleted or hidden may have changed them.
    let changed = (before.min(after) + 1..=before.max(after)).any(|number| {
        row(number).is_none_or(|row| row.changed_fields.iter().any(|name| name == "contents"))
    });
    changed.then(|| MetadataChange {
        field: "Contents",
        before: named(before, size_before),
        after: named(after, size_after),
    })
}

/// Sort versions newest-first and resolve initial selected version and compare base.
pub(super) fn resolve_initial_version_selection(
    versions: &mut [ContentVersionSummary],
    existing_version: Option<i32>,
    existing_compare_from: Option<i32>,
) -> InitialVersionSelection {
    versions.sort_by_key(|a| std::cmp::Reverse(a.version));
    let force_snapshot = versions.len() < 2;
    let selected_version = existing_version
        .filter(|v| versions.iter().any(|row| row.version == *v))
        .or_else(|| versions.first().map(|v| v.version));
    let compare_from =
        selected_version.and_then(|v| resolve_compare_base(versions, v, existing_compare_from));
    InitialVersionSelection {
        force_snapshot,
        selected_version,
        compare_from,
    }
}

/// Choose the comparison base version: honor a valid explicit `compare_from`, otherwise
/// pick the closest preceding version strictly below `selected_version`.
pub(super) fn resolve_compare_base(
    sorted_desc_versions: &[ContentVersionSummary],
    selected_version: i32,
    explicit_compare_from: Option<i32>,
) -> Option<i32> {
    explicit_compare_from
        .filter(|c| sorted_desc_versions.iter().any(|row| row.version == *c))
        .or_else(|| {
            sorted_desc_versions
                .iter()
                .find(|row| row.version < selected_version)
                .map(|row| row.version)
        })
}
