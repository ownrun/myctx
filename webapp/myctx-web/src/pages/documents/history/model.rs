use myctx_wire::content::{ContentVersionDetailResponse, ContentVersionSummary};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryMode {
    Diff,
    Snapshot,
}

impl HistoryMode {
    pub fn from_query(raw: Option<&str>) -> Self {
        if raw.is_some_and(|s| s.eq_ignore_ascii_case("snapshot")) {
            Self::Snapshot
        } else {
            Self::Diff
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum BaseVersionState {
    Initial,
    HiddenEarlier,
    Loaded(Box<ContentVersionDetailResponse>),
    Failed { version: i32, message: String },
}

pub type HistoryStateUpdate = (HistoryMode, Option<i32>, Option<i32>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InitialVersionSelection {
    pub(super) force_snapshot: bool,
    pub(super) selected_version: Option<i32>,
    pub(super) compare_from: Option<i32>,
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
