use myctx_console_api::Timestamp;
use myctx_console_api::records::ContentVersionSummary;

use super::model::{
    HistoryMode, InitialVersionSelection, resolve_compare_base, resolve_initial_version_selection,
};

fn ver_row(version: i32) -> anyhow::Result<ContentVersionSummary> {
    Ok(ContentVersionSummary {
        version_id: myctx_types::VersionUuid::now_v7(),
        version,
        changed_at: Timestamp::UNIX_EPOCH,
        changed_by: "alice".to_string(),
        actor_app: None,
        change_reason: None,
        changed_fields: Vec::new(),
        title: "Policy".to_string(),
        tags: Some(Vec::new()),
        starts_on: None,
        ends_on: None,
        body_chars: 120,
        contents: None,
    })
}

#[test]
fn history_mode_parses_query_case_insensitively() {
    assert_eq!(
        HistoryMode::from_query(Some("snapshot")),
        HistoryMode::Snapshot
    );
    assert_eq!(
        HistoryMode::from_query(Some("SNAPSHOT")),
        HistoryMode::Snapshot
    );
    assert_eq!(HistoryMode::from_query(Some("diff")), HistoryMode::Diff);
    assert_eq!(HistoryMode::from_query(None), HistoryMode::Diff);
}

#[test]
fn single_version_forces_snapshot_with_no_compare_base() -> anyhow::Result<()> {
    let mut rows = vec![ver_row(1)?];
    let sel = resolve_initial_version_selection(&mut rows, None, Some(1));
    assert_eq!(
        sel,
        InitialVersionSelection {
            force_snapshot: true,
            selected_version: Some(1),
            compare_from: Some(1),
        }
    );

    let mut rows2 = vec![ver_row(1)?];
    let sel2 = resolve_initial_version_selection(&mut rows2, None, None);
    assert_eq!(sel2.compare_from, None);
    assert!(sel2.force_snapshot);
    Ok(())
}

#[test]
fn multi_version_sorts_descending_and_resolves_explicit_or_previous_compare_base()
-> anyhow::Result<()> {
    let mut rows = vec![ver_row(1)?, ver_row(4)?, ver_row(2)?];
    let sel = resolve_initial_version_selection(&mut rows, Some(99), Some(1));
    assert_eq!(
        rows.iter().map(|r| r.version).collect::<Vec<_>>(),
        vec![4, 2, 1]
    );
    assert_eq!(
        sel,
        InitialVersionSelection {
            force_snapshot: false,
            selected_version: Some(4),
            compare_from: Some(1),
        }
    );

    // Invalid explicit compare_from falls back to the nearest earlier version.
    assert_eq!(resolve_compare_base(&rows, 4, Some(99)), Some(2));
    assert_eq!(resolve_compare_base(&rows, 2, None), Some(1));
    assert_eq!(resolve_compare_base(&rows, 1, None), None);
    Ok(())
}
