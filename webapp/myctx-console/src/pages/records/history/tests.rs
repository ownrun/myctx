use myctx_console_api::Timestamp;
use myctx_console_api::records::ContentVersionSummary;
use myctx_types::RecordKind;

use super::model::{
    HistoryMode, InitialVersionSelection, changed_text, contents_change, knows_details,
    resolve_compare_base, resolve_initial_version_selection,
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
        new_readers: None,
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

#[test]
fn a_version_says_what_it_changed() -> anyhow::Result<()> {
    let mut first = ver_row(1)?;
    first.changed_fields = vec!["title".to_string()];
    assert_eq!(changed_text(RecordKind::File, &first), None);
    let mut second = ver_row(2)?;
    assert_eq!(changed_text(RecordKind::File, &second), None);
    second.changed_fields = ["tags", "prefix", "title", "body"]
        .map(str::to_string)
        .to_vec();
    assert_eq!(
        changed_text(RecordKind::File, &second).as_deref(),
        Some("Changed name, description, prefix, tags")
    );
    assert_eq!(
        changed_text(RecordKind::Document, &second).as_deref(),
        Some("Changed title, text, prefix, tags")
    );
    Ok(())
}

#[test]
fn an_old_version_of_a_file_does_not_know_its_tags_and_dates() -> anyhow::Result<()> {
    let mut old = ver_row(1)?;
    old.tags = None;
    let rows = [ver_row(2)?, old];
    assert!(knows_details(&rows, &[2]));
    assert!(!knows_details(&rows, &[1]));
    assert!(!knows_details(&rows, &[1, 2]));
    Ok(())
}

#[test]
fn a_comparison_names_the_contents_only_if_they_can_differ() -> anyhow::Result<()> {
    let row = |version: i32, changed: &str| {
        let mut row = ver_row(version)?;
        row.changed_fields = vec![changed.to_string()];
        anyhow::Ok(row)
    };
    // Version 5 is deleted, and the list does not reach back to version 1.
    let rows = [
        row(6, "tags")?,
        row(4, "title")?,
        row(3, "contents")?,
        row(2, "tags")?,
    ];
    let change = |before, after| contents_change(&rows, (before, Some(1024)), (after, None));
    let differs = |before, after| change(before, after).is_some();
    assert!(!differs(1, 2));
    assert!(differs(1, 4) && differs(4, 1));
    assert!(!differs(3, 4));
    assert!(differs(4, 6));
    let named = change(1, 4).map(|change| (change.before, change.after));
    assert_eq!(
        named,
        Some(("v1 \u{00B7} 1.0 KB".to_string(), "v4".to_string()))
    );
    Ok(())
}
