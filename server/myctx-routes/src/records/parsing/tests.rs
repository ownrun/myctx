use myctx_console_api::records::{DocumentDetailQuery, VersionDetailQuery};
use myctx_records::documents::compute_body_pagination;

use super::*;
use crate::search::parsing::normalize_opt_filter;

#[test]
fn detail_query_clamping_and_pagination() -> anyhow::Result<()> {
    let defaults = parse_detail_params(&DocumentDetailQuery::default());
    assert_eq!(defaults.body_offset, 0);
    assert_eq!(defaults.max_body_chars, 50_000);
    assert!(!defaults.include_archived);

    let clamped = parse_detail_params(&DocumentDetailQuery {
        body_offset: Some(-50),
        max_body_chars: Some(500),
        include_archived: Some(true),
    });
    assert_eq!(clamped.body_offset, 0);
    assert_eq!(clamped.max_body_chars, 1_000);
    assert!(clamped.include_archived);

    let clamped_hi = parse_detail_params(&DocumentDetailQuery {
        body_offset: Some(1000),
        max_body_chars: Some(999_999),
        include_archived: None,
    });
    assert_eq!(clamped_hi.body_offset, 1000);
    assert_eq!(clamped_hi.max_body_chars, 100_000);

    let max_offset = parse_detail_params(&DocumentDetailQuery {
        body_offset: Some(i64::from(i32::MAX)),
        max_body_chars: None,
        include_archived: None,
    });
    assert_eq!(max_offset.body_offset, i32::MAX - 1);
    assert_eq!(
        normalize_opt_filter(Some("  Школа ")).as_deref(),
        Some("школа")
    );
    assert_eq!(clamped_hi.max_body_chars, 100_000);

    // Body pagination math
    assert_eq!(
        compute_body_pagination(0, 120_000, 50_000),
        (120_000, 0, true, Some(50_000))
    );
    assert_eq!(
        compute_body_pagination(100_000, 120_000, 20_000),
        (120_000, 100_000, false, None)
    );
    assert_eq!(
        compute_body_pagination(200_000, 120_000, 0),
        (120_000, 200_000, false, None)
    );
    Ok(())
}

#[test]
fn version_detail_query_clamping() {
    let defaults = parse_version_detail_params(&VersionDetailQuery::default());
    assert_eq!(defaults.body_offset, 0);
    assert_eq!(defaults.max_body_chars, 50_000);

    let clamped = parse_version_detail_params(&VersionDetailQuery {
        body_offset: Some(i64::from(i32::MAX)),
        max_body_chars: Some(500),
    });
    assert_eq!(clamped.body_offset, i32::MAX - 1);
    assert_eq!(clamped.max_body_chars, 1_000);
}
