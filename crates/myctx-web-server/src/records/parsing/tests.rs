use myctx_console_api::records::DocumentDetailQuery;
use rstest::rstest;

use super::text_page;

#[rstest]
#[case::nothing_asked(None, None, (0, 50_000))]
#[case::too_small(Some(-50), Some(500), (0, 1_000))]
#[case::too_large(Some(i64::from(i32::MAX)), Some(999_999), (i32::MAX - 1, 100_000))]
fn text_pages_have_limits(
    #[case] text_offset: Option<i64>,
    #[case] max_text_chars: Option<i64>,
    #[case] expected: (i32, i32),
) {
    let query = DocumentDetailQuery {
        text_offset,
        max_text_chars,
        ..DocumentDetailQuery::default()
    };
    assert_eq!(text_page(&query), expected);
}
