use myctx_console_api::records::{DocumentDetailQuery, VersionDetailQuery};
use myctx_console_api::search::{OverviewQuery, RecordsQuery, SnippetSegment};
use myctx_console_api::transfers::FileDownloadQuery;
use rstest::rstest;

use super::*;

fn seg(text: &str, highlight: bool) -> SnippetSegment {
    SnippetSegment {
        text: text.to_string(),
        highlight,
    }
}

#[test]
fn bold_is_stripped_and_matches_stay() {
    let segments = vec![
        seg("**Policy** for ", false),
        seg("car", true),
        seg("**", false),
    ];
    assert_eq!(
        strip_bold(segments),
        [seg("Policy for ", false), seg("car", true)]
    );
}

#[rstest]
#[case::plain("Hello world 2026.", "Hello world 2026.")]
#[case::markdown_table(
    "## Italy 2026 | City | Dates | |---|---| | Rome | Jun 1 |",
    "Italy 2026 City Dates Rome Jun 1"
)]
#[case::only_dividers("| --- | :---: | --- |", "")]
fn clean_browse_snippet_cases(#[case] raw: &str, #[case] expected: &str) {
    assert_eq!(clean_browse_snippet(raw), expected);
}

#[test]
fn records_query_defaults_and_limits() -> anyhow::Result<()> {
    let me = Username::try_new("alice")?;
    let list = |query| list_query(query, &me);
    let defaults = list(RecordsQuery::default())?;
    assert_eq!(defaults.filter, RecordFilter::default());
    assert_eq!(defaults.limit, 30);
    let blank = list(RecordsQuery {
        tags: Some(" \n \n ".into()),
        ..RecordsQuery::default()
    })?;
    assert_eq!(blank.filter, defaults.filter);

    let clamped = list(RecordsQuery {
        tags: Some("Школа\n travel \nHome,Work\n TRAVEL ".into()),
        limit: Some(999),
        ..RecordsQuery::default()
    })?;
    let tags = ["школа", "travel", "home,work"].map(str::to_owned).to_vec();
    assert_eq!((clamped.filter.tags, clamped.limit), (Some(tags), 50));
    let least = list(RecordsQuery {
        limit: Some(-5),
        ..RecordsQuery::default()
    })?;
    assert_eq!(least.limit, 1);

    let shared = |name| {
        list(RecordsQuery {
            shared_with: Some(name),
            ..RecordsQuery::default()
        })
    };
    assert_eq!(
        shared(SpaceName::try_new("alice")?)?.filter.shared_with,
        Some(SharedWith::Me)
    );
    let family = SpaceName::try_new("family")?;
    assert_eq!(
        shared(family.clone())?.filter.shared_with,
        Some(SharedWith::Name(family))
    );
    Ok(())
}

#[test]
fn too_many_tags_are_refused() {
    let tags = |count: usize| (0..count).map(|i| format!("t{i}\n")).collect::<String>();
    let most = Tag::MAX_PER_DOCUMENT;
    assert_eq!(
        parse_tags_filter(Some(&tags(most))).map(|tags| tags.len()),
        Ok(most)
    );
    assert_eq!(parse_tags_filter(Some(&tags(most + 1))), Err(TooManyTags));
}

#[test]
fn axum_query_extractors_preserve_empty_string_and_truthy_bool_semantics() -> anyhow::Result<()> {
    use axum::extract::Query;
    use axum::http::Uri;
    use myctx_console_api::access::CirclesListQuery;
    use myctx_types::{
        ArchivedFilter, DocumentSortOrder, FileKind, OriginFilter, PluginPrefix, SpaceName,
    };

    let uri = |s: &str| -> anyhow::Result<Uri> { Ok(s.parse::<Uri>()?) };

    // OverviewQuery: blank space -> None, valid space -> normalized SpaceName.
    let Query(ov_blank) =
        Query::<OverviewQuery>::try_from_uri(&uri("/api/content/overview?space=")?)?;
    assert_eq!(ov_blank.space, None);
    let Query(ov_ok) =
        Query::<OverviewQuery>::try_from_uri(&uri("/api/content/overview?space=Family")?)?;
    assert_eq!(ov_ok.space, Some(SpaceName::try_new("family")?));

    // RecordsQuery: empty strings, flags, case-insensitive enums, and no names of before.
    let Query(empty) = Query::<RecordsQuery>::try_from_uri(&uri(
        "/api/content/records?space=&origin=&plugin_prefix=&expiring_within_days=&archived=&file_type=&sort=&limit=&cursor=",
    )?)?;
    assert_eq!(empty, RecordsQuery::default());
    let Query(full) = Query::<RecordsQuery>::try_from_uri(&uri(
        "/api/content/records?space=Family&origin=EMAIL&plugin_prefix=019A2B3C&expiring_within_days=30&archived=only&file_type=PDF&attached=0&sort=TITLE&limit=25&cursor=abc,10",
    )?)?;
    assert_eq!(
        full,
        RecordsQuery {
            space: Some(SpaceName::try_new("family")?),
            origin: Some(OriginFilter::Email),
            plugin_prefix: Some(PluginPrefix::try_new("019a2b3c")?),
            expiring_within_days: Some(30),
            archived: Some(ArchivedFilter::Only),
            file_type: Some(FileKind::Pdf),
            attached: Some(false),
            sort: Some(DocumentSortOrder::Title),
            limit: Some(25),
            cursor: Some("abc,10".into()),
            ..RecordsQuery::default()
        }
    );
    [
        "kind=folder",
        "file_type=exe",
        "archived=true",
        "origin=sms",
        "plugin_prefix=1234567",
        "plugin_prefix=1234-5678",
        "sort=updated_desc",
        "limit=abc",
        "document_id=1",
        "shared_with=",
        "shared_with=+",
        "include_archived=1",
        "offset=10",
    ]
    .into_iter()
    .try_for_each(|bad| {
        let uri = uri(&format!("/api/content/records?{bad}"))?;
        assert!(Query::<RecordsQuery>::try_from_uri(&uri).is_err(), "{bad}");
        anyhow::Ok(())
    })?;

    // DocumentDetailQuery, VersionDetailQuery, FileDownloadQuery, CirclesListQuery.
    let Query(det) = Query::<DocumentDetailQuery>::try_from_uri(&uri(
        "/api/content/records/x?body_offset=-50&max_body_chars=500&include_archived=yes",
    )?)?;
    assert_eq!(det.body_offset, Some(-50));
    assert_eq!(det.max_body_chars, Some(500));
    assert_eq!(det.include_archived, Some(true));

    let Query(ver) = Query::<VersionDetailQuery>::try_from_uri(&uri(
        "/api/content/records/x/versions/1?body_offset=&max_body_chars=2000",
    )?)?;
    assert_eq!(ver.body_offset, None);
    assert_eq!(ver.max_body_chars, Some(2000));

    let Query(dl) =
        Query::<FileDownloadQuery>::try_from_uri(&uri("/api/content/files/x?version=&inline=1")?)?;
    assert_eq!(dl.version, None);
    assert_eq!(dl.inline, Some(true));
    assert!(
        Query::<FileDownloadQuery>::try_from_uri(&uri("/api/content/files/x?inline=maybe")?)
            .is_err()
    );

    let Query(circ) =
        Query::<CirclesListQuery>::try_from_uri(&uri("/api/circles?include_archived=0")?)?;
    assert_eq!(circ.include_archived, Some(false));
    assert!(
        Query::<CirclesListQuery>::try_from_uri(&uri("/api/circles?include_archived=maybe")?)
            .is_err()
    );

    Ok(())
}
