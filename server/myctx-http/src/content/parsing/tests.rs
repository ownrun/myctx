use myctx_store::compute_body_pagination;
use myctx_store::documents::DocumentSortOrder as SortOrder;
use myctx_types::MAX_QUERY_CHARS;
use rstest::rstest;

use super::*;
use crate::content::dto::*;

fn seg(text: &str, highlight: bool) -> SnippetSegment {
    SnippetSegment {
        text: text.to_string(),
        highlight,
    }
}

#[rstest]
#[case::empty("", "", vec![])]
#[case::plain_only("Plain summary text", "Plain summary text", vec![seg("Plain summary text", false)])]
#[case::single_match("Renew \u{2}passport\u{3} soon", "Renew passport soon", vec![seg("Renew ", false), seg("passport", true), seg(" soon", false)])]
#[case::bold_is_no_match("**Policy** for the \u{2}car\u{3}", "Policy for the car", vec![seg("Policy for the ", false), seg("car", true)])]
#[case::multiple_matches("\u{2}Alice\u{3} renewed \u{2}passport\u{3} in \u{2}2026\u{3}", "Alice renewed passport in 2026", vec![seg("Alice", true), seg(" renewed ", false), seg("passport", true), seg(" in ", false), seg("2026", true)])]
#[case::unterminated_trailing("Truncated \u{2}passpor", "Truncated passpor", vec![seg("Truncated passpor", false)])]
#[case::empty_markers("Before \u{2}\u{3} after", "Before  after", vec![seg("Before  after", false)])]
#[case::bilingual_ru("Нужно продлить \u{2}паспорт\u{3} до \u{2}весны\u{3}", "Нужно продлить паспорт до весны", vec![seg("Нужно продлить ", false), seg("паспорт", true), seg(" до ", false), seg("весны", true)])]
#[case::literal_html_untouched("Check <b>tag</b> and \u{2}match\u{3}", "Check <b>tag</b> and match", vec![seg("Check <b>tag</b> and ", false), seg("match", true)])]
fn parse_search_snippet_cases(
    #[case] raw: &str,
    #[case] expected_plain: &str,
    #[case] expected_segments: Vec<SnippetSegment>,
) {
    let (plain, segments) = parse_search_snippet(raw);
    assert_eq!(plain, expected_plain);
    assert_eq!(segments, expected_segments);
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
fn documents_query_clamping_and_defaults() -> anyhow::Result<()> {
    let defaults = parse_documents_params(&RawDocumentsQuery::default())?;
    assert_eq!(defaults.query, None);
    assert_eq!(defaults.space, None);
    assert!(defaults.tags.is_empty());
    assert_eq!(defaults.origin, None);
    assert_eq!(defaults.source_prefix, None);
    assert_eq!(defaults.expiring_days, None);
    assert!(!defaults.include_archived);
    assert_eq!(defaults.sort, None);
    assert_eq!(defaults.limit, 30);
    assert_eq!(defaults.offset, 0);

    // Empty strings treated cleanly as omitted
    let empties = parse_documents_params(&RawDocumentsQuery {
        q: Some("   ".into()),
        kind: None,
        space: Some("".into()),
        prefix: Some(" ".into()),
        tag: Some("  ".into()),
        tags: Some(" , , ".into()),
        origin: Some("  ".into()),
        source_prefix: Some(" ".into()),
        expiring_days: Some("".into()),
        include_archived: Some("".into()),
        sort: Some("  ".into()),
        limit: Some("".into()),
        offset: Some("".into()),
    })?;
    assert_eq!(empties, defaults);

    // Out-of-range values clamp cleanly; multi-tag merges legacy `tag` + `tags` with Unicode folding & dedup
    let clamped_hi = parse_documents_params(&RawDocumentsQuery {
        q: Some("  Passport  ".into()),
        kind: None,
        space: Some(" Family ".into()),
        prefix: Some(" Taxes/2026 ".into()),
        tag: Some(" Travel ".into()),
        tags: Some("Школа, travel , Kid1 ".into()),
        origin: Some("EMAIL".into()),
        source_prefix: Some("019A2B3C4D5E".into()),
        expiring_days: Some("99999".into()),
        include_archived: Some("true".into()),
        sort: Some(" TITLE ".into()),
        limit: Some("999".into()),
        offset: Some("99999".into()),
    })?;
    assert_eq!(clamped_hi.query.as_deref(), Some("Passport"));
    assert_eq!(clamped_hi.space.as_deref(), Some("family"));
    assert_eq!(
        clamped_hi.prefix.as_ref().map(RecordPrefix::as_str),
        Some("Taxes/2026")
    );
    assert_eq!(clamped_hi.tags, vec!["школа", "travel", "kid1"]);
    assert_eq!(clamped_hi.origin, Some(OriginFilter::Email));
    assert_eq!(
        clamped_hi.source_prefix.as_ref().map(SourcePrefix::as_str),
        Some("019a2b3c4d5e")
    );
    assert_eq!(
        clamped_hi
            .source_prefix
            .as_ref()
            .map(SourcePrefix::email_external_key_prefix)
            .as_deref(),
        Some("email:019a2b3c4d5e:")
    );
    assert_eq!(clamped_hi.expiring_days, Some(3650));
    assert!(clamped_hi.include_archived);
    assert_eq!(clamped_hi.sort, Some(SortOrder::Title));
    assert_eq!(clamped_hi.limit, 50);
    assert_eq!(clamped_hi.offset, 5000);

    let clamped_lo = parse_documents_params(&RawDocumentsQuery {
        origin: Some("note".into()),
        expiring_days: Some("-10".into()),
        limit: Some("0".into()),
        offset: Some("-5".into()),
        ..Default::default()
    })?;
    assert_eq!(clamped_lo.origin, Some(OriginFilter::Note));
    assert_eq!(clamped_lo.expiring_days, Some(1));
    assert_eq!(clamped_lo.limit, 1);
    assert_eq!(clamped_lo.offset, 0);
    Ok(())
}

#[rstest]
#[case::both(None, None, Some(None))]
#[case::files(Some("file"), None, Some(Some(RecordKind::File)))]
#[case::mail_is_a_document(None, Some("email"), Some(Some(RecordKind::Document)))]
#[case::unknown(Some("folder"), None, None)]
fn search_kinds(
    #[case] kind: Option<&str>,
    #[case] origin: Option<&str>,
    #[case] expected: Option<Option<RecordKind>>,
) {
    let query = RawDocumentsQuery {
        q: Some("lease".into()),
        kind: kind.map(str::to_string),
        origin: origin.map(str::to_string),
        ..Default::default()
    };
    let found = parse_search_params(&query).ok();
    assert_eq!(found.map(|params| params.kind), expected);
    assert!(parse_search_params(&RawDocumentsQuery { q: None, ..query }).is_err());
}

#[test]
fn documents_query_rejects_invalid_tags_origin_and_source_prefix() -> anyhow::Result<()> {
    // More tags than a document can have
    let too_many_tags = (0..=Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        parse_documents_params(&RawDocumentsQuery {
            tags: Some(too_many_tags),
            ..Default::default()
        })
        .is_err()
    );
    // As many tags as a document can have
    let most_tags = (0..Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        parse_documents_params(&RawDocumentsQuery {
            tags: Some(most_tags),
            ..Default::default()
        })?
        .tags
        .len(),
        Tag::MAX_PER_DOCUMENT
    );

    // Invalid origin allowlist
    assert!(
        parse_documents_params(&RawDocumentsQuery {
            origin: Some("sms".into()),
            ..Default::default()
        })
        .is_err()
    );

    // Invalid source_prefix: too short, too long, non-hex
    ["1234567", &"a".repeat(33), "zzzzzzzz", "1234-5678"]
        .into_iter()
        .for_each(|bad| {
            assert!(
                parse_documents_params(&RawDocumentsQuery {
                    source_prefix: Some(bad.into()),
                    ..Default::default()
                })
                .is_err(),
                "expected source_prefix `{bad}` to be rejected"
            );
        });
    // Valid 8-char and 32-char hex prefixes accepted
    let prefix8 = parse_source_prefix(Some("deadbeef"))?;
    assert_eq!(prefix8.as_ref().map(SourcePrefix::as_str), Some("deadbeef"));
    assert_eq!(
        prefix8
            .as_ref()
            .map(SourcePrefix::email_external_key_prefix)
            .as_deref(),
        Some("email:deadbeef:")
    );
    let hex32 = "0123456789abcdef0123456789abcdef";
    let prefix32 = parse_source_prefix(Some(hex32))?;
    assert_eq!(prefix32.as_ref().map(SourcePrefix::as_str), Some(hex32));
    assert_eq!(
        prefix32
            .as_ref()
            .map(SourcePrefix::email_external_key_prefix)
            .as_deref(),
        Some(format!("email:{hex32}:").as_str())
    );
    Ok(())
}

#[test]
fn invalid_integer_preserves_the_parse_error_without_echoing_the_input() -> anyhow::Result<()> {
    let Err(err) = parse_opt_i64(Some("private text"), "limit") else {
        anyhow::bail!("accepted an invalid limit");
    };
    assert!(matches!(err, QueryError::Integer { name: "limit", .. }));
    assert!(std::error::Error::source(&err).is_some_and(|e| e.is::<std::num::ParseIntError>()));
    assert!(!err.to_string().contains("private text"));
    Ok(())
}

#[test]
fn documents_query_rejects_oversized_q_and_malformed_numbers() -> anyhow::Result<()> {
    let too_long = "a".repeat(MAX_QUERY_CHARS + 1);
    let Err(err) = parse_documents_params(&RawDocumentsQuery {
        q: Some(too_long),
        ..Default::default()
    }) else {
        anyhow::bail!("expected error for oversized query");
    };
    assert_eq!(err, QueryError::TooLong);

    let at_limit = "a".repeat(MAX_QUERY_CHARS);
    assert!(
        parse_documents_params(&RawDocumentsQuery {
            q: Some(at_limit),
            ..Default::default()
        })
        .is_ok()
    );

    assert!(
        parse_documents_params(&RawDocumentsQuery {
            limit: Some("abc".into()),
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        parse_documents_params(&RawDocumentsQuery {
            include_archived: Some("maybe".into()),
            ..Default::default()
        })
        .is_err()
    );
    Ok(())
}

#[rstest]
#[case::omitted(None, Ok(None))]
#[case::empty(Some(""), Ok(None))]
#[case::whitespace(Some("   "), Ok(None))]
#[case::updated(Some("updated"), Ok(Some(SortOrder::Updated)))]
#[case::created(Some("  CREATED "), Ok(Some(SortOrder::Created)))]
#[case::title(Some("Title"), Ok(Some(SortOrder::Title)))]
#[case::expiring(Some("expiring"), Ok(Some(SortOrder::Expiring)))]
#[case::version(Some("VERSION"), Ok(Some(SortOrder::Version)))]
#[case::relevance(Some("relevance"), Ok(Some(SortOrder::Relevance)))]
#[case::rejects_unknown(Some("drop_table"), Err(QueryError::Sort))]
#[case::rejects_sql_injection(Some("updated; DROP TABLE context.records"), Err(QueryError::Sort))]
#[case::rejects_desc_suffix(Some("updated_desc"), Err(QueryError::Sort))]
fn parse_sort_param_cases(
    #[case] raw: Option<&str>,
    #[case] expected: Result<Option<SortOrder>, QueryError>,
) {
    assert_eq!(parse_sort_param(raw), expected);
}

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

#[rstest]
#[case::pdf(true, "application/pdf", Some(myctx_types::PreviewKind::Pdf))]
#[case::png(true, "image/png", Some(myctx_types::PreviewKind::Image))]
#[case::jpeg_upper(true, "IMAGE/JPEG", Some(myctx_types::PreviewKind::Image))]
#[case::heic(true, "image/heic", Some(myctx_types::PreviewKind::Image))]
#[case::text_plain(
    true,
    "text/plain; charset=utf-8",
    Some(myctx_types::PreviewKind::Text)
)]
#[case::markdown(true, "text/markdown", Some(myctx_types::PreviewKind::Text))]
#[case::json(true, "application/json", Some(myctx_types::PreviewKind::Text))]
#[case::yaml(true, "application/x-yaml", Some(myctx_types::PreviewKind::Text))]
#[case::rejects_svg(true, "image/svg+xml", None)]
#[case::rejects_html(true, "text/html", None)]
#[case::rejects_octet(true, "application/octet-stream", None)]
#[case::not_downloadable(false, "application/pdf", None)]
fn classify_preview_kind_cases(
    #[case] downloadable: bool,
    #[case] mime: &str,
    #[case] expected: Option<myctx_types::PreviewKind>,
) {
    assert_eq!(classify_preview_kind(downloadable, mime), expected);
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

#[test]
fn axum_query_extractors_preserve_empty_string_and_truthy_bool_semantics() -> anyhow::Result<()> {
    use axum::extract::Query;
    use axum::http::Uri;
    use myctx_types::{DocumentSortOrder, FileKind, OriginFilter, SourcePrefix, SpaceName};
    use myctx_wire::circles::CirclesListQuery;

    let uri = |s: &str| -> anyhow::Result<Uri> { Ok(s.parse::<Uri>()?) };

    // OverviewQuery: blank space -> None, valid space -> normalized SpaceName.
    let Query(ov_blank) =
        Query::<OverviewQuery>::try_from_uri(&uri("/api/content/overview?space=")?)?;
    assert_eq!(ov_blank.space, None);
    let Query(ov_ok) =
        Query::<OverviewQuery>::try_from_uri(&uri("/api/content/overview?space=Family")?)?;
    assert_eq!(ov_ok.space, Some(SpaceName::try_new("family")?));

    // DocumentsQuery via Axum Query<T>: empty strings, truthy flags, case-insensitive enums.
    let Query(docs_empty) = Query::<DocumentsQuery>::try_from_uri(&uri(
        "/api/content/documents?q=&space=&origin=&source_prefix=&expiring_days=&include_archived=&sort=&limit=&offset=",
    )?)?;
    assert_eq!(docs_empty.space, None);
    assert_eq!(docs_empty.origin, None);
    assert_eq!(docs_empty.source_prefix, None);
    assert_eq!(docs_empty.expiring_days, None);
    assert_eq!(docs_empty.include_archived, None);
    assert_eq!(docs_empty.sort, None);
    assert_eq!(docs_empty.limit, None);
    assert_eq!(docs_empty.offset, None);

    let Query(docs_full) = Query::<DocumentsQuery>::try_from_uri(&uri(
        "/api/content/documents?space=Family&origin=EMAIL&source_prefix=019A2B3C&expiring_days=30&include_archived=1&sort=TITLE&limit=25&offset=10",
    )?)?;
    assert_eq!(docs_full.space, Some(SpaceName::try_new("family")?));
    assert_eq!(docs_full.origin, Some(OriginFilter::Email));
    assert_eq!(
        docs_full.source_prefix,
        Some(SourcePrefix::try_new("019a2b3c")?)
    );
    assert_eq!(docs_full.expiring_days, Some(30));
    assert_eq!(docs_full.include_archived, Some(true));
    assert_eq!(docs_full.sort, Some(DocumentSortOrder::Title));
    assert_eq!(docs_full.limit, Some(25));
    assert_eq!(docs_full.offset, Some(10));

    // FilesQuery: case-insensitive kind, blank space/limit, invalid kind rejected.
    let Query(files_ok) = Query::<FilesQuery>::try_from_uri(&uri(
        "/api/content/files?kind=PDF&space=Family&limit=10",
    )?)?;
    assert_eq!(files_ok.kind, Some(FileKind::Pdf));
    assert_eq!(files_ok.space, Some(SpaceName::try_new("family")?));
    assert_eq!(files_ok.limit, Some(10));
    let Query(files_blank) =
        Query::<FilesQuery>::try_from_uri(&uri("/api/content/files?kind=&space=&limit=")?)?;
    assert_eq!(files_blank.kind, None);
    assert_eq!(files_blank.space, None);
    assert_eq!(files_blank.limit, None);
    assert!(Query::<FilesQuery>::try_from_uri(&uri("/api/content/files?kind=exe")?).is_err());

    // DocumentDetailQuery, VersionDetailQuery, FileDownloadQuery, CirclesListQuery.
    let Query(det) = Query::<DocumentDetailQuery>::try_from_uri(&uri(
        "/api/content/documents/x?body_offset=-50&max_body_chars=500&include_archived=yes",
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
