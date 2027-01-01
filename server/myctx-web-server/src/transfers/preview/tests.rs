use rstest::rstest;

use super::*;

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
#[case::yaml(true, "application/yaml", Some(myctx_types::PreviewKind::Text))]
#[case::old_yaml(true, "application/x-yaml", Some(myctx_types::PreviewKind::Text))]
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
