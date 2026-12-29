use myctx_console_api::search::ArchivedFilter;
use myctx_types::RecordKind;

use super::model::{FilesFilter, validate_staged_file_size};
use crate::routes::{ConsoleRoute, FileShow};

#[test]
fn a_filter_survives_the_address_and_asks_for_one_kind_of_files() {
    FileShow::VARIANTS.into_iter().for_each(|show| {
        let filter = FilesFilter {
            show,
            ..FilesFilter::default()
        };
        let href = filter.clone().into_route().to_href();
        let back = ConsoleRoute::from_search(href.trim_start_matches('/'));
        assert_eq!(FilesFilter::from_route(back), filter);
        let request = filter.into_request(None);
        assert_eq!(request.kind, Some(RecordKind::File));
        assert_eq!(
            (request.attached, request.sensitive, request.archived),
            match show {
                FileShow::All => (None, None, None),
                FileShow::Unattached => (Some(false), None, None),
                FileShow::Sensitive => (None, Some(true), None),
                FileShow::Archived => (None, None, Some(ArchivedFilter::Only)),
            }
        );
    });
}

#[test]
fn validate_staged_file_size_rejects_empty_and_oversized_files() {
    assert_eq!(
        validate_staged_file_size(0, 1024).as_deref(),
        Some("Choose a non-empty file up to 1.0 KB.")
    );
    assert_eq!(
        validate_staged_file_size(0, 0).as_deref(),
        Some("Choose a non-empty file within the upload limit.")
    );
    assert_eq!(validate_staged_file_size(1024, 1024), None);
    assert_eq!(
        validate_staged_file_size(1025, 1024).as_deref(),
        Some("Choose a non-empty file up to 1.0 KB.")
    );
    assert_eq!(validate_staged_file_size(500, 0), None);
}
