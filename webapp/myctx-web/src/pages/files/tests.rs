use myctx_wire::auth::UploadCapabilitiesView;

use super::model::{
    UploadTargetMode, can_upload_any, initial_upload_target_mode, validate_staged_file_size,
};

fn caps(single_shot: bool, multipart: bool, max_blob_bytes: u64) -> UploadCapabilitiesView {
    UploadCapabilitiesView {
        single_shot_enabled: single_shot,
        multipart_enabled: multipart,
        upload_cutoff_bytes: 5_000_000,
        max_blob_bytes,
    }
}

#[test]
fn upload_capabilities_and_initial_target_mode_gate_correctly() {
    let both = caps(true, true, 10_000);
    assert!(can_upload_any(true, &both));
    assert!(!can_upload_any(false, &both));
    assert_eq!(
        initial_upload_target_mode(&both),
        UploadTargetMode::PrivateDoc
    );

    let multipart_only = caps(false, true, 10_000);
    assert!(can_upload_any(true, &multipart_only));
    assert_eq!(
        initial_upload_target_mode(&multipart_only),
        UploadTargetMode::AttachToDoc
    );

    let none = caps(false, false, 10_000);
    assert!(!can_upload_any(true, &none));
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
