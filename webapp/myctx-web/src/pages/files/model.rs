use myctx_wire::auth::UploadCapabilitiesView;

use crate::ui::format_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UploadTargetMode {
    PrivateDoc,
    AttachToDoc,
}

pub(super) fn can_upload_any(can_access_vault: bool, uploads: &UploadCapabilitiesView) -> bool {
    can_access_vault && (uploads.single_shot_enabled || uploads.multipart_enabled)
}

pub(super) fn initial_upload_target_mode(uploads: &UploadCapabilitiesView) -> UploadTargetMode {
    if uploads.single_shot_enabled {
        UploadTargetMode::PrivateDoc
    } else {
        UploadTargetMode::AttachToDoc
    }
}

/// Validate a staged file's byte length against `max_blob_bytes` (0 means unspecified limit).
/// Returns an error message when invalid, or `None` when acceptable.
pub(super) fn validate_staged_file_size(size_bytes: u64, max_blob_bytes: u64) -> Option<String> {
    if size_bytes == 0 || (max_blob_bytes > 0 && size_bytes > max_blob_bytes) {
        if max_blob_bytes > 0 {
            Some(format!(
                "Choose a non-empty file up to {}.",
                format_bytes(max_blob_bytes)
            ))
        } else {
            Some("Choose a non-empty file within the upload limit.".to_string())
        }
    } else {
        None
    }
}
