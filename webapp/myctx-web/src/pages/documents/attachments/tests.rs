use myctx_wire::Timestamp;
use myctx_wire::content::{ContentFileView, PreviewKind};
use uuid::Uuid;

use super::model::{
    AttachmentKind, AttachmentKindCounts, UploadUiState, classify_attachment_kind,
    count_attachment_kinds, filter_attachments,
};
use crate::api::upload::{PendingInitAction, UploadPhase};

fn sample_file(
    id: u128,
    filename: &str,
    mime_type: &str,
    preview_kind: Option<PreviewKind>,
    description: &str,
) -> ContentFileView {
    ContentFileView {
        revision: 1,
        is_secret: false,
        id: Uuid::from_u128(id),
        filename: filename.to_string(),
        description: description.to_string(),
        mime_type: mime_type.to_string(),
        external_uri: None,
        size_bytes: Some(1024),
        downloadable: true,
        preview_kind,
        created_at: Timestamp::UNIX_EPOCH,
    }
}

#[test]
fn classify_and_count_attachment_kinds_handles_pdf_extension_mime_and_preview_kind() {
    let files = vec![
        sample_file(1, "policy.pdf", "application/octet-stream", None, ""),
        sample_file(2, "scan", "application/pdf", Some(PreviewKind::Pdf), ""),
        sample_file(3, "photo.webp", "image/webp", Some(PreviewKind::Image), ""),
        sample_file(
            4,
            "notes.txt",
            "text/plain",
            Some(PreviewKind::Text),
            "renewal notes",
        ),
    ];

    assert_eq!(classify_attachment_kind(&files[0]), AttachmentKind::Pdf);
    assert_eq!(classify_attachment_kind(&files[1]), AttachmentKind::Pdf);
    assert_eq!(classify_attachment_kind(&files[2]), AttachmentKind::Image);
    assert_eq!(classify_attachment_kind(&files[3]), AttachmentKind::Other);

    assert_eq!(
        count_attachment_kinds(&files),
        AttachmentKindCounts {
            total: 4,
            pdf: 2,
            image: 1,
            other: 1,
        }
    );
}

#[test]
fn filter_attachments_combines_kind_filter_and_case_insensitive_search() {
    let files = vec![
        sample_file(
            1,
            "HomePolicy.PDF",
            "application/pdf",
            Some(PreviewKind::Pdf),
            "2026 renewal",
        ),
        sample_file(
            2,
            "deck.png",
            "image/png",
            Some(PreviewKind::Image),
            "front porch",
        ),
        sample_file(
            3,
            "notes.txt",
            "text/plain",
            Some(PreviewKind::Text),
            "Porch paint",
        ),
    ];

    let pdfs = filter_attachments(files.clone(), "pdf", "");
    assert_eq!(pdfs.len(), 1);
    assert_eq!(pdfs[0].id, Uuid::from_u128(1));

    let porch_all = filter_attachments(files.clone(), "all", "  PORCH ");
    assert_eq!(
        porch_all.iter().map(|f| f.id).collect::<Vec<_>>(),
        vec![Uuid::from_u128(2), Uuid::from_u128(3)]
    );

    let porch_other = filter_attachments(files, "other", "porch");
    assert_eq!(porch_other.len(), 1);
    assert_eq!(porch_other[0].id, Uuid::from_u128(3));
}

#[test]
fn upload_ui_state_idle_resets_progress_and_preserves_saved_sessions() {
    let state = UploadUiState::idle(Vec::new());
    assert_eq!(state.phase, UploadPhase::Idle);
    assert_eq!(state.pending_init_action, PendingInitAction::None);
    assert_eq!(state.uploaded_bytes, 0);
    assert_eq!(state.next_part_number, 1);
    assert!(state.active_file.is_none());
}
