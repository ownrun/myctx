use myctx_console_api::Timestamp;
use myctx_console_api::access::{ChangeView, ConfirmView, RecordRef};
use myctx_console_api::records::{AttachedRecordView, ContentFileView, PreviewKind};
use myctx_types::{RecordUuid, Sha256Hex, VersionUuid};
use uuid::Uuid;

use super::also::Look;
use super::model::{
    AttachmentKind, AttachmentKindCounts, classify_attachment_kind, count_attachment_kinds,
    filter_attachments,
};

fn file_id(n: u128) -> anyhow::Result<RecordUuid> {
    Ok(RecordUuid::from_non_nil(Uuid::from_u128(n))?)
}

fn sample_file(
    id: u128,
    filename: &str,
    mime_type: &str,
    preview_kind: Option<PreviewKind>,
    description: &str,
) -> anyhow::Result<ContentFileView> {
    Ok(ContentFileView {
        version_id: VersionUuid::now_v7(),
        version: 1,
        revision: 1,
        my_access: myctx_types::AclRole::Owner,
        sensitive: false,
        id: file_id(id)?,
        filename: filename.to_string(),
        description: description.to_string(),
        mime_type: mime_type.to_string(),
        external_uri: None,
        size_bytes: Some(1024),
        downloadable: true,
        preview_kind,
        created_at: Timestamp::UNIX_EPOCH,
        archived_at: None,
    })
}

#[test]
fn classify_and_count_attachment_kinds_handles_pdf_extension_mime_and_preview_kind()
-> anyhow::Result<()> {
    let files = vec![
        sample_file(1, "policy.pdf", "application/octet-stream", None, "")?,
        sample_file(2, "scan", "application/pdf", Some(PreviewKind::Pdf), "")?,
        sample_file(3, "photo.webp", "image/webp", Some(PreviewKind::Image), "")?,
        sample_file(
            4,
            "notes.txt",
            "text/plain",
            Some(PreviewKind::Text),
            "renewal notes",
        )?,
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
    Ok(())
}

#[test]
fn filter_attachments_combines_kind_filter_and_case_insensitive_search() -> anyhow::Result<()> {
    let files = vec![
        sample_file(
            1,
            "HomePolicy.PDF",
            "application/pdf",
            Some(PreviewKind::Pdf),
            "2026 renewal",
        )?,
        sample_file(
            2,
            "deck.png",
            "image/png",
            Some(PreviewKind::Image),
            "front porch",
        )?,
        sample_file(
            3,
            "notes.txt",
            "text/plain",
            Some(PreviewKind::Text),
            "Porch paint",
        )?,
    ];

    let pdfs = filter_attachments(files.clone(), Some(AttachmentKind::Pdf), "");
    assert_eq!(pdfs.len(), 1);
    assert_eq!(pdfs[0].id, file_id(1)?);

    let porch_all = filter_attachments(files.clone(), None, "  PORCH ");
    assert_eq!(
        porch_all.iter().map(|f| f.id).collect::<Vec<_>>(),
        vec![file_id(2)?, file_id(3)?]
    );

    let porch_other = filter_attachments(files, Some(AttachmentKind::Other), "porch");
    assert_eq!(porch_other.len(), 1);
    assert_eq!(porch_other[0].id, file_id(3)?);
    Ok(())
}

/// What the person confirms is what they saw. Files that they ticked since come first to the server without `seen`.
#[test]
fn files_ticked_after_the_look_are_not_confirmed_yet() -> anyhow::Result<()> {
    let seen = Sha256Hex::try_new("a".repeat(64))?;
    let file = AttachedRecordView {
        record: RecordRef {
            id: file_id(1)?,
            title: "scan.pdf".to_string(),
            sensitive: false,
        },
        revision: 1,
        archived: false,
        also_on: Vec::new(),
        shared_with: Vec::new(),
    };
    let look = |files| Look {
        view: ConfirmView {
            change: ChangeView {
                title: "Delete a record".to_string(),
                reason: None,
                records: Vec::new(),
                effects: Vec::new(),
                lasting: Vec::new(),
                seen: Some(seen.clone()),
            },
            files_left_out: Vec::new(),
        },
        files,
    };
    let ticked = vec![file];
    assert_eq!(
        look(Vec::new()).confirmed(Vec::new()),
        (Vec::new(), Some(seen.clone()))
    );
    assert_eq!(
        look(Vec::new()).confirmed(ticked.clone()),
        (ticked.clone(), None)
    );
    assert_eq!(
        look(ticked.clone()).confirmed(Vec::new()),
        (ticked, Some(seen.clone()))
    );
    Ok(())
}
