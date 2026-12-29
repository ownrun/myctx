use myctx_console_api::Timestamp;
use myctx_console_api::records::DocumentLinkDirection;
use myctx_console_api::search::{RelatedDocumentKind, RelatedDocumentView};
use myctx_types::RecordUuid;
use uuid::Uuid;

use super::model::{group_related_documents, relation_label};

fn related(id: u128, kind: RelatedDocumentKind) -> anyhow::Result<RelatedDocumentView> {
    Ok(RelatedDocumentView {
        id: RecordUuid::from_non_nil(Uuid::from_u128(id))?,
        title: format!("Doc {id}"),
        kind: myctx_types::RecordKind::Document,
        space: myctx_types::SpaceName::try_new("alice")?,
        tags: Vec::new(),
        external_key: None,
        revision: 1,
        updated_at: Timestamp::UNIX_EPOCH,
        archived_at: None,
        relation_kind: kind,
        direction: Some(DocumentLinkDirection::Outgoing),
        shared_tags: Vec::new(),
    })
}

#[test]
fn relation_label_formats_known_and_custom_slugs() {
    assert_eq!(relation_label("related_to"), "related to");
    assert_eq!(relation_label("part_of"), "part of");
    assert_eq!(relation_label("evidence_for"), "evidence for");
    assert_eq!(relation_label("supersedes"), "supersedes");
    assert_eq!(relation_label("renewed_from"), "renewed from");
}

#[test]
fn group_related_documents_partitions_known_kinds() -> anyhow::Result<()> {
    let grouped = group_related_documents(vec![
        related(1, RelatedDocumentKind::Predecessor)?,
        related(2, RelatedDocumentKind::Reference)?,
        related(3, RelatedDocumentKind::Reference)?,
        related(4, RelatedDocumentKind::SharedTags)?,
    ]);

    assert_eq!(grouped.superseded.len(), 1);
    assert_eq!(
        grouped.superseded[0].id,
        RecordUuid::from_non_nil(Uuid::from_u128(1))?
    );
    assert_eq!(grouped.mentioned.len(), 2);
    assert_eq!(grouped.similar.len(), 1);
    assert_eq!(
        grouped.similar[0].id,
        RecordUuid::from_non_nil(Uuid::from_u128(4))?
    );
    Ok(())
}
