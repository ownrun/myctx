use myctx_wire::Timestamp;
use myctx_wire::content::RelatedDocumentView;
use uuid::Uuid;

use super::model::{group_related_documents, relation_label};

fn related(id: u128, kind: &str) -> RelatedDocumentView {
    RelatedDocumentView {
        id: Uuid::from_u128(id),
        title: format!("Doc {id}"),
        space: "alice".to_string(),
        tags: Vec::new(),
        external_key: None,
        version: 1,
        updated_at: Timestamp::UNIX_EPOCH,
        archived_at: None,
        relation_kind: kind.to_string(),
        direction: Some("outgoing".to_string()),
        shared_tags: Vec::new(),
    }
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
fn group_related_documents_partitions_known_kinds_and_ignores_unknown() {
    let grouped = group_related_documents(vec![
        related(1, "predecessor"),
        related(2, "supersedes"),
        related(3, "superseded_by"),
        related(4, "reference"),
        related(5, "mention"),
        related(6, "mentioned_in"),
        related(7, "backlink"),
        related(8, "shared_tags"),
        related(9, "unknown_future_kind"),
    ]);

    assert_eq!(grouped.superseded.len(), 3);
    assert_eq!(grouped.mentioned.len(), 4);
    assert_eq!(grouped.similar.len(), 1);
    assert_eq!(grouped.similar[0].id, Uuid::from_u128(8));
}
