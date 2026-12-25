use myctx_types::{DocumentUuid, LinkRelation};
use myctx_wire::content::{DocumentLinkDirection, RelatedDocumentKind, RelatedDocumentView};

pub(super) const RELATION_OPTIONS: &[(&str, &str, &str)] = &[
    ("related_to", "related to", "General link"),
    ("part_of", "part of", "Belongs to a parent"),
    ("evidence_for", "evidence for", "Supports a claim or filing"),
    ("supersedes", "supersedes", "Replaces an older document"),
];

pub(super) fn relation_label(raw: &str) -> String {
    match raw {
        "related_to" => "related to".to_string(),
        "part_of" => "part of".to_string(),
        "evidence_for" => "evidence for".to_string(),
        "supersedes" => "supersedes".to_string(),
        other => other.replace('_', " "),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingUnlink {
    pub(super) to_id: DocumentUuid,
    pub(super) title: String,
    pub(super) relation: LinkRelation,
    pub(super) direction: DocumentLinkDirection,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct GroupedRelatedDocs {
    pub(super) superseded: Vec<RelatedDocumentView>,
    pub(super) mentioned: Vec<RelatedDocumentView>,
    pub(super) similar: Vec<RelatedDocumentView>,
}

pub(super) fn group_related_documents(related: Vec<RelatedDocumentView>) -> GroupedRelatedDocs {
    let mut grouped = GroupedRelatedDocs::default();
    related
        .into_iter()
        .for_each(|item| match item.relation_kind {
            RelatedDocumentKind::Predecessor => grouped.superseded.push(item),
            RelatedDocumentKind::Reference => grouped.mentioned.push(item),
            RelatedDocumentKind::SharedTags => grouped.similar.push(item),
        });
    grouped
}
