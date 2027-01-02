use myctx_console_api::records::DocumentLinkDirection;
use myctx_console_api::search::{RelatedDocumentKind, RelatedDocumentView};
use myctx_types::{LinkRelation, RecordUuid};

use crate::routes::LinkRelationPreset;

pub(super) fn relation_label(raw: &str) -> String {
    LinkRelationPreset::parse_str(raw)
        .map_or_else(|| raw.replace('_', " "), |p| p.label().to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingUnlink {
    pub(super) to_id: RecordUuid,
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
