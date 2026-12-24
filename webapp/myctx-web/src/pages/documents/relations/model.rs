use myctx_wire::content::RelatedDocumentView;
use uuid::Uuid;

pub(super) const RELATION_OPTIONS: &[(&str, &str, &str)] = &[
    (
        "related_to",
        "related to",
        "General association between documents",
    ),
    (
        "part_of",
        "part of",
        "This document belongs to a parent dossier or trip",
    ),
    (
        "evidence_for",
        "evidence for",
        "Supports a claim, application, or filing",
    ),
    (
        "supersedes",
        "supersedes",
        "Replaces an older physical or legal document",
    ),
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
    pub(super) to_id: Uuid,
    pub(super) title: String,
    pub(super) relation: String,
    pub(super) direction: String,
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
        .for_each(|item| match item.relation_kind.as_str() {
            "predecessor" | "supersedes" | "superseded_by" => grouped.superseded.push(item),
            "reference" | "mention" | "mentioned_in" | "backlink" => grouped.mentioned.push(item),
            "shared_tags" => grouped.similar.push(item),
            _ => {}
        });
    grouped
}
