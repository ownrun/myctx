use myctx_console_api::search::{
    CircleSummary, ContentDocumentLinkTarget, ContentDocumentLinkView,
    ContentDocumentRelationsResponse, ContentOverviewResponse, PrefixSummary, RelatedDocumentView,
    SpaceSummary, TagSummary,
};
use myctx_database::access::MyCircleRow;
use myctx_search::documents::{catalog, relations};

use crate::access::views::access_summary;

pub fn overview_view(row: catalog::DocumentOverview) -> ContentOverviewResponse {
    ContentOverviewResponse {
        allowed_spaces: row.allowed_spaces,
        total_documents: row.total_documents,
        total_files: row.total_files,
        email_count: row.email_count,
        archived_count: row.archived_count,
        archived_file_count: row.archived_file_count,
        expiring_soon_count: row.expiring_soon_count,
        has_sensitive: row.has_sensitive,
        circles: row.circles.into_iter().map(circle_summary).collect(),
        spaces: row.spaces.into_iter().map(space_summary).collect(),
        prefixes: row.prefixes.into_iter().map(prefix_summary).collect(),
        tags: row.tags.into_iter().map(tag_summary).collect(),
    }
}

fn circle_summary(row: MyCircleRow) -> CircleSummary {
    CircleSummary {
        circle: row.circle,
        role: row.role,
        joint_ownership: row.auto_co_own,
        description: row.description,
        member_count: row.member_count,
        document_count: row.document_count,
        file_count: row.file_count,
    }
}

fn space_summary(row: catalog::SpaceSummary) -> SpaceSummary {
    SpaceSummary {
        space: row.space,
        document_count: row.document_count,
        file_count: row.file_count,
        latest_updated_at: row.latest_updated_at,
    }
}

fn prefix_summary(row: catalog::PrefixSummary) -> PrefixSummary {
    PrefixSummary {
        space: row.space,
        prefix: row.prefix,
        document_count: row.document_count,
        file_count: row.file_count,
    }
}

pub fn tag_summary(row: catalog::TagSummary) -> TagSummary {
    TagSummary {
        tag: row.tag,
        record_count: row.record_count,
    }
}

pub fn relations_view(row: relations::DocumentRelations) -> ContentDocumentRelationsResponse {
    ContentDocumentRelationsResponse {
        record_id: row.document_id,
        access: access_summary(row.access.members, row.access.circles),
        links: row.links.into_iter().map(link_view).collect(),
        related: row.related.into_iter().map(related_view).collect(),
    }
}

fn link_view(row: relations::DocumentLink) -> ContentDocumentLinkView {
    ContentDocumentLinkView {
        direction: row.direction,
        relation: row.relation,
        note: row.note,
        created_by: row.created_by,
        created_at: row.created_at,
        document: ContentDocumentLinkTarget {
            id: row.document.id,
            kind: row.document.kind,
            space: row.document.space,
            title: row.document.title,
            external_key: row.document.external_key,
            revision: row.document.revision,
            updated_at: row.document.updated_at,
            archived_at: row.document.archived_at,
        },
    }
}

fn related_view(row: relations::RelatedDocument) -> RelatedDocumentView {
    RelatedDocumentView {
        id: row.id,
        kind: row.kind,
        space: row.space,
        title: row.title,
        tags: row.tags,
        external_key: row.external_key,
        revision: row.revision,
        updated_at: row.updated_at,
        archived_at: row.archived_at,
        relation_kind: row.relation_kind,
        direction: row.direction,
        shared_tags: row.shared_tags,
    }
}
