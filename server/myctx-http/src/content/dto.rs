use myctx_store::documents::{catalog, history, relations};
use myctx_store::{DocumentCircleRow, DocumentMemberRow, MyCircleRow, agents, approvals};
use myctx_wire::agents::{
    AgentDocumentView, AgentDocumentsView, AgentTokenView, AgentView, InactiveAgentView,
    SecretApprovalView,
};
pub use myctx_wire::content::*;
pub use myctx_wire::{DocumentCircleView, DocumentMemberView};

pub fn document_member_view(row: DocumentMemberRow) -> DocumentMemberView {
    DocumentMemberView {
        member: row.member,
        role: row.role,
        from_version: row.from_version,
    }
}

pub fn document_circle_view(row: DocumentCircleRow) -> DocumentCircleView {
    DocumentCircleView {
        circle: row.circle,
        access: row.access,
        from_version: row.from_version,
    }
}

pub fn overview_view(row: catalog::DocumentOverview) -> ContentOverviewResponse {
    ContentOverviewResponse {
        allowed_spaces: row.allowed_spaces,
        can_access_vault: row.can_access_vault,
        total_documents: row.total_documents,
        email_count: row.email_count,
        archived_count: row.archived_count,
        expiring_soon_count: row.expiring_soon_count,
        circles: row.circles.into_iter().map(circle_summary).collect(),
        spaces: row.spaces.into_iter().map(space_summary).collect(),
        tags: row.tags.into_iter().map(tag_summary).collect(),
    }
}

fn circle_summary(row: MyCircleRow) -> CircleSummary {
    CircleSummary {
        circle: row.circle,
        role: row.role,
        auto_co_own: row.auto_co_own,
        description: row.description,
        member_count: row.member_count,
        document_count: row.document_count,
    }
}

fn space_summary(row: catalog::SpaceSummary) -> SpaceSummary {
    SpaceSummary {
        space: row.space,
        document_count: row.document_count,
        latest_updated_at: row.latest_updated_at,
    }
}

pub fn tag_summary(row: catalog::TagSummary) -> TagSummary {
    TagSummary {
        tag: row.tag,
        document_count: row.document_count,
    }
}

pub fn history_view(row: history::DocumentHistory) -> ContentDocumentVersionsResponse {
    ContentDocumentVersionsResponse {
        document_id: row.document_id,
        current_version: row.current_version,
        hidden_earlier_versions: row.hidden_earlier_versions,
        versions: row.versions.into_iter().map(version_summary).collect(),
    }
}

fn version_summary(row: history::VersionSummary) -> ContentVersionSummary {
    ContentVersionSummary {
        version: row.version,
        changed_at: row.changed_at,
        changed_by: row.changed_by,
        actor_app: row.actor_app,
        change_reason: row.change_reason,
        changed_fields: row.changed_fields,
        space: row.space,
        title: row.title,
        tags: row.tags,
        starts_on: row.starts_on,
        ends_on: row.ends_on,
        archived_at: row.archived_at,
        body_chars: row.body_chars,
    }
}

pub fn relations_view(row: relations::DocumentRelations) -> ContentDocumentRelationsResponse {
    ContentDocumentRelationsResponse {
        document_id: row.document_id,
        access: DocumentAccessSummary {
            members: row
                .access
                .members
                .into_iter()
                .map(document_member_view)
                .collect(),
            circles: row
                .access
                .circles
                .into_iter()
                .map(document_circle_view)
                .collect(),
        },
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
            space: row.document.space,
            title: row.document.title,
            external_key: row.document.external_key,
            version: row.document.version,
            updated_at: row.document.updated_at,
            archived_at: row.document.archived_at,
        },
    }
}

fn related_view(row: relations::RelatedDocument) -> RelatedDocumentView {
    RelatedDocumentView {
        id: row.id,
        space: row.space,
        title: row.title,
        tags: row.tags,
        external_key: row.external_key,
        version: row.version,
        updated_at: row.updated_at,
        archived_at: row.archived_at,
        relation_kind: row.relation_kind,
        direction: row.direction,
        shared_tags: row.shared_tags,
    }
}

pub fn agent_view(row: agents::AgentDirectoryEntry) -> AgentView {
    AgentView {
        id: row.id,
        name: row.name,
        client: row.client,
        issuer: row.issuer,
        seen: row.seen,
        revision: row.revision,
        selected: row.selected,
        files: row.files,
        documents: row.documents,
        circles: row.circles,
        tokens: row
            .tokens
            .into_iter()
            .map(|token| AgentTokenView {
                until: token.until,
                scopes: token.scopes,
            })
            .collect(),
    }
}

pub fn agent_documents_view(row: agents::AgentDocumentsPage) -> AgentDocumentsView {
    AgentDocumentsView {
        revision: row.revision,
        circles: row.circles,
        documents: row.documents.into_iter().map(agent_document_view).collect(),
    }
}

fn agent_document_view(row: agents::AgentDocumentEntry) -> AgentDocumentView {
    AgentDocumentView {
        id: row.id,
        title: row.title,
        space: row.space,
        role: row.role,
        archived: row.archived,
        has_secret: row.has_secret,
        files: row.files,
        circles: row.circles,
    }
}

pub fn inactive_agent_view(row: approvals::InactiveAgent) -> InactiveAgentView {
    InactiveAgentView {
        agent_id: row.agent_id,
        name: row.name,
    }
}

pub fn approval_view(row: approvals::SecretApprovalEntry) -> SecretApprovalView {
    SecretApprovalView {
        id: row.id,
        document_id: row.document_id,
        title: row.title,
        space: row.space,
        key: row.key,
        file_id: row.file_id,
        issuer: row.issuer,
        client_id: row.client_id,
        connection_id: row.connection_id,
        agent_id: row.agent_id,
        access_agent_id: row.access_agent_id,
        default_name: row.default_name,
        custom_name: row.custom_name,
        reported_name: row.reported_name,
        field_id: row.field_id,
        can_remember: row.can_remember,
        decision: row.decision,
        requested_at: row.requested_at,
        granted_at: row.granted_at,
        expires_at: row.expires_at,
        available: row.available,
        nested: row.nested,
        earlier_title: row.earlier_title,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDetailParams {
    pub body_offset: i32,
    pub max_body_chars: i32,
    pub include_archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVersionDetailParams {
    pub body_offset: i32,
    pub max_body_chars: i32,
}
