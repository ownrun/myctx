use myctx_caller::ServiceError;
use myctx_search::documents::{catalog, relations};
use myctx_store::documents::history;
use myctx_store::{
    DocumentCircleRow, DocumentMemberRow, MyCircleRow, agents, approvals, requests, trash,
};
use myctx_types::{AUDIT_ACTOR_UI, RecordUuid};
use myctx_wire::agents::{
    AgentApprovalView, AgentApprovalsResponse, AgentRecordView, AgentRecordsView, AgentTokenView,
    AgentView, ChangeView, ChangedRecordView, InactiveAgentView, OpenQuestionView,
    QuestionRecordView, QuestionView,
};
pub use myctx_wire::content::*;
pub use myctx_wire::{DocumentCircleView, DocumentMemberView};

use super::parsing::classify_preview_kind;

/// Attached files that change with their document, with the revisions that the person saw.
pub fn seen_by_caller(files: Vec<AttachedRecordChange>) -> Vec<(RecordUuid, i32)> {
    files
        .into_iter()
        .map(|file| (file.id, file.expected_revision))
        .collect()
}

pub fn document_member_view(row: DocumentMemberRow) -> DocumentMemberView {
    DocumentMemberView {
        member: row.member,
        role: row.role,
        added_at: row.added_at,
    }
}

pub fn document_circle_view(row: DocumentCircleRow) -> DocumentCircleView {
    DocumentCircleView {
        circle: row.circle,
        access: row.access,
        added_at: row.added_at,
    }
}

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
        auto_co_own: row.auto_co_own,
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

pub fn prefix_summary(row: catalog::PrefixSummary) -> PrefixSummary {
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
        document_count: row.document_count,
    }
}

pub fn history_view(row: history::DocumentHistory) -> ContentDocumentVersionsResponse {
    ContentDocumentVersionsResponse {
        record_id: row.document_id,
        current_version: row.current_version,
        revision: row.revision,
        hidden_earlier_versions: row.hidden_earlier_versions,
        versions: row.versions.into_iter().map(version_summary).collect(),
    }
}

pub fn version_contents(row: history::VersionContents) -> VersionContentsView {
    let mime_type = row.mime_type.unwrap_or_default();
    let downloadable = row.checksum.is_some();
    VersionContentsView {
        size_bytes: row.size_bytes.and_then(|size| u64::try_from(size).ok()),
        external_uri: row.external_uri,
        downloadable,
        preview_kind: classify_preview_kind(downloadable, &mime_type),
        mime_type,
    }
}

fn version_summary(row: history::VersionSummary) -> ContentVersionSummary {
    ContentVersionSummary {
        version_id: row.version_id,
        version: row.version,
        changed_at: row.changed_at,
        changed_by: row.changed_by,
        actor_app: row.actor_app,
        change_reason: row.change_reason,
        changed_fields: row.changed_fields,
        title: row.title,
        tags: row.tags,
        starts_on: row.starts_on,
        ends_on: row.ends_on,
        body_chars: row.body_chars,
        contents: row.contents.map(version_contents),
    }
}

fn access_summary(
    members: Vec<DocumentMemberRow>,
    circles: Vec<DocumentCircleRow>,
) -> DocumentAccessSummary {
    DocumentAccessSummary {
        members: members.into_iter().map(document_member_view).collect(),
        circles: circles.into_iter().map(document_circle_view).collect(),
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

pub fn agent_view(row: agents::AgentDirectoryEntry) -> AgentView {
    AgentView {
        id: row.id,
        name: row.name,
        client: row.client,
        issuer: row.issuer,
        seen: row.seen,
        revision: row.revision,
        selected: row.selected,
        documents: row.documents,
        files: row.files,
        records: row.records,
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

pub fn agent_records_view(row: agents::AgentRecordsPage) -> AgentRecordsView {
    AgentRecordsView {
        revision: row.revision,
        circles: row.circles,
        records: row.records.into_iter().map(agent_record_view).collect(),
    }
}

fn agent_record_view(row: agents::AgentRecordEntry) -> AgentRecordView {
    AgentRecordView {
        id: row.id,
        kind: row.kind,
        title: row.title,
        space: row.space,
        prefix: row.prefix,
        role: row.role,
        archived: row.archived,
        sensitive: row.sensitive,
        circles: row.circles,
    }
}

pub fn inactive_agent_view(row: approvals::InactiveAgent) -> InactiveAgentView {
    InactiveAgentView {
        agent_id: row.agent_id,
        name: row.name,
    }
}

pub fn open_question_view(row: approvals::OpenQuestion) -> OpenQuestionView {
    OpenQuestionView {
        id: row.id,
        agent_id: row.agent_id,
        agent_name: row.agent_name,
        records: row.records,
        asked_at: row.asked_at,
        answer_until: row.answer_until,
    }
}

pub fn question_view(row: approvals::Question) -> QuestionView {
    QuestionView {
        id: row.id,
        agent_id: row.agent_id,
        agent_name: row.agent_name,
        reported_name: row.reported_name,
        client: row.client,
        issuer: row.issuer,
        unidentified: row.unidentified,
        why: row.why,
        asked_at: row.asked_at,
        answer_until: row.answer_until,
        records: row
            .records
            .into_iter()
            .map(|record| QuestionRecordView {
                id: record.id,
                kind: record.kind,
                title: record.title,
                space: record.space,
                prefix: record.prefix,
                sensitive: record.sensitive,
                asked: record.asked,
                most: record.most,
                access: access_summary(record.members, record.circles),
            })
            .collect(),
        change: None,
    }
}

pub fn request_view(row: requests::Request) -> Result<QuestionView, ServiceError> {
    let seen = row
        .change
        .as_ref()
        .map(requests::Change::digest)
        .transpose()?;
    let change = row.change.unwrap_or_else(|| requests::Change {
        title: "This cannot be done any more".into(),
        records: Vec::new(),
        effects: vec![
            "Something changed since the assistant asked. Maybe it is done already. Deny it to close it.".into(),
        ],
 settings: None, });
    Ok(QuestionView {
        id: row.id,
        agent_id: row.agent_id,
        agent_name: row.agent_name,
        reported_name: row.reported_name,
        client: row.client,
        issuer: row.issuer,
        unidentified: row.unidentified,
        why: row.why,
        asked_at: row.asked_at,
        answer_until: row.answer_until,
        records: Vec::new(),
        change: Some(ChangeView {
            title: change.title,
            records: change
                .records
                .into_iter()
                .map(|record| ChangedRecordView {
                    id: record.id,
                    kind: record.kind,
                    title: record.title,
                })
                .collect(),
            effects: change.effects,
            seen,
        }),
    })
}

pub fn approvals_view(row: approvals::Approvals) -> AgentApprovalsResponse {
    AgentApprovalsResponse {
        approvals: row.approvals.into_iter().map(approval_view).collect(),
        total: row.total,
        denied: row.denied.into_iter().map(approval_view).collect(),
    }
}

fn approval_view(row: approvals::Approval) -> AgentApprovalView {
    AgentApprovalView {
        record_id: row.record_id,
        kind: row.kind,
        title: row.title,
        space: row.space,
        sensitive: row.sensitive,
        level: row.level,
        ends_at: row.ends_at,
        decided_at: row.decided_at,
        last_read_at: row.last_read_at,
    }
}

pub fn record_agent_view(row: approvals::RecordAgent) -> RecordAgentView {
    RecordAgentView {
        id: row.id,
        name: row.name,
        level: row.level,
        approved: row.approved,
        ends_at: row.ends_at,
    }
}

pub fn read_view(row: approvals::RecordRead) -> RecordReadView {
    RecordReadView {
        read_at: row.read_at,
        person: row.person,
        version: row.version,
        reader: match (row.agent_name, row.agent_id) {
            (Some(name), _) => RecordReader::Agent(name),
            (None, Some(_)) => RecordReader::RemovedAgent,
            (None, None) if row.actor_app.as_deref() == Some(AUDIT_ACTOR_UI) => {
                RecordReader::Console
            }
            (None, None) => RecordReader::UnidentifiedApp,
        },
    }
}

pub fn trash_view(
    (entries, overdue): (Vec<trash::TrashEntry>, trash::OverdueTrash),
) -> TrashResponse {
    TrashResponse {
        entries: entries
            .into_iter()
            .map(|entry| TrashEntryView {
                id: entry.record_id,
                version_id: entry.version_id,
                version: entry.version,
                kind: entry.kind,
                title: entry.title,
                space: entry.space,
                prefix: entry.prefix,
                deleted_at: entry.deleted_at,
                deleted_by: entry.deleted_by,
                purge_at: entry.purge_at,
                other_owners: entry.other_owners,
            })
            .collect(),
        overdue: OverdueTrashView {
            records: overdue.records,
            versions: overdue.versions,
            since: overdue.since,
        },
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
