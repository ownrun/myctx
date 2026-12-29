use myctx_access::sharing::{CannotSee, RecordName};
use myctx_access::{DocumentCircleRow, DocumentMemberRow, agents, approvals};
use myctx_caller::ServiceError;
use myctx_console_api::agents::{
    AgentApprovalView, AgentApprovalsResponse, AgentRecordView, AgentRecordsView, AgentTokenView,
    AgentView, ChangeView, ChangedRecordView, InactiveAgentView, OpenQuestionView,
    QuestionRecordView, QuestionView,
};
use myctx_console_api::content::{
    DocumentAccessSummary, RecordAgentView, RecordReadView, RecordReader, RecordRef,
};
use myctx_console_api::{DocumentCircleView, DocumentMemberView, content as wire};
use myctx_types::AUDIT_ACTOR_UI;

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

pub(crate) fn access_summary(
    members: Vec<DocumentMemberRow>,
    circles: Vec<DocumentCircleRow>,
) -> DocumentAccessSummary {
    DocumentAccessSummary {
        members: members.into_iter().map(document_member_view).collect(),
        circles: circles.into_iter().map(document_circle_view).collect(),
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

pub fn request_view(row: myctx_requests::Request) -> Result<QuestionView, ServiceError> {
    let seen = row
        .change
        .as_ref()
        .map(myctx_requests::Change::digest)
        .transpose()?;
    let change = row.change.unwrap_or_else(|| myctx_requests::Change {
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

pub fn record_ref(record: RecordName) -> RecordRef {
    RecordRef {
        id: record.id,
        title: record.title,
        sensitive: record.sensitive,
    }
}

/// `None` if everybody can see it.
pub fn cannot_see_view(row: CannotSee) -> Option<wire::CannotSee> {
    let view = wire::CannotSee {
        members: row.members,
        circles: row.circles,
    };
    (!view.is_empty()).then_some(view)
}
