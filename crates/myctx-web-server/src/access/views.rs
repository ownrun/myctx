use myctx_connector_host::sync::OpenRequest;
use myctx_console_api::access as wire;
use myctx_console_api::access::{
    AccessChangedResponse, AccessRecordView, ActionAssistantView, ActionEffectView, ActionMailView,
    ActionRecordView, ActionView, AgentApprovalView, AgentApprovalsResponse, AgentRecordView,
    AgentRecordsView, AgentTokenView, AgentView, AskedPasswordView, ChangeView, ChangedRecordView,
    ConfirmView, DeniedRequestView, DocumentAccessSummary, DocumentCircleView, DocumentMemberView,
    FileLeftOutView, InactiveAgentView, OpenQuestionView, QuestionRecordView, QuestionView,
    RecordAgentView, RecordReadView, RecordReader, RecordRef,
};
use myctx_database::ServiceError;
use myctx_database::access::actions::{Action, ActionRecord};
use myctx_database::access::sharing::{CannotSee, FileLeftOut, RecordName};
use myctx_database::access::{DocumentCircleRow, DocumentMemberRow, agents, approvals};
use myctx_database::changes::{AccessChanged, Change};
use myctx_database::connected_accounts::mail_changes::MailOfCall;
use myctx_types::{AUDIT_ACTOR_UI, FileChangeState};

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
        level: row.level,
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

pub fn inactive_agent_view(row: agents::InactiveAgent) -> InactiveAgentView {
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
                archived: record.archived,
                asked: record.asked,
                most: record.most,
                access: access_summary(record.members, record.circles),
            })
            .collect(),
        change: None,
        mail_delete: None,
        mail_send: None,
        file_delete: None,
        password: None,
        allowed: false,
    }
}

fn change_view(change: Change) -> Result<ChangeView, ServiceError> {
    Ok(ChangeView {
        seen: Some(change.digest()?),
        title: change.title,
        reason: Some(change.reason.into()),
        records: change
            .records
            .into_iter()
            .map(|record| ChangedRecordView {
                id: record.id,
                kind: record.kind,
                title: record.title,
                sensitive: record.sensitive,
                by_assistant: record.by_assistant,
                title_before: record.title_before,
                version: record.version,
            })
            .collect(),
        effects: change.effects,
        lasting: change.lasting,
    })
}

pub fn confirm_view(
    change: Change,
    files_left_out: Vec<FileLeftOut>,
) -> Result<ConfirmView, ServiceError> {
    Ok(ConfirmView {
        change: change_view(change)?,
        files_left_out: files_left_out.into_iter().map(file_left_out_view).collect(),
    })
}

pub fn access_changed_view(done: AccessChanged) -> AccessChangedResponse {
    AccessChangedResponse {
        records: done
            .records
            .into_iter()
            .filter_map(|record| {
                record.found.map(|found| AccessRecordView {
                    id: record.id,
                    kind: found.kind,
                    title: found.title,
                    revision: found.revision,
                    changed: found.changed,
                })
            })
            .collect(),
        effects: done.effects,
        kept: done.kept,
        files_left_out: done
            .files_left_out
            .into_iter()
            .map(file_left_out_view)
            .collect(),
    }
}

fn file_left_out_view(left: FileLeftOut) -> FileLeftOutView {
    FileLeftOutView {
        file: record_ref(left.file),
        archived_at: left.archived_at,
        cannot_change: left.cannot_change,
    }
}

pub fn request_view(request: OpenRequest) -> Result<QuestionView, ServiceError> {
    let mut mail_send = None;
    let (row, password, mail_delete, file_delete) = match request {
        OpenRequest::SendMail(row, asked) => {
            mail_send = Some(wire::MailSendView {
                connected_account: asked.connected_account,
                seen: asked.seen,
                preview: asked.preview,
            });
            (row, None, None, None)
        }
        OpenRequest::Change(row) => (row, None, None, None),
        OpenRequest::DeleteMail(row, asked) => {
            let mail_delete = wire::MailDeleteView {
                connected_account: asked.connected_account,
                seen: asked.seen,
                mails: asked
                    .mails
                    .into_iter()
                    .map(|mail| wire::MailToDeleteView {
                        folder: mail.folder,
                        sender: mail.sender,
                        subject: mail.subject,
                        date: mail.date,
                    })
                    .collect(),
            };
            (row, None, Some(mail_delete), None)
        }
        OpenRequest::DeleteFiles(row, asked) => {
            let file_delete = wire::FileDeleteView {
                connected_account: asked.connected_account,
                seen: asked.seen,
                files: asked
                    .files
                    .into_iter()
                    .map(|file| wire::FileToDeleteView {
                        title: file.title,
                        filename: file.filename,
                        date: file.date,
                        link: file.link,
                    })
                    .collect(),
            };
            (row, None, None, Some(file_delete))
        }
        OpenRequest::Secret(row, secret) => {
            let password = AskedPasswordView {
                connected_account: secret.connected_account_name.into_inner(),
                item: secret.item.name,
                username: secret.item.username,
                key: secret.key,
                label: secret.label,
            };
            (row, Some(password), None, None)
        }
        OpenRequest::SecretGone(mut row) => {
            row.problem = Some("The item changed since the assistant asked, the list of your password manager does not have it any more, or Bitwarden asks for your master password before it shows it. The assistant has to ask again. If you deny this, it cannot ask about this item for a day.".into());
            (row, None, None, None)
        }
    };
    let change = match row.change {
        _ if mail_delete.is_some() || file_delete.is_some() || mail_send.is_some() => None,
        Some(change) => Some(change_view(change)?),
        None => Some(ChangeView {
            title: "This cannot be done any more".into(),
            reason: None,
            records: Vec::new(),
            effects: vec![row.problem.unwrap_or_else(|| {
                "Something changed since the assistant asked. Maybe it is done already. Deny it to close it.".into()
            })],
            lasting: Vec::new(),
            seen: None,
        }),
    };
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
        change,
        mail_delete,
        mail_send,
        file_delete,
        password,
        allowed: row.allowed,
    })
}

pub fn approvals_view(row: approvals::Approvals) -> AgentApprovalsResponse {
    AgentApprovalsResponse {
        approvals: row.approvals.into_iter().map(approval_view).collect(),
        total: row.total,
        denied: row.denied.into_iter().map(approval_view).collect(),
        denied_requests: row
            .denied_requests
            .into_iter()
            .map(denied_request_view)
            .collect(),
        paused_until: row.paused_until,
    }
}

fn denied_request_view(row: approvals::DeniedRequest) -> DeniedRequestView {
    let about = match (row.titles.as_slice(), row.circle, row.account) {
        ([], _, _) if row.about_rights => "What an assistant may do".into(),
        ([], _, _) if row.about_password => "A secret in a password manager".into(),
        ([], Some(circle), _) => format!("The circle {circle}"),
        ([], None, Some(account)) => format!("The connected account {account}"),
        ([], None, None) => "Something that you can no longer see".into(),
        (titles, ..) => titles.join(", "),
    };
    DeniedRequestView {
        about,
        ends_at: row.ends_at,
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

pub fn action_view(
    row: Action,
    mails: Vec<MailOfCall>,
    file_changes: Vec<FileChangeState>,
) -> ActionView {
    ActionView {
        id: row.id,
        at: row.at,
        assistant: ActionAssistantView {
            id: row.agent_id,
            name: row.agent_name,
        },
        action: row.action,
        records: action_records(row.records),
        circle: row.circle,
        member: row.member,
        other: row.other.map(action_record),
        relation: row.relation,
        from: row.was,
        to: row.became,
        changed: row.changed,
        effects: row
            .effects
            .into_iter()
            .map(|effect| ActionEffectView {
                action: effect.action,
                records: action_records(effect.records),
                circle: effect.circle,
                member: effect.member,
                other: effect.other.map(action_record),
                relation: effect.relation,
                to: effect.became,
            })
            .collect(),
        reason: row.reason,
        allowed: row.allowed,
        item_count: row.item_count,
        feed_account: row.feed_account,
        file_changes,
        mails: mails
            .into_iter()
            .map(|one| {
                let (subject, mail) = one.mail.map(|mail| (mail.subject.clone(), mail)).unzip();
                let mail = mail.unwrap_or_default();
                ActionMailView {
                    subject,
                    sender: Some(mail.sender).filter(|sender| !sender.is_empty()),
                    to: mail.to,
                    cc: mail.cc,
                    state: one.state,
                    can_move_back: one.can_move_back,
                }
            })
            .collect(),
    }
}

fn action_records(records: Vec<ActionRecord>) -> Vec<ActionRecordView> {
    records.into_iter().map(action_record).collect()
}

fn action_record(record: ActionRecord) -> ActionRecordView {
    ActionRecordView {
        id: record.id,
        kind: record.kind,
        title: record.title,
        version: record.version,
        in_trash: record.in_trash,
        restore_revision: record.restore_revision,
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
