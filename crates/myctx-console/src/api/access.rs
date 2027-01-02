use myctx_console_api::access::{
    AccessChangedResponse, ActionsQuery, ActionsResponse, AgentApprovalsQuery,
    AgentApprovalsResponse, AgentLimitsRequest, AgentNameRequest, AgentRecordsQuery,
    AgentRecordsView, AgentView, AnswerQuestionRequest, AnswerQuestionResponse,
    ApproveMailSendRequest, ApproveTrashRequest, ChangeAccessRequest, CircleEnvelope,
    CirclesListQuery, CirclesListResponse, ConfirmCircleRequest, CreateCircleRequest,
    EndedApprovalsResponse, InactiveAgentView, InviteCircleMemberRequest, LeaveRecordsRequest,
    MailSendResponse, MoveRecordsRequest, MovedBackResponse, NewAgentDefaults, OpenQuestionView,
    OptionalReasonRequest, QuestionView, RecordAgentView, RecordReadView,
    RemoveCircleMemberResponse, SetRoleRequest, UpdateCircleRequest,
};
use myctx_console_api::connected_accounts::PasswordRequestView;
use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::{OkResponse, endpoints};
use myctx_types::{
    AgentId, AgentName, AuditReason, CallUuid, CircleName, QuestionUuid, RecordUuid, Username,
};

use crate::api::request::{ApiRequest, RouteGroup};
use crate::api::{ApiCall, ConsoleApi};

impl ConsoleApi {
    /// Each of these is for one or several records, all or none. The error can have a question of the server, see
    /// [`ApiClientError::to_confirm`](crate::api::ApiClientError::to_confirm).
    pub fn share_records(&self, req: &ChangeAccessRequest) -> ApiCall<AccessChangedResponse> {
        self.call(ApiRequest::send(endpoints::SHARE_RECORDS, (), req))
    }

    pub fn set_records_role(&self, req: &ChangeAccessRequest) -> ApiCall<AccessChangedResponse> {
        self.call(ApiRequest::send(endpoints::SET_RECORDS_ROLE, (), req))
    }

    pub fn unshare_records(&self, req: &ChangeAccessRequest) -> ApiCall<AccessChangedResponse> {
        self.call(ApiRequest::send(endpoints::UNSHARE_RECORDS, (), req))
    }

    pub fn leave_records(&self, req: &LeaveRecordsRequest) -> ApiCall<AccessChangedResponse> {
        self.call(ApiRequest::send(endpoints::LEAVE_RECORDS, (), req))
    }

    pub fn move_records(&self, req: &MoveRecordsRequest) -> ApiCall<AccessChangedResponse> {
        self.call(ApiRequest::send(endpoints::MOVE_RECORDS, (), req))
    }

    /// Who opened a sensitive record, for its owners.
    pub fn record_reads(&self, id: RecordUuid) -> ApiCall<Vec<RecordReadView>> {
        self.call(ApiRequest::get(endpoints::LIST_RECORD_READS, id, &()))
    }

    /// Which assistants of the person can open a record, and how.
    pub fn record_agents(&self, id: RecordUuid) -> ApiCall<Vec<RecordAgentView>> {
        self.call(ApiRequest::get(endpoints::LIST_RECORD_AGENTS, id, &()))
    }

    /// Questions of assistants that wait for an answer.
    pub fn open_questions(&self) -> ApiCall<Vec<OpenQuestionView>> {
        self.call(ApiRequest::get(endpoints::LIST_QUESTIONS, (), &()))
    }

    pub fn question(&self, id: QuestionUuid) -> ApiCall<QuestionView> {
        self.call(ApiRequest::get(endpoints::GET_QUESTION, id, &()))
    }

    pub fn answer_question(
        &self,
        id: QuestionUuid,
        req: &AnswerQuestionRequest,
    ) -> ApiCall<AnswerQuestionResponse> {
        self.call(ApiRequest::send(endpoints::ANSWER_QUESTION, id, req))
    }

    pub(crate) fn approve_mail_send(
        &self,
        id: QuestionUuid,
        req: &ApproveMailSendRequest,
    ) -> ApiCall<MailSendResponse> {
        self.call(
            ApiRequest::send(endpoints::APPROVE_MAIL_SEND, id, req).route_group(RouteGroup::Slow),
        )
    }

    pub(crate) fn approve_mail_delete(
        &self,
        id: QuestionUuid,
        req: &ApproveTrashRequest,
    ) -> ApiCall<EmptyJson> {
        self.call(
            ApiRequest::send(endpoints::APPROVE_MAIL_DELETE, id, req).route_group(RouteGroup::Slow),
        )
    }

    pub(crate) fn approve_file_delete(
        &self,
        id: QuestionUuid,
        req: &ApproveTrashRequest,
    ) -> ApiCall<EmptyJson> {
        self.call(
            ApiRequest::send(endpoints::APPROVE_FILE_DELETE, id, req).route_group(RouteGroup::Slow),
        )
    }

    /// The words that the phone shows too.
    pub fn ask_phone_for_password(&self, id: QuestionUuid) -> ApiCall<PasswordRequestView> {
        self.call(
            ApiRequest::send(endpoints::ASK_PHONE_FOR_PASSWORD, id, &EmptyJson {})
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn circles(&self, include_archived: bool) -> ApiCall<CirclesListResponse> {
        let query = CirclesListQuery {
            include_archived: include_archived.then_some(true),
        };
        self.call(ApiRequest::get(endpoints::LIST_CIRCLES, (), &query))
    }

    pub fn create_circle(&self, req: &CreateCircleRequest) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(endpoints::CREATE_CIRCLE, (), req))
    }

    pub fn update_circle(
        &self,
        name: &CircleName,
        req: &UpdateCircleRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::UPDATE_CIRCLE,
            name.clone(),
            req,
        ))
    }

    pub fn archive_circle(
        &self,
        name: &CircleName,
        reason: Option<AuditReason>,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::ARCHIVE_CIRCLE,
            name.clone(),
            &OptionalReasonRequest { reason },
        ))
    }

    pub fn restore_circle(
        &self,
        name: &CircleName,
        req: &ConfirmCircleRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::RESTORE_CIRCLE,
            name.clone(),
            req,
        ))
    }

    pub fn invite_circle_member(
        &self,
        name: &CircleName,
        req: &InviteCircleMemberRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::INVITE_CIRCLE_MEMBER,
            name.clone(),
            req,
        ))
    }

    pub fn set_circle_member_role(
        &self,
        name: &CircleName,
        member: &Username,
        req: &SetRoleRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::SET_CIRCLE_MEMBER_ROLE,
            (name.clone(), member.clone()),
            req,
        ))
    }

    pub fn remove_circle_member(
        &self,
        name: &CircleName,
        member: &Username,
        req: &ConfirmCircleRequest,
    ) -> ApiCall<RemoveCircleMemberResponse> {
        self.call(ApiRequest::send(
            endpoints::REMOVE_CIRCLE_MEMBER,
            (name.clone(), member.clone()),
            req,
        ))
    }

    pub fn agents(&self) -> ApiCall<Vec<AgentView>> {
        self.call(ApiRequest::get(endpoints::LIST_AGENTS, (), &()))
    }

    pub fn agent_defaults(&self) -> ApiCall<NewAgentDefaults> {
        self.call(ApiRequest::get(endpoints::GET_AGENT_DEFAULTS, (), &()))
    }

    pub fn set_agent_defaults(&self, req: &NewAgentDefaults) -> ApiCall<NewAgentDefaults> {
        self.call(ApiRequest::send(endpoints::SET_AGENT_DEFAULTS, (), req))
    }

    pub fn agent_records(
        &self,
        agent_id: &AgentId,
        query: &AgentRecordsQuery,
    ) -> ApiCall<AgentRecordsView> {
        self.call(ApiRequest::get(
            endpoints::LIST_AGENT_RECORDS,
            agent_id.clone(),
            query,
        ))
    }

    pub fn update_agent_access(
        &self,
        agent_id: &AgentId,
        req: &AgentLimitsRequest,
    ) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::LIMIT_AGENT,
            agent_id.clone(),
            req,
        ))
    }

    pub fn rename_agent(&self, agent_id: &AgentId, name: &AgentName) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::RENAME_AGENT,
            agent_id.clone(),
            &AgentNameRequest { name: name.clone() },
        ))
    }

    pub fn inactive_agents(&self) -> ApiCall<Vec<InactiveAgentView>> {
        self.call(ApiRequest::get(endpoints::LIST_INACTIVE_AGENTS, (), &()))
    }

    pub fn forget_agent(&self, agent_id: &AgentId) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::FORGET_AGENT,
            agent_id.clone(),
            &EmptyJson {},
        ))
    }

    /// What the assistants of the person changed.
    pub fn actions(&self, query: &ActionsQuery) -> ApiCall<ActionsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_ACTIONS, (), query))
    }

    /// Mails that an assistant archived with one call.
    pub fn move_mails_back(&self, call: CallUuid) -> ApiCall<MovedBackResponse> {
        self.call(ApiRequest::send(
            endpoints::MOVE_MAILS_BACK,
            call,
            &EmptyJson {},
        ))
    }

    /// What the person allowed and denied an assistant.
    pub fn agent_approvals(
        &self,
        agent_id: &AgentId,
        query: AgentApprovalsQuery,
    ) -> ApiCall<AgentApprovalsResponse> {
        self.call(ApiRequest::get(
            endpoints::LIST_AGENT_APPROVALS,
            agent_id.clone(),
            &query,
        ))
    }

    pub fn end_all_approvals(&self, agent_id: &AgentId) -> ApiCall<EndedApprovalsResponse> {
        self.call(ApiRequest::send(
            endpoints::END_ALL_APPROVALS,
            agent_id.clone(),
            &EmptyJson {},
        ))
    }

    pub fn end_approval(
        &self,
        agent_id: &AgentId,
        record: RecordUuid,
    ) -> ApiCall<EndedApprovalsResponse> {
        self.call(ApiRequest::send(
            endpoints::END_APPROVAL,
            (agent_id.clone(), record),
            &EmptyJson {},
        ))
    }

    /// End all denials, so that the assistant may ask again.
    pub fn let_ask_again(&self, agent_id: &AgentId) -> ApiCall<EndedApprovalsResponse> {
        self.call(ApiRequest::send(
            endpoints::END_DENIALS,
            agent_id.clone(),
            &EmptyJson {},
        ))
    }
}
