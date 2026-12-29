//! `manage_record`: archive, restore, move, delete and mark documents and files as sensitive, and bring back earlier
//! versions.
use myctx_access::circles::{MoveRecordsParams, move_records};
use myctx_access::rights::{RecordChange, RecordsToChange};
use myctx_caller::{AuthUser, ServiceError};
use myctx_records::documents::archive::archive_records;
use myctx_records::files::restore_version;
use myctx_records::sensitive::set_sensitive;
use myctx_records::trash::check_ask_to_delete;
use myctx_types::{AssistantAction, AuditReason, AuthScope, SpaceName};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::AttachedFilesOutput;
use crate::schema::records::manage::{
    ChangedRecordOutput, ChangedRecordsOutput, ManageRecordAction, ManageRecordInput,
    RestoreVersionOutput,
};
use crate::schema::{parse_ids, parse_uuid};
use crate::tools::access::sharing::SENSITIVE_IS_REFUSED;
use crate::tools::{
    ToolDeps, invalid_input, json_success, or_ask, reject_if, request_result, require_field,
    require_scopes,
};

/// What to ask the person for if only they can do it. Input that is not valid is refused before that.
fn to_ask(input: &ManageRecordInput) -> Option<AssistantAction> {
    let ids = parse_ids(input.ids.as_deref()?).ok()?;
    match input.action {
        ManageRecordAction::MoveSpace => Some(AssistantAction::Move {
            ids,
            space: SpaceName::try_new(input.target_space.as_deref()?).ok()?,
        }),
        ManageRecordAction::MarkOrdinary => Some(AssistantAction::MarkOrdinary { ids }),
        ManageRecordAction::Delete => Some(AssistantAction::Delete {
            ids,
            version: input.version,
        }),
        ManageRecordAction::RestoreVersion
        | ManageRecordAction::Archive
        | ManageRecordAction::Restore
        | ManageRecordAction::MarkSensitive => None,
    }
}

pub async fn manage_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordInput,
) -> Result<CallToolResult, ServiceError> {
    if let Some(id) = &input.request_id {
        return request_result(deps, auth, id).await;
    }
    let (action, reason) = (to_ask(&input), input.reason.clone());
    let result = change_record(deps, auth, input).await;
    or_ask(deps, auth, &reason, action, result).await
}

async fn change_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordInput,
) -> Result<CallToolResult, ServiceError> {
    let moving = input.action == ManageRecordAction::MoveSpace;
    // The change itself asks for the right of the kind. Without the one for documents, only files are left.
    let has = |scope| auth.caller.scopes().has(scope);
    let only_files = !has(AuthScope::ContextWrite)
        && (has(AuthScope::VaultWrite)
            || has(AuthScope::VaultRead) && !has(AuthScope::ContextRead));
    // `sharing:write` does not work without `context:read`.
    let scopes: &[AuthScope] = match (only_files, moving) {
        (true, true) => &[
            AuthScope::ContextRead,
            AuthScope::VaultRead,
            AuthScope::VaultWrite,
            AuthScope::SharingWrite,
        ],
        (true, false) => &[AuthScope::VaultRead, AuthScope::VaultWrite],
        (false, true) => &[
            AuthScope::ContextRead,
            AuthScope::ContextWrite,
            AuthScope::SharingWrite,
        ],
        (false, false) => &[AuthScope::ContextRead, AuthScope::ContextWrite],
    };
    require_scopes(auth, scopes)?;
    reject_if(
        !moving && input.target_space.is_some(),
        "`target_space` is only valid for `action: \"move_space\"`.",
    )?;
    let caller = auth
        .caller
        .with_reason(AuditReason::try_new(&input.reason)?.into_inner());

    if input.action == ManageRecordAction::RestoreVersion {
        let (None, Some(id), Some(expected_revision), Some(version)) =
            (input.ids, input.id, input.expected_revision, input.version)
        else {
            return Err(invalid_input(
                "`restore_version` needs `id`, `expected_revision` and `version`. `get_record` with `include_versions` lists the versions.",
            ));
        };
        reject_if(expected_revision < 1, "`expected_revision` must be >= 1.")?;
        let id = parse_uuid(&id, "id")?;
        let revision =
            restore_version(&deps.records, &caller, id, expected_revision, version).await?;
        return json_success(&RestoreVersionOutput {
            id,
            revision,
            changed: revision != expected_revision,
        });
    }

    let deleting = input.action == ManageRecordAction::Delete;
    reject_if(
        input.id.is_some()
            || input.expected_revision.is_some()
            || input.version.is_some() && !deleting,
        "`id` and `expected_revision` are only valid for `restore_version`, and `version` for that and `delete`. Name the records in `ids`.",
    )?;
    let ids = require_field(input.ids, "`ids` is required.")?;
    reject_if(
        input.version.is_some() && ids.len() != 1,
        "To delete a `version`, name one record.",
    )?;
    // The assistant names no revision, because these actions change no content.
    let records: RecordsToChange = parse_ids(&ids)?.into_iter().map(|id| (id, None)).collect();
    let output = match input.action {
        ManageRecordAction::MoveSpace => {
            let target_space = require_field(
                input.target_space,
                "`target_space` is required for `action: \"move_space\"`.",
            )?;
            let params = MoveRecordsParams {
                records,
                target_space: SpaceName::try_new(&target_space)?,
                confirm_share_sensitive: SENSITIVE_IS_REFUSED,
                skip_confirm_space: None,
            };
            let moved = move_records(&deps.access, &caller, params).await?;
            ChangedRecordsOutput {
                records: changed(moved.records),
                files_not_shared: AttachedFilesOutput::new(moved.files_left_out),
                ..Default::default()
            }
        }
        ManageRecordAction::MarkSensitive | ManageRecordAction::MarkOrdinary => {
            let sensitive = input.action == ManageRecordAction::MarkSensitive;
            let marked = set_sensitive(&deps.records, &caller, &records, sensitive).await?;
            ChangedRecordsOutput {
                records: changed(marked.records),
                files_not_sensitive: AttachedFilesOutput::new(marked.files_left_out),
                ..Default::default()
            }
        }
        ManageRecordAction::Delete => {
            check_ask_to_delete(&deps.records, &caller, &records).await?;
            return Err(ServiceError::person_required());
        }
        action => {
            let archive = action == ManageRecordAction::Archive;
            let done = archive_records(&deps.records, &caller, records, archive).await?;
            let left = AttachedFilesOutput::new(done.files_left_out);
            let (files_not_archived, files_archived) =
                if archive { (left, None) } else { (None, left) };
            ChangedRecordsOutput {
                records: changed(done.records),
                files_not_archived,
                files_archived,
                ..Default::default()
            }
        }
    };
    json_success(&output)
}

fn changed(records: Vec<RecordChange>) -> Vec<ChangedRecordOutput> {
    records
        .into_iter()
        .map(|record| ChangedRecordOutput {
            id: record.id,
            revision: record.revision,
            changed: record.changed,
        })
        .collect()
}
