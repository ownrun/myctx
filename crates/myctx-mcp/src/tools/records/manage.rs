//! `manage_record`: archive, restore, delete and mark documents and files as sensitive, and bring back earlier
//! versions.
use myctx_database::access::assistant_action::AssistantAction;
use myctx_database::access::rights::RecordsToChange;
use myctx_database::records::documents::archive::archive_records;
use myctx_database::records::documents::history::restore_version;
use myctx_database::records::sensitive::set_sensitive;
use myctx_database::records::trash::check_ask_to_delete;
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{AuditReason, AuthScope};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::ChangeOutput;
use crate::schema::records::manage::{ManageRecordAction, ManageRecordInput};
use crate::schema::{parse_ids, parse_uuid};
use crate::tools::requests::{or_ask, request_result};
use crate::tools::{
    RELOAD, ToolDeps, invalid_input, json_success, reject_if, require_field, require_scopes,
};

/// What to ask the person for if only they can do it. Input that is not valid is refused before that.
fn to_ask(input: &ManageRecordInput) -> Option<AssistantAction> {
    let ids = parse_ids(input.ids.as_deref()?, "ids").ok()?;
    match input.action {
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

/// What the person must hear when records become sensitive.
const MARKED_SENSITIVE: [&str; 3] = [
    "The search aliases are gone. If Paperless read the text from a scan, that text is gone too. A saved PDF stays, and so does the document in Paperless.",
    "The approvals of all assistants for it ended.",
    "Whoever runs the server can still read it.",
];

pub(crate) async fn manage_record(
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
    // The change itself asks for the right of the kind. Without the one for documents, only files are left.
    let has = |scope| auth.caller.scopes().has(scope);
    let only_files = !has(AuthScope::ContextWrite)
        && (has(AuthScope::VaultWrite)
            || has(AuthScope::VaultRead) && !has(AuthScope::ContextRead));
    let scopes: &[AuthScope] = if only_files {
        &[AuthScope::VaultRead, AuthScope::VaultWrite]
    } else {
        &[AuthScope::ContextRead, AuthScope::ContextWrite]
    };
    require_scopes(auth, scopes)?;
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
        reject_if(
            expected_revision < 1,
            format!("`expected_revision` must be >= 1, not {expected_revision}."),
        )?;
        let id = parse_uuid(&id, "id")?;
        let restored = restore_version(&deps.database, &caller, id, expected_revision, version)
            .await
            .map_err(|err| err.advise_after_conflict(RELOAD))?;
        return json_success(&ChangeOutput::new(vec![restored.into()], Vec::new()));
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
        format!("To delete a `version`, name one record, not {}.", ids.len()),
    )?;
    // The assistant names no revision, because these actions change no content.
    let records: RecordsToChange = parse_ids(&ids, "ids")?
        .into_iter()
        .map(|id| (id, None))
        .collect();
    let done = match input.action {
        ManageRecordAction::MarkSensitive | ManageRecordAction::MarkOrdinary => {
            let sensitive = input.action == ManageRecordAction::MarkSensitive;
            set_sensitive(&deps.database, &caller, &records, sensitive).await?
        }
        ManageRecordAction::Delete => {
            check_ask_to_delete(&deps.database, &caller, &records).await?;
            return Err(ServiceError::person_required());
        }
        action => {
            let archive = action == ManageRecordAction::Archive;
            archive_records(&deps.database, &caller, records, archive).await?
        }
    };
    let marked = input.action == ManageRecordAction::MarkSensitive
        && done.records.iter().any(|record| record.changed);
    let files = done.files_left_out.into_iter();
    let mut output = ChangeOutput::new(
        done.records.into_iter().map(Into::into).collect(),
        files.map(Into::into).collect(),
    );
    if marked {
        output.effects = MARKED_SENSITIVE.map(str::to_owned).to_vec();
    }
    json_success(&output)
}
