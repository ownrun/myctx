//! `manage_record`: archive, restore, move and mark documents and files as sensitive, and bring back earlier versions.
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_store::MemberOrder;
use myctx_store::circles::{self as circles_domain, MoveDocumentSpaceParams};
use myctx_store::documents::archive::{bulk_archive_documents, set_document_archived};
use myctx_store::files::restore_version;
use myctx_store::sharing::own_attached;
use myctx_store::{mark_many_sensitive, set_sensitive};
use myctx_types::{AssistantAction, AuditReason, AuthScope, RecordUuid, SpaceName};
use rmcp::model::CallToolResult;

use super::sharing::SENSITIVE_IS_REFUSED;
use super::{
    RELOAD, ToolDeps, invalid_input, json_success, or_ask, reject_if, require_field,
    require_scopes, rw_ctx,
};
use crate::schema::manage::{
    ArchiveRecordOutput, BulkArchiveOutput, ManageRecordAction, ManageRecordInput,
    MarkManySensitiveOutput, MarkSensitiveOutput, MoveRecordSpaceOutput, RestoreVersionOutput,
};
use crate::schema::sharing::AttachedFilesOutput;
use crate::schema::{parse_ids, parse_uuid};

/// The revisions of attached files that should change with their document. The store checks them again, so nothing
/// that somebody changes in between gets lost.
async fn attached_revisions(
    deps: &ToolDeps,
    ctx: &TxContext,
    document: RecordUuid,
    ids: Vec<RecordUuid>,
) -> Result<Vec<(RecordUuid, i32)>, AppError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let attached = deps
        .pools
        .with_user_tx(ctx, move |tx| Box::pin(own_attached(tx, document)))
        .await?;
    ids.into_iter()
        .map(|id| {
            attached
                .iter()
                .find(|file| file.record.id == id)
                .map(|file| (id, file.revision))
                .ok_or_else(|| {
                    invalid_input(
                        "`file_ids` can only name files on the document `id` that the person owns.",
                    )
                })
        })
        .collect()
}

/// What to ask the person for if the record is sensitive. Input that is not valid is refused before that.
fn to_ask(input: &ManageRecordInput) -> Option<AssistantAction> {
    let ids: Vec<RecordUuid> = input
        .id
        .iter()
        .chain(input.file_ids.iter().flatten())
        .map(|id| parse_uuid(id, "id").ok())
        .collect::<Option<_>>()?;
    match input.action {
        ManageRecordAction::Restore => Some(AssistantAction::Restore { ids }),
        ManageRecordAction::RestoreVersion => Some(AssistantAction::RestoreVersion {
            ids: ids.try_into().ok()?,
            version: input.version?,
        }),
        ManageRecordAction::MoveSpace => Some(AssistantAction::Move {
            ids,
            space: SpaceName::try_new(input.target_space.as_deref()?).ok()?,
        }),
        ManageRecordAction::MarkOrdinary => Some(AssistantAction::MarkOrdinary { ids }),
        ManageRecordAction::Archive | ManageRecordAction::MarkSensitive => None,
    }
}

pub async fn manage_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordInput,
) -> Result<CallToolResult, AppError> {
    let (action, reason, revision) = (
        to_ask(&input),
        input.reason.clone(),
        input.expected_revision,
    );
    let result = change_record(deps, auth, input).await;
    or_ask(deps, auth, &reason, revision, action, result).await
}

async fn change_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordInput,
) -> Result<CallToolResult, AppError> {
    let moving = input.action == ManageRecordAction::MoveSpace;
    // The change itself asks for the right of the kind. Without the one for documents, only files are left.
    let [read, write] =
        if auth.scopes.has(AuthScope::VaultWrite) && !auth.scopes.has(AuthScope::ContextWrite) {
            [AuthScope::VaultRead, AuthScope::VaultWrite]
        } else {
            [AuthScope::ContextRead, AuthScope::ContextWrite]
        };
    let scopes = [read, write, AuthScope::SharingWrite];
    require_scopes(auth, if moving { &scopes } else { &scopes[..2] })?;
    reject_if(
        !moving && input.target_space.is_some(),
        "`target_space` is only valid for `action: \"move_space\"`.",
    )?;
    let restoring_version = input.action == ManageRecordAction::RestoreVersion;
    reject_if(
        restoring_version != input.version.is_some(),
        "`version` belongs to `action: \"restore_version\"`. `get_record` with `include_versions` lists them.",
    )?;
    let ctx = rw_ctx(
        deps,
        auth,
        AuditReason::try_new(&input.reason)?.into_inner(),
    );

    if let Some(ids) = input.ids {
        let marking = input.action == ManageRecordAction::MarkSensitive;
        reject_if(
            !(marking || input.action == ManageRecordAction::Archive)
                || input.id.is_some()
                || input.file_ids.is_some()
                || input.expected_revision.is_some(),
            "`ids` is only valid for `archive` and `mark_sensitive`, without `id`, `file_ids` and `expected_revision`.",
        )?;
        let requested_ids = parse_ids(&ids)?;
        if marking {
            let keys = deps.pools.keys().clone();
            let (marked_ids, already_sensitive_ids) = deps
                .pools
                .with_user_tx(&ctx, move |tx| {
                    Box::pin(async move { mark_many_sensitive(tx, requested_ids, &keys).await })
                })
                .await?;
            return json_success(&MarkManySensitiveOutput {
                sensitive: true,
                marked_ids,
                already_sensitive_ids,
            });
        }
        let res = bulk_archive_documents(&deps.pools, &ctx, requested_ids, true).await?;
        return json_success(&BulkArchiveOutput {
            outcome: "bulk_archived",
            archived_ids: res.archived_ids,
            already_archived_ids: res.already_archived_ids,
            // One answer for all, because it must not tell which of them exist.
            skipped_reason: (!res.skipped_ids.is_empty()).then_some(
                "Not found, not owned by the person, or not yours to change. Archive one by `id` to see why.",
            ),
            skipped_ids: res.skipped_ids,
        });
    }

    let id: RecordUuid = parse_uuid(
        &require_field(input.id, "`id` or `ids` is required.")?,
        "id",
    )?;
    let expected_revision = require_field(
        input.expected_revision,
        "`expected_revision` is required with `id`.",
    )?;
    if expected_revision < 1 {
        return Err(invalid_input("`expected_revision` must be >= 1."));
    }
    if let Some(version) = input.version {
        reject_if(
            input.file_ids.is_some(),
            "`file_ids` is not valid for `action: \"restore_version\"`.",
        )?;
        let revision = deps
            .pools
            .with_file_user_tx(&ctx, move |tx| {
                Box::pin(async move { restore_version(tx, id, expected_revision, version).await })
            })
            .await?;
        deps.pools.wake_file_indexing();
        return json_success(&RestoreVersionOutput {
            id,
            revision,
            changed: revision != expected_revision,
        });
    }
    let files = input
        .file_ids
        .map(|ids| parse_ids(&ids))
        .transpose()?
        .unwrap_or_default();
    let also = attached_revisions(deps, &ctx, id, files).await?;

    if moving {
        let target_space = require_field(
            input.target_space,
            "`target_space` is required for `action: \"move_space\"`.",
        )?;
        let moved = circles_domain::move_document_space(
            &deps.pools,
            &ctx,
            MoveDocumentSpaceParams {
                document_id: id,
                also,
                target_space: SpaceName::try_new(&target_space)?,
                expected_revision: Some(expected_revision),
                confirm_share_sensitive: SENSITIVE_IS_REFUSED,
                skip_confirm_space: None,
                include_acl: false,
                member_order: MemberOrder::UsernameAsc,
            },
        )
        .await
        .map_err(|e| e.into_app_error(RELOAD))?;
        return json_success(&MoveRecordSpaceOutput {
            id: moved.document_id,
            title: moved.title,
            from_space: moved.from_space.into_inner(),
            to_space: moved.to_space.into_inner(),
            revision: moved.revision,
            changed: moved.changed,
            sensitive: moved.sensitive,
            updated_at: moved.updated_at,
            files_not_shared: AttachedFilesOutput::new(moved.files_not_shared),
        });
    }

    let sensitive = input.action == ManageRecordAction::MarkSensitive;
    if sensitive || input.action == ManageRecordAction::MarkOrdinary {
        let keys = deps.pools.keys().clone();
        let (revision, attached) = deps
            .pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    let revision =
                        set_sensitive(tx, id, expected_revision, sensitive, &also, &keys).await?;
                    Ok((revision, own_attached(tx, id).await?))
                })
            })
            .await?;
        return json_success(&MarkSensitiveOutput {
            id,
            revision,
            sensitive,
            files_not_sensitive: AttachedFilesOutput::new(
                attached
                    .into_iter()
                    .filter(|file| sensitive && !file.record.sensitive)
                    .collect(),
            ),
        });
    }

    let archive = input.action == ManageRecordAction::Archive;
    let res = set_document_archived(&deps.pools, &ctx, id, expected_revision, archive, also)
        .await
        .map_err(|e| e.into_app_error(RELOAD))?;
    json_success(&ArchiveRecordOutput {
        id: res.id,
        space: res.space.into_inner(),
        title: res.title,
        revision: res.revision,
        archived: archive,
        changed: res.changed,
        archived_at: res.archived_at,
        files_archived: AttachedFilesOutput::new(res.files_archived),
        files_not_archived: AttachedFilesOutput::new(res.files_not_archived),
    })
}
