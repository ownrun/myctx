//! `manage_record`: archive, restore, move and mark documents and files as sensitive.
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_store::MemberOrder;
use myctx_store::circles::{self as circles_domain, MoveDocumentSpaceParams};
use myctx_store::documents::archive::{bulk_archive_documents, set_document_archived};
use myctx_store::set_sensitive;
use myctx_store::sharing::own_attached;
use myctx_types::{AuditReason, AuthScope, RecordUuid, SpaceName};
use rmcp::model::CallToolResult;

use super::sharing::SENSITIVE_IS_REFUSED;
use super::{
    RELOAD, ToolDeps, invalid_input, json_success, reject_if, require_field, require_scopes, rw_ctx,
};
use crate::schema::manage::{
    ArchiveRecordOutput, BulkArchiveOutput, ManageRecordAction, ManageRecordInput,
    MarkSensitiveOutput, MoveRecordSpaceOutput,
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
                        "`ids` can only name files on the document `id` that the person owns.",
                    )
                })
        })
        .collect()
}

pub async fn manage_record(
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
    let ids = input.ids.map(|ids| parse_ids(&ids)).transpose()?;
    let ctx = rw_ctx(
        deps,
        auth,
        AuditReason::try_new(&input.reason)?.into_inner(),
    );

    if input.id.is_none()
        && let Some(requested_ids) = ids
    {
        reject_if(
            input.action != ManageRecordAction::Archive || input.expected_revision.is_some(),
            "`ids` without `id` is only valid for `action: \"archive\"`, and without `expected_revision`.",
        )?;
        let res = bulk_archive_documents(&deps.pools, &ctx, requested_ids, true).await?;
        return json_success(&BulkArchiveOutput {
            outcome: "bulk_archived",
            archived_ids: res.archived_ids,
            already_archived_ids: res.already_archived_ids,
            // One answer for all, because it must not tell which of them exist.
            skipped_reason: (!res.skipped_ids.is_empty()).then_some(
                "Not found, not owned by the person, or not yours to change, such as sensitive ones. Archive one by `id` to see why.",
            ),
            skipped_ids: res.skipped_ids,
        });
    }

    let id: RecordUuid = parse_uuid(&require_field(input.id, "`id` is required.")?, "id")?;
    let expected_revision = require_field(
        input.expected_revision,
        "`expected_revision` is required with `id`.",
    )?;
    if expected_revision < 1 {
        return Err(invalid_input("`expected_revision` must be >= 1."));
    }
    let also = attached_revisions(deps, &ctx, id, ids.unwrap_or_default()).await?;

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

    if input.action == ManageRecordAction::MarkSensitive {
        let keys = deps.pools.keys().clone();
        let (revision, attached) = deps
            .pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    let revision =
                        set_sensitive(tx, id, expected_revision, true, &also, &keys).await?;
                    Ok((revision, own_attached(tx, id).await?))
                })
            })
            .await?;
        return json_success(&MarkSensitiveOutput {
            id,
            revision,
            sensitive: true,
            files_not_sensitive: AttachedFilesOutput::new(
                attached
                    .into_iter()
                    .filter(|file| !file.record.sensitive)
                    .collect(),
            ),
        });
    }

    let archive = input.action == ManageRecordAction::Archive;
    let res = set_document_archived(&deps.pools, &ctx, id, expected_revision, archive, also)
        .await
        .map_err(|e| {
            e.into_app_error("Call `get_record(include_archived=true)` to reload before retrying.")
        })?;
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
