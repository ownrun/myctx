//! `manage_document`: archive, restore, move and mark documents and files as sensitive.
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_store::MemberOrder;
use myctx_store::circles::{self as circles_domain, MoveDocumentSpaceParams};
use myctx_store::documents::archive::{bulk_archive_documents, set_document_archived};
use myctx_store::set_sensitive;
use myctx_store::sharing::own_attached;
use myctx_types::{AuditReason, AuthScope, MAX_BULK_ARCHIVE_IDS, RecordUuid, SpaceName};
use rmcp::model::CallToolResult;

use super::sharing::SENSITIVE_IS_REFUSED;
use super::{
    RELOAD, ToolDeps, invalid_input, json_success, reject_if, require_field, require_scopes, rw_ctx,
};
use crate::schema::manage::{
    ArchiveDocumentOutput, BulkArchiveOutput, ManageDocumentAction, ManageDocumentInput,
    MarkSensitiveOutput, MoveDocumentSpaceOutput,
};
use crate::schema::parse_uuid;
use crate::schema::sharing::AttachedFilesOutput;

pub async fn manage_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageDocumentInput,
) -> Result<CallToolResult, AppError> {
    let moving = input.action == ManageDocumentAction::MoveSpace;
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
    reject_if(
        input.ids.is_some() && input.action != ManageDocumentAction::Archive,
        "`ids` is only valid for `action: \"archive\"`.",
    )?;
    let ctx = rw_ctx(
        deps,
        auth,
        AuditReason::try_new(&input.reason)?.into_inner(),
    );

    if let Some(raw_ids) = input.ids {
        reject_if(
            input.id.is_some() || input.expected_revision.is_some(),
            "`ids` cannot be combined with `id` or `expected_revision`.",
        )?;
        reject_if(
            raw_ids.is_empty() || raw_ids.len() > MAX_BULK_ARCHIVE_IDS,
            format!("`ids` must contain between 1 and {MAX_BULK_ARCHIVE_IDS} UUIDs."),
        )?;
        let mut requested_ids = raw_ids
            .iter()
            .map(|raw| parse_uuid(raw, "ids"))
            .collect::<Result<Vec<_>, _>>()?;
        requested_ids.sort();
        requested_ids.dedup();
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
                also: Vec::new(),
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
        return json_success(&MoveDocumentSpaceOutput {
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

    if input.action == ManageDocumentAction::MarkSensitive {
        let keys = deps.pools.keys().clone();
        let (revision, attached) = deps
            .pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    let revision =
                        set_sensitive(tx, id, expected_revision, true, &[], &keys).await?;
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
                    .map(|file| file.record)
                    .filter(|file| !file.sensitive)
                    .collect(),
            ),
        });
    }

    let archive = input.action == ManageDocumentAction::Archive;
    let res = set_document_archived(
        &deps.pools,
        &ctx,
        id,
        expected_revision,
        archive,
        Vec::new(),
    )
    .await
    .map_err(|e| {
        e.into_app_error("Call `get_document(include_archived=true)` to reload before retrying.")
    })?;
    json_success(&ArchiveDocumentOutput {
        id: res.id,
        space: res.space.into_inner(),
        title: res.title,
        revision: res.revision,
        archived: archive,
        changed: res.changed,
        archived_at: res.archived_at,
        files_archived: AttachedFilesOutput::new(res.files_archived),
    })
}
