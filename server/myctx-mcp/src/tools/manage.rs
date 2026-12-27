//! `manage_document`: archive, restore and move documents, archive and restore files.
use jiff::Timestamp;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_store::MemberOrder;
use myctx_store::circles::{self as circles_domain, MoveDocumentSpaceParams};
use myctx_store::documents::archive::{bulk_archive_documents, set_document_archived};
use myctx_store::files::{archive_file, restore_file};
use myctx_types::{
    AuditReason, AuthScope, DocumentUuid, FileUuid, MAX_BULK_ARCHIVE_IDS, SpaceName,
};
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, reject_if, require_field, require_scopes, rw_ctx};
use crate::schema::documents::{
    ArchiveDocumentInput, ArchiveDocumentOutput, ArchiveTargetId, BulkArchiveOutput,
    ManageDocumentAction, ManageDocumentInput, MoveDocumentSpaceInput, MoveDocumentSpaceOutput,
    RestoreDocumentInput, RestoreDocumentOutput,
};
use crate::schema::{parse_opt_uuid, parse_uuid};

pub async fn manage_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageDocumentInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    if matches!(
        input.action,
        ManageDocumentAction::Archive | ManageDocumentAction::Restore
    ) && input.file_id.is_some()
    {
        require_scopes(
            auth,
            &[
                AuthScope::ContextRead,
                AuthScope::ContextWrite,
                AuthScope::VaultRead,
                AuthScope::VaultWrite,
            ],
        )?;
    }
    match input.action {
        ManageDocumentAction::Archive => {
            reject_if(
                input.target_space.is_some() || input.confirm_share_secret.is_some(),
                "`target_space` and `confirm_share_secret` are only valid for `action: \"move_space\"`.",
            )?;
            archive_document(
                deps,
                auth,
                ArchiveDocumentInput {
                    id: input.id,
                    expected_version: input.expected_version,
                    file_id: input.file_id,
                    ids: input.ids,
                    reason: input.reason,
                },
            )
            .await
        }
        ManageDocumentAction::Restore => {
            reject_if(
                input.ids.is_some()
                    || input.target_space.is_some()
                    || input.confirm_share_secret.is_some(),
                "`ids`, `target_space`, and `confirm_share_secret` are not valid for `action: \"restore\"`.",
            )?;
            restore_document(
                deps,
                auth,
                RestoreDocumentInput {
                    id: input.id,
                    expected_version: input.expected_version,
                    file_id: input.file_id,
                    reason: input.reason,
                },
            )
            .await
        }
        ManageDocumentAction::MoveSpace => {
            // Mirrors trg_documents_guard_sharing_space_move: a space change is a sharing change.
            require_scopes(
                auth,
                &[
                    AuthScope::ContextRead,
                    AuthScope::ContextWrite,
                    AuthScope::SharingWrite,
                ],
            )?;
            reject_if(
                input.ids.is_some() || input.file_id.is_some(),
                "`ids` and `file_id` are not valid for `action: \"move_space\"`.",
            )?;
            let id = require_field(input.id, "`id` is required for `action: \"move_space\"`.")?;
            let expected_version = require_field(
                input.expected_version,
                "`expected_version` is required for `action: \"move_space\"`.",
            )?;
            let target_space = require_field(
                input.target_space,
                "`target_space` is required for `action: \"move_space\"`.",
            )?;
            move_document_space(
                deps,
                auth,
                MoveDocumentSpaceInput {
                    id,
                    expected_version,
                    target_space,
                    confirm_share_secret: input.confirm_share_secret,
                    reason: input.reason,
                },
            )
            .await
        }
    }
}

async fn move_document_space(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: MoveDocumentSpaceInput,
) -> Result<CallToolResult, AppError> {
    if input.expected_version < 1 {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }
    let target_space = SpaceName::try_new(&input.target_space)?;
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let confirm_share_secret = input.confirm_share_secret.unwrap_or(false);
    let document_id = parse_uuid(&input.id, "id")?;

    let ctx = rw_ctx(deps, auth, reason);

    let moved = circles_domain::move_document_space(
        &deps.pools,
        &ctx,
        MoveDocumentSpaceParams {
            document_id,
            target_space,
            expected_version: Some(input.expected_version),
            confirm_share_secret,
            skip_secret_confirm_space: None,
            include_acl: false,
            include_move_summary: true,
            member_order: MemberOrder::UsernameAsc,
        },
    )
    .await
    .map_err(|e| e.into_app_error("Call `get_document` to reload before retrying."))?;

    json_success(&MoveDocumentSpaceOutput {
        id: moved.document_id,
        title: moved.title,
        from_space: moved.from_space.into_inner(),
        to_space: moved.to_space.into_inner(),
        version: moved.version,
        changed: moved.changed,
        audit_redaction: moved.audit_redaction.unwrap_or("none"),
        attached_file_count: moved.attached_file_count,
        has_attached_secret: moved.has_attached_secret,
        updated_at: moved.updated_at,
    })
}

async fn archive_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ArchiveDocumentInput,
) -> Result<CallToolResult, AppError> {
    let reason = AuditReason::try_new(&input.reason)?.into_inner();

    let ctx = rw_ctx(deps, auth, reason);

    // Bulk document archive path (`ids` provided; mutually exclusive with `id`, `file_id`, `expected_version`)
    if let Some(raw_ids) = input.ids {
        if input.id.is_some() || input.file_id.is_some() || input.expected_version.is_some() {
            return Err(AppError::tool(
                ErrorCode::InvalidInput,
                "`ids` cannot be combined with `id`, `file_id`, or `expected_version`.",
            ));
        }
        if raw_ids.is_empty() || raw_ids.len() > MAX_BULK_ARCHIVE_IDS {
            return Err(AppError::tool(
                ErrorCode::InvalidInput,
                format!("`ids` must contain between 1 and {MAX_BULK_ARCHIVE_IDS} document UUIDs."),
            ));
        }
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
            skipped_ids: res.skipped_ids,
        });
    }

    // File archive path (`file_id` provided)
    if let Some(file_id) = parse_opt_uuid::<FileUuid>(input.file_id.as_deref(), "file_id")? {
        if input.expected_version.is_some() {
            return Err(AppError::tool(
                ErrorCode::InvalidInput,
                "Omit `expected_version` when archiving a file via `file_id`.",
            ));
        }
        let opt_document_id = parse_opt_uuid::<DocumentUuid>(input.id.as_deref(), "id")?;

        let file = archive_file(&deps.pools, &ctx, file_id, opt_document_id).await?;
        return json_success(&ArchiveDocumentOutput {
            target: "file",
            id: ArchiveTargetId::File(file.id),
            document_id: Some(file.document_id),
            space: None,
            title: None,
            filename: Some(file.filename),
            version: None,
            archived: true,
            changed: file.changed,
            archived_at: file.archived_at,
        });
    }

    // Document archive path (`id` + `expected_version` required)
    let document_id = parse_opt_uuid(input.id.as_deref(), "id")?.ok_or_else(|| {
        AppError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Provide (`id` + `expected_version`), `ids` (1..={MAX_BULK_ARCHIVE_IDS} document UUIDs), or `file_id`."
            ),
        )
    })?;
    let expected_version = input.expected_version.ok_or_else(|| {
        AppError::tool(
            ErrorCode::InvalidInput,
            "`expected_version` is required when archiving a document.",
        )
    })?;
    if expected_version < 1 {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }

    let res = set_document_archived(&deps.pools, &ctx, document_id, expected_version, true)
        .await
        .map_err(|e| e.into_app_error("Call `get_document` to reload before retrying."))?;
    let archived_at = res.archived_at.unwrap_or_else(Timestamp::now);
    json_success(&ArchiveDocumentOutput {
        target: "document",
        id: ArchiveTargetId::Document(res.id),
        document_id: None,
        space: Some(res.space.into_inner()),
        title: Some(res.title),
        filename: None,
        version: Some(res.version),
        archived: true,
        changed: res.changed,
        archived_at,
    })
}

async fn restore_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: RestoreDocumentInput,
) -> Result<CallToolResult, AppError> {
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let opt_document_id = parse_opt_uuid::<DocumentUuid>(input.id.as_deref(), "id")?;
    let opt_file_id = parse_opt_uuid::<FileUuid>(input.file_id.as_deref(), "file_id")?;

    let ctx = rw_ctx(deps, auth, reason);

    match (opt_document_id, opt_file_id) {
        (Some(_), Some(_)) | (None, None) => Err(AppError::tool(
            ErrorCode::InvalidInput,
            "Provide either (`id` + `expected_version`) to restore a document, or `file_id` to restore a file (not both).",
        )),
        (None, Some(file_id)) => {
            if input.expected_version.is_some() {
                return Err(AppError::tool(
                    ErrorCode::InvalidInput,
                    "Omit `expected_version` when restoring a file via `file_id`.",
                ));
            }

            let file = restore_file(&deps.pools, &ctx, file_id).await?;
            json_success(&RestoreDocumentOutput {
                target: "file",
                id: ArchiveTargetId::File(file.id),
                document_id: Some(file.document_id),
                space: None,
                title: None,
                filename: Some(file.filename),
                version: None,
                archived: false,
                changed: file.changed,
            })
        }
        (Some(document_id), None) => {
            let expected_version = input.expected_version.ok_or_else(|| {
                AppError::tool(
                    ErrorCode::InvalidInput,
                    "`expected_version` is required when restoring a document.",
                )
            })?;
            if expected_version < 1 {
                return Err(AppError::tool(
                    ErrorCode::InvalidInput,
                    "`expected_version` must be >= 1.",
                ));
            }

            let res = set_document_archived(&deps.pools, &ctx, document_id, expected_version, false)
                .await
                .map_err(|e| {
                    e.into_app_error(
                        "Call `get_document(include_archived=true)` to reload before retrying.",
                    )
                })?;
            json_success(&RestoreDocumentOutput {
                target: "document",
                id: ArchiveTargetId::Document(res.id),
                document_id: None,
                space: Some(res.space.into_inner()),
                title: Some(res.title),
                filename: None,
                version: Some(res.version),
                archived: false,
                changed: res.changed,
            })
        }
    }
}
