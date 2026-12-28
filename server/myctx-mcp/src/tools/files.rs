use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_store::approvals::read_approved;
use myctx_store::files::{FileFilter, FileRow, FileSearch, RecordName, browse_files, load_file};
use myctx_types::{AuthScope, RecordKind, RecordOrVersionUuid, RecordPrefix, SpaceName};
use rmcp::model::{CallToolResult, ContentBlock};

use super::downloads::{download, text_page};
use super::{ToolDeps, console_url, json_success, reject_if, require_scopes, ro_ctx, rw_ctx};
use crate::schema::files::{
    AttachedDocument, FileHit, GetFileInput, GetFileOutput, SearchFilesInput, SearchFilesOutput,
};
use crate::schema::{parse_opt_uuid, parse_uuid};

/// A file can be found with either scope. PostgreSQL decides what the assistant sees of it.
fn require_find_files(auth: &AuthUser) -> Result<(), AppError> {
    if auth.scopes.has(AuthScope::VaultRead) {
        return Ok(());
    }
    require_scopes(auth, &[AuthScope::ContextRead])
}

fn not_found() -> AppError {
    AppError::tool(ErrorCode::NotFound, "File or version not found.")
}

fn attached_to(file: &mut FileRow) -> Vec<AttachedDocument> {
    std::mem::take(&mut file.attached_to)
        .into_iter()
        .map(|RecordName { id, title, .. }| AttachedDocument {
            document_id: id,
            title,
        })
        .collect()
}

pub async fn search_files(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchFilesInput,
) -> Result<CallToolResult, AppError> {
    require_find_files(auth)?;
    reject_if(
        input.attached == Some(false) && input.document_id.is_some(),
        "`attached: false` finds files on no document, so omit `document_id`.",
    )?;
    if input.attached.is_some() || input.document_id.is_some() {
        // Without it no document is visible, so every file would look loose and no document would have files.
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let search = FileSearch::new(
        input.query,
        FileFilter {
            kind: input.kind,
            space: SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner),
            prefix: input.prefix.map(RecordPrefix::try_new).transpose()?,
            document: parse_opt_uuid(input.document_id.as_deref(), "document_id")?,
            attached: input.attached,
            archived: input.archived.unwrap_or(false),
            ..FileFilter::default()
        },
        input.cursor,
        input.limit.unwrap_or(10),
    )
    .map_err(|msg| AppError::tool(ErrorCode::InvalidInput, msg.to_string()))?;
    let page = deps
        .pools
        .with_user_tx(&ro_ctx(deps, auth), move |tx| {
            Box::pin(browse_files(tx, search))
        })
        .await?;
    json_success(&SearchFilesOutput {
        files: page
            .files
            .into_iter()
            .map(|mut hit| FileHit {
                id: hit.file.id,
                attached_to: attached_to(&mut hit.file),
                file: hit.file.into(),
                page: hit.page,
                excerpt: hit.excerpt,
            })
            .collect(),
        next_cursor: page.next_cursor,
    })
}

pub async fn get_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetFileInput,
) -> Result<CallToolResult, AppError> {
    require_find_files(auth)?;
    let id: RecordOrVersionUuid = parse_uuid(&input.id, "id")?;
    let version = input.version;
    let ctx = ro_ctx(deps, auth);
    let keys = deps.pools.keys().clone();
    let found = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move { load_file(tx, id, version, &keys).await })
        })
        .await?;
    let found = if found.as_ref().is_some_and(|file| file.contents.is_some()) {
        found
    } else {
        let ctx = rw_ctx(deps, auth, "Read an approved file".to_string());
        let keys = deps.pools.keys().clone();
        deps.pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    // An assistant that can only find a file does not see which file an earlier version is of.
                    let Some(approved) = read_approved(tx, id, version, &keys).await? else {
                        return Ok(found);
                    };
                    // For a document this ends in an error, so that the log does not say that somebody read it.
                    let file = load_file(tx, approved.record_id.into(), None, &keys)
                        .await?
                        .ok_or_else(not_found)?;
                    Ok(Some(FileRow {
                        filename: approved.title.clone(),
                        contents: Some(approved.into()),
                        ..file
                    }))
                })
            })
            .await?
    };
    let mut file = found.ok_or_else(not_found)?;

    let (download, image, text) = match &file.contents {
        Some(contents) => {
            let text = match input.text_offset {
                Some(offset) => Some(text_page(deps, &ctx, contents, offset).await?),
                None => None,
            };
            let inline_image = input.inline_image.unwrap_or(false);
            let (download, image) =
                download(deps, auth, &ctx, file.id, contents, inline_image).await?;
            (Some(download), image, text)
        }
        None => (None, None, None),
    };
    let output = GetFileOutput {
        id: file.id,
        console_url: console_url(deps, RecordKind::File, file.id),
        attached_to: attached_to(&mut file),
        file: file.into(),
        download,
        text,
    };
    let json_text = serde_json::to_string(&output).map_err(|e| AppError::Internal(e.into()))?;
    Ok(CallToolResult::success(
        [Some(ContentBlock::text(json_text)), image]
            .into_iter()
            .flatten()
            .collect(),
    ))
}
