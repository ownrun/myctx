use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_files::download::find_contents;
use myctx_store::files::{FileSearch, browse_files, load_active_file_meta};
use myctx_types::{AuthScope, FileStorageKind};
use rmcp::model::{CallToolResult, ContentBlock};

use super::{ToolDeps, json_success, require_scopes, ro_ctx};
use crate::schema::files::{
    FileLinkInfo, GetFileInput, GetFileOutput, INLINE_IMAGE_MIME_TYPES, SearchFilesInput,
};
use crate::schema::parse_uuid;

pub async fn search_files(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchFilesInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::VaultRead])?;
    let search = FileSearch::new(
        input.query,
        input.kind,
        input.space,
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
    let files: Vec<_> = page
        .files
        .into_iter()
        .map(|hit| {
            let f = hit.file;
            serde_json::json!({
                "file_id": f.id, "document_id": f.document_id, "space": hit.space, "title": hit.title,
                "filename": f.filename, "mime_type": f.mime_type, "description": f.description,
                "size_bytes": f.size_bytes(), "created_at": f.created_at,
                "storage": f.storage(),
                "page": hit.page, "excerpt": hit.excerpt,
            })
        })
        .collect();
    json_success(&serde_json::json!({"files": files, "next_cursor": page.next_cursor}))
}

pub async fn get_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetFileInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::VaultRead])?;
    let file_id = parse_uuid(&input.file_id, "file_id")?;
    let want_inline = input.inline_image.unwrap_or(false);

    let ctx = ro_ctx(deps, auth);

    let meta = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                load_active_file_meta(
                    tx,
                    file_id,
                    Some("Your account does not have vault access to read files."),
                )
                .await?
                .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "File not found."))
            })
        })
        .await?;

    let storage = meta.raw.storage();
    let size_bytes = meta.raw.size_bytes();

    let base = deps.config.server.public_base_url_trimmed();
    let (token, download_expires_at) = match storage {
        FileStorageKind::Blob => {
            let (tok, exp) = myctx_files::FileLinks::new(&deps.pools, &deps.config.files)
                .mint_download(
                    file_id,
                    auth.user_id,
                    auth.db_role.clone(),
                    auth.actor.clone(),
                    auth.scopes.clone(),
                    None,
                )
                .await?;
            (Some(tok), Some(exp))
        }
        FileStorageKind::External => (None, None),
    };

    let mut inline_block: Option<ContentBlock> = None;
    let mut skipped_reason: Option<&'static str> = None;

    if want_inline {
        let max_bytes = deps.config.files.max_inline_image_bytes;
        if !deps.config.files.allow_inline_images {
            skipped_reason = Some("disabled_by_config");
        } else if !INLINE_IMAGE_MIME_TYPES.contains(&meta.raw.mime_type.as_str()) {
            skipped_reason = Some("mime_not_inlineable");
        } else if size_bytes.is_some_and(|sz| sz > max_bytes as u64) {
            skipped_reason = Some("exceeds_inline_image_limit");
        } else {
            let bytes_opt = match find_contents(&deps.pools, &deps.blobs, &ctx, file_id).await? {
                Some(contents) => {
                    let bytes = contents.read_all(max_bytes as u64).await?;
                    if bytes.is_none() {
                        skipped_reason = Some("exceeds_inline_image_limit");
                    }
                    bytes
                }
                None => {
                    skipped_reason = Some("external_uri_only");
                    None
                }
            };

            if let Some(bytes) = bytes_opt {
                let encoded = BASE64_STANDARD.encode(&bytes);
                inline_block = Some(ContentBlock::image(encoded, meta.raw.mime_type.clone()));
            }
        }
    }

    let output = GetFileOutput {
        file: FileLinkInfo {
            id: meta.raw.id,
            document_id: meta.raw.document_id,
            filename: meta.raw.filename,
            description: meta.raw.description,
            mime_type: meta.raw.mime_type,
            storage,
            size_bytes,
            checksum: meta.raw.checksum,
            external_uri: meta.raw.external_uri,
            created_by: meta.raw.created_by,
            created_at: meta.raw.created_at,
        },
        space: meta.space.into_inner(),
        document_title: meta.document_title,
        document_archived: meta.document_archived,
        download_url: token.as_ref().map(|_| format!("{base}/f/{file_id}")),
        raw_download_url: token.as_ref().map(|_| format!("{base}/f/raw")),
        raw_download_header: token.map(|tok| format!("Authorization: Bearer {tok}")),
        download_expires_at,
        inline_image_included: inline_block.is_some(),
        inline_image_skipped_reason: skipped_reason,
    };

    let json_text = serde_json::to_string(&output).map_err(|e| AppError::Internal(e.into()))?;
    let mut blocks = vec![ContentBlock::text(json_text)];
    if let Some(img) = inline_block {
        blocks.push(img);
    }
    Ok(CallToolResult::success(blocks))
}
