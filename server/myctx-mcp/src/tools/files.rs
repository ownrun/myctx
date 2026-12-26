use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::{AuthUser, BlobRef, FileStorageKind};
use myctx_files::{
    DirectUploadRequest, MintUploadRequest, UploadLinkTarget, resolve_file_size,
    store_direct_upload, store_direct_upload_with_registry,
};
use myctx_store::files::{UploadDocument, check_upload_document, load_small_inline_file};
use myctx_store::{FileSearch, browse_files, classify_file_storage, load_active_file_meta};
use myctx_types::{
    AuditReason, AuthScope, DocumentUuid, FileUuid, McpAuditReason, ShortDescription, SpaceName,
    UploadFilename,
};
use rmcp::model::{CallToolResult, ContentBlock};
use tokio::io::AsyncReadExt;

use super::{ToolDeps, json_success, require_scopes, ro_ctx};
use crate::schema::files::{
    ACCEPTED_UPLOAD_MIME_TYPES, CreateUploadLinkInput, CreateUploadLinkOutput, FileLinkInfo,
    GetFileInput, GetFileOutput, INLINE_IMAGE_MIME_TYPES, ReplacingFileInfo, SearchFilesInput,
    UploadFileInput, UploadFileOutput, decode_upload_content,
};
use crate::schema::{parse_opt_uuid, parse_uuid};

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
                "size_bytes": f.size_bytes.or(f.external_size_bytes), "created_at": f.created_at,
                "storage": classify_file_storage(f.has_data, f.external_uri.as_deref()),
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

    let storage = classify_file_storage(meta.raw.has_data, meta.raw.external_uri.as_deref());
    let size_bytes = resolve_file_size(
        deps.blobs.as_ref(),
        meta.raw.size_bytes,
        meta.raw.external_size_bytes,
        meta.raw.external_uri.as_deref(),
    )
    .await;

    let base = deps.config.server.public_base_url_trimmed();
    let (token, download_expires_at) = match storage {
        FileStorageKind::Blob | FileStorageKind::Inline => {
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
            let bytes_opt: Option<Vec<u8>> = match storage {
                FileStorageKind::Blob => {
                    if let Some(blob_ref) =
                        meta.raw.external_uri.as_deref().and_then(BlobRef::parse)
                    {
                        let persisted_size = meta
                            .raw
                            .external_size_bytes
                            .and_then(|v| u64::try_from(v).ok());
                        let expected_sha256 = if meta.raw.checksum.trim().is_empty() {
                            None
                        } else {
                            Some(meta.raw.checksum.as_str())
                        };
                        let range = deps
                            .blobs
                            .open_verified_full(&blob_ref, persisted_size, expected_sha256)
                            .await?;
                        if range.total_size > max_bytes as u64 {
                            skipped_reason = Some("exceeds_inline_image_limit");
                            None
                        } else {
                            let mut buf = Vec::with_capacity(range.total_size as usize);
                            let mut limited = range.reader.take((max_bytes as u64) + 1);
                            limited.read_to_end(&mut buf).await.map_err(AppError::Io)?;
                            if buf.len() > max_bytes {
                                skipped_reason = Some("exceeds_inline_image_limit");
                                None
                            } else {
                                Some(buf)
                            }
                        }
                    } else {
                        skipped_reason = Some("unavailable");
                        None
                    }
                }
                FileStorageKind::Inline => {
                    // Use dedicated 2-conn legacy BYTEA pool (`idle_timeout = 30s`)
                    let file_ctx = TxContext::read_only(
                        auth.user_id,
                        auth.scopes.clone(),
                        auth.actor.clone(),
                        deps.pools.file_statement_timeout(),
                    )
                    .with_credential_id(auth.credential_id.clone());
                    let cap_i32 = max_bytes.min(i32::MAX as usize) as i32;
                    let data =
                        load_small_inline_file(&deps.pools, &file_ctx, file_id, cap_i32).await?;
                    if data.is_none() {
                        skipped_reason = Some("exceeds_inline_image_limit");
                    }
                    data
                }
                FileStorageKind::External => {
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

pub async fn create_upload_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: CreateUploadLinkInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;
    let description = ShortDescription::try_new(input.description.unwrap_or_default())?;
    let reason = match McpAuditReason::try_optional(input.reason.as_deref())? {
        Some(reason) => AuditReason::try_new(reason.as_str())?,
        None => AuditReason::try_new("mobile file upload")?,
    };
    let document_id: DocumentUuid = parse_uuid(&input.document_id, "document_id")?;
    let replace_file_id: Option<FileUuid> =
        parse_opt_uuid(input.replace_file_id.as_deref(), "replace_file_id")?;

    let ctx = ro_ctx(deps, auth);

    let UploadDocument {
        space,
        title: document_title,
        replacing,
    } = check_upload_document(&deps.pools, &ctx, document_id, replace_file_id).await?;
    let space = SpaceName::try_new(&space).map_err(|err| AppError::Internal(err.into()))?;
    let replacing_file = replacing.map(|file| ReplacingFileInfo {
        id: file.id,
        filename: file.filename,
        mime_type: file.mime_type,
    });

    let (token, expires_at) = myctx_files::FileLinks::new(&deps.pools, &deps.config.files)
        .mint_upload(MintUploadRequest {
            document_id,
            document_title: document_title.clone().unwrap_or_default(),
            space: space.clone(),
            user_id: auth.user_id,
            db_role: auth.db_role.clone(),
            actor: auth.actor.clone(),
            scopes: auth.scopes.clone(),
            description,
            target: match replace_file_id {
                Some(file_id) => UploadLinkTarget::ReplaceExisting { file_id },
                None => UploadLinkTarget::AttachNew,
            },
            reason: Some(reason),
        })
        .await?;

    let output = CreateUploadLinkOutput {
        upload_url: format!("{}/u/{token}", deps.config.server.public_base_url_trimmed()),
        raw_upload_url: format!(
            "{}/u/{token}/raw",
            deps.config.server.public_base_url_trimmed()
        ),
        expires_at,
        ttl_secs: deps.config.files.upload_ttl.as_secs(),
        document_id,
        document_title,
        space: space.into_inner(),
        replacing_file,
        max_bytes: deps.config.files.max_blob_bytes,
        accepted_types: ACCEPTED_UPLOAD_MIME_TYPES,
    };

    json_success(&output)
}

pub async fn upload_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: UploadFileInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;
    let document_id: DocumentUuid = parse_uuid(&input.document_id, "document_id")?;
    let replace_file_id: Option<FileUuid> =
        parse_opt_uuid(input.replace_file_id.as_deref(), "replace_file_id")?;
    let filename = UploadFilename::try_new(&input.filename)?.into_inner();
    let reason = McpAuditReason::try_new(&input.reason)?.into_inner();

    let description =
        ShortDescription::try_new(input.description.unwrap_or_default())?.into_inner();

    let mime_type = input
        .mime_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let max_blob_usize = usize::try_from(deps.config.files.max_blob_bytes).unwrap_or(usize::MAX);
    let max_direct_bytes = deps
        .config
        .files
        .max_direct_upload_bytes
        .min(max_blob_usize);

    let (bytes, is_text) = decode_upload_content(
        input.content_text.as_deref(),
        input.content_base64.as_deref(),
        max_direct_bytes,
    )?;

    let req = DirectUploadRequest {
        document_id,
        filename,
        bytes,
        mime_type,
        is_text,
        description,
        replace_file_id,
        reason,
    };
    let uploaded = if let Some(ref registry) = deps.registry {
        store_direct_upload_with_registry(&deps.pools, registry, &deps.config.files, auth, req)
            .await?
    } else {
        store_direct_upload(&deps.pools, &deps.blobs, &deps.config.files, auth, req).await?
    };

    let output = UploadFileOutput {
        file: FileLinkInfo {
            id: uploaded.file_id,
            document_id: uploaded.document_id,
            filename: uploaded.filename,
            description: uploaded.description,
            mime_type: uploaded.mime_type,
            storage: uploaded.storage,
            size_bytes: Some(uploaded.size_bytes),
            checksum: uploaded.checksum.into_inner(),
            external_uri: uploaded.external_uri,
            created_by: uploaded.created_by,
            created_at: uploaded.created_at,
        },
        space: uploaded.space.into_inner(),
        replaced_file_id: uploaded.replaced_file_id,
    };

    json_success(&output)
}
