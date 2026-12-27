use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_files::{DirectUploadRequest, MintUploadRequest, UploadLinkTarget, store_direct_upload};
use myctx_store::files::{UploadDocument, check_upload_document};
use myctx_types::{
    AuditReason, AuthScope, DocumentUuid, FileUuid, ShortDescription, UploadFilename,
};
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, require_scopes, ro_ctx};
use crate::schema::files::{
    ACCEPTED_UPLOAD_MIME_TYPES, CreateUploadLinkInput, CreateUploadLinkOutput, FileLinkInfo,
    ReplacingFileInfo, UploadFileInput, UploadFileOutput, decode_upload_content,
};
use crate::schema::{parse_opt_uuid, parse_uuid};

pub async fn create_upload_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: CreateUploadLinkInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;
    let description = ShortDescription::try_new(input.description.unwrap_or_default())?;
    let reason = match AuditReason::try_optional(input.reason.as_deref())? {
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
    let reason = AuditReason::try_new(&input.reason)?.into_inner();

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
    let uploaded =
        store_direct_upload(&deps.pools, &deps.blobs, &deps.config.files, auth, req).await?;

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
            external_uri: None,
            created_by: uploaded.created_by,
            created_at: uploaded.created_at,
        },
        space: uploaded.space.into_inner(),
        replaced_file_id: uploaded.replaced_file_id,
    };

    json_success(&output)
}
