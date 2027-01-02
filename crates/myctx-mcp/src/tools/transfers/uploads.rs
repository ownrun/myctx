use myctx_database::records::files::place::{
    FileToReplace, NewFileDetails, PlaceRequest, UploadPlace,
};
use myctx_database::{AuthUser, ServiceError};
use myctx_transfers::{DirectUploadRequest, NewUploadLink, store_direct_upload};
use myctx_types::{
    AuditReason, AuthScope, FileStorageKind, RecordPrefix, RecordText, RecordTitle, SpaceName,
    UploadFilename,
};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::CannotSeeOutput;
use crate::schema::transfers::{
    CreateUploadLinkOutput, UploadFileInput, UploadFileOutput, UploadUrl, decode_upload_content,
};
use crate::schema::{parse_opt_timestamp, parse_opt_uuid};
use crate::tools::transfers::of_transfer;
use crate::tools::{ToolDeps, json_success, require_scopes};

pub(crate) async fn upload_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: UploadFileInput,
) -> Result<CallToolResult, ServiceError> {
    let details = NewFileDetails {
        title: input.title.map(RecordTitle::try_new).transpose()?,
        tags: input.tags.unwrap_or_default(),
        starts_on: parse_opt_timestamp(input.starts_on.as_deref(), "starts_on")?,
        ends_on: parse_opt_timestamp(input.ends_on.as_deref(), "ends_on")?,
        search_aliases: input.search_aliases.unwrap_or_default(),
    };
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;
    let replace = FileToReplace::parse(
        parse_opt_uuid(input.replace_file_id.as_deref(), "replace_file_id")?,
        input.expected_revision,
    )?;
    let attach_to = parse_opt_uuid(input.document_id.as_deref(), "document_id")?;
    if attach_to.is_some() {
        // Attaching also changes the document.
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
    let place = PlaceRequest {
        space: SpaceName::try_optional(input.space.as_deref())?,
        prefix: input
            .prefix
            .as_deref()
            .map(RecordPrefix::try_new)
            .transpose()?,
        sensitive: input.sensitive,
        attach_to,
        details,
        replace,
    };

    if input.content_text.is_none()
        && input.content_base64.is_none()
        && input.filename.is_none()
        && input.mime_type.is_none()
    {
        let description = RecordText::try_entered(input.text.unwrap_or_default().trim())?;
        place.check_description(&description)?;
        let reason = AuditReason::try_new(&input.reason)?;
        return upload_link(deps, auth, place, description, reason).await;
    }

    let text = input.content_text.flatten();
    let base64 = input.content_base64.flatten();
    if text.is_none() && base64.is_none() {
        return Err(ServiceError::Invalid(
            "For a link, omit `filename`, `mime_type`, `content_text` and `content_base64`. To upload now, supply text or base64.".into(),
        ));
    }
    let filename = input
        .filename
        .flatten()
        .ok_or_else(|| ServiceError::Invalid("With file contents, supply `filename`.".into()))?;
    let filename = UploadFilename::try_new(filename)?.into_inner();
    let reason = AuditReason::try_new(&input.reason)?;

    let files = deps.transfers.options();
    let max_blob_usize = usize::try_from(files.max_blob_bytes).unwrap_or(usize::MAX);
    let max_direct_bytes = files.max_direct_upload_bytes.min(max_blob_usize);

    let (bytes, is_text) =
        decode_upload_content(text.as_deref(), base64.as_deref(), max_direct_bytes)?;

    let uploaded = store_direct_upload(
        &deps.transfers,
        auth,
        DirectUploadRequest {
            place,
            filename,
            bytes,
            mime_type: input.mime_type.flatten(),
            is_text,
            description: RecordText::try_entered(input.text.unwrap_or_default())?,
            reason,
        },
    )
    .await
    .map_err(of_transfer)?;

    json_success(&UploadFileOutput {
        id: uploaded.file_id,
        version_id: uploaded.version_id,
        version: uploaded.version,
        revision: uploaded.revision,
        document_id: uploaded.document_id,
        space: uploaded.space.into_inner(),
        prefix: uploaded.prefix,
        sensitive: uploaded.sensitive,
        filename: uploaded.filename,
        description: uploaded.description,
        mime_type: uploaded.mime_type,
        storage: FileStorageKind::Blob,
        size_bytes: uploaded.size_bytes,
        checksum: uploaded.checksum,
        created_by: uploaded.created_by,
        created_at: uploaded.created_at,
        cannot_see: CannotSeeOutput::new(uploaded.cannot_see),
    })
}

async fn upload_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    request: PlaceRequest,
    description: RecordText,
    reason: AuditReason,
) -> Result<CallToolResult, ServiceError> {
    let replace_file_id = request.replace.map(|replace| replace.file);

    let (place, cannot_see) = request
        .resolve_for_link(&deps.database, &auth.caller, auth.db_role.as_str())
        .await?;
    let document_id = place.attach_to();
    let (space, prefix) = match &place {
        UploadPlace::New { space, prefix, .. } => (
            Some(
                space
                    .as_ref()
                    .map_or(auth.db_role.as_str(), SpaceName::as_str)
                    .to_owned(),
            ),
            Some(prefix.clone()),
        ),
        UploadPlace::Replace { .. } => (None, None),
    };

    let files = deps.transfers.options();
    let (token, expires_at) = deps
        .transfers
        .links()
        .mint_upload(NewUploadLink {
            place,
            caller: auth.caller.clone(),
            db_role: auth.db_role.clone(),
            description,
            reason: Some(reason),
        })
        .await
        .map_err(of_transfer)?;

    let base = &deps.options.public_base_url;
    let token = token.as_ref().expose();
    json_success(&CreateUploadLinkOutput {
        upload_url: UploadUrl::new(format!("{base}/u/{token}").into()),
        raw_upload_url: UploadUrl::new(format!("{base}/u/{token}/raw").into()),
        expires_at,
        ttl_secs: files.upload_ttl.as_secs(),
        document_id,
        replace_file_id,
        space,
        prefix,
        cannot_see: CannotSeeOutput::new(cannot_see),
        max_bytes: files.max_blob_bytes,
    })
}
