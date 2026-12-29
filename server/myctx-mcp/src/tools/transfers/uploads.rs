use myctx_caller::{AuthUser, ServiceError};
use myctx_records::files::place::{NewFileDetails, PlaceRequest, UploadPlace};
use myctx_transfers::{DirectUploadRequest, MintUploadRequest, store_direct_upload};
use myctx_types::{
    AuditReason, AuthScope, DocumentBody, FileStorageKind, RecordPrefix, RecordTitle, SpaceName,
    UploadFilename,
};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::CannotSeeOutput;
use crate::schema::transfers::{
    CreateUploadLinkInput, CreateUploadLinkOutput, UploadFileInput, UploadFileOutput,
    decode_upload_content,
};
use crate::schema::{parse_opt_timestamp, parse_opt_uuid};
use crate::tools::{ToolDeps, json_success, reject_if, require_scopes};

/// Where a tool wants to put a file, as it came in.
struct Place<'a> {
    document_id: Option<&'a str>,
    replace_file_id: Option<&'a str>,
    expected_revision: Option<i32>,
    sensitive: Option<bool>,
    space: Option<&'a str>,
    prefix: Option<&'a str>,
    has_description: bool,
    details: NewFileDetails,
}

fn upload_place(auth: &AuthUser, place: Place<'_>) -> Result<PlaceRequest, ServiceError> {
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;
    let replaces = place.replace_file_id.is_some();
    reject_if(
        replaces && (place.has_description || place.sensitive.is_some()),
        "A new version keeps the description of the file and stays as sensitive as it is. Leave out `description` and `sensitive`.",
    )?;
    reject_if(
        replaces != place.expected_revision.is_some(),
        "`replace_file_id` and `expected_revision` belong together.",
    )?;
    let attach_to = parse_opt_uuid(place.document_id, "document_id")?;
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
    Ok(PlaceRequest {
        space: SpaceName::try_optional(place.space)?,
        prefix: place.prefix.map(RecordPrefix::try_new).transpose()?,
        sensitive: place.sensitive.unwrap_or(false),
        attach_to,
        details: place.details,
        replace_file_id: parse_opt_uuid(place.replace_file_id, "replace_file_id")?,
        expected_revision: place.expected_revision,
    })
}

pub async fn create_upload_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: CreateUploadLinkInput,
) -> Result<CallToolResult, ServiceError> {
    let request = upload_place(
        auth,
        Place {
            document_id: input.document_id.as_deref(),
            replace_file_id: input.replace_file_id.as_deref(),
            expected_revision: input.expected_revision,
            sensitive: input.sensitive,
            space: input.space.as_deref(),
            prefix: input.prefix.as_deref(),
            has_description: input.description.is_some(),
            details: NewFileDetails {
                title: input.title.map(RecordTitle::try_new).transpose()?,
                tags: input.tags.unwrap_or_default(),
                starts_on: parse_opt_timestamp(input.starts_on.as_deref(), "starts_on")?,
                ends_on: parse_opt_timestamp(input.ends_on.as_deref(), "ends_on")?,
                search_aliases: input.search_aliases.unwrap_or_default(),
            },
        },
    )?;
    let description = DocumentBody::try_new(input.description.unwrap_or_default().trim())?;
    let reason = AuditReason::try_new(&input.reason)?;
    let replace_file_id = request.replace_file_id;

    let (place, cannot_see) = request
        .resolve_for_link(&deps.records, &auth.caller, auth.db_role.as_str())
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
        .mint_upload(MintUploadRequest {
            place,
            caller: auth.caller.clone(),
            db_role: auth.db_role.clone(),
            description,
            reason: Some(reason),
        })
        .await?;

    let base = &deps.options.public_base_url;
    json_success(&CreateUploadLinkOutput {
        upload_url: format!("{base}/u/{token}"),
        raw_upload_url: format!("{base}/u/{token}/raw"),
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

pub async fn upload_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: UploadFileInput,
) -> Result<CallToolResult, ServiceError> {
    let place = upload_place(
        auth,
        Place {
            document_id: input.document_id.as_deref(),
            replace_file_id: input.replace_file_id.as_deref(),
            expected_revision: input.expected_revision,
            sensitive: input.sensitive,
            space: input.space.as_deref(),
            prefix: input.prefix.as_deref(),
            has_description: input.description.is_some(),
            details: NewFileDetails {
                title: input.title.map(RecordTitle::try_new).transpose()?,
                tags: input.tags.unwrap_or_default(),
                starts_on: parse_opt_timestamp(input.starts_on.as_deref(), "starts_on")?,
                ends_on: parse_opt_timestamp(input.ends_on.as_deref(), "ends_on")?,
                search_aliases: input.search_aliases.unwrap_or_default(),
            },
        },
    )?;
    let filename = UploadFilename::try_new(&input.filename)?.into_inner();
    let reason = AuditReason::try_new(&input.reason)?.into_inner();

    let mime_type = input
        .mime_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let files = deps.transfers.options();
    let max_blob_usize = usize::try_from(files.max_blob_bytes).unwrap_or(usize::MAX);
    let max_direct_bytes = files.max_direct_upload_bytes.min(max_blob_usize);

    let (bytes, is_text) = decode_upload_content(
        input.content_text.as_deref(),
        input.content_base64.as_deref(),
        max_direct_bytes,
    )?;

    let uploaded = store_direct_upload(
        &deps.transfers,
        &deps.blobs,
        auth,
        DirectUploadRequest {
            place,
            filename,
            bytes,
            mime_type,
            is_text,
            description: input.description.unwrap_or_default(),
            reason,
        },
    )
    .await?;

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
