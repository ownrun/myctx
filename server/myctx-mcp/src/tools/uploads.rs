use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_files::{
    DirectUploadRequest, MintUploadRequest, PlaceRequest, UploadPlace, store_direct_upload,
};
use myctx_store::files::{CannotSee, cannot_see_new};
use myctx_types::{
    AuditReason, AuthScope, FileStorageKind, RecordPrefix, ShortDescription, SpaceName,
    UploadFilename,
};
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, reject_if, require_scopes, ro_ctx};
use crate::schema::parse_opt_uuid;
use crate::schema::uploads::{
    CannotSeeOutput, CreateUploadLinkInput, CreateUploadLinkOutput, UploadFileInput,
    UploadFileOutput, decode_upload_content,
};

/// Where a tool wants to put a file, as it came in.
struct Place<'a> {
    document_id: Option<&'a str>,
    replace_file_id: Option<&'a str>,
    expected_revision: Option<i32>,
    sensitive: Option<bool>,
    space: Option<&'a str>,
    prefix: Option<&'a str>,
    has_description: bool,
}

fn upload_place(auth: &AuthUser, place: Place<'_>) -> Result<PlaceRequest, AppError> {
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
        replace_file_id: parse_opt_uuid(place.replace_file_id, "replace_file_id")?,
        expected_revision: place.expected_revision,
    })
}

pub async fn create_upload_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: CreateUploadLinkInput,
) -> Result<CallToolResult, AppError> {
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
        },
    )?;
    let description = ShortDescription::try_new(input.description.unwrap_or_default())?;
    let reason = match AuditReason::try_optional(input.reason.as_deref())? {
        Some(reason) => AuditReason::try_new(reason.as_str())?,
        None => AuditReason::try_new("mobile file upload")?,
    };
    let replace_file_id = request.replace_file_id;

    let own_space = auth.db_role.as_str().to_owned();
    let (place, cannot_see) = deps
        .pools
        .with_user_tx(&ro_ctx(deps, auth), move |tx| {
            Box::pin(async move {
                let place = request.resolve(tx).await?;
                let cannot_see = match &place {
                    UploadPlace::New {
                        attach_to: Some(document),
                        space,
                        sensitive: false,
                        ..
                    } => {
                        let space = space.as_ref().map_or(own_space.as_str(), SpaceName::as_str);
                        cannot_see_new(tx, *document, space).await?
                    }
                    _ => CannotSee::default(),
                };
                Ok((place, cannot_see))
            })
        })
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

    let (token, expires_at) = myctx_files::FileLinks::new(&deps.pools, &deps.config.files)
        .mint_upload(MintUploadRequest {
            place,
            user_id: auth.user_id,
            db_role: auth.db_role.clone(),
            actor: auth.actor.clone(),
            scopes: auth.scopes.clone(),
            client: auth.secret_client.clone(),
            description,
            reason: Some(reason),
        })
        .await?;

    let base = deps.config.server.public_base_url_trimmed();
    json_success(&CreateUploadLinkOutput {
        upload_url: format!("{base}/u/{token}"),
        raw_upload_url: format!("{base}/u/{token}/raw"),
        expires_at,
        ttl_secs: deps.config.files.upload_ttl.as_secs(),
        document_id,
        replace_file_id,
        space,
        prefix,
        cannot_see: CannotSeeOutput::new(cannot_see),
        max_bytes: deps.config.files.max_blob_bytes,
    })
}

pub async fn upload_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: UploadFileInput,
) -> Result<CallToolResult, AppError> {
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
        },
    )?;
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

    let uploaded = store_direct_upload(
        &deps.pools,
        &deps.blobs,
        &deps.config.files,
        auth,
        DirectUploadRequest {
            place,
            filename,
            bytes,
            mime_type,
            is_text,
            description,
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
