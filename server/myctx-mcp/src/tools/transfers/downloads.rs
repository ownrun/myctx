//! The download links and the picture of a file in `get_record`.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use myctx_database::records::files::FileContents;
use myctx_database::{AuthUser, ServiceError};
use myctx_transfers::download::log_unreadable;
use myctx_types::{FileStorageKind, RecordUuid};
use rmcp::model::ContentBlock;

use crate::schema::records::files::{
    DownloadHeader, DownloadInfo, INLINE_IMAGE_MIME_TYPES, NoPicture,
};
use crate::tools::ToolDeps;
use crate::tools::transfers::of_transfer;

/// `None` if the contents are in another system. `version` is the one that the assistant named. The link keeps it, because
/// the person can open it after a replacement.
pub(crate) async fn download_links(
    deps: &ToolDeps,
    auth: &AuthUser,
    id: RecordUuid,
    version: Option<i32>,
    file: &FileContents,
) -> Result<Option<DownloadInfo>, ServiceError> {
    if file.storage() == FileStorageKind::External {
        return Ok(None);
    }
    let (token, download_expires_at) = deps
        .transfers
        .links()
        .mint_download(file.version_id, auth.db_role.clone(), &auth.caller)
        .await
        .map_err(of_transfer)?;
    let base = &deps.options.public_base_url;
    let page = if version.is_none() && file.is_current {
        id.to_string()
    } else {
        format!("{id}?version={}", file.version)
    };
    Ok(Some(DownloadInfo {
        download_url: format!("{base}/f/{page}"),
        raw_download_url: format!("{base}/f/raw"),
        raw_download_header: DownloadHeader::new(
            format!("Authorization: Bearer {}", token.as_ref().expose()).into(),
        ),
        download_expires_at,
    }))
}

/// The picture, or why there is none.
pub(crate) async fn image(
    deps: &ToolDeps,
    auth: &AuthUser,
    file: &FileContents,
) -> Result<Result<ContentBlock, NoPicture>, ServiceError> {
    let max_bytes = deps.options.max_inline_image_bytes as u64;
    if !deps.options.allow_inline_images {
        return Ok(Err(NoPicture::DisabledByConfig));
    }
    if !INLINE_IMAGE_MIME_TYPES.contains(&file.mime_type.as_str()) {
        return Ok(Err(NoPicture::MimeNotInlineable));
    }
    if file.size_bytes().is_some_and(|size| size > max_bytes) {
        return Ok(Err(NoPicture::ExceedsInlineImageLimit));
    }
    let Some(contents) = deps
        .transfers
        .find_contents(&auth.caller, file.version_id)
        .await?
    else {
        return Ok(Err(NoPicture::ExternalUriOnly));
    };
    let bytes = match contents.read_all(max_bytes).await {
        Ok(bytes) => bytes,
        Err(err) => {
            log_unreadable(file.version_id, err).map_err(of_transfer)?;
            return Ok(Err(NoPicture::Unreadable));
        }
    };
    Ok(bytes
        .map(|bytes| ContentBlock::image(BASE64_STANDARD.encode(&bytes), file.mime_type.clone()))
        .ok_or(NoPicture::ExceedsInlineImageLimit))
}
