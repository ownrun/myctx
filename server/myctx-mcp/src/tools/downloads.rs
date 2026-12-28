//! The download link, the text and the inline image of `get_file`.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_files::download::find_contents;
use myctx_files::text::{NoText, read_text};
use myctx_store::files::FileContents;
use myctx_types::{FileStorageKind, RecordUuid};
use rmcp::model::ContentBlock;

use super::ToolDeps;
use crate::schema::files::{DownloadInfo, FileTextOutput, INLINE_IMAGE_MIME_TYPES};
use crate::schema::records::DEFAULT_GET_BODY_CHARS;

/// The part of the text of a file that starts at `offset`. The caller has checked that the assistant may read the file.
pub(super) async fn text_page(
    deps: &ToolDeps,
    ctx: &TxContext,
    file: &FileContents,
    offset: u32,
) -> Result<FileTextOutput, AppError> {
    let text = match read_text(&deps.pools, &deps.blobs, ctx, file).await? {
        Ok(text) => text,
        Err(text_skipped_reason) => {
            return Ok(FileTextOutput::Skipped {
                next_step: matches!(text_skipped_reason, NoText::NoText).then_some(
                    "Read the file yourself, with `inline_image` or `raw_download_url`. Then save what it says as its `body` with `save_record`, so that a search finds it, or ask the person if they want that. If you cannot open it, tell them.",
                ),
                text_skipped_reason,
            });
        }
    };
    let total = text.chars().count();
    let page: String = text
        .chars()
        .skip(offset as usize)
        .take(DEFAULT_GET_BODY_CHARS as usize)
        .collect();
    let end = offset as usize + page.chars().count();
    Ok(FileTextOutput::Text {
        text: page,
        text_offset: offset,
        text_total_chars: total,
        next_text_offset: (end < total).then_some(end),
    })
}

pub(super) async fn download(
    deps: &ToolDeps,
    auth: &AuthUser,
    ctx: &TxContext,
    id: RecordUuid,
    file: &FileContents,
    inline_image: bool,
) -> Result<(DownloadInfo, Option<ContentBlock>), AppError> {
    let base = deps.config.server.public_base_url_trimmed();
    let (token, download_expires_at) = match file.storage() {
        FileStorageKind::Blob => {
            let (tok, exp) = myctx_files::FileLinks::new(&deps.pools, &deps.config.files)
                .mint_download(
                    file.version_id,
                    auth.user_id,
                    auth.db_role.clone(),
                    auth.actor.clone(),
                    auth.scopes.clone(),
                    auth.secret_client.as_ref(),
                )
                .await?;
            (Some(tok), Some(exp))
        }
        FileStorageKind::External => (None, None),
    };

    let mut inline_block: Option<ContentBlock> = None;
    let mut skipped_reason: Option<&'static str> = None;

    if inline_image {
        let max_bytes = deps.config.files.max_inline_image_bytes;
        if !deps.config.files.allow_inline_images {
            skipped_reason = Some("disabled_by_config");
        } else if !INLINE_IMAGE_MIME_TYPES.contains(&file.mime_type.as_str()) {
            skipped_reason = Some("mime_not_inlineable");
        } else if file.size_bytes().is_some_and(|sz| sz > max_bytes as u64) {
            skipped_reason = Some("exceeds_inline_image_limit");
        } else {
            let bytes_opt =
                match find_contents(&deps.pools, &deps.blobs, ctx, file.version_id).await? {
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
                inline_block = Some(ContentBlock::image(encoded, file.mime_type.clone()));
            }
        }
    }

    let page = if file.is_current {
        id.to_string()
    } else {
        file.version_id.to_string()
    };
    Ok((
        DownloadInfo {
            download_url: token.as_ref().map(|_| format!("{base}/f/{page}")),
            raw_download_url: token.as_ref().map(|_| format!("{base}/f/raw")),
            raw_download_header: token.map(|tok| format!("Authorization: Bearer {tok}")),
            download_expires_at,
            inline_image_included: inline_block.is_some(),
            inline_image_skipped_reason: skipped_reason,
        },
        inline_block,
    ))
}
