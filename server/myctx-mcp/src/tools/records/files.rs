use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_records::files::{FileRow, load_file, open_approved_file};
use myctx_types::{AuthScope, RecordKind, RecordOrVersionUuid};
use rmcp::model::{CallToolResult, ContentBlock};

use crate::schema::parse_uuid;
use crate::schema::records::files::{AttachedDocument, GetFileInput, GetFileOutput};
use crate::tools::transfers::downloads::{download, text_page};
use crate::tools::{ToolDeps, console_url, require_scopes};

/// A file can be found with either scope. PostgreSQL decides what the assistant sees of it.
pub(crate) fn require_find_files(auth: &AuthUser) -> Result<(), ServiceError> {
    if auth.caller.scopes().has(AuthScope::VaultRead) {
        return Ok(());
    }
    require_scopes(auth, &[AuthScope::ContextRead])
}

fn not_found() -> ServiceError {
    ServiceError::tool(ErrorCode::NotFound, "File or version not found.")
}

pub(crate) fn attached_to(file: &mut FileRow) -> Vec<AttachedDocument> {
    std::mem::take(&mut file.attached_to)
        .into_iter()
        .map(|document| AttachedDocument {
            id: document.id,
            title: document.title,
            archived_at: document.archived_at,
        })
        .collect()
}

pub async fn get_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetFileInput,
) -> Result<CallToolResult, ServiceError> {
    require_find_files(auth)?;
    let id: RecordOrVersionUuid = parse_uuid(&input.id, "id")?;
    let version = input.version;
    let caller = &auth.caller;
    let found = load_file(&deps.records, caller, id, version).await?;
    let found = if found.as_ref().is_some_and(|file| file.contents.is_some()) {
        found
    } else {
        let caller = auth.caller.with_reason("Read an approved file");
        open_approved_file(&deps.records, &caller, id, version)
            .await?
            .or(found)
    };
    let mut file = found.ok_or_else(not_found)?;

    let (download, image, text) = match &file.contents {
        Some(contents) => {
            let text = match input.text_offset {
                Some(offset) => Some(text_page(deps, caller, contents, offset).await?),
                None => None,
            };
            let inline_image = input.inline_image.unwrap_or(false);
            let (download, image) = download(deps, auth, file.id, contents, inline_image).await?;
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
    let json_text = serde_json::to_string(&output).map_err(|e| ServiceError::Internal(e.into()))?;
    Ok(CallToolResult::success(
        [Some(ContentBlock::text(json_text)), image]
            .into_iter()
            .flatten()
            .collect(),
    ))
}
