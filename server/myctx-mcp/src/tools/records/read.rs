use myctx_database::access::MemberOrder;
use myctx_database::records::approved::open_approved;
use myctx_database::records::documents as documents_domain;
use myctx_database::records::documents::links::DocumentLinkDetailRow;
use myctx_database::records::documents::{
    DocumentLookup, GetDocumentParams, VersionOrigin, history,
};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_search::text::{NoText, read_text};
use myctx_types::{AuthScope, ExternalKey, FileStorageKind, RecordKind, SpaceName, TextOf};
use rmcp::model::CallToolResult;

use crate::schema::parse_opt_uuid;
use crate::schema::records::files::{FileContentsInfo, FileLinkInfo};
use crate::schema::records::read::{
    DEFAULT_GET_TEXT_CHARS, FileAs, GetRecordInput, GetRecordOutput, MAX_GET_TEXT_CHARS,
    MIN_GET_TEXT_CHARS, RecordLinkEntry, RecordLinks, ShownVersion, TextPage, VersionEntry,
    Versions, validate_text_offset,
};
use crate::tools::transfers::downloads::{download_links, image};
use crate::tools::transfers::of_transfer;
use crate::tools::{ToolDeps, console_url, json_success, require_read, require_scopes};

/// The database calls the text `body`.
fn named_like_inputs(fields: Vec<String>) -> Vec<String> {
    let name = |field: String| {
        if field == "body" {
            "text".into()
        } else {
            field
        }
    };
    fields.into_iter().map(name).collect()
}

pub async fn get_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetRecordInput,
) -> Result<CallToolResult, ServiceError> {
    require_read(auth)?;
    // Without it only files are visible.
    let sees_context = auth.caller.scopes().has(AuthScope::ContextRead);
    if input.external_key.is_some() {
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => DocumentLookup::ById(id),
        (None, Some(sp), Some(ext)) => DocumentLookup::ByExternalKey {
            space: SpaceName::try_new(sp)?.into_inner(),
            external_key: ExternalKey::try_new(ext)?.into_inner(),
        },
        _ => {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Provide either `id`, or both `space` and `external_key`.",
            ));
        }
    };

    let text_offset = input.text_offset.unwrap_or(0);
    let body_offset = validate_text_offset(text_offset)?;
    let max_text_chars = input.max_text_chars.unwrap_or(DEFAULT_GET_TEXT_CHARS);
    let page = text_offset as usize..text_offset as usize + max_text_chars as usize;
    if !(MIN_GET_TEXT_CHARS..=MAX_GET_TEXT_CHARS).contains(&max_text_chars) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`max_text_chars` must be between {MIN_GET_TEXT_CHARS} and {MAX_GET_TEXT_CHARS}, not {max_text_chars}."
            ),
        ));
    }
    let requested_version = input.version;
    if let Some(ver) = requested_version
        && ver < 1
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("`version` must be >= 1, not {ver}."),
        ));
    }

    let caller = &auth.caller;

    let mut rec = documents_domain::get_document_detail(
        &deps.database,
        caller,
        GetDocumentParams {
            lookup,
            body_offset,
            max_body_chars: max_text_chars as i32,
            requested_version,
            member_order: MemberOrder::UsernameAsc,
            include_links: sees_context,
        },
    )
    .await?;
    if input.file_as.is_some() && rec.kind == RecordKind::Document {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`file_as` is only for a file, and this is a document. Omit it.",
        ));
    }
    if rec.text.is_none() {
        let caller = auth.caller.with_reason("Read an approved record");
        let approved = open_approved(&deps.database, &caller, rec.id, requested_version).await?;
        if let Some(approved) = approved {
            rec.show_approved(approved, page.clone(), requested_version.is_some());
        }
    }

    // Without an approval, both the contents and the text are missing.
    let file = rec.file.take().and_then(|file| file.contents);
    let mut text_of = None;
    let mut text_skipped_reason = None;
    let mut next_step = None;
    let (mut download, mut picture) = (None, None);
    if let (Some(file), Some(text)) = (&file, &mut rec.text) {
        text_of = Some(TextOf::Description);
        if input.text_of != text_of {
            match read_text(&deps.search, &deps.transfers, caller, file)
                .await
                .map_err(of_transfer)?
            {
                Ok(contents) => {
                    text.show(&contents, page);
                    text_of = Some(TextOf::Contents);
                }
                Err(reason) => {
                    text_skipped_reason = Some(reason);
                    // A description that somebody wrote must not be replaced, also not by one of an earlier version.
                    let undescribed = file.is_current
                        && file
                            .description
                            .as_ref()
                            .is_some_and(|text| text.as_ref().expose().is_empty())
                        && file.storage() == FileStorageKind::Blob;
                    next_step = (reason == NoText::NoText && undescribed).then_some(
                        "Read the file yourself, with `file_as`. Then save what it says as its `text` with `save_record`, so that a search finds it, or ask the person if they want that. If you cannot open it, tell them.",
                    );
                }
            }
        }
        match input.file_as {
            Some(FileAs::Download) => {
                download = download_links(deps, auth, rec.id, requested_version, file).await?
            }
            Some(FileAs::Image) => picture = Some(image(deps, auth, file).await?),
            None => {}
        }
    }
    let (picture, image_skipped_reason) = match picture {
        Some(Ok(picture)) => (Some(picture), None),
        Some(Err(reason)) => (None, Some(reason)),
        None => (None, None),
    };

    let versions = if input.include_versions.unwrap_or(false) {
        history::list(&deps.database, caller, rec.id)
            .await?
            .map(|history| Versions {
                versions_has_more: history.has_more,
                hidden_earlier_versions: history.hidden_earlier_versions,
                versions: history
                    .versions
                    .into_iter()
                    .map(|v| {
                        let (mime_type, size_bytes) = v
                            .contents
                            .map_or((None, None), |file| (file.mime_type, file.size_bytes));
                        VersionEntry {
                            version: v.version,
                            title: v.title,
                            changed_at: v.changed_at,
                            changed_by: v.changed_by,
                            actor_app: v.actor_app,
                            mime_type,
                            size_bytes,
                            change_reason: v.change_reason,
                            changed_fields: named_like_inputs(v.changed_fields),
                        }
                    })
                    .collect(),
            })
    } else {
        None
    };

    let files = rec
        .files
        .into_iter()
        .map(|file| FileLinkInfo {
            id: file.id,
            file: file.into(),
        })
        .collect();

    let (version, text) = rec
        .text
        .map(|text| {
            // The description must not look like the contents that somebody asked for.
            let missing = input.text_of == Some(TextOf::Contents) && text_skipped_reason.is_some();
            let next_text_offset = text.next_offset(body_offset);
            let page = (!missing).then_some(TextPage {
                next_text_offset,
                text: text.body,
                text_of,
                text_offset,
                text_total_chars: text.body_total_chars,
            });
            let version = ShownVersion {
                version: text.version,
                latest_version: text.latest_version,
                is_historical: text.change.is_some(),
                search_aliases: text.search_aliases,
                change: text.change.map(|change| VersionOrigin {
                    changed_fields: change.changed_fields.map(named_like_inputs),
                    ..change
                }),
            };
            (version, page)
        })
        .unzip();
    let text: Option<TextPage> = text.flatten();

    let map_link = |l: DocumentLinkDetailRow| RecordLinkEntry {
        id: l.document_id,
        kind: l.kind,
        title: l.title,
        space: l.space.into_inner(),
        external_key: l.external_key,
        archived_at: l.archived_at,
        relation: l.relation.into_inner(),
        note: l.note,
    };
    let outgoing: Vec<RecordLinkEntry> = rec.outgoing_links.into_iter().map(map_link).collect();
    let incoming: Vec<RecordLinkEntry> = rec.incoming_links.into_iter().map(map_link).collect();
    let links = if !sees_context || outgoing.is_empty() && incoming.is_empty() {
        None
    } else {
        Some(RecordLinks { outgoing, incoming })
    };

    let console_url = console_url(deps, rec.kind, rec.id);
    let document = GetRecordOutput {
        id: rec.id,
        log_url: (rec.sensitive && rec.my_access.is_owner())
            .then(|| format!("{console_url}&view=access")),
        console_url,
        kind: rec.kind,
        space: rec.space.into_inner(),
        prefix: rec.prefix,
        my_access: rec.my_access,
        title: rec.title,
        sensitive: rec.sensitive,
        needs_approval: version.is_none(),
        contents: file.map(|contents| {
            let mut contents = FileContentsInfo::from(contents);
            if text.is_some() && text_of == Some(TextOf::Description) {
                contents.description = None;
                contents.description_truncated = false;
            }
            contents
        }),
        version,
        text,
        text_skipped_reason,
        next_step,
        download,
        image_skipped_reason,
        tags: rec.tags,
        external_key: rec.external_key,
        starts_on: rec.starts_on,
        ends_on: rec.ends_on,
        revision: rec.revision,
        archived_at: rec.archived_at,
        created_by: rec.created_by,
        updated_by: rec.updated_by,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        files,
        files_has_more: rec.files_has_more,
        versions,
        members: sees_context.then_some(rec.members),
        circles: sees_context.then_some(rec.circles),
        links,
    };

    let mut answer = json_success(&document)?;
    answer.content.extend(picture);
    Ok(answer)
}
