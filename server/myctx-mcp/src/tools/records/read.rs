use myctx_access::MemberOrder;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_records::approved::open_approved;
use myctx_records::documents as documents_domain;
use myctx_records::documents::links::DocumentLinkDetailRow;
use myctx_records::documents::{DocumentLookup, GetDocumentParams, history};
use myctx_types::{AuthScope, ExternalKey, RecordOrVersionUuid, SpaceName};
use rmcp::model::CallToolResult;

use crate::schema::parse_opt_uuid;
use crate::schema::records::files::{FileContentsInfo, FileDetails, FileLinkInfo};
use crate::schema::records::read::{
    DEFAULT_GET_BODY_CHARS, DocumentText, GetRecordInput, GetRecordOutput, MAX_GET_BODY_CHARS,
    MIN_GET_BODY_CHARS, RecordLinkEntry, RecordLinks, VersionEntry, Versions, validate_body_offset,
};
use crate::tools::{ToolDeps, console_url, json_success, require_scopes};

pub async fn get_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetRecordInput,
) -> Result<CallToolResult, ServiceError> {
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => DocumentLookup::ById {
            id,
            include_archived: true,
        },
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

    let body_offset = input.body_offset.unwrap_or(0);
    let body_offset_i32 = validate_body_offset(body_offset)?;
    let max_body_chars = input.max_body_chars.unwrap_or(DEFAULT_GET_BODY_CHARS);
    if !(MIN_GET_BODY_CHARS..=MAX_GET_BODY_CHARS).contains(&max_body_chars) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`max_body_chars` must be between {MIN_GET_BODY_CHARS} and {MAX_GET_BODY_CHARS}."
            ),
        ));
    }
    let requested_version = input.version;
    if let Some(ver) = requested_version
        && ver < 1
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`version` must be >= 1.",
        ));
    }

    let caller = &auth.caller;

    let mut rec = documents_domain::get_document_detail(
        &deps.records,
        caller,
        GetDocumentParams {
            lookup,
            body_offset: body_offset_i32,
            max_body_chars: max_body_chars as i32,
            requested_version,
            member_order: MemberOrder::UsernameAsc,
            include_links: true,
        },
    )
    .await?;
    if rec.text.is_none() {
        let id = RecordOrVersionUuid::from(rec.id);
        let caller = auth.caller.with_reason("Read an approved record");
        let approved = open_approved(&deps.records, &caller, id, requested_version).await?;
        if let Some(approved) = approved {
            let start = body_offset as usize;
            let page = start..start + max_body_chars as usize;
            rec.show_approved(approved, page, requested_version.is_some());
        }
    }

    let versions = if input.include_versions.unwrap_or(false) {
        history::list(&deps.records, caller, rec.id)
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
                            changed_fields: v.changed_fields,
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
            file: FileDetails::from(file).shortened(),
        })
        .collect();

    let text = rec.text.map(|text| {
        let returned_chars = text.body.chars().count() as u32;
        let end_pos = body_offset.saturating_add(returned_chars);
        let body_truncated = i64::from(end_pos) < i64::from(text.body_total_chars);
        DocumentText {
            body: text.body,
            body_offset,
            body_total_chars: text.body_total_chars,
            body_truncated,
            next_body_offset: body_truncated.then_some(end_pos),
            version: text.version,
            latest_version: text.latest_version,
            is_historical: text.change.is_some(),
            search_aliases: text.search_aliases,
            change: text.change,
        }
    });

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
    let links = if outgoing.is_empty() && incoming.is_empty() {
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
        needs_approval: text.is_none(),
        text,
        contents: rec
            .file
            .and_then(|file| file.contents)
            .map(|contents| FileContentsInfo {
                description: None,
                ..contents.into()
            }),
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
        members: rec.members,
        circles: rec.circles,
        links,
    };

    json_success(&document)
}
