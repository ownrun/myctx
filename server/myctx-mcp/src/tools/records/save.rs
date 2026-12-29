use std::collections::HashSet;

use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_records::documents::save::{
    DocumentFields, RecordPatch, SavedDocument, UpdateDocumentParams, UpsertDocumentParams,
    update_document, upsert_document,
};
use myctx_types::{
    AuditReason, AuthScope, CircleName, DocumentBody, DocumentTitle, ExternalKey, RecordKind,
    RecordPrefix, RecordTitle, RecordUuid, SpaceName, Tag, Username,
};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::CircleLinkAccess;
use crate::schema::records::save::{
    ClearableField, MAX_CREATE_CIRCLES, MAX_CREATE_CO_OWNERS, SaveRecordCircleLink,
    SaveRecordInput, SaveRecordOutput, normalize_search_aliases,
};
use crate::schema::{normalize_member_role, parse_opt_timestamp, parse_opt_uuid};
use crate::tools::{RELOAD, ToolDeps, console_url, json_success, require_scopes};

pub async fn save_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    mut input: SaveRecordInput,
) -> Result<CallToolResult, ServiceError> {
    // A file needs the right to write files. Only the database knows what the ID is.
    if input.id.is_none() || !auth.caller.scopes().has(AuthScope::VaultWrite) {
        require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    }
    let reason = AuditReason::try_new(&input.reason)?.into_inner();

    let title = input.title.take();
    let fields = DocumentFields {
        body: input.body.take().map(DocumentBody::try_new).transpose()?,
        starts_on: parse_opt_timestamp(input.starts_on.as_deref(), "starts_on")?,
        ends_on: parse_opt_timestamp(input.ends_on.as_deref(), "ends_on")?,
        external_key: input
            .external_key
            .take()
            .map(ExternalKey::try_new)
            .transpose()?,
        prefix: input.prefix.take().map(RecordPrefix::try_new).transpose()?,
        tags: match input.tags.as_deref() {
            None => None,
            Some(raw) => Some(Tag::normalize_document_tags(raw)?),
        },
        aliases: input
            .search_aliases
            .as_deref()
            .map(normalize_search_aliases)
            .transpose()?,
    };

    let caller = auth.caller.with_reason(reason);

    if let Some(id) = parse_opt_uuid(input.id.as_deref(), "id")? {
        return update_existing_document(deps, &caller, id, input, title, fields).await;
    }

    create_or_upsert_document(deps, auth, &caller, input, title, fields).await
}

fn saved_document(deps: &ToolDeps, saved: SavedDocument) -> Result<CallToolResult, ServiceError> {
    json_success(&SaveRecordOutput {
        console_url: console_url(deps, saved.kind, saved.id),
        id: saved.id,
        space: saved.space.into_inner(),
        title: saved.title,
        tags: saved.tags,
        external_key: saved.external_key,
        starts_on: saved.starts_on,
        ends_on: saved.ends_on,
        prefix: saved.prefix,
        sensitive: saved.sensitive,
        version: saved.version,
        revision: saved.revision,
        outcome: if saved.created {
            "created"
        } else if saved.changed {
            "updated"
        } else {
            "unchanged"
        },
        changed: saved.changed,
        // Only documents keep their old texts. An approval does not show the version.
        earlier_versions_kept: saved.sensitive
            && saved.changed
            && !saved.created
            && saved.kind == RecordKind::Document
            && saved.version != Some(1),
        created_at: saved.created_at,
        updated_at: saved.updated_at,
        updated_by: saved.updated_by,
    })
}

async fn update_existing_document(
    deps: &ToolDeps,
    caller: &Caller,
    id: RecordUuid,
    input: SaveRecordInput,
    title: Option<String>,
    fields: DocumentFields,
) -> Result<CallToolResult, ServiceError> {
    if input.space.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`space` cannot be changed via `save_record`; call `manage_record` with `action: \"move_space\"` instead.",
        ));
    }
    if input.circles.is_some() || input.co_owners.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`circles` and `co_owners` are only valid when creating a new document; use `manage_record_access` to modify sharing on an existing document.",
        ));
    }
    if input.sensitive.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`sensitive` is only valid when creating. Call `manage_record` with `action: \"mark_sensitive\"`.",
        ));
    }
    let expected_revision = input.expected_revision.ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`expected_revision` is required when updating a document or file (call `get_record` or `get_file` first).",
        )
    })?;
    if expected_revision < 1 {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`expected_revision` must be >= 1.",
        ));
    }

    let clear = input.clear_fields.unwrap_or_default();
    let clear_starts_on = clear.contains(&ClearableField::StartsOn);
    let clear_ends_on = clear.contains(&ClearableField::EndsOn);
    let clear_external_key = clear.contains(&ClearableField::ExternalKey);
    let clear_prefix = clear.contains(&ClearableField::Prefix);

    if (clear_starts_on && fields.starts_on.is_some())
        || (clear_ends_on && fields.ends_on.is_some())
        || (clear_external_key && fields.external_key.is_some())
        || (clear_prefix && fields.prefix.is_some())
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "A field cannot be both set and included in `clear_fields`.",
        ));
    }

    let has_mutation = title.is_some()
        || fields.aliases.is_some()
        || fields.body.is_some()
        || fields.prefix.is_some()
        || fields.tags.is_some()
        || fields.starts_on.is_some()
        || fields.ends_on.is_some()
        || fields.external_key.is_some()
        || !clear.is_empty();
    if !has_mutation {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide at least one field to update or include `clear_fields`.",
        ));
    }

    let saved = update_document(
        &deps.records,
        caller,
        UpdateDocumentParams {
            document_id: id,
            expected_revision,
            patch: RecordPatch {
                title: title.map(RecordTitle::try_new).transpose()?,
                body: fields.body,
                tags: fields.tags,
                prefix: clear_or_set(clear_prefix, fields.prefix).map(Option::unwrap_or_default),
                starts_on: clear_or_set(clear_starts_on, fields.starts_on),
                ends_on: clear_or_set(clear_ends_on, fields.ends_on),
            },
            aliases: fields.aliases,
            external_key: clear_or_set(clear_external_key, fields.external_key),
        },
    )
    .await
    .map_err(|e| e.into_app_error(RELOAD))?;

    saved_document(deps, saved)
}

/// What changes in a field: `Some(None)` clears it, `None` keeps it.
fn clear_or_set<T>(clear: bool, new: Option<T>) -> Option<Option<T>> {
    if clear { Some(None) } else { new.map(Some) }
}

fn parse_create_circles(
    raw: Option<Vec<SaveRecordCircleLink>>,
) -> Result<Vec<(CircleName, CircleLinkAccess)>, ServiceError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > MAX_CREATE_CIRCLES {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Too many `circles`: maximum is {MAX_CREATE_CIRCLES}."),
        ));
    }
    let mut seen = HashSet::with_capacity(raw.len());
    raw.into_iter()
        .map(|link| {
            let circle_name = CircleName::try_new(&link.circle)?;
            if !seen.insert(circle_name.clone()) {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    format!("Duplicate circle `{circle_name}` in `circles`."),
                ));
            }
            let access = link.access.unwrap_or(CircleLinkAccess::Write);
            Ok((circle_name, access))
        })
        .collect()
}

fn parse_create_co_owners(
    raw: Option<Vec<String>>,
    caller_role: &Username,
) -> Result<(bool, Vec<Username>), ServiceError> {
    let supplied = raw.as_ref().is_some_and(|v| !v.is_empty());
    let Some(raw) = raw else {
        return Ok((false, Vec::new()));
    };
    if raw.len() > MAX_CREATE_CO_OWNERS {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Too many `co_owners`: maximum is {MAX_CREATE_CO_OWNERS}."),
        ));
    }
    let mut out = raw
        .iter()
        .map(|m| normalize_member_role(m, "co_owners"))
        .filter(|role| !matches!(role, Ok(name) if name == caller_role))
        .collect::<Result<Vec<_>, _>>()?;
    out.sort();
    out.dedup();
    Ok((supplied, out))
}

async fn create_or_upsert_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    caller: &Caller,
    input: SaveRecordInput,
    title: Option<String>,
    fields: DocumentFields,
) -> Result<CallToolResult, ServiceError> {
    if input.expected_revision.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`expected_revision` is only valid when updating an existing `id`.",
        ));
    }
    if input.clear_fields.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`clear_fields` is only valid when updating an existing `id`.",
        ));
    }

    let space = match input.space.as_deref() {
        Some(s) => SpaceName::try_new(s)?,
        None => SpaceName::try_new(auth.db_role.as_str())
            .map_err(|err| ServiceError::Internal(err.into()))?,
    };

    let sensitive = input.sensitive.unwrap_or(false);
    let mut create_circles = parse_create_circles(input.circles)?;
    if sensitive {
        // The space gives this already, and only the person can share something sensitive.
        create_circles.retain(|(circle, access)| {
            circle.as_str() != space.as_str() || *access != CircleLinkAccess::Write
        });
    }
    let (co_owners_supplied, create_co_owners) =
        parse_create_co_owners(input.co_owners, &auth.db_role)?;

    if co_owners_supplied
        || create_circles
            .iter()
            .any(|(c, _)| c.as_str() != space.as_str())
    {
        require_scopes(
            auth,
            &[
                AuthScope::ContextRead,
                AuthScope::ContextWrite,
                AuthScope::SharingWrite,
            ],
        )?;
    }

    if sensitive && (co_owners_supplied || !create_circles.is_empty()) {
        return Err(ServiceError::tool(
            ErrorCode::PersonRequired,
            "Nothing was saved. Create it without `circles` and `co_owners`, then share it with `manage_record_access`, which asks the person.",
        ));
    }

    let Some(title) = title.map(DocumentTitle::try_new).transpose()? else {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`title` is required when creating a new document.",
        ));
    };

    let saved = upsert_document(
        &deps.records,
        caller,
        UpsertDocumentParams {
            space,
            title,
            sensitive,
            fields,
            co_owners: create_co_owners,
            circles: create_circles,
        },
    )
    .await?;

    saved_document(deps, saved)
}
