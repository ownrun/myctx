use myctx_database::records::documents::edits::TextReplacement;
use myctx_database::records::documents::save::{
    DocumentFields, RecordPatch, SavedDocument, UpdateDocumentParams, UpsertDocumentParams,
    normalize_search_aliases, update_document, upsert_document,
};
use myctx_database::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_types::{
    AuditReason, AuthScope, DocumentTitle, ExpectedRevision, ExternalKey, RecordPrefix, RecordText,
    RecordTitle, RecordUuid, SpaceName, Tag,
};
use rmcp::model::CallToolResult;

use crate::schema::records::save::{ClearableField, SaveRecordInput, SaveRecordOutput};
use crate::schema::{parse_opt_timestamp, parse_opt_uuid};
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
        body: input.text.take().map(RecordText::try_entered).transpose()?,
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
        // An approval does not show the version.
        earlier_versions_kept: saved.sensitive
            && saved.changed
            && !saved.created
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
            "`space` cannot be changed via `save_record`; call `manage_record_access` with `action: \"move\"` instead.",
        ));
    }
    if let Some(sensitive) = input.sensitive {
        let action = if sensitive {
            "mark_sensitive"
        } else {
            "mark_ordinary"
        };
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`sensitive` is only valid when creating. Call `manage_record` with `action: \"{action}\"`."
            ),
        ));
    }
    let expected_revision = input.expected_revision.ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`expected_revision` is required when updating a document or file (call `get_record` first).",
        )
    })?;
    let expected_revision = ExpectedRevision::try_new(expected_revision)?;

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

    let replacements = match (input.old_texts, input.new_texts) {
        (None, None) => Vec::new(),
        _ if fields.body.is_some() => {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Send either `text` or the two lists `old_texts` and `new_texts`.",
            ));
        }
        (Some(old), Some(new)) if !old.is_empty() && old.len() == new.len() => {
            TextReplacement::from_edits(old.into_iter().zip(new).collect())?
        }
        (old, new) => {
            let old = old.as_ref().map_or(0, Vec::len);
            let new = new.as_ref().map_or(0, Vec::len);
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                format!(
                    "Send the same nonzero number of entries in `old_texts` and `new_texts`. Got {old} and {new}."
                ),
            ));
        }
    };

    let has_mutation = title.is_some()
        || !replacements.is_empty()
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
        &deps.database,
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
                search_aliases: fields.aliases,
            },
            replacements,
            external_key: clear_or_set(clear_external_key, fields.external_key),
        },
    )
    .await
    .map_err(|err| err.advise_after_conflict(RELOAD))?;

    saved_document(deps, saved)
}

/// What changes in a field: `Some(None)` clears it, `None` keeps it.
fn clear_or_set<T>(clear: bool, new: Option<T>) -> Option<Option<T>> {
    if clear { Some(None) } else { new.map(Some) }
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
    if input.old_texts.is_some() || input.new_texts.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`old_texts` and `new_texts` are only valid when updating an existing `id`.",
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
    let Some(title) = title.map(DocumentTitle::try_new).transpose()? else {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`title` is required when creating a new document.",
        ));
    };

    let saved = upsert_document(
        &deps.database,
        caller,
        UpsertDocumentParams {
            space,
            title,
            sensitive,
            fields,
        },
    )
    .await?;

    saved_document(deps, saved)
}
