use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::{AuthUser, MAX_QUERY_CHARS};
use myctx_core::validated::{
    AuthScope, DocumentTitle, DocumentUuid, ExternalKey, FileUuid, McpAuditReason, SourceUuid,
    SpaceName, Tag,
};
use myctx_files::resolve_file_size;
use myctx_sources::query_source_import_stats;
use myctx_sources::store::list_user_sources;
use myctx_store::circles::{
    self as circles_domain, MoveDocumentSpaceParams, load_members_by_circle,
};
use myctx_store::documents::catalog::{load_catalog, load_expiring_soon, load_recent_documents};
use myctx_store::documents::save::{
    DocumentFields, SavedDocument, UpdateDocumentParams, UpsertDocumentParams, update_document,
    upsert_document,
};
use myctx_store::documents::{
    self as documents_domain, DocumentLookup, DocumentSortOrder, ExpiringDocumentsQuery,
    ExpiringSearchFilter, GetDocumentParams, MAX_EXPIRING_FILTER_DAYS, SearchDocumentsQuery,
};
use myctx_store::files::{archive_file, restore_file};
use myctx_store::{MemberOrder, classify_file_storage, load_my_circles, load_whoami};
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, reject_if, require_field, require_scopes, ro_ctx, rw_ctx};
use crate::schema::documents::{
    ArchiveDocumentInput, ArchiveDocumentOutput, ArchiveTargetId, BulkArchiveOutput, CatalogEntry,
    ClearableField, DEFAULT_GET_BODY_CHARS, DocumentLinkEntry, DocumentLinks,
    ExpiringDocumentSummary, GetDocumentInput, GetDocumentOutput, MAX_BODY_CHARS,
    MAX_BULK_ARCHIVE_IDS, MAX_CREATE_CIRCLES, MAX_CREATE_CO_OWNERS, MAX_GET_BODY_CHARS,
    MAX_SEARCH_TAGS_COUNT, MIN_GET_BODY_CHARS, ManageDocumentAction, ManageDocumentInput,
    MoveDocumentSpaceInput, MoveDocumentSpaceOutput, OrientInput, OrientOutput,
    OrientSourceSummary, RecentDocumentSummary, RestoreDocumentInput, RestoreDocumentOutput,
    SaveDocumentCircleLink, SaveDocumentInput, SaveDocumentOutput, SearchDocumentsInput,
    SearchDocumentsOutput, SearchHit, normalize_search_aliases, validate_body_offset,
};
use crate::schema::files::FileLinkInfo;
use crate::schema::sharing::{CircleLinkAccess, CircleMemberSummary, CircleSummary};
use crate::schema::{normalize_member_role, parse_opt_timestamp, parse_opt_uuid, parse_uuid};

// ============================================================================
// 1. orient
// ============================================================================

pub async fn orient(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: OrientInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let space = SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner);
    let recent_limit = input.recent_limit.unwrap_or(10);
    reject_if(
        recent_limit > 20,
        "`recent_limit` must be between 0 and 20.",
    )?;
    let catalog_limit = input.catalog_limit.unwrap_or(100);
    reject_if(
        !(1..=200).contains(&catalog_limit),
        "`catalog_limit` must be between 1 and 200.",
    )?;
    let expiring_days = input
        .expiring_days
        .unwrap_or(documents_domain::DEFAULT_EXPIRING_DAYS);
    reject_if(
        !(1..=365).contains(&expiring_days),
        "`expiring_days` must be between 1 and 365.",
    )?;

    let effective_scopes = auth.scopes.to_strings();
    let can_read_vault = auth.scopes.has(AuthScope::VaultRead);
    let can_write_vault = auth.scopes.has(AuthScope::VaultWrite);
    let ctx = ro_ctx(deps, auth);

    let mut output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                let who = load_whoami(tx).await?;
                let db_user = who.username;
                let allowed_spaces: Vec<String> = who
                    .allowed_spaces
                    .into_iter()
                    .map(SpaceName::into_inner)
                    .collect();

                let circle_rows = load_my_circles(tx).await?;
                let (mut members_by_circle, _) =
                    load_members_by_circle(tx, None, None, MemberOrder::UsernameAsc).await?;

                let circles: Vec<CircleSummary> = circle_rows
                    .into_iter()
                    .map(|r| {
                        let members = members_by_circle
                            .remove(r.circle.as_str())
                            .unwrap_or_default()
                            .into_iter()
                            .map(|m| CircleMemberSummary {
                                member: m.member.into_inner(),
                                role: m.role,
                            })
                            .collect();
                        CircleSummary {
                            name: r.circle.into_inner(),
                            description: r.description,
                            my_role: r.role,
                            auto_co_own: r.auto_co_own,
                            member_count: r.member_count,
                            document_count: r.document_count,
                            members,
                            archived_at: None,
                        }
                    })
                    .collect();

                let (catalog, catalog_truncated) =
                    load_catalog(tx, space.as_deref(), catalog_limit).await?;
                let catalog = catalog
                    .into_iter()
                    .map(|r| CatalogEntry {
                        space: r.space,
                        tag: r.tag,
                        document_count: r.document_count,
                        latest_update: r.latest_update,
                        next_expiry: r.next_expiry,
                    })
                    .collect();

                let recent_documents = if recent_limit > 0 {
                    load_recent_documents(tx, space.as_deref(), recent_limit)
                        .await?
                        .into_iter()
                        .map(|r| RecentDocumentSummary {
                            id: r.id,
                            space: r.space,
                            title: r.title,
                            tags: r.tags,
                            external_key: r.external_key,
                            ends_on: r.ends_on,
                            version: r.version,
                            updated_at: r.updated_at,
                        })
                        .collect()
                } else {
                    Vec::new()
                };

                let (expiring_soon, expiring_has_more) =
                    load_expiring_soon(tx, space.as_deref(), expiring_days).await?;
                let expiring_soon = expiring_soon
                    .into_iter()
                    .map(|r| ExpiringDocumentSummary {
                        id: r.id,
                        space: r.space,
                        title: r.title,
                        tags: r.tags,
                        starts_on: r.starts_on,
                        ends_on: r.ends_on,
                        days_left: r.days_left,
                        updated_at: r.updated_at,
                    })
                    .collect();

                Ok(OrientOutput {
                    db_user,
                    allowed_spaces,
                    circles,
                    effective_scopes,
                    can_read_vault,
                    can_write_vault,
                    catalog,
                    catalog_truncated,
                    recent_documents,
                    expiring_soon,
                    expiring_has_more,
                    sources: None,
                    sources_console_url: None,
                })
            })
        })
        .await?;

    if auth.scopes.has(AuthScope::SourcesRead) && deps.sources.is_some() {
        let records = list_user_sources(&deps.pools, &ro_ctx(deps, auth)).await?;
        let source_ids: Vec<SourceUuid> = records.iter().map(|s| s.id).collect();
        let mut stats_by_source = if source_ids.is_empty() {
            HashMap::new()
        } else {
            query_source_import_stats(&deps.pools, auth, &source_ids).await?
        };
        let summaries = records
            .into_iter()
            .map(|src| {
                let imported_count = stats_by_source
                    .remove(&src.id)
                    .map_or(0, |st| st.imported_count);
                OrientSourceSummary {
                    id: src.id,
                    kind: src.kind,
                    name: src.name,
                    sync_mode: src.config.sync_mode(),
                    enabled: src.enabled,
                    imported_count,
                    last_sync_at: src.last_sync_at,
                    last_error: src.last_error,
                }
            })
            .collect();
        let base = deps.config.server.public_base_url_trimmed();
        output.sources = Some(summaries);
        output.sources_console_url = Some(format!("{base}/?tab=sources"));
    }

    json_success(&output)
}

// ============================================================================
// 2. search_documents
// ============================================================================

pub async fn search_documents(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchDocumentsInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let query = input
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref q) = query
        && q.chars().count() > MAX_QUERY_CHARS
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`query` exceeds maximum length of {MAX_QUERY_CHARS} characters."),
        ));
    }

    let space = SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner);
    let tags = match input.tags.as_deref() {
        None => None,
        Some(raw) => {
            let norm = Tag::normalize_list(raw, MAX_SEARCH_TAGS_COUNT)?;
            if norm.is_empty() { None } else { Some(norm) }
        }
    };

    if let Some(days) = input.expiring_within_days
        && !(1..=MAX_EXPIRING_FILTER_DAYS).contains(&days)
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`expiring_within_days` must be between 1 and {MAX_EXPIRING_FILTER_DAYS}."),
        ));
    }

    let limit = input.limit.unwrap_or(10);
    if !(1..=30).contains(&limit) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`limit` must be between 1 and 30.",
        ));
    }

    let include_overdue = input.include_overdue.unwrap_or(true);
    let include_archived = input.include_archived.unwrap_or(false);
    let expiring_within_days = input.expiring_within_days;
    let ctx = ro_ctx(deps, auth);
    let expiring_only = query.is_none() && expiring_within_days.is_some();
    let rows = if let Some(days) = expiring_within_days
        && query.is_none()
    {
        deps.pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    documents_domain::query_expiring_documents(
                        tx,
                        &ExpiringDocumentsQuery {
                            days,
                            include_overdue,
                            include_snippet: false,
                            space: space.as_deref(),
                            tags: tags.as_deref(),
                            origin: None,
                            source_prefix: None,
                            sort: DocumentSortOrder::Expiring,
                            limit: i64::from(limit) + 1,
                            offset: 0,
                        },
                    )
                    .await
                })
            })
            .await?
    } else {
        documents_domain::query_search_documents(
            &deps.pools,
            &ctx,
            &deps.config,
            SearchDocumentsQuery {
                query,
                space,
                tags,
                include_archived,
                sql_limit: (limit + 1) as i32,
                expiring: expiring_within_days.map(|days| ExpiringSearchFilter::McpWindow {
                    days,
                    include_overdue,
                }),
                origin: None,
                source_prefix: None,
                sort: DocumentSortOrder::Relevance,
            },
            0..limit as usize,
        )
        .await?
    };
    let has_more = rows.len() > limit as usize;
    let documents: Vec<SearchHit> = rows
        .into_iter()
        .take(limit as usize)
        .map(|r| {
            let my_access = r.my_access;
            SearchHit {
                id: r.id,
                space: r.space.into_inner(),
                title: r.title,
                snippet: if expiring_only { None } else { r.snippet },
                tags: r.tags,
                external_key: if expiring_only { None } else { r.external_key },
                starts_on: r.starts_on,
                ends_on: r.ends_on,
                days_left: if expiring_only { r.days_left } else { None },
                version: (!expiring_only).then_some(r.version),
                updated_at: r.updated_at,
                updated_by: (!expiring_only).then_some(r.updated_by),
                score: r.score,
                match_type: if expiring_only {
                    "expiring".to_string()
                } else {
                    r.match_type.unwrap_or_default()
                },
                matches: r.matches,
                my_access,
            }
        })
        .collect();
    let output = SearchDocumentsOutput {
        returned: documents.len(),
        documents,
        has_more,
    };
    json_success(&output)
}

// ============================================================================
// 3. get_document
// ============================================================================

pub async fn get_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetDocumentInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => DocumentLookup::ById {
            id,
            include_archived: input.include_archived.unwrap_or(false),
        },
        (None, Some(sp), Some(ext)) => {
            if input.include_archived == Some(true) {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`include_archived` is only supported when looking up by `id`.",
                ));
            }
            DocumentLookup::ByExternalKey {
                space: SpaceName::try_new(sp)?.into_inner(),
                external_key: ExternalKey::try_new(ext)?.into_inner(),
            }
        }
        _ => {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Provide either `id`, or both `space` and `external_key`.",
            ));
        }
    };

    let body_offset = input.body_offset.unwrap_or(0);
    let body_offset_i32 = validate_body_offset(body_offset)?;
    let max_body_chars = input.max_body_chars.unwrap_or(DEFAULT_GET_BODY_CHARS);
    if !(MIN_GET_BODY_CHARS..=MAX_GET_BODY_CHARS).contains(&max_body_chars) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "`max_body_chars` must be between {MIN_GET_BODY_CHARS} and {MAX_GET_BODY_CHARS}."
            ),
        ));
    }
    let requested_version = input.version;
    if let Some(ver) = requested_version
        && ver < 1
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`version` must be >= 1.",
        ));
    }

    let ctx = ro_ctx(deps, auth);

    let rec = documents_domain::get_document_detail(
        &deps.pools,
        &ctx,
        GetDocumentParams {
            lookup,
            body_offset: body_offset_i32,
            max_body_chars: max_body_chars as i32,
            requested_version,
            member_order: MemberOrder::UsernameAsc,
            include_links: true,
            files_newest_first: true,
            focus_file: None,
            include_secret_privileges: false,
        },
    )
    .await?;

    // Resolve blob sizes from persisted metadata first (zero S3 calls); fall back to stat only for legacy rows.
    let mut files = Vec::with_capacity(rec.files.len());
    for rf in rec.files {
        let storage = classify_file_storage(rf.has_data, rf.external_uri.as_deref());
        let size_bytes = resolve_file_size(
            deps.blobs.as_ref(),
            rf.size_bytes,
            rf.external_size_bytes,
            rf.external_uri.as_deref(),
        )
        .await;
        files.push(FileLinkInfo {
            id: rf.id,
            document_id: rf.document_id,
            filename: rf.filename,
            description: rf.description,
            mime_type: rf.mime_type,
            storage,
            size_bytes,
            checksum: rf.checksum,
            external_uri: rf.external_uri,
            created_by: rf.created_by,
            created_at: rf.created_at,
        });
    }

    let returned_chars = rec.body.chars().count() as u32;
    let end_pos = body_offset.saturating_add(returned_chars);
    let body_truncated = i64::from(end_pos) < i64::from(rec.body_total_chars);
    let next_body_offset = body_truncated.then_some(end_pos);

    let map_link = |l: myctx_store::documents::DocumentLinkDetailRow| DocumentLinkEntry {
        document_id: l.document_id,
        title: l.title,
        space: l.space.into_inner(),
        external_key: l.external_key,
        archived: l.archived_at.is_some(),
        relation: l.relation.into_inner(),
        note: l.note,
    };
    let outgoing: Vec<DocumentLinkEntry> = rec.outgoing_links.into_iter().map(map_link).collect();
    let incoming: Vec<DocumentLinkEntry> = rec.incoming_links.into_iter().map(map_link).collect();
    let links = if outgoing.is_empty() && incoming.is_empty() {
        None
    } else {
        Some(DocumentLinks { outgoing, incoming })
    };

    let document = GetDocumentOutput {
        id: rec.id,
        space: rec.space.into_inner(),
        my_access: rec.my_access,
        title: rec.title,
        body: rec.body,
        body_offset,
        body_total_chars: rec.body_total_chars,
        body_truncated,
        next_body_offset,
        tags: rec.tags,
        external_key: rec.external_key,
        starts_on: rec.starts_on,
        ends_on: rec.ends_on,
        version: rec.version,
        latest_version: rec.latest_version,
        is_historical: rec.is_historical,
        archived_at: rec.archived_at,
        created_by: rec.created_by,
        updated_by: rec.updated_by,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        changed_at: rec.changed_at,
        changed_by: rec.changed_by,
        actor_app: rec.actor_app,
        change_reason: rec.change_reason,
        changed_fields: rec.changed_fields,
        files,
        has_secret: rec.has_secret,
        secret_files: (deps.config.server.allow_secrets
            && !rec.is_historical
            && !rec.secret_files.is_empty())
        .then_some(rec.secret_files),
        secret_fields: (deps.config.server.allow_secrets
            && !rec.is_historical
            && !rec.secret_fields.is_empty())
        .then_some(rec.secret_fields),
        members: rec.members,
        circles: rec.circles,
        links,
    };

    json_success(&document)
}

// ============================================================================
// 4. save_document
// ============================================================================

pub async fn save_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    mut input: SaveDocumentInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let reason = McpAuditReason::try_new(&input.reason)?.into_inner();

    if let Some(ref body) = input.body
        && body.chars().count() > MAX_BODY_CHARS
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`body` exceeds maximum length of {MAX_BODY_CHARS} characters."),
        ));
    }

    let title = input.title.take().map(DocumentTitle::try_new).transpose()?;
    let fields = DocumentFields {
        body: input.body.take(),
        starts_on: parse_opt_timestamp(input.starts_on.as_deref(), "starts_on")?,
        ends_on: parse_opt_timestamp(input.ends_on.as_deref(), "ends_on")?,
        external_key: input
            .external_key
            .take()
            .map(ExternalKey::try_new)
            .transpose()?,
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

    let ctx = rw_ctx(deps, auth, reason);

    if let Some(id) = parse_opt_uuid(input.id.as_deref(), "id")? {
        return update_existing_document(deps, &ctx, id, input, title, fields).await;
    }

    create_or_upsert_document(deps, auth, &ctx, input, title, fields).await
}

fn saved_document(saved: SavedDocument) -> Result<CallToolResult, AppError> {
    json_success(&SaveDocumentOutput {
        id: saved.id,
        space: saved.space,
        title: saved.title,
        tags: saved.tags,
        external_key: saved.external_key,
        starts_on: saved.starts_on,
        ends_on: saved.ends_on,
        version: saved.version,
        outcome: if saved.created {
            "created"
        } else if saved.changed {
            "updated"
        } else {
            "unchanged"
        },
        changed: saved.changed,
        created_at: saved.created_at,
        updated_at: saved.updated_at,
        updated_by: saved.updated_by,
    })
}

async fn update_existing_document(
    deps: &ToolDeps,
    ctx: &TxContext,
    id: DocumentUuid,
    input: SaveDocumentInput,
    title: Option<DocumentTitle>,
    fields: DocumentFields,
) -> Result<CallToolResult, AppError> {
    if input.space.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`space` cannot be changed via `save_document`; call `manage_document` with `action: \"move_space\"` instead.",
        ));
    }
    if input.circles.is_some() || input.co_owners.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`circles` and `co_owners` are only valid when creating a new document; use `manage_document_access` to modify sharing on an existing document.",
        ));
    }
    let expected_version = input.expected_version.ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` is required when updating an existing document (call `get_document` first).",
        )
    })?;
    if expected_version < 1 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }

    let clear = input.clear_fields.unwrap_or_default();
    let clear_starts_on = clear.contains(&ClearableField::StartsOn);
    let clear_ends_on = clear.contains(&ClearableField::EndsOn);
    let clear_external_key = clear.contains(&ClearableField::ExternalKey);

    if (clear_starts_on && fields.starts_on.is_some())
        || (clear_ends_on && fields.ends_on.is_some())
        || (clear_external_key && fields.external_key.is_some())
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "A field cannot be both set and included in `clear_fields`.",
        ));
    }

    let has_mutation = title.is_some()
        || fields.aliases.is_some()
        || fields.body.is_some()
        || fields.tags.is_some()
        || fields.starts_on.is_some()
        || fields.ends_on.is_some()
        || fields.external_key.is_some()
        || !clear.is_empty();
    if !has_mutation {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide at least one field to update or include `clear_fields`.",
        ));
    }

    let saved = update_document(
        &deps.pools,
        ctx,
        UpdateDocumentParams {
            document_id: id,
            expected_version,
            title,
            fields,
            clear_starts_on,
            clear_ends_on,
            clear_external_key,
        },
    )
    .await
    .map_err(|e| e.into_app_error("Call `get_document` to reload before retrying."))?;

    saved_document(saved)
}

fn parse_create_circles(
    raw: Option<Vec<SaveDocumentCircleLink>>,
) -> Result<Vec<(String, CircleLinkAccess)>, AppError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > MAX_CREATE_CIRCLES {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Too many `circles`: maximum is {MAX_CREATE_CIRCLES}."),
        ));
    }
    let mut seen = HashSet::with_capacity(raw.len());
    raw.into_iter()
        .map(|link| {
            let circle_name = SpaceName::try_new(&link.circle)?.into_inner();
            if !seen.insert(circle_name.clone()) {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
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
    caller_role: &str,
) -> Result<(bool, Vec<String>), AppError> {
    let supplied = raw.as_ref().is_some_and(|v| !v.is_empty());
    let Some(raw) = raw else {
        return Ok((false, Vec::new()));
    };
    if raw.len() > MAX_CREATE_CO_OWNERS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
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
    ctx: &TxContext,
    input: SaveDocumentInput,
    title: Option<DocumentTitle>,
    fields: DocumentFields,
) -> Result<CallToolResult, AppError> {
    if input.expected_version.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` is only valid when updating an existing `id`.",
        ));
    }
    if input.clear_fields.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`clear_fields` is only valid when updating an existing `id`.",
        ));
    }

    let space = match input.space.as_deref() {
        Some(s) => SpaceName::try_new(s)?.into_inner(),
        None => auth.db_role.as_str().to_string(),
    };

    let create_circles = parse_create_circles(input.circles)?;
    let (co_owners_supplied, create_co_owners) =
        parse_create_co_owners(input.co_owners, auth.db_role.as_str())?;

    if co_owners_supplied || create_circles.iter().any(|(c, _)| c != &space) {
        require_scopes(
            auth,
            &[
                AuthScope::ContextRead,
                AuthScope::ContextWrite,
                AuthScope::SharingWrite,
            ],
        )?;
    }

    let Some(title) = title else {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`title` is required when creating a new document.",
        ));
    };

    let saved = upsert_document(
        &deps.pools,
        ctx,
        UpsertDocumentParams {
            space,
            title,
            fields,
            co_owners: create_co_owners,
            circles: create_circles,
        },
    )
    .await?;

    saved_document(saved)
}

// ============================================================================
// 5. manage_document (unified archive / restore / move_space)
// ============================================================================

pub async fn manage_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageDocumentInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    if matches!(
        input.action,
        ManageDocumentAction::Archive | ManageDocumentAction::Restore
    ) && input.file_id.is_some()
    {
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
    match input.action {
        ManageDocumentAction::Archive => {
            reject_if(
                input.target_space.is_some() || input.confirm_share_secret.is_some(),
                "`target_space` and `confirm_share_secret` are only valid for `action: \"move_space\"`.",
            )?;
            archive_document(
                deps,
                auth,
                ArchiveDocumentInput {
                    id: input.id,
                    expected_version: input.expected_version,
                    file_id: input.file_id,
                    ids: input.ids,
                    reason: input.reason,
                },
            )
            .await
        }
        ManageDocumentAction::Restore => {
            reject_if(
                input.ids.is_some()
                    || input.target_space.is_some()
                    || input.confirm_share_secret.is_some(),
                "`ids`, `target_space`, and `confirm_share_secret` are not valid for `action: \"restore\"`.",
            )?;
            restore_document(
                deps,
                auth,
                RestoreDocumentInput {
                    id: input.id,
                    expected_version: input.expected_version,
                    file_id: input.file_id,
                    reason: input.reason,
                },
            )
            .await
        }
        ManageDocumentAction::MoveSpace => {
            // Mirrors trg_documents_guard_sharing_space_move: a space change is a sharing change.
            require_scopes(
                auth,
                &[
                    AuthScope::ContextRead,
                    AuthScope::ContextWrite,
                    AuthScope::SharingWrite,
                ],
            )?;
            reject_if(
                input.ids.is_some() || input.file_id.is_some(),
                "`ids` and `file_id` are not valid for `action: \"move_space\"`.",
            )?;
            let id = require_field(input.id, "`id` is required for `action: \"move_space\"`.")?;
            let expected_version = require_field(
                input.expected_version,
                "`expected_version` is required for `action: \"move_space\"`.",
            )?;
            let target_space = require_field(
                input.target_space,
                "`target_space` is required for `action: \"move_space\"`.",
            )?;
            move_document_space(
                deps,
                auth,
                MoveDocumentSpaceInput {
                    id,
                    expected_version,
                    target_space,
                    confirm_share_secret: input.confirm_share_secret,
                    reason: input.reason,
                },
            )
            .await
        }
    }
}

async fn move_document_space(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: MoveDocumentSpaceInput,
) -> Result<CallToolResult, AppError> {
    if input.expected_version < 1 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }
    let target_space = SpaceName::try_new(&input.target_space)?.into_inner();
    let reason = McpAuditReason::try_new(&input.reason)?.into_inner();
    let confirm_share_secret = input.confirm_share_secret.unwrap_or(false);
    let document_id = parse_uuid(&input.id, "id")?;

    let ctx = rw_ctx(deps, auth, reason);

    let moved = circles_domain::move_document_space(
        &deps.pools,
        &ctx,
        MoveDocumentSpaceParams {
            document_id,
            target_space,
            expected_version: Some(input.expected_version),
            confirm_share_secret,
            skip_secret_confirm_space: None,
            include_acl: false,
            include_move_summary: true,
            member_order: MemberOrder::UsernameAsc,
        },
    )
    .await
    .map_err(|e| e.into_app_error("Call `get_document` to reload before retrying."))?;

    json_success(&MoveDocumentSpaceOutput {
        id: moved.document_id,
        title: moved.title,
        from_space: moved.from_space.into_inner(),
        to_space: moved.to_space.into_inner(),
        version: moved.version,
        changed: moved.changed,
        audit_redaction: moved.audit_redaction.unwrap_or("none"),
        attached_file_count: moved.attached_file_count,
        has_attached_secret: moved.has_attached_secret,
        updated_at: moved.updated_at,
    })
}

async fn archive_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ArchiveDocumentInput,
) -> Result<CallToolResult, AppError> {
    let reason = McpAuditReason::try_new(&input.reason)?.into_inner();

    let ctx = rw_ctx(deps, auth, reason);

    // Bulk document archive path (`ids` provided; mutually exclusive with `id`, `file_id`, `expected_version`)
    if let Some(raw_ids) = input.ids {
        if input.id.is_some() || input.file_id.is_some() || input.expected_version.is_some() {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "`ids` cannot be combined with `id`, `file_id`, or `expected_version`.",
            ));
        }
        if raw_ids.is_empty() || raw_ids.len() > MAX_BULK_ARCHIVE_IDS {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                format!("`ids` must contain between 1 and {MAX_BULK_ARCHIVE_IDS} document UUIDs."),
            ));
        }
        let mut requested_ids = raw_ids
            .iter()
            .map(|raw| parse_uuid(raw, "ids"))
            .collect::<Result<Vec<_>, _>>()?;
        requested_ids.sort();
        requested_ids.dedup();

        let res = documents_domain::bulk_archive_documents(&deps.pools, &ctx, requested_ids, true)
            .await?;
        return json_success(&BulkArchiveOutput {
            outcome: "bulk_archived",
            archived_ids: res.archived_ids,
            already_archived_ids: res.already_archived_ids,
            skipped_ids: res.skipped_ids,
        });
    }

    // File archive path (`file_id` provided)
    if let Some(file_id) = parse_opt_uuid::<FileUuid>(input.file_id.as_deref(), "file_id")? {
        if input.expected_version.is_some() {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Omit `expected_version` when archiving a file via `file_id`.",
            ));
        }
        let opt_document_id = parse_opt_uuid::<DocumentUuid>(input.id.as_deref(), "id")?;

        let file = archive_file(&deps.pools, &ctx, file_id, opt_document_id).await?;
        return json_success(&ArchiveDocumentOutput {
            target: "file",
            id: ArchiveTargetId::File(file.id),
            document_id: Some(file.document_id),
            space: None,
            title: None,
            filename: Some(file.filename),
            version: None,
            archived: true,
            changed: file.changed,
            archived_at: file.archived_at,
        });
    }

    // Document archive path (`id` + `expected_version` required)
    let document_id = parse_opt_uuid(input.id.as_deref(), "id")?.ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide (`id` + `expected_version`), `ids` (1..=50 document UUIDs), or `file_id`.",
        )
    })?;
    let expected_version = input.expected_version.ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` is required when archiving a document.",
        )
    })?;
    if expected_version < 1 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }

    let res = documents_domain::set_document_archived(
        &deps.pools,
        &ctx,
        document_id,
        expected_version,
        true,
    )
    .await
    .map_err(|e| e.into_app_error("Call `get_document` to reload before retrying."))?;
    let archived_at = res.archived_at.unwrap_or_else(Timestamp::now);
    json_success(&ArchiveDocumentOutput {
        target: "document",
        id: ArchiveTargetId::Document(res.id),
        document_id: None,
        space: Some(res.space.into_inner()),
        title: Some(res.title),
        filename: None,
        version: Some(res.version),
        archived: true,
        changed: res.changed,
        archived_at,
    })
}

async fn restore_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: RestoreDocumentInput,
) -> Result<CallToolResult, AppError> {
    let reason = McpAuditReason::try_new(&input.reason)?.into_inner();
    let opt_document_id = parse_opt_uuid::<DocumentUuid>(input.id.as_deref(), "id")?;
    let opt_file_id = parse_opt_uuid::<FileUuid>(input.file_id.as_deref(), "file_id")?;

    let ctx = rw_ctx(deps, auth, reason);

    match (opt_document_id, opt_file_id) {
        (Some(_), Some(_)) | (None, None) => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide either (`id` + `expected_version`) to restore a document, or `file_id` to restore a file (not both).",
        )),
        (None, Some(file_id)) => {
            if input.expected_version.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Omit `expected_version` when restoring a file via `file_id`.",
                ));
            }

            let file = restore_file(&deps.pools, &ctx, file_id).await?;
            json_success(&RestoreDocumentOutput {
                target: "file",
                id: ArchiveTargetId::File(file.id),
                document_id: Some(file.document_id),
                space: None,
                title: None,
                filename: Some(file.filename),
                version: None,
                archived: false,
                changed: file.changed,
            })
        }
        (Some(document_id), None) => {
            let expected_version = input.expected_version.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`expected_version` is required when restoring a document.",
                )
            })?;
            if expected_version < 1 {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`expected_version` must be >= 1.",
                ));
            }

            let res = documents_domain::set_document_archived(
                &deps.pools,
                &ctx,
                document_id,
                expected_version,
                false,
            )
            .await
            .map_err(|e| {
                e.into_app_error(
                    "Call `get_document(include_archived=true)` to reload before retrying.",
                )
            })?;
            json_success(&RestoreDocumentOutput {
                target: "document",
                id: ArchiveTargetId::Document(res.id),
                document_id: None,
                space: Some(res.space.into_inner()),
                title: Some(res.title),
                filename: None,
                version: Some(res.version),
                archived: false,
                changed: res.changed,
            })
        }
    }
}
