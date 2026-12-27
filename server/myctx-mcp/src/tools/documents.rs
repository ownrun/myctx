use std::collections::{HashMap, HashSet};

use myctx_core::db::TxContext;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_sources::query_source_import_stats;
use myctx_sources::store::list_user_sources;
use myctx_store::circles::load_members_by_circle;
use myctx_store::documents::catalog::{load_catalog, load_expiring_soon, load_recent_documents};
use myctx_store::documents::links::DocumentLinkDetailRow;
use myctx_store::documents::save::{
    DocumentFields, SavedDocument, UpdateDocumentParams, UpsertDocumentParams, update_document,
    upsert_document,
};
use myctx_store::documents::{
    self as documents_domain, DocumentLookup, DocumentSortOrder, ExpiringDocumentsQuery,
    ExpiringSearchFilter, GetDocumentParams, MAX_EXPIRING_FILTER_DAYS, SearchDocumentsQuery,
};
use myctx_store::{MemberOrder, load_my_circles, load_whoami};
use myctx_types::{
    AuditReason, AuthScope, CircleName, DocumentBody, DocumentTitle, DocumentUuid, ExternalKey,
    MAX_QUERY_CHARS, SourceUuid, SpaceName, Tag, Username,
};
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, reject_if, require_scopes, ro_ctx, rw_ctx};
use crate::schema::documents::{
    CatalogEntry, ClearableField, DEFAULT_GET_BODY_CHARS, DocumentLinkEntry, DocumentLinks,
    ExpiringDocumentSummary, GetDocumentInput, GetDocumentOutput, MAX_CREATE_CIRCLES,
    MAX_CREATE_CO_OWNERS, MAX_GET_BODY_CHARS, MIN_GET_BODY_CHARS, OrientInput, OrientOutput,
    OrientSourceSummary, RecentDocumentSummary, SaveDocumentCircleLink, SaveDocumentInput,
    SaveDocumentOutput, SearchDocumentsInput, SearchDocumentsOutput, SearchHit,
    normalize_search_aliases, validate_body_offset,
};
use crate::schema::files::FileLinkInfo;
use crate::schema::sharing::{CircleLinkAccess, CircleMemberSummary, CircleSummary};
use crate::schema::{normalize_member_role, parse_opt_timestamp, parse_opt_uuid};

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
                let db_user = who.username.into_inner();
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
                            .remove(&r.circle)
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
                        space: r.space.into_inner(),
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
                            space: r.space.into_inner(),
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
                        space: r.space.into_inner(),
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
                    name: src.name.into_inner(),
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
            ErrorCode::InvalidInput,
            format!("`query` exceeds maximum length of {MAX_QUERY_CHARS} characters."),
        ));
    }

    let space = SpaceName::try_optional(input.space.as_deref())?.map(SpaceName::into_inner);
    let tags = match input.tags.as_deref() {
        None => None,
        Some(raw) => {
            let norm = Tag::normalize_document_tags(raw)?;
            if norm.is_empty() { None } else { Some(norm) }
        }
    };

    if let Some(days) = input.expiring_within_days
        && !(1..=MAX_EXPIRING_FILTER_DAYS).contains(&days)
    {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            format!("`expiring_within_days` must be between 1 and {MAX_EXPIRING_FILTER_DAYS}."),
        ));
    }

    let limit = input.limit.unwrap_or(10);
    if !(1..=30).contains(&limit) {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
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
                    ErrorCode::InvalidInput,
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
                ErrorCode::InvalidInput,
                "Provide either `id`, or both `space` and `external_key`.",
            ));
        }
    };

    let body_offset = input.body_offset.unwrap_or(0);
    let body_offset_i32 = validate_body_offset(body_offset)?;
    let max_body_chars = input.max_body_chars.unwrap_or(DEFAULT_GET_BODY_CHARS);
    if !(MIN_GET_BODY_CHARS..=MAX_GET_BODY_CHARS).contains(&max_body_chars) {
        return Err(AppError::tool(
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
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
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

    let files = rec
        .files
        .into_iter()
        .map(|rf| FileLinkInfo {
            storage: rf.storage(),
            size_bytes: rf.size_bytes(),
            id: rf.id,
            document_id: rf.document_id,
            filename: rf.filename,
            description: rf.description,
            mime_type: rf.mime_type,
            checksum: rf.checksum,
            external_uri: rf.external_uri,
            created_by: rf.created_by,
            created_at: rf.created_at,
        })
        .collect();

    let returned_chars = rec.body.chars().count() as u32;
    let end_pos = body_offset.saturating_add(returned_chars);
    let body_truncated = i64::from(end_pos) < i64::from(rec.body_total_chars);
    let next_body_offset = body_truncated.then_some(end_pos);

    let map_link = |l: DocumentLinkDetailRow| DocumentLinkEntry {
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
        secret_files: (!rec.is_historical && !rec.secret_files.is_empty())
            .then_some(rec.secret_files),
        secret_fields: (!rec.is_historical && !rec.secret_fields.is_empty())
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
    let reason = AuditReason::try_new(&input.reason)?.into_inner();

    let title = input.title.take().map(DocumentTitle::try_new).transpose()?;
    let fields = DocumentFields {
        body: input.body.take().map(DocumentBody::try_new).transpose()?,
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
        space: saved.space.into_inner(),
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
            ErrorCode::InvalidInput,
            "`space` cannot be changed via `save_document`; call `manage_document` with `action: \"move_space\"` instead.",
        ));
    }
    if input.circles.is_some() || input.co_owners.is_some() {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "`circles` and `co_owners` are only valid when creating a new document; use `manage_document_access` to modify sharing on an existing document.",
        ));
    }
    let expected_version = input.expected_version.ok_or_else(|| {
        AppError::tool(
            ErrorCode::InvalidInput,
            "`expected_version` is required when updating an existing document (call `get_document` first).",
        )
    })?;
    if expected_version < 1 {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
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
            ErrorCode::InvalidInput,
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
            ErrorCode::InvalidInput,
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
) -> Result<Vec<(CircleName, CircleLinkAccess)>, AppError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > MAX_CREATE_CIRCLES {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            format!("Too many `circles`: maximum is {MAX_CREATE_CIRCLES}."),
        ));
    }
    let mut seen = HashSet::with_capacity(raw.len());
    raw.into_iter()
        .map(|link| {
            let circle_name = CircleName::try_new(&link.circle)?;
            if !seen.insert(circle_name.clone()) {
                return Err(AppError::tool(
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
) -> Result<(bool, Vec<Username>), AppError> {
    let supplied = raw.as_ref().is_some_and(|v| !v.is_empty());
    let Some(raw) = raw else {
        return Ok((false, Vec::new()));
    };
    if raw.len() > MAX_CREATE_CO_OWNERS {
        return Err(AppError::tool(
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
    ctx: &TxContext,
    input: SaveDocumentInput,
    title: Option<DocumentTitle>,
    fields: DocumentFields,
) -> Result<CallToolResult, AppError> {
    if input.expected_version.is_some() {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "`expected_version` is only valid when updating an existing `id`.",
        ));
    }
    if input.clear_fields.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "`clear_fields` is only valid when updating an existing `id`.",
        ));
    }

    let space = match input.space.as_deref() {
        Some(s) => SpaceName::try_new(s)?,
        None => SpaceName::try_new(auth.db_role.as_str())
            .map_err(|err| AppError::Internal(err.into()))?,
    };

    let create_circles = parse_create_circles(input.circles)?;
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

    let Some(title) = title else {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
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
