use std::collections::HashMap;

use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_sources::query_source_import_stats;
use myctx_sources::store::list_user_sources;
use myctx_store::approvals::read_approved;
use myctx_store::circles::{list_known_users, load_members_by_circle};
use myctx_store::documents::catalog::{
    load_catalog, load_expiring_soon, load_prefixes, load_recent_documents,
};
use myctx_store::documents::history;
use myctx_store::documents::links::DocumentLinkDetailRow;
use myctx_store::documents::{
    self as documents_domain, DocumentLookup, DocumentSortOrder, ExpiringDocumentsQuery,
    ExpiringSearchFilter, GetDocumentParams, MAX_EXPIRING_FILTER_DAYS, SearchDocumentsQuery,
};
use myctx_store::sharing::shared_with_person;
use myctx_store::{MemberOrder, load_my_circles, load_my_levels, load_whoami, only_selected};
use myctx_types::{
    AuthScope, ExternalKey, MAX_QUERY_CHARS, RecordKind, RecordOrVersionUuid, RecordPrefix,
    SnippetSegment, SourceUuid, SpaceName, Tag,
};
use rmcp::model::CallToolResult;

use super::{ToolDeps, console_url, json_success, reject_if, require_scopes, ro_ctx, rw_ctx};
use crate::schema::files::FileContentsInfo;
use crate::schema::files::FileLinkInfo;
use crate::schema::records::{
    CatalogEntry, DEFAULT_GET_BODY_CHARS, DocumentText, ExpiringDocumentSummary, GetRecordInput,
    GetRecordOutput, MAX_GET_BODY_CHARS, MIN_GET_BODY_CHARS, OrientInput, OrientOutput,
    OrientSourceSummary, PrefixEntry, RecentDocumentSummary, RecordLinkEntry, RecordLinks,
    SearchHit, SearchRecordsInput, SearchRecordsOutput, VersionEntry, Versions,
    validate_body_offset,
};
use crate::schema::sharing::{CircleMemberSummary, CircleSummary};
use crate::schema::{normalize_member_role, parse_opt_uuid};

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
    let ctx = ro_ctx(deps, auth);

    let known_users = list_known_users(&deps.pools).await?;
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

                let (documents, files) = load_my_levels(tx).await?;
                let selected_only = only_selected(tx).await?;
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
                            file_count: r.file_count,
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
                        file_count: r.file_count,
                        latest_update: r.latest_update,
                        next_expiry: r.next_expiry,
                    })
                    .collect();

                let mut prefixes = load_prefixes(tx, space.as_deref()).await?;
                let prefixes_truncated = prefixes.len() > catalog_limit as usize;
                prefixes.truncate(catalog_limit as usize);
                let prefixes = prefixes
                    .into_iter()
                    .map(|r| PrefixEntry {
                        space: r.space.into_inner(),
                        prefix: r.prefix,
                        document_count: r.document_count,
                        file_count: r.file_count,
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
                            revision: r.revision,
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
                        kind: r.kind,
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
                    known_users,
                    effective_scopes,
                    selected_only,
                    documents,
                    files,
                    prefixes,
                    prefixes_truncated,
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
                    folders: src.imap_config().map(|imap| imap.folders.clone()),
                    name: src.name.into_inner(),
                    sync_mode: src.config.sync_mode(),
                    enabled: src.enabled,
                    imported_count,
                    last_sync_at: src.last_sync_at,
                    last_success_at: src.last_success_at,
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
// 2. search_records
// ============================================================================

/// Assistants read Markdown, so a match is bold.
fn mark_match(segment: &SnippetSegment) -> String {
    if segment.highlight {
        format!("**{}**", segment.text)
    } else {
        segment.text.clone()
    }
}

/// How far a list without words goes. PostgreSQL returns no more.
const MAX_BROWSED: u32 = 1000;

pub async fn search_records(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchRecordsInput,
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
    let prefix = input
        .prefix
        .as_deref()
        .map(RecordPrefix::try_new)
        .transpose()?;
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

    let offset = input.offset.unwrap_or(0);
    // PostgreSQL ranks this many records, and lists more without words.
    let searching = query.is_some();
    let most = if searching {
        documents_domain::SEARCH_CANDIDATES as u32
    } else {
        MAX_BROWSED
    };
    if offset >= most {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            format!("`offset` must be below {most}. Narrow the search instead."),
        ));
    }
    let end = (offset + limit).min(most);

    let include_overdue = input.include_overdue.unwrap_or(true);
    let include_archived = input.include_archived.unwrap_or(false);
    let expiring_within_days = input.expiring_within_days;
    let ctx = ro_ctx(deps, auth);
    let expiring_only = query.is_none() && expiring_within_days.is_some();
    let shared_with = input
        .shared_with
        .as_deref()
        .map(|name| normalize_member_role(name, "shared_with"))
        .transpose()?;
    reject_if(
        shared_with.is_some()
            && (query.is_some()
                || input.kind.is_some()
                || space.is_some()
                || prefix.is_some()
                || tags.is_some()
                || expiring_within_days.is_some()
                || input.include_overdue.is_some()
                || input.include_archived.is_some()),
        "`shared_with` is only valid with `limit` and `offset`.",
    )?;
    let sharing = shared_with.is_some();
    // `expiring_soon` holds only active records, and no past travel.
    let rows = if let Some(person) = shared_with {
        let person = (person != auth.db_role).then_some(person);
        deps.pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    shared_with_person(
                        tx,
                        person.as_ref(),
                        i64::from(end - offset) + 1,
                        i64::from(offset),
                    )
                    .await
                })
            })
            .await?
    } else if let Some(days) = expiring_within_days
        && query.is_none()
        && !include_archived
        && input.include_overdue != Some(true)
    {
        deps.pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    documents_domain::query_expiring_documents(
                        tx,
                        &ExpiringDocumentsQuery {
                            kind: input.kind,
                            days,
                            include_overdue,
                            include_snippet: false,
                            space: space.as_deref(),
                            prefix: prefix.as_ref(),
                            tags: tags.as_deref(),
                            origin: None,
                            source_prefix: None,
                            sort: DocumentSortOrder::Expiring,
                            limit: i64::from(end - offset) + 1,
                            offset: i64::from(offset),
                        },
                    )
                    .await
                })
            })
            .await?
    } else {
        Box::pin(documents_domain::query_search_documents(
            &deps.pools,
            &ctx,
            &deps.config,
            SearchDocumentsQuery {
                // Files would fill a list of a whole space.
                kind: input.kind.or((query.is_none()
                    && prefix.is_none()
                    && tags.is_none()
                    && !expiring_only)
                    .then_some(RecordKind::Document)),
                sort: if expiring_only {
                    DocumentSortOrder::Expiring
                } else if query.is_none() {
                    DocumentSortOrder::Updated
                } else {
                    DocumentSortOrder::Relevance
                },
                query,
                space,
                prefix,
                tags,
                include_archived,
                // The number of candidates changes their order, so each page of a search needs the same number.
                sql_limit: if searching { most } else { (end + 1).min(most) } as i32,
                expiring: expiring_within_days.map(|days| ExpiringSearchFilter::McpWindow {
                    days,
                    include_overdue,
                }),
                origin: None,
                source_prefix: None,
            },
            offset as usize..end as usize,
        ))
        .await?
        .into_iter()
        .skip(offset as usize)
        .collect()
    };
    let shown = (end - offset) as usize;
    // At the limit PostgreSQL cannot return one row more, so a full page may not be the last.
    let has_more = rows.len() > shown || (end == most && rows.len() == shown);
    let records: Vec<SearchHit> = rows
        .into_iter()
        .take(shown)
        .map(|r| {
            let my_access = r.my_access;
            SearchHit {
                id: r.id,
                kind: r.kind,
                space: r.space.into_inner(),
                prefix: r.prefix,
                title: r.title,
                snippet: r
                    .snippet
                    .filter(|_| !expiring_only)
                    .map(|segments| segments.iter().map(mark_match).collect()),
                tags: r.tags,
                external_key: if expiring_only { None } else { r.external_key },
                starts_on: r.starts_on,
                ends_on: r.ends_on,
                days_left: if expiring_only { r.days_left } else { None },
                revision: r.revision,
                sensitive: r.sensitive,
                needs_approval: !r.can_read,
                updated_at: r.updated_at,
                archived_at: r.archived_at,
                updated_by: (!expiring_only).then_some(r.updated_by),
                score: r.score,
                match_type: if sharing {
                    "shared".to_string()
                } else if expiring_only {
                    "expiring".to_string()
                } else {
                    r.match_type.unwrap_or_default()
                },
                page: r.page,
                excerpt: r.excerpt,
                my_access,
            }
        })
        .collect();
    let output = SearchRecordsOutput {
        returned: records.len(),
        records,
        has_more,
        next_offset: (has_more && end < most).then_some(end),
    };
    json_success(&output)
}

// ============================================================================
// 3. get_record
// ============================================================================

pub async fn get_record(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetRecordInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let by_id = parsed_id.is_some();
    let include_archived = input.include_archived.unwrap_or(false);
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => DocumentLookup::ById {
            id,
            include_archived,
        },
        (None, Some(sp), Some(ext)) => {
            if include_archived {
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

    let mut rec = documents_domain::get_document_detail(
        &deps.pools,
        &ctx,
        GetDocumentParams {
            lookup,
            body_offset: body_offset_i32,
            max_body_chars: max_body_chars as i32,
            requested_version,
            member_order: MemberOrder::UsernameAsc,
            include_links: true,
        },
    )
    .await
    .map_err(|err| match err {
        // The same for every ID, so that it tells nothing about hidden records.
        AppError::Tool {
            code: ErrorCode::NotFound,
            ..
        } if by_id && !include_archived => AppError::tool(
            ErrorCode::NotFound,
            "Document not found. If it may be archived, repeat with `include_archived: true`.",
        ),
        err => err,
    })?;
    if rec.text.is_none() {
        let id = RecordOrVersionUuid::from(rec.id);
        let ctx = rw_ctx(deps, auth, "Read an approved record".to_string());
        let keys = deps.pools.keys().clone();
        let approved = deps
            .pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move { read_approved(tx, id, requested_version, &keys).await })
            })
            .await?;
        if let Some(approved) = approved {
            let start = body_offset as usize;
            let page = start..start + max_body_chars as usize;
            rec.show_approved(approved, page, requested_version.is_some());
        }
    }

    let versions = if input.include_versions.unwrap_or(false) {
        let id = rec.id;
        deps.pools
            .with_user_tx(&ctx, move |tx| Box::pin(history::list(tx, id)))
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
            file: file.into(),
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
        archived: l.archived_at.is_some(),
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

    let document = GetRecordOutput {
        id: rec.id,
        console_url: console_url(deps, rec.kind, rec.id),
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
