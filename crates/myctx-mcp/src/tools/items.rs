use std::collections::{HashMap, HashSet};

use chrono::{DateTime, SecondsFormat, Utc};
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::{AuthUser, FileLinkInfo};
use myctx_core::validated::AuthScope;
use myctx_files::resolve_file_size;
use myctx_sources::query_source_import_stats;
use myctx_sources::store::list_user_sources;
use myctx_store::circles::{self as circles_domain, MoveItemSpaceParams, load_members_by_circle};
use myctx_store::items::{
    self as items_domain, ExpiringItemsQuery, ExpiringSearchFilter, GetItemParams, ItemLookup,
    ItemSortOrder, SearchItemsQuery,
};
use myctx_store::{
    MemberOrder, access_level_str, classify_file_storage, load_my_circles, load_whoami,
    lock_active_item_for_share, require_vault_usage,
};
use rmcp::model::CallToolResult;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use super::{
    ToolDeps, json_success, map_item_circles_mcp, map_item_members_mcp, reject_if, require_field,
    require_scopes, ro_ctx, rw_ctx,
};
use crate::schema::{
    ArchiveItemInput, ArchiveItemOutput, BulkArchiveOutput, CatalogEntry, CircleLinkAccess,
    CircleMemberSummary, CircleSummary, ClearableField, DEFAULT_GET_BODY_CHARS,
    ExpiringItemSummary, GetItemInput, GetItemOutput, ItemLinkEntry, ItemLinks, MAX_BODY_CHARS,
    MAX_BULK_ARCHIVE_IDS, MAX_CREATE_CIRCLES, MAX_CREATE_CO_OWNERS, MAX_GET_BODY_CHARS,
    MAX_QUERY_CHARS, MAX_SEARCH_TAGS_COUNT, MAX_TAGS_COUNT, MAX_TITLE_CHARS, MIN_GET_BODY_CHARS,
    ManageItemAction, ManageItemInput, MoveItemSpaceInput, MoveItemSpaceOutput, OrientInput,
    OrientOutput, OrientSourceSummary, RecentItemSummary, RestoreItemInput, RestoreItemOutput,
    SaveItemCircleLink, SaveItemInput, SaveItemOutput, SearchHit, SearchItemsInput,
    SearchItemsOutput, normalize_member_role, normalize_opt_space, normalize_search_aliases,
    normalize_space, normalize_tags, parse_opt_timestamp, parse_opt_uuid, parse_uuid,
    validate_body_offset, validate_external_key, validate_reason,
};

// ============================================================================
// 1. orient
// ============================================================================

pub async fn orient(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: OrientInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let space = normalize_opt_space(input.space.as_deref())?;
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
    let expiring_days = input.expiring_days.unwrap_or(90);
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
                let allowed_spaces = who.allowed_spaces;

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
                                member: m.member,
                                role: m.role,
                            })
                            .collect();
                        CircleSummary {
                            name: r.circle,
                            description: r.description,
                            my_role: r.role,
                            auto_co_own: r.auto_co_own,
                            member_count: r.member_count,
                            item_count: r.item_count,
                            members,
                            archived_at: None,
                        }
                    })
                    .collect();

                let cat_rows = sqlx::query(
                    "SELECT space, tag, item_count, latest_update, next_expiry
                     FROM context.catalog
                     WHERE ($1::text IS NULL OR space = $1)
                     ORDER BY space, item_count DESC, tag
                     LIMIT $2",
                )
                .bind(space.as_deref())
                .bind(i64::from(catalog_limit) + 1)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let catalog_truncated = cat_rows.len() > catalog_limit as usize;
                let catalog: Vec<CatalogEntry> = cat_rows
                    .into_iter()
                    .take(catalog_limit as usize)
                    .map(|r| CatalogEntry {
                        space: r.get("space"),
                        tag: r.get("tag"),
                        item_count: r.get("item_count"),
                        latest_update: r.get("latest_update"),
                        next_expiry: r.get("next_expiry"),
                    })
                    .collect();

                let recent_items = if recent_limit > 0 {
                    sqlx::query(
                        "SELECT id, space, title, tags, external_key, ends_on, version, updated_at
                         FROM context.active_items
                         WHERE (
                           $1::text IS NULL
                           OR space = $1
                           OR EXISTS (
                             SELECT 1 FROM context.item_circles ic
                             WHERE ic.item_id = context.active_items.id AND ic.circle = $1
                           )
                         )
                         ORDER BY updated_at DESC
                         LIMIT $2",
                    )
                    .bind(space.as_deref())
                    .bind(i64::from(recent_limit))
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .into_iter()
                    .map(|r| RecentItemSummary {
                        id: r.get("id"),
                        space: r.get("space"),
                        title: r.get("title"),
                        tags: r.get("tags"),
                        external_key: r.get("external_key"),
                        ends_on: r.get("ends_on"),
                        version: r.get("version"),
                        updated_at: r.get("updated_at"),
                    })
                    .collect()
                } else {
                    Vec::new()
                };

                let exp_rows = sqlx::query(
                    "SELECT id, space, title, tags, starts_on, ends_on, days_left, updated_at
                     FROM context.expiring_soon
                     WHERE days_left <= $1
                       AND (
                         $2::text IS NULL
                         OR space = $2
                         OR EXISTS (
                           SELECT 1 FROM context.item_circles ic
                           WHERE ic.item_id = context.expiring_soon.id AND ic.circle = $2
                         )
                       )
                     ORDER BY ends_on ASC
                     LIMIT 11",
                )
                .bind(expiring_days)
                .bind(space.as_deref())
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let expiring_has_more = exp_rows.len() > 10;
                let expiring_soon: Vec<ExpiringItemSummary> = exp_rows
                    .into_iter()
                    .take(10)
                    .map(|r| ExpiringItemSummary {
                        id: r.get("id"),
                        space: r.get("space"),
                        title: r.get("title"),
                        tags: r.get("tags"),
                        starts_on: r.get("starts_on"),
                        ends_on: r.get("ends_on"),
                        days_left: r.get("days_left"),
                        updated_at: r.get("updated_at"),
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
                    recent_items,
                    expiring_soon,
                    expiring_has_more,
                    sources: None,
                    sources_console_url: None,
                })
            })
        })
        .await?;

    if auth.scopes.has(AuthScope::SourcesRead) && deps.sources.is_some() {
        let records = list_user_sources(deps.pools.main_pool(), auth.user_id).await?;
        let source_ids: Vec<Uuid> = records.iter().map(|s| s.id).collect();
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
                    kind: src.kind.as_str().to_string(),
                    name: src.name,
                    sync_mode: src.config.sync_mode().as_str().to_string(),
                    enabled: src.enabled,
                    imported_count,
                    last_sync_at: src
                        .last_sync_at
                        .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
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
// 2. search_items
// ============================================================================

pub async fn search_items(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchItemsInput,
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

    let space = normalize_opt_space(input.space.as_deref())?;
    let tags = match input.tags.as_deref() {
        None => None,
        Some(raw) => {
            let norm = normalize_tags(raw, MAX_SEARCH_TAGS_COUNT)?;
            if norm.is_empty() { None } else { Some(norm) }
        }
    };

    if let Some(days) = input.expiring_within_days
        && !(1..=3650).contains(&days)
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expiring_within_days` must be between 1 and 3650.",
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
    let include_secrets = deps.config.server.allow_secrets;
    let expiring_within_days = input.expiring_within_days;

    let ctx = ro_ctx(deps, auth);

    let embedding = if expiring_within_days.is_none() {
        myctx_store::embeddings::prepare_query(
            &deps.config,
            &deps.pools,
            &ctx,
            query.as_deref(),
            space.as_deref(),
            tags.as_deref(),
            include_archived,
        )
        .await
    } else {
        None
    };

    let output = deps
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Dedicated expiring_soon browse mode when `expiring_within_days` is set without a text query
                if let Some(days) = expiring_within_days
                    && query.is_none()
                {
                    let rows = items_domain::query_expiring_items(
                        tx,
                        &ExpiringItemsQuery {
                            days,
                            include_overdue,
                            include_snippet: false,
                            space: space.as_deref(),
                            tags: tags.as_deref(),
                            origin: None,
                            source_prefix: None,
                            sort: ItemSortOrder::Expiring,
                            limit: i64::from(limit) + 1,
                            offset: 0,
                        },
                    )
                    .await?;

                    let has_more = rows.len() > limit as usize;
                    let items: Vec<SearchHit> = rows
                        .into_iter()
                        .take(limit as usize)
                        .map(|r| {
                            let my_access = r.my_access_name().map(str::to_string);
                            SearchHit {
                                id: r.id,
                                space: r.space,
                                title: r.title,
                                snippet: None,
                                tags: r.tags,
                                external_key: None,
                                starts_on: r.starts_on,
                                ends_on: r.ends_on,
                                days_left: r.days_left,
                                version: None,
                                updated_at: r.updated_at,
                                updated_by: None,
                                score: None,
                                match_type: "expiring".to_string(),
                                matches: None,
                                my_access,
                            }
                        })
                        .collect();

                    let returned = items.len();
                    return Ok(SearchItemsOutput {
                        items,
                        returned,
                        has_more,
                    });
                }

                // Standard context.search(...) mode (with optional ends_on filter when combined with query)
                let p_limit: i32 = if expiring_within_days.is_some() {
                    ((limit + 1) * 3).min(100) as i32
                } else {
                    (limit + 1) as i32
                };

                let rows = items_domain::query_search_items(
                    tx,
                    &SearchItemsQuery {
                        embedding: embedding.as_ref(),
                        query: query.as_deref(),
                        space: space.as_deref(),
                        tags: tags.as_deref(),
                        include_archived,
                        include_secrets,
                        sql_limit: p_limit,
                        expiring: expiring_within_days.map(|days| {
                            ExpiringSearchFilter::McpWindow {
                                days,
                                include_overdue,
                            }
                        }),
                        origin: None,
                        source_prefix: None,
                        sort: ItemSortOrder::Relevance,
                        row_limit: Some(i64::from(limit) + 1),
                    },
                )
                .await?;

                let has_more = rows.len() > limit as usize;
                let items: Vec<SearchHit> = rows
                    .into_iter()
                    .take(limit as usize)
                    .map(|r| {
                        let my_access = r.my_access_name().map(str::to_string);
                        SearchHit {
                            id: r.id,
                            space: r.space,
                            title: r.title,
                            snippet: r.snippet,
                            tags: r.tags,
                            external_key: r.external_key,
                            starts_on: r.starts_on,
                            ends_on: r.ends_on,
                            days_left: None,
                            version: Some(r.version),
                            updated_at: r.updated_at,
                            updated_by: Some(r.updated_by),
                            score: r.score,
                            match_type: r.match_type.unwrap_or_default(),
                            matches: r.matches,
                            my_access,
                        }
                    })
                    .collect();

                let returned = items.len();
                Ok(SearchItemsOutput {
                    items,
                    returned,
                    has_more,
                })
            })
        })
        .await?;

    json_success(&output)
}

// ============================================================================
// 3. get_item
// ============================================================================

pub async fn get_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetItemInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead])?;
    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => ItemLookup::ById {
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
            ItemLookup::ByExternalKey {
                space: normalize_space(sp)?,
                external_key: validate_external_key(ext)?,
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

    let rec = items_domain::get_item_detail(
        &deps.pools,
        &ctx,
        GetItemParams {
            lookup,
            body_offset: body_offset_i32,
            max_body_chars: max_body_chars as i32,
            requested_version,
            member_order: MemberOrder::UsernameAsc,
            include_links: true,
            links_limit: 50,
            files_newest_first: true,
            focus_file: None,
            files_limit: 50,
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
            item_id: rf.item_id,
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
    let body_truncated = (end_pos as i64) < i64::from(rec.body_total_chars);
    let next_body_offset = body_truncated.then_some(end_pos);

    let map_link = |l: myctx_store::items::ItemLinkDetailRow| ItemLinkEntry {
        item_id: l.item_id,
        title: l.title,
        space: l.space,
        external_key: l.external_key,
        archived: l.archived_at.is_some(),
        relation: l.relation,
        note: l.note,
    };
    let outgoing: Vec<ItemLinkEntry> = rec.outgoing_links.into_iter().map(map_link).collect();
    let incoming: Vec<ItemLinkEntry> = rec.incoming_links.into_iter().map(map_link).collect();
    let links = if outgoing.is_empty() && incoming.is_empty() {
        None
    } else {
        Some(ItemLinks { outgoing, incoming })
    };

    let my_access = access_level_str(rec.my_access_level).to_string();
    let item = GetItemOutput {
        id: rec.id,
        space: rec.space,
        my_access,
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
            && rec
                .secret_files
                .as_array()
                .is_some_and(|files| !files.is_empty()))
        .then_some(rec.secret_files),
        members: map_item_members_mcp(rec.members),
        circles: map_item_circles_mcp(rec.circles),
        links,
    };

    json_success(&item)
}

// ============================================================================
// 4. save_item
// ============================================================================

struct ValidatedSaveFields {
    starts_on: Option<DateTime<Utc>>,
    ends_on: Option<DateTime<Utc>>,
    external_key: Option<String>,
    tags: Option<Vec<String>>,
    aliases: Option<Vec<String>>,
}

// The preceding save holds the row lock. Apply freshly supplied aliases after the
// content trigger has invalidated stale ones, in the same user transaction.
async fn save_search_aliases(
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    aliases: Option<&[String]>,
) -> Result<bool, AppError> {
    let Some(aliases) = aliases else {
        return Ok(false);
    };
    let result = sqlx::query(
        "UPDATE context.items SET search_aliases = $2
         WHERE id = $1 AND search_aliases IS DISTINCT FROM $2",
    )
    .bind(id)
    .bind(aliases)
    .execute(tx)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(result.rows_affected() > 0)
}

pub async fn save_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SaveItemInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let reason = validate_reason(&input.reason)?;

    if let Some(ref title) = input.title {
        let trimmed = title.trim();
        if trimmed.is_empty() || trimmed.chars().count() > MAX_TITLE_CHARS {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                format!("`title` must be 1..={MAX_TITLE_CHARS} non-whitespace characters."),
            ));
        }
    }
    if let Some(ref body) = input.body
        && body.chars().count() > MAX_BODY_CHARS
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`body` exceeds maximum length of {MAX_BODY_CHARS} characters."),
        ));
    }

    let fields = ValidatedSaveFields {
        starts_on: parse_opt_timestamp(input.starts_on.as_deref(), "starts_on")?,
        ends_on: parse_opt_timestamp(input.ends_on.as_deref(), "ends_on")?,
        external_key: match input.external_key.as_deref() {
            None => None,
            Some(raw) => Some(validate_external_key(raw)?),
        },
        tags: match input.tags.as_deref() {
            None => None,
            Some(raw) => Some(normalize_tags(raw, MAX_TAGS_COUNT)?),
        },
        aliases: input
            .search_aliases
            .as_deref()
            .map(normalize_search_aliases)
            .transpose()?,
    };

    let ctx = rw_ctx(deps, auth, reason);

    if let Some(id) = parse_opt_uuid(input.id.as_deref(), "id")? {
        return update_existing_item(deps, &ctx, id, input, fields).await;
    }

    create_or_upsert_item(deps, auth, &ctx, input, fields).await
}

async fn update_existing_item(
    deps: &ToolDeps,
    ctx: &TxContext,
    id: Uuid,
    input: SaveItemInput,
    fields: ValidatedSaveFields,
) -> Result<CallToolResult, AppError> {
    if input.space.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`space` cannot be changed via `save_item`; call `manage_item` with `action: \"move_space\"` instead.",
        ));
    }
    if input.circles.is_some() || input.co_owners.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`circles` and `co_owners` are only valid when creating a new item; use `manage_item_access` to modify sharing on an existing item.",
        ));
    }
    let expected_version = input.expected_version.ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` is required when updating an existing item (call `get_item` first).",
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

    let has_mutation = input.title.is_some()
        || fields.aliases.is_some()
        || input.body.is_some()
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

    let title = input.title;
    let body = input.body;
    let ValidatedSaveFields {
        starts_on,
        ends_on,
        external_key,
        tags,
        aliases,
    } = fields;

    let out = deps
        .pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let updated = sqlx::query(
                    "UPDATE context.items
                     SET
                       title        = COALESCE($3::text, title),
                       body         = COALESCE($4::text, body),
                       tags         = COALESCE($5::text[], tags),
                       starts_on    = CASE WHEN $9::boolean  THEN NULL ELSE COALESCE($6::timestamptz, starts_on) END,
                       ends_on      = CASE WHEN $10::boolean THEN NULL ELSE COALESCE($7::timestamptz, ends_on) END,
                       external_key = CASE WHEN $11::boolean THEN NULL ELSE COALESCE($8::text, external_key) END
                     WHERE id = $1::uuid
                       AND version = $2::integer
                       AND archived_at IS NULL
                     RETURNING id, space, title, tags, external_key, starts_on, ends_on,
                               version, created_at, updated_at, updated_by",
                )
                .bind(id)
                .bind(expected_version)
                .bind(title.as_deref())
                .bind(body.as_deref())
                .bind(tags.as_deref())
                .bind(starts_on)
                .bind(ends_on)
                .bind(external_key.as_deref())
                .bind(clear_starts_on)
                .bind(clear_ends_on)
                .bind(clear_external_key)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if let Some(row) = updated {
                    let version: i32 = row.get("version");
                    let aliases_changed = save_search_aliases(tx, id, aliases.as_deref()).await?;
                    let changed = version > expected_version || aliases_changed;
                    return Ok(SaveItemOutput {
                        id: row.get("id"),
                        space: row.get("space"),
                        title: row.get("title"),
                        tags: row.get("tags"),
                        external_key: row.get("external_key"),
                        starts_on: row.get("starts_on"),
                        ends_on: row.get("ends_on"),
                        version,
                        outcome: if changed { "updated" } else { "unchanged" },
                        changed,
                        created_at: row.get("created_at"),
                        updated_at: row.get("updated_at"),
                        updated_by: row.get("updated_by"),
                    });
                }

                // Diagnostic lookup inside the same transaction
                let diag = sqlx::query(
                    "SELECT version, archived_at, updated_at, updated_by,
                            context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match diag {
                    None => Err(AppError::tool(McpErrorCode::NotFound, "Item not found.")),
                    Some(r) => {
                        let my_access: i16 = r.get("my_access");
                        if my_access < 2 {
                            return Err(AppError::tool(
                                McpErrorCode::WriteAccessDenied,
                                "You only have read access to this item and cannot edit it.",
                            ));
                        }
                        let archived_at: Option<DateTime<Utc>> = r.get("archived_at");
                        if archived_at.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::ItemArchived,
                                "Item is archived and cannot be edited directly.",
                            ));
                        }
                        let current_version: i32 = r.get("version");
                        let updated_by: String = r.get("updated_by");
                        let updated_at: DateTime<Utc> = r.get("updated_at");
                        Err(AppError::tool_with_details(
                            McpErrorCode::VersionConflict,
                            format!(
                                "Item was modified concurrently (expected v{expected_version}, current v{current_version}). Call `get_item` to reload before retrying."
                            ),
                            json!({
                                "expected_version": expected_version,
                                "current_version": current_version,
                                "updated_by": updated_by,
                                "updated_at": updated_at,
                            }),
                        ))
                    }
                }
            })
        })
        .await?;

    json_success(&out)
}

fn parse_create_circles(
    raw: Option<Vec<SaveItemCircleLink>>,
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
    let mut out = Vec::with_capacity(raw.len());
    for link in raw {
        let circle_name = normalize_space(&link.circle)?;
        if !seen.insert(circle_name.clone()) {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Duplicate circle `{circle_name}` in `circles`."),
            ));
        }
        let access = link.access.unwrap_or(CircleLinkAccess::Write);
        out.push((circle_name, access));
    }
    Ok(out)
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
    let mut out = Vec::with_capacity(raw.len());
    for m in raw {
        let norm = normalize_member_role(&m, "co_owners")?;
        if norm != caller_role {
            out.push(norm);
        }
    }
    out.sort();
    out.dedup();
    Ok((supplied, out))
}

async fn apply_create_only_acls(
    tx: &mut sqlx::PgConnection,
    item_id: Uuid,
    create_co_owners: &[String],
    create_circles: &[(String, CircleLinkAccess)],
) -> Result<(), AppError> {
    for co_owner in create_co_owners {
        let co_owner_id: Option<Uuid> = sqlx::query_scalar("SELECT context.resolve_user_id($1)")
            .bind(co_owner)
            .fetch_one(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;
        let Some(co_owner_id) = co_owner_id else {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Co-owner `{co_owner}` does not exist or is disabled."),
            ));
        };
        sqlx::query(
            "INSERT INTO context.item_members (item_id, user_id, role)
             VALUES ($1::uuid, $2, 'owner')
             ON CONFLICT (item_id, user_id) DO NOTHING",
        )
        .bind(item_id)
        .bind(co_owner_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;
    }

    for (circle_name, access) in create_circles {
        sqlx::query(
            "INSERT INTO context.item_circles (item_id, circle, access)
             VALUES ($1::uuid, $2, $3)
             ON CONFLICT (item_id, circle) DO UPDATE
               SET access = EXCLUDED.access
               WHERE context.item_circles.access IS DISTINCT FROM EXCLUDED.access",
        )
        .bind(item_id)
        .bind(circle_name)
        .bind(access.as_str())
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;
    }
    Ok(())
}

async fn create_or_upsert_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    ctx: &TxContext,
    input: SaveItemInput,
    fields: ValidatedSaveFields,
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
        Some(s) => normalize_space(s)?,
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

    let Some(title) = input.title else {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`title` is required when creating a new item.",
        ));
    };
    let body = input.body.unwrap_or_default();
    let ValidatedSaveFields {
        starts_on,
        ends_on,
        external_key,
        tags,
        aliases,
    } = fields;
    let tags = tags.unwrap_or_default();

    let out = deps
        .pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let (item_id, mut row_out, created) = if let Some(ext_key) = external_key {
                    // Race-free single-statement upsert matching partial unique index `idx_items_external_key`
                    let row = sqlx::query(
                        "INSERT INTO context.items (space, title, body, tags, starts_on, ends_on, external_key)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)
                         ON CONFLICT (space, external_key)
                           WHERE external_key IS NOT NULL AND archived_at IS NULL
                         DO UPDATE SET
                           title     = EXCLUDED.title,
                           body      = EXCLUDED.body,
                           tags      = EXCLUDED.tags,
                           starts_on = EXCLUDED.starts_on,
                           ends_on   = EXCLUDED.ends_on
                         RETURNING id, space, title, tags, external_key, starts_on, ends_on,
                                   version, created_at, updated_at, updated_by,
                                   (xmax = 0) AS created,
                                   (updated_at = now()) AS modified",
                    )
                    .bind(&space)
                    .bind(&title)
                    .bind(&body)
                    .bind(&tags)
                    .bind(starts_on)
                    .bind(ends_on)
                    .bind(&ext_key)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let item_id: Uuid = row.get("id");
                    let created: bool = row.get("created");
                    let modified: bool = row.get("modified");
                    let (outcome, changed) = if created {
                        ("created", true)
                    } else if modified {
                        ("updated", true)
                    } else {
                        ("unchanged", false)
                    };

                    (
                        item_id,
                        SaveItemOutput {
                            id: item_id,
                            space: row.get("space"),
                            title: row.get("title"),
                            tags: row.get("tags"),
                            external_key: row.get("external_key"),
                            starts_on: row.get("starts_on"),
                            ends_on: row.get("ends_on"),
                            version: row.get("version"),
                            outcome,
                            changed,
                            created_at: row.get("created_at"),
                            updated_at: row.get("updated_at"),
                            updated_by: row.get("updated_by"),
                        },
                        created,
                    )
                } else {
                    let row = sqlx::query(
                        "INSERT INTO context.items (space, title, body, tags, starts_on, ends_on, external_key)
                         VALUES ($1, $2, $3, $4, $5, $6, NULL)
                         RETURNING id, space, title, tags, external_key, starts_on, ends_on,
                                   version, created_at, updated_at, updated_by",
                    )
                    .bind(&space)
                    .bind(&title)
                    .bind(&body)
                    .bind(&tags)
                    .bind(starts_on)
                    .bind(ends_on)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let item_id: Uuid = row.get("id");
                    (
                        item_id,
                        SaveItemOutput {
                            id: item_id,
                            space: row.get("space"),
                            title: row.get("title"),
                            tags: row.get("tags"),
                            external_key: row.get("external_key"),
                            starts_on: row.get("starts_on"),
                            ends_on: row.get("ends_on"),
                            version: row.get("version"),
                            outcome: "created",
                            changed: true,
                            created_at: row.get("created_at"),
                            updated_at: row.get("updated_at"),
                            updated_by: row.get("updated_by"),
                        },
                        true,
                    )
                };

                if save_search_aliases(tx, item_id, aliases.as_deref()).await? && !created {
                    row_out.changed = true;
                    row_out.outcome = "updated";
                }

                // Apply optional create-only ACLs (`co_owners` and `circles`) strictly on new item creation.
                if created {
                    apply_create_only_acls(tx, item_id, &create_co_owners, &create_circles).await?;
                }

                Ok(row_out)
            })
        })
        .await?;

    json_success(&out)
}

// ============================================================================
// 5. manage_item (unified archive / restore / move_space)
// ============================================================================

pub async fn manage_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageItemInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    if matches!(
        input.action,
        ManageItemAction::Archive | ManageItemAction::Restore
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
        ManageItemAction::Archive => {
            reject_if(
                input.target_space.is_some() || input.confirm_share_secret.is_some(),
                "`target_space` and `confirm_share_secret` are only valid for `action: \"move_space\"`.",
            )?;
            archive_item(
                deps,
                auth,
                ArchiveItemInput {
                    id: input.id,
                    expected_version: input.expected_version,
                    file_id: input.file_id,
                    ids: input.ids,
                    reason: input.reason,
                },
            )
            .await
        }
        ManageItemAction::Restore => {
            reject_if(
                input.ids.is_some()
                    || input.target_space.is_some()
                    || input.confirm_share_secret.is_some(),
                "`ids`, `target_space`, and `confirm_share_secret` are not valid for `action: \"restore\"`.",
            )?;
            restore_item(
                deps,
                auth,
                RestoreItemInput {
                    id: input.id,
                    expected_version: input.expected_version,
                    file_id: input.file_id,
                    reason: input.reason,
                },
            )
            .await
        }
        ManageItemAction::MoveSpace => {
            // Mirrors trg_items_guard_sharing_space_move: a space change is a sharing change.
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
            move_item_space(
                deps,
                auth,
                MoveItemSpaceInput {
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

async fn move_item_space(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: MoveItemSpaceInput,
) -> Result<CallToolResult, AppError> {
    if input.expected_version < 1 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }
    let target_space = normalize_space(&input.target_space)?;
    let reason = validate_reason(&input.reason)?;
    let confirm_share_secret = input.confirm_share_secret.unwrap_or(false);
    let item_id = parse_uuid(&input.id, "id")?;

    let ctx = rw_ctx(deps, auth, reason);

    let moved = circles_domain::move_item_space(
        &deps.pools,
        &ctx,
        MoveItemSpaceParams {
            item_id,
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
    .map_err(|e| e.into_app_error("Call `get_item` to reload before retrying."))?;

    json_success(&MoveItemSpaceOutput {
        id: moved.item_id,
        title: moved.title,
        from_space: moved.from_space,
        to_space: moved.to_space,
        version: moved.version,
        changed: moved.changed,
        audit_redaction: moved.audit_redaction.unwrap_or("none"),
        attached_file_count: moved.attached_file_count,
        has_attached_secret: moved.has_attached_secret,
        updated_at: moved.updated_at,
    })
}

async fn archive_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ArchiveItemInput,
) -> Result<CallToolResult, AppError> {
    let reason = validate_reason(&input.reason)?;

    let ctx = rw_ctx(deps, auth, reason);

    // Bulk item archive path (`ids` provided; mutually exclusive with `id`, `file_id`, `expected_version`)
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
                format!("`ids` must contain between 1 and {MAX_BULK_ARCHIVE_IDS} item UUIDs."),
            ));
        }
        let mut requested_ids = Vec::with_capacity(raw_ids.len());
        for raw in &raw_ids {
            requested_ids.push(parse_uuid(raw, "ids")?);
        }
        requested_ids.sort();
        requested_ids.dedup();

        let res = items_domain::bulk_archive_items(&deps.pools, &ctx, requested_ids, true).await?;
        return json_success(&BulkArchiveOutput {
            outcome: "bulk_archived",
            archived_ids: res.archived_ids,
            already_archived_ids: res.already_archived_ids,
            skipped_ids: res.skipped_ids,
        });
    }

    // File archive path (`file_id` provided)
    if let Some(file_id) = parse_opt_uuid(input.file_id.as_deref(), "file_id")? {
        if input.expected_version.is_some() {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Omit `expected_version` when archiving a file via `file_id`.",
            ));
        }
        let opt_item_id = parse_opt_uuid(input.id.as_deref(), "id")?;

        let out = deps
            .pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    require_vault_usage(
                        tx,
                        "Your account does not have vault access to archive files.",
                    )
                    .await?;

                    let updated = sqlx::query(
                        "UPDATE vault.files
                         SET archived_at = now()
                         WHERE id = $1::uuid
                           AND ($2::uuid IS NULL OR item_id = $2::uuid)
                           AND archived_at IS NULL
                         RETURNING id, item_id, filename, archived_at",
                    )
                    .bind(file_id)
                    .bind(opt_item_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if let Some(row) = updated {
                        return Ok(ArchiveItemOutput {
                            target: "file",
                            id: row.get("id"),
                            item_id: Some(row.get("item_id")),
                            space: None,
                            title: None,
                            filename: Some(row.get("filename")),
                            version: None,
                            archived: true,
                            changed: true,
                            archived_at: row.get("archived_at"),
                        });
                    }

                    let existing = sqlx::query(
                        "SELECT id, item_id, filename, archived_at,
                                context.my_item_access(item_id) AS my_access
                         FROM vault.files
                         WHERE id = $1::uuid
                           AND ($2::uuid IS NULL OR item_id = $2::uuid)",
                    )
                    .bind(file_id)
                    .bind(opt_item_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    match existing {
                        Some(row) => {
                            let my_access: i16 = row.get("my_access");
                            if my_access < 2 {
                                return Err(AppError::tool(
                                    McpErrorCode::WriteAccessDenied,
                                    "You only have read access to this item and cannot archive its files.",
                                ));
                            }
                            let archived_at: Option<DateTime<Utc>> = row.get("archived_at");
                            if let Some(ts) = archived_at {
                                Ok(ArchiveItemOutput {
                                    target: "file",
                                    id: row.get("id"),
                                    item_id: Some(row.get("item_id")),
                                    space: None,
                                    title: None,
                                    filename: Some(row.get("filename")),
                                    version: None,
                                    archived: true,
                                    changed: false,
                                    archived_at: ts,
                                })
                            } else {
                                Err(AppError::tool(McpErrorCode::NotFound, "File not found."))
                            }
                        }
                        None => Err(AppError::tool(McpErrorCode::NotFound, "File not found.")),
                    }
                })
            })
            .await?;

        return json_success(&out);
    }

    // Item archive path (`id` + `expected_version` required)
    let item_id = parse_opt_uuid(input.id.as_deref(), "id")?.ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide (`id` + `expected_version`), `ids` (1..=50 item UUIDs), or `file_id`.",
        )
    })?;
    let expected_version = input.expected_version.ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` is required when archiving an item.",
        )
    })?;
    if expected_version < 1 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }

    let res = items_domain::set_item_archived(&deps.pools, &ctx, item_id, expected_version, true)
        .await
        .map_err(|e| e.into_app_error("Call `get_item` to reload before retrying."))?;
    let archived_at = res.archived_at.unwrap_or_else(Utc::now);
    json_success(&ArchiveItemOutput {
        target: "item",
        id: res.id,
        item_id: None,
        space: Some(res.space),
        title: Some(res.title),
        filename: None,
        version: Some(res.version),
        archived: true,
        changed: res.changed,
        archived_at,
    })
}

async fn restore_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: RestoreItemInput,
) -> Result<CallToolResult, AppError> {
    let reason = validate_reason(&input.reason)?;
    let opt_item_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let opt_file_id = parse_opt_uuid(input.file_id.as_deref(), "file_id")?;

    let ctx = rw_ctx(deps, auth, reason);

    match (opt_item_id, opt_file_id) {
        (Some(_), Some(_)) | (None, None) => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide either (`id` + `expected_version`) to restore an item, or `file_id` to restore a file (not both).",
        )),
        (None, Some(file_id)) => {
            if input.expected_version.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Omit `expected_version` when restoring a file via `file_id`.",
                ));
            }

            let out = deps
                .pools
                .with_user_tx(&ctx, move |tx| {
                    Box::pin(async move {
                        require_vault_usage(
                            tx,
                            "Your account does not have vault access to restore files.",
                        )
                        .await?;

                        let can_update: bool = sqlx::query_scalar(
                            "SELECT pg_catalog.has_table_privilege(current_user, 'vault.files', 'UPDATE')",
                        )
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        if !can_update {
                            return Err(AppError::tool(
                                McpErrorCode::VaultAccessDenied,
                                "Your account lacks required `vault.files` update privileges.",
                            ));
                        }

                        // Plain SELECT first so read-only callers get WriteAccessDenied instead of NotFound.
                        let existing = sqlx::query(
                            "SELECT f.id, f.item_id, f.filename, f.archived_at,
                                    (i.archived_at IS NOT NULL) AS item_archived,
                                    context.my_item_access(f.item_id) AS my_access
                             FROM vault.files f
                             JOIN context.items i ON i.id = f.item_id
                             WHERE f.id = $1::uuid AND NOT f.superseded",
                        )
                        .bind(file_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "File not found."))?;

                        let my_access: i16 = existing.get("my_access");
                        if my_access < 2 {
                            return Err(AppError::tool(
                                McpErrorCode::WriteAccessDenied,
                                "You only have read access to this item and cannot restore its files.",
                            ));
                        }
                        let item_archived: bool = existing.get("item_archived");
                        if item_archived {
                            return Err(AppError::tool(
                                McpErrorCode::ItemArchived,
                                "Cannot restore a file while its parent item is archived; restore the item first.",
                            ));
                        }

                        let item_id: Uuid = existing.get("item_id");
                        let filename: String = existing.get("filename");
                        let file_archived_at: Option<DateTime<Utc>> = existing.get("archived_at");
                        if file_archived_at.is_none() {
                            return Ok(RestoreItemOutput {
                                target: "file",
                                id: file_id,
                                item_id: Some(item_id),
                                space: None,
                                title: None,
                                filename: Some(filename),
                                version: None,
                                archived: false,
                                changed: false,
                            });
                        }

                        // Lock parent item FOR SHARE (write access confirmed) to serialize against concurrent item archive.
                        lock_active_item_for_share(
                            tx,
                            item_id,
                            "Cannot restore a file while its parent item is archived; restore the item first.",
                        )
                        .await?;

                        let updated = sqlx::query(
                            "UPDATE vault.files
                             SET archived_at = NULL
                             WHERE id = $1::uuid
                               AND archived_at IS NOT NULL AND NOT superseded
                             RETURNING id, item_id, filename",
                        )
                        .bind(file_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        match updated {
                            Some(row) => Ok(RestoreItemOutput {
                                target: "file",
                                id: row.get("id"),
                                item_id: Some(row.get("item_id")),
                                space: None,
                                title: None,
                                filename: Some(row.get("filename")),
                                version: None,
                                archived: false,
                                changed: true,
                            }),
                            None => Ok(RestoreItemOutput {
                                target: "file",
                                id: file_id,
                                item_id: Some(item_id),
                                space: None,
                                title: None,
                                filename: Some(filename),
                                version: None,
                                archived: false,
                                changed: false,
                            }),
                        }
                    })
                })
                .await?;

            json_success(&out)
        }
        (Some(item_id), None) => {
            let expected_version = input.expected_version.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`expected_version` is required when restoring an item.",
                )
            })?;
            if expected_version < 1 {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`expected_version` must be >= 1.",
                ));
            }

            let res = items_domain::set_item_archived(
                &deps.pools,
                &ctx,
                item_id,
                expected_version,
                false,
            )
            .await
            .map_err(|e| {
                e.into_app_error(
                    "Call `get_item(include_archived=true)` to reload before retrying.",
                )
            })?;
            json_success(&RestoreItemOutput {
                target: "item",
                id: res.id,
                item_id: None,
                space: Some(res.space),
                title: Some(res.title),
                filename: None,
                version: Some(res.version),
                archived: false,
                changed: res.changed,
            })
        }
    }
}
